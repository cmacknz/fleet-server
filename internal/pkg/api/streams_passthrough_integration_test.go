// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build integration

// Prototype: prove that fleet-server sends the output_permissions block for an
// output to Elasticsearch unchanged as API key role_descriptors, for streams
// application-only grants, through create, update and ack cleanup.
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/elastic/go-elasticsearch/v9"
	"github.com/gofrs/uuid/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/fleet-server/v7/internal/pkg/bulk"
	"github.com/elastic/fleet-server/v7/internal/pkg/dl"
	"github.com/elastic/fleet-server/v7/internal/pkg/model"
	"github.com/elastic/fleet-server/v7/internal/pkg/policy"
	ftesting "github.com/elastic/fleet-server/v7/internal/pkg/testing"
	testlog "github.com/elastic/fleet-server/v7/internal/pkg/testing/log"
)

const (
	protoBulkOut = "managed-bulk"
	protoOTLPOut = "managed-otlp"
)

// Kibana-style output_permissions blocks: one descriptor per package policy plus monitoring,
// streams application grants only. Key order inside objects is deliberately non-alphabetical.
var (
	protoBulkV1 = `{"pkg-policy-1":{"applications":[{"application":"streams","privileges":["write"],"resources":["source:bulk:_default_:_datastream/logs-system.syslog-default","source:bulk:_default_:_index/filebeat-*"]}]},"_elastic_agent_monitoring":{"applications":[{"resources":["source:bulk:_default_:_datastream/logs-elastic_agent*-default"],"privileges":["write"],"application":"streams"}]}}`
	protoOTLPV1 = `{"pkg-policy-1":{"applications":[{"application":"streams","privileges":["write"],"resources":["source:otlp:linux-otlp:_datastream/metrics-system.cpu-default","source:otlp:linux-otlp:_datastream/logs-*-*"]}]}}`

	protoBulkV2 = `{"pkg-policy-1":{"applications":[{"application":"streams","privileges":["write"],"resources":["source:bulk:_default_:_datastream/logs-system.auth-default"]}]},"_elastic_agent_monitoring":{"applications":[{"resources":["source:bulk:_default_:_datastream/logs-elastic_agent*-default"],"privileges":["write"],"application":"streams"}]}}`
	protoOTLPV2 = `{"pkg-policy-2":{"applications":[{"application":"streams","privileges":["write"],"resources":["source:otlp:linux-otlp:_datastream/traces-*-*","source:otlp:linux-otlp:_datastream/logs-*-*"]}]}}`
)

type recordedCall struct {
	method string
	path   string
	body   []byte
}

// recordingRT records the request body of every API key create/update call.
type recordingRT struct {
	inner http.RoundTripper
	mu    sync.Mutex
	calls []recordedCall
}

func (r *recordingRT) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasPrefix(req.URL.Path, "/_security/api_key") && req.Body != nil &&
		(req.Method == http.MethodPost || req.Method == http.MethodPut) {
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		_ = req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(b))
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
		r.mu.Lock()
		r.calls = append(r.calls, recordedCall{method: req.Method, path: req.URL.Path, body: b})
		r.mu.Unlock()
	}
	return r.inner.RoundTrip(req)
}

func (r *recordingRT) take() []recordedCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.calls
	r.calls = nil
	return c
}

func protoESHost() string {
	if h := os.Getenv("ELASTICSEARCH_HOSTS"); h != "" {
		if !strings.HasPrefix(h, "http") {
			h = "http://" + h
		}
		return h
	}
	return "http://localhost:9200"
}

func protoBulker(ctx context.Context, t *testing.T) (bulk.Bulk, *recordingRT) {
	t.Helper()
	rec := &recordingRT{inner: http.DefaultTransport}
	cli, err := elasticsearch.NewClient(elasticsearch.Config{
		Addresses:    []string{protoESHost()},
		ServiceToken: os.Getenv("ELASTICSEARCH_SERVICE_TOKEN"),
		Transport:    rec,
	})
	require.NoError(t, err)
	b := bulk.NewBulker(cli, nil)
	go func() { _ = b.Run(ctx) }()
	return b, rec
}

func protoPolicy(bulkPerms, otlpPerms string) model.Policy {
	return model.Policy{
		PolicyID:    "proto-policy",
		RevisionIdx: 1,
		Data: &model.PolicyData{
			Outputs: map[string]map[string]any{
				protoBulkOut: {"type": "elasticsearch", "hosts": []any{"https://managed-bulk.example:443"}},
				protoOTLPOut: {"type": "otlp", "endpoint": "https://managed-otlp.example:443"},
			},
			OutputPermissions: json.RawMessage(fmt.Sprintf(`{%q:%s,%q:%s}`, protoBulkOut, bulkPerms, protoOTLPOut, otlpPerms)),
		},
	}
}

func protoCreateAgent(ctx context.Context, t *testing.T, b bulk.Bulk) string {
	t.Helper()
	const now = "2026-12-04T00:00:00Z"
	agentID := uuid.Must(uuid.NewV4()).String()
	body, err := json.Marshal(model.Agent{PolicyID: "proto-policy", Active: true, LastCheckin: now, UpdatedAt: now, EnrolledAt: now})
	require.NoError(t, err)
	_, err = b.Create(ctx, dl.FleetAgents, agentID, body, bulk.WithRefresh())
	require.NoError(t, err)
	return agentID
}

// loadAgent waits until every named output has an API key on the agent doc.
func protoLoadAgent(ctx context.Context, t *testing.T, b bulk.Bulk, agentID string, outputs ...string) model.Agent {
	t.Helper()
	var agent model.Agent
	ftesting.Retry(t, ctx, func(ctx context.Context) error {
		a, err := dl.FindAgent(ctx, b, dl.QueryAgentByID, dl.FieldID, agentID)
		if err != nil {
			return err
		}
		for _, o := range outputs {
			if a.Outputs[o] == nil || a.Outputs[o].APIKeyID == "" {
				return fmt.Errorf("output %q has no key yet", o)
			}
		}
		agent = a
		return nil
	}, ftesting.RetrySleep(500*time.Millisecond))
	return agent
}

func protoPrepare(ctx context.Context, t *testing.T, b bulk.Bulk, pol model.Policy, agent *model.Agent) map[string]map[string]any {
	t.Helper()
	pp, err := policy.NewParsedPolicy(ctx, b, pol)
	require.NoError(t, err)
	outputMap := map[string]map[string]any{protoBulkOut: {}, protoOTLPOut: {}}
	for _, name := range []string{protoBulkOut, protoOTLPOut} {
		out := pp.Outputs[name]
		require.NotNil(t, out.Role, "output %q has no role", name)
		require.NoError(t, out.Prepare(ctx, testlog.SetLogger(t), b, agent, outputMap))
	}
	return outputMap
}

// sentRoleDescriptors returns role_descriptors from the recorded calls, keyed by the
// API key name for creates, or by the first id for updates.
func sentRoleDescriptors(t *testing.T, calls []recordedCall) map[string]json.RawMessage {
	t.Helper()
	out := map[string]json.RawMessage{}
	for _, c := range calls {
		var body struct {
			Name            string          `json:"name"`
			IDs             []string        `json:"ids"`
			ID              string          `json:"id"`
			RoleDescriptors json.RawMessage `json:"role_descriptors"`
		}
		require.NoError(t, json.Unmarshal(c.body, &body), "body of %s %s", c.method, c.path)
		key := body.Name
		if key == "" && len(body.IDs) > 0 {
			key = body.IDs[0]
		}
		if key == "" {
			key = body.ID
		}
		t.Logf("SENT %s %s key=%s role_descriptors=%s", c.method, c.path, key, body.RoleDescriptors)
		out[key] = body.RoleDescriptors
	}
	return out
}

// storedApplications reads the key from Elasticsearch and returns each descriptor's
// applications, asserting that no descriptor carries index, cluster or remote privileges.
func storedApplications(ctx context.Context, t *testing.T, b bulk.Bulk, keyID string) map[string]json.RawMessage {
	t.Helper()
	md, err := b.APIKeyRead(ctx, keyID, true)
	require.NoError(t, err)
	t.Logf("STORED key=%s role_descriptors=%s", keyID, md.RoleDescriptors)
	var descs map[string]map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(md.RoleDescriptors, &descs))
	apps := map[string]json.RawMessage{}
	for name, d := range descs {
		for _, field := range []string{"indices", "cluster", "remote_indices", "remote_cluster", "run_as"} {
			if v, ok := d[field]; ok {
				assert.JSONEq(t, `[]`, string(v), "descriptor %q field %q must be empty", name, field)
			}
		}
		apps[name] = d["applications"]
	}
	return apps
}

func applicationsOf(t *testing.T, block string) map[string]json.RawMessage {
	t.Helper()
	var m map[string]struct {
		Applications json.RawMessage `json:"applications"`
	}
	require.NoError(t, json.Unmarshal([]byte(block), &m))
	out := map[string]json.RawMessage{}
	for k, v := range m {
		out[k] = v.Applications
	}
	return out
}

func assertSameApplications(t *testing.T, want, got map[string]json.RawMessage) {
	t.Helper()
	require.Len(t, got, len(want), "descriptor names differ: got %v", keysOf(got))
	for name, w := range want {
		g, ok := got[name]
		require.True(t, ok, "missing descriptor %q", name)
		assert.JSONEq(t, string(w), string(g), "descriptor %q", name)
	}
}

func keysOf(m map[string]json.RawMessage) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	return ks
}

// hasPrivileges runs _has_privileges as the given encoded API key and returns the raw response.
func hasPrivileges(t *testing.T, encodedKey string, resources []string, indexName string) string {
	t.Helper()
	body := fmt.Sprintf(`{"application":[{"application":"streams","privileges":["write"],"resources":%s}],"index":[{"names":[%q],"privileges":["create_doc"]}]}`,
		mustJSON(t, resources), indexName)
	req, err := http.NewRequest(http.MethodPost, protoESHost()+"/_security/user/_has_privileges", strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "ApiKey "+encodedKey)
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, res.StatusCode, string(b))
	return string(b)
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

func encodeKey(idColonKey string) string {
	return base64.StdEncoding.EncodeToString([]byte(idColonKey))
}

// superuserKey mints a key with the given role descriptors as the elastic superuser.
func superuserKey(t *testing.T, roleDescriptors string) string {
	t.Helper()
	u, err := url.Parse(ftesting.LocalESURL())
	require.NoError(t, err)
	pass, _ := u.User.Password()
	body := fmt.Sprintf(`{"name":"proto-superuser","role_descriptors":%s}`, roleDescriptors)
	req, err := http.NewRequest(http.MethodPost, protoESHost()+"/_security/api_key", strings.NewReader(body))
	require.NoError(t, err)
	req.SetBasicAuth(u.User.Username(), pass)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	var out struct {
		Encoded string `json:"encoded"`
	}
	b, _ := io.ReadAll(res.Body)
	require.Equal(t, http.StatusOK, res.StatusCode, string(b))
	require.NoError(t, json.Unmarshal(b, &out))
	return out.Encoded
}

// assertEquivalentDescriptor checks that got carries exactly want's applications, and that every
// other field is one of the empty defaults Elasticsearch fills in when it stores a descriptor.
// Descriptors that fleet-server re-sends on update and ack are read back from Elasticsearch, so
// they carry these defaults.
func assertEquivalentDescriptor(t *testing.T, want, got json.RawMessage, msg string) {
	t.Helper()
	var w, g map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(want, &w), msg)
	require.NoError(t, json.Unmarshal(got, &g), msg)
	assert.JSONEq(t, string(w["applications"]), string(g["applications"]), msg+": applications")
	allowedDefaults := map[string]string{
		"cluster": `[]`, "indices": `[]`, "run_as": `[]`, "remote_indices": `[]`, "remote_cluster": `[]`,
		"metadata": `{}`, "transient_metadata": `{"enabled":true}`,
	}
	for k, v := range g {
		if k == "applications" {
			continue
		}
		def, ok := allowedDefaults[k]
		if assert.True(t, ok, "%s: unexpected field %q", msg, k) {
			assert.JSONEq(t, def, string(v), "%s: field %q must be the empty default", msg, k)
		}
	}
}

func assertEquivalentBlock(t *testing.T, want string, got json.RawMessage, msg string) {
	t.Helper()
	var w, g map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(want), &w), msg)
	require.NoError(t, json.Unmarshal(got, &g), msg)
	require.Len(t, g, len(w), "%s: descriptor names differ: %v", msg, keysOf(g))
	for k, v := range w {
		gv, ok := g[k]
		require.True(t, ok, "%s: missing descriptor %q", msg, k)
		assertEquivalentDescriptor(t, v, gv, fmt.Sprintf("%s: descriptor %q", msg, k))
	}
}

func TestStreamsRoleDescriptorsPassThrough(t *testing.T) {
	ctx, cancel := context.WithCancel(testlog.SetLogger(t).WithContext(t.Context()))
	defer cancel()

	b, rec := protoBulker(ctx, t)
	ftesting.CleanIndex(ctx, t, b, dl.FleetAgents)
	agentID := protoCreateAgent(ctx, t, b)
	agent := protoLoadAgent(ctx, t, b, agentID)

	// 1. Create: output_permissions -> NewParsedPolicy -> Prepare -> POST /_security/api_key
	rec.take()
	outputMap := protoPrepare(ctx, t, b, protoPolicy(protoBulkV1, protoOTLPV1), &agent)
	sent := sentRoleDescriptors(t, rec.take())
	agent = protoLoadAgent(ctx, t, b, agentID, protoBulkOut, protoOTLPOut)

	for name, block := range map[string]string{protoBulkOut: protoBulkV1, protoOTLPOut: protoOTLPV1} {
		rd, ok := sent[agentID+":"+name]
		require.True(t, ok, "no create call recorded for %q; got %v", name, keysOf(sent))
		assert.JSONEq(t, block, string(rd), "create: role_descriptors sent for %q must equal Kibana's block", name)
		assertSameApplications(t, applicationsOf(t, block), storedApplications(ctx, t, b, agent.Outputs[name].APIKeyID))
	}

	// Effective privileges of the fleet-server-minted key (capped by the fleet-server service account).
	bulkKey, _ := outputMap[protoBulkOut]["api_key"].(string)
	require.NotEmpty(t, bulkKey)
	checkRes := []string{
		"source:bulk:_default_:_datastream/logs-system.syslog-default", // granted
		"source:bulk:_default_:_datastream/logs-okta.system-default",   // not granted
		"source:bulk:_default_:*",                                      // unrestricted check
		"source:otlp:_default_:_datastream/logs-system.syslog-default", // other protocol
	}
	fsHP := hasPrivileges(t, encodeKey(bulkKey), checkRes, "logs-system.syslog-default")
	t.Logf("HAS_PRIVILEGES fleet-server-minted bulk key: %s", fsHP)
	assert.Contains(t, fsHP, `"create_doc":false`, "streams-only key must not be able to index directly")

	// The same descriptors minted by the elastic superuser (no creator cap on streams).
	suHP := hasPrivileges(t, superuserKey(t, protoBulkV1), checkRes, "logs-system.syslog-default")
	t.Logf("HAS_PRIVILEGES superuser-minted key, same descriptors: %s", suHP)
	assert.Contains(t, suHP, `"create_doc":false`, "streams-only key must not be able to index directly")

	// 2. Update: changed permissions -> merged roles (new + previous renamed with -rdstale) -> _bulk_update
	idsByOutput := map[string]string{protoBulkOut: agent.Outputs[protoBulkOut].APIKeyID, protoOTLPOut: agent.Outputs[protoOTLPOut].APIKeyID}
	protoPrepare(ctx, t, b, protoPolicy(protoBulkV2, protoOTLPV2), &agent)
	sent = sentRoleDescriptors(t, rec.take())
	for name, blocks := range map[string][2]string{protoBulkOut: {protoBulkV1, protoBulkV2}, protoOTLPOut: {protoOTLPV1, protoOTLPV2}} {
		rd, ok := sent[idsByOutput[name]]
		require.True(t, ok, "no update call recorded for %q", name)
		var got map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(rd, &got))
		var newBlock, oldBlock map[string]json.RawMessage
		require.NoError(t, json.Unmarshal([]byte(blocks[1]), &newBlock))
		require.NoError(t, json.Unmarshal([]byte(blocks[0]), &oldBlock))
		require.Len(t, got, len(newBlock)+len(oldBlock), "update for %q: %v", name, keysOf(got))
		for k, v := range newBlock {
			// New descriptors come straight from Kibana's block: byte-for-byte equal as JSON.
			assert.JSONEq(t, string(v), string(got[k]), "update %q: new descriptor %q unchanged", name, k)
		}
		for k, v := range oldBlock {
			// Previous descriptors are read back from Elasticsearch: same applications, ES defaults.
			assertEquivalentDescriptor(t, v, got[k+"-0-rdstale"], fmt.Sprintf("update %q: previous descriptor %q kept as stale", name, k))
		}
	}

	// 3. Ack: updateAPIKey removes the stale descriptors -> role_descriptors equal the new block exactly.
	agent = protoLoadAgent(ctx, t, b, agentID, protoBulkOut, protoOTLPOut)
	for _, name := range []string{protoBulkOut, protoOTLPOut} {
		o := agent.Outputs[name]
		require.NoError(t, updateAPIKey(ctx, testlog.SetLogger(t), b, agentID, o.APIKeyID, o.PermissionsHash, nil, name))
	}
	sent = sentRoleDescriptors(t, rec.take())
	for name, block := range map[string]string{protoBulkOut: protoBulkV2, protoOTLPOut: protoOTLPV2} {
		rd, ok := sent[idsByOutput[name]]
		require.True(t, ok, "no ack cleanup call recorded for %q", name)
		// After ack, the key holds exactly Kibana's new block (as stored by Elasticsearch).
		assertEquivalentBlock(t, block, rd, fmt.Sprintf("ack: role_descriptors for %q", name))
		assertSameApplications(t, applicationsOf(t, block), storedApplications(ctx, t, b, idsByOutput[name]))
	}
}

// An empty permissions block for an output: what does fleet-server mint?
func TestStreamsEmptyPermissionsBlock(t *testing.T) {
	ctx, cancel := context.WithCancel(testlog.SetLogger(t).WithContext(t.Context()))
	defer cancel()

	b, rec := protoBulker(ctx, t)
	ftesting.CleanIndex(ctx, t, b, dl.FleetAgents)
	agentID := protoCreateAgent(ctx, t, b)
	agent := protoLoadAgent(ctx, t, b, agentID)

	rec.take()
	outputMap := protoPrepare(ctx, t, b, protoPolicy(`{}`, protoOTLPV1), &agent)
	sent := sentRoleDescriptors(t, rec.take())
	rd, ok := sent[agentID+":"+protoBulkOut]
	require.True(t, ok, "fleet-server did not mint a key for the empty block; recorded %v", keysOf(sent))
	t.Logf("EMPTY BLOCK: role_descriptors sent = %s", rd)

	key, _ := outputMap[protoBulkOut]["api_key"].(string)
	hp := hasPrivileges(t, encodeKey(key), []string{"source:bulk:_default_:*"}, "logs-anything-default")
	t.Logf("HAS_PRIVILEGES key minted from empty block: %s", hp)
}
