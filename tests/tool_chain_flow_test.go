package tests

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"agent_capability_broker/internal/audit"
	"agent_capability_broker/internal/auth"
	"agent_capability_broker/internal/auth/decentralized"
	"agent_capability_broker/internal/credentials"
	httpserver "agent_capability_broker/internal/http"
)

func newChainHandler() http.Handler {
	a := audit.NewStore()
	e := decentralized.NewEngine(decentralized.NewService("test-secret", a))
	broker := credentials.NewBroker(credentials.NewMemoryStore(), a)
	return httpserver.New("decentralized", map[string]auth.Engine{"decentralized": e}, a, broker).Handler()
}

func chainPostJSON(t *testing.T, h http.Handler, path string, body any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var out map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	return rr.Code, out
}

func chainGetJSON(t *testing.T, h http.Handler, path string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var out map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	return rr.Code, out
}

func runProviderHop(t *testing.T, h http.Handler, traceID, actorID, provider, act, res, providerAcct, secret string) {
	t.Helper()
	exp := strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10)

	code, ex := chainPostJSON(t, h, "/v1/capabilities/exchange", map[string]any{
		"trace_id": traceID,
		"initial_caveats": map[string]string{
			"aud":         provider,
			"act":         act,
			"res":         "*",
			"exp":         exp,
			"chain_depth": "1",
		},
	})
	if code != http.StatusOK {
		t.Fatalf("exchange failed for %s: %#v", provider, ex)
	}
	root := ex["token"].(string)

	code, at := chainPostJSON(t, h, "/v1/capabilities/attenuate", map[string]any{
		"trace_id":        traceID,
		"parent_macaroon": root,
		"requested_additional_caveats": map[string]string{
			"res": res,
		},
	})
	if code != http.StatusOK {
		t.Fatalf("attenuate failed for %s: %#v", provider, at)
	}
	child := at["child_token"].(string)
	capID := at["child_id"].(string)

	code, reg := chainPostJSON(t, h, "/v1/credentials/register", map[string]any{
		"trace_id":         traceID,
		"actor_id":         actorID,
		"provider":         provider,
		"provider_account": providerAcct,
		"capability_id":    capID,
		"refresh_token":    secret,
		"shared_account":   false,
	})
	if code != http.StatusOK {
		t.Fatalf("credential register failed for %s: %#v", provider, reg)
	}

	code, acc := chainPostJSON(t, h, "/v1/provider/access", map[string]any{
		"trace_id":      traceID,
		"actor_id":      actorID,
		"provider":      provider,
		"capability_id": capID,
		"root_token":    root,
		"child_token":   child,
	})
	if code != http.StatusOK {
		t.Fatalf("provider access failed for %s: %#v", provider, acc)
	}
}

func assertProviderAccessAudit(t *testing.T, h http.Handler, traceID string, expectedProviders ...string) {
	t.Helper()
	_, out := chainGetJSON(t, h, "/v1/audit/events")
	if out["chain_is_valid"] != true {
		t.Fatalf("audit chain invalid: %#v", out)
	}
	events, ok := out["events"].([]any)
	if !ok {
		t.Fatalf("invalid events shape: %#v", out)
	}
	seen := map[string]bool{}
	for _, raw := range events {
		ev, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if ev["trace_id"] != traceID || ev["stage"] != "provider.access" || ev["outcome"] != "allow" {
			continue
		}
		meta, ok := ev["meta"].(map[string]any)
		if !ok {
			continue
		}
		p, _ := meta["provider"].(string)
		if p != "" {
			seen[p] = true
		}
	}
	for _, p := range expectedProviders {
		if !seen[p] {
			t.Fatalf("missing provider.access allow event for %s in trace %s", p, traceID)
		}
	}
}

func TestToolChainConfluenceGithub_WhichPRsImplementDeploymentArchitecture(t *testing.T) {
	t.Log("query: which PRs implement the deployment architecture")
	t.Log("flow: github PR lookup + confluence architecture docs lookup")
	h := newChainHandler()
	traceID := "which-prs-implement-deployment-architecture-gh-conf"
	actorID := "engineer-42"

	runProviderHop(t, h, traceID, actorID, "github", "pr.read", "org/repo/deployment", "engineer-42", "ghr_demo_refresh_token")
	runProviderHop(t, h, traceID, actorID, "confluence", "page.read", "space/DEPLOY/pages/architecture", "engineer-42", "conf_demo_refresh_token")
	assertProviderAccessAudit(t, h, traceID, "github", "confluence")
}

func TestToolChainConfluenceGitlab_WhichPRsImplementDeploymentArchitecture(t *testing.T) {
	t.Log("query: which PRs implement the deployment architecture")
	t.Log("flow: gitlab MR lookup + confluence architecture docs lookup")
	h := newChainHandler()
	traceID := "which-prs-implement-deployment-architecture-gl-conf"
	actorID := "engineer-84"

	runProviderHop(t, h, traceID, actorID, "gitlab", "mr.read", "group/project/deployment", "engineer-84", "glrt_demo_refresh_token")
	runProviderHop(t, h, traceID, actorID, "confluence", "page.read", "space/DEPLOY/pages/architecture", "engineer-84", "conf_demo_refresh_token")
	assertProviderAccessAudit(t, h, traceID, "gitlab", "confluence")
}
