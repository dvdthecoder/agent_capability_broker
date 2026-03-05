package tests

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"agent_capability_broker/internal/audit"
	"agent_capability_broker/internal/auth"
	"agent_capability_broker/internal/auth/centralized"
	"agent_capability_broker/internal/auth/decentralized"
	"agent_capability_broker/internal/credentials"
	httpserver "agent_capability_broker/internal/http"
)

func newHandlerForMode(mode string) http.Handler {
	a := audit.NewStore()
	broker := credentials.NewBroker(credentials.NewMemoryStore(), a)
	var e auth.Engine
	if mode == "centralized" {
		e = centralized.NewEngine(centralized.NewService(a))
	} else {
		e = decentralized.NewEngine(decentralized.NewService("test-secret", a))
	}
	return httpserver.New(mode, map[string]auth.Engine{mode: e}, a, broker).Handler()
}

func postJSONRaw(t *testing.T, h http.Handler, path string, body any) (int, map[string]any, string) {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var out map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	return rr.Code, out, rr.Body.String()
}

func getJSONRaw(t *testing.T, h http.Handler, path string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var out map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	return rr.Code, out
}

func TestCredentialBindingAndProviderAccessDecentralized(t *testing.T) {
	h := newHandlerForMode("decentralized")
	exp := strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10)
	t.Log("step 1: exchange root capability")

	code, ex, _ := postJSONRaw(t, h, "/v1/capabilities/exchange", map[string]any{
		"trace_id":        "cb1",
		"initial_caveats": map[string]string{"aud": "github", "act": "repo.read", "res": "*", "exp": exp, "chain_depth": "1"},
	})
	if code != http.StatusOK {
		t.Fatalf("exchange failed: %#v", ex)
	}
	root := ex["token"].(string)

	t.Log("step 2: attenuate to specific repo scope")
	code, at, _ := postJSONRaw(t, h, "/v1/capabilities/attenuate", map[string]any{
		"trace_id":                     "cb1",
		"parent_macaroon":              root,
		"requested_additional_caveats": map[string]string{"res": "org/proj"},
	})
	if code != http.StatusOK {
		t.Fatalf("attenuate failed: %#v", at)
	}
	child := at["child_token"].(string)
	capID := at["child_id"].(string)

	t.Log("step 3: register provider refresh token binding")
	code, reg, regBody := postJSONRaw(t, h, "/v1/credentials/register", map[string]any{
		"trace_id":         "cb1",
		"actor_id":         "user-123",
		"provider":         "github",
		"provider_account": "user-123",
		"capability_id":    capID,
		"refresh_token":    "ghr_secret_refresh",
		"shared_account":   false,
	})
	if code != http.StatusOK {
		t.Fatalf("register failed: %#v", reg)
	}
	if strings.Contains(regBody, "ghr_secret_refresh") {
		t.Fatal("refresh token leaked in register response")
	}

	t.Log("step 4: request provider access using verified capability")
	code, out, outBody := postJSONRaw(t, h, "/v1/provider/access", map[string]any{
		"trace_id":      "cb1",
		"actor_id":      "user-123",
		"provider":      "github",
		"capability_id": capID,
		"root_token":    root,
		"child_token":   child,
	})
	if code != http.StatusOK {
		t.Fatalf("provider access failed: %#v", out)
	}
	if _, ok := out["provider_access_token"]; !ok {
		t.Fatalf("missing provider_access_token: %#v", out)
	}
	if strings.Contains(outBody, "ghr_secret_refresh") {
		t.Fatal("refresh token leaked in access response")
	}
}

func TestSharedAccountBlocked(t *testing.T) {
	h := newHandlerForMode("centralized")
	exp := strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10)
	t.Log("step 1: exchange centralized execution grant")
	code, ex, _ := postJSONRaw(t, h, "/v1/capabilities/exchange", map[string]any{
		"trace_id":        "cb2",
		"initial_caveats": map[string]string{"aud": "confluence", "act": "page.read", "res": "space/proj", "exp": exp},
	})
	if code != http.StatusOK {
		t.Fatalf("exchange failed: %#v", ex)
	}
	root := ex["token"].(string)
	capID := ex["token_id"].(string)

	t.Log("step 2: register shared account binding")
	code, _, _ = postJSONRaw(t, h, "/v1/credentials/register", map[string]any{
		"trace_id":         "cb2",
		"actor_id":         "user-222",
		"provider":         "confluence",
		"provider_account": "team-shared",
		"capability_id":    capID,
		"refresh_token":    "conf_shared_refresh",
		"shared_account":   true,
	})
	if code != http.StatusOK {
		t.Fatal("expected register to succeed for testing account policy")
	}

	t.Log("step 3: provider access must be denied for shared account")
	code, out, _ := postJSONRaw(t, h, "/v1/provider/access", map[string]any{
		"trace_id":      "cb2",
		"actor_id":      "user-222",
		"provider":      "confluence",
		"capability_id": capID,
		"root_token":    root,
	})
	if code == http.StatusOK {
		t.Fatalf("expected shared account denial: %#v", out)
	}
	if out["error"] != "shared_account_forbidden" {
		t.Fatalf("expected shared account error, got: %#v", out)
	}
}

func TestMissingBindingDeniedAndAuditStagesPresent(t *testing.T) {
	h := newHandlerForMode("centralized")
	exp := strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10)
	t.Log("step 1: exchange centralized grant without creating credential binding")
	code, ex, _ := postJSONRaw(t, h, "/v1/capabilities/exchange", map[string]any{
		"trace_id":        "cb3",
		"initial_caveats": map[string]string{"aud": "gitlab", "act": "repo.read", "res": "group/proj", "exp": exp},
	})
	if code != http.StatusOK {
		t.Fatalf("exchange failed: %#v", ex)
	}
	root := ex["token"].(string)
	capID := ex["token_id"].(string)

	t.Log("step 2: provider access should fail with binding_not_found")
	code, out, _ := postJSONRaw(t, h, "/v1/provider/access", map[string]any{
		"trace_id":      "cb3",
		"actor_id":      "user-333",
		"provider":      "gitlab",
		"capability_id": capID,
		"root_token":    root,
	})
	if code == http.StatusOK {
		t.Fatalf("expected binding_not_found denial: %#v", out)
	}
	if out["error"] != "binding_not_found" {
		t.Fatalf("unexpected error: %#v", out)
	}

	t.Log("step 3: audit should contain provider.access stage")
	_, auditResp := getJSONRaw(t, h, "/v1/audit/events")
	events, ok := auditResp["events"].([]any)
	if !ok || len(events) == 0 {
		t.Fatalf("missing audit events: %#v", auditResp)
	}
	foundProviderAccess := false
	for _, ev := range events {
		m, ok := ev.(map[string]any)
		if !ok {
			continue
		}
		if m["stage"] == "provider.access" {
			foundProviderAccess = true
			break
		}
	}
	if !foundProviderAccess {
		t.Fatalf("expected provider.access stage in audit: %#v", auditResp)
	}
}
