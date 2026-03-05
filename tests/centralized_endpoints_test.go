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
	authpkg "agent_capability_broker/internal/auth"
	"agent_capability_broker/internal/auth/centralized"
	"agent_capability_broker/internal/credentials"
	httpserver "agent_capability_broker/internal/http"
)

func newSpecAHandler() http.Handler {
	a := audit.NewStore()
	eng := centralized.NewEngine(centralized.NewService(a))
	s := httpserver.New("centralized", map[string]authpkg.Engine{"centralized": eng}, a, credentials.NewBroker(credentials.NewMemoryStore(), a))
	return s.Handler()
}

func postJSONA(t *testing.T, h http.Handler, path string, body any) (int, map[string]any) {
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

func getJSONA(t *testing.T, h http.Handler, path string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var out map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	return rr.Code, out
}

func TestSpecAExchangeAndVerify(t *testing.T) {
	h := newSpecAHandler()
	exp := strconv.FormatInt(time.Now().Add(2*time.Minute).Unix(), 10)
	t.Log("step 1: exchange centralized execution grant")

	code, ex := postJSONA(t, h, "/v1/capabilities/exchange", map[string]any{
		"trace_id":        "a1",
		"initial_caveats": map[string]string{"aud": "gitlab", "act": "repo.read", "res": "group/proj", "exp": exp},
	})
	if code != http.StatusOK {
		t.Fatalf("exchange failed: %#v", ex)
	}
	if ex["mode"] != "centralized" || ex["token_type"] != "execution_grant" {
		t.Fatalf("unexpected exchange response: %#v", ex)
	}
	token := ex["token"].(string)

	t.Log("step 2: first verify should succeed")
	code, vr := postJSONA(t, h, "/v1/capabilities/verify", map[string]any{
		"trace_id":      "a1",
		"root_macaroon": token,
	})
	if code != http.StatusOK || vr["valid"] != true {
		t.Fatalf("verify failed: %#v", vr)
	}

	t.Log("step 3: second verify should fail as replay")
	code, _ = postJSONA(t, h, "/v1/capabilities/verify", map[string]any{
		"trace_id":      "a1",
		"root_macaroon": token,
	})
	if code == http.StatusOK {
		t.Fatal("expected replay rejection for centralized grant")
	}
}

func TestSpecAAttenuateUnsupported(t *testing.T) {
	h := newSpecAHandler()
	code, out := postJSONA(t, h, "/v1/capabilities/attenuate", map[string]any{
		"trace_id":                     "a2",
		"parent_macaroon":              "x",
		"requested_additional_caveats": map[string]string{"res": "group/proj"},
	})
	if code == http.StatusOK {
		t.Fatalf("expected unsupported in centralized: %#v", out)
	}
}

func TestSpecAReportAndAudit(t *testing.T) {
	h := newSpecAHandler()
	t.Log("step 1: generate activity for report and audit")
	_, _ = postJSONA(t, h, "/v1/capabilities/exchange", map[string]any{
		"trace_id":        "a3",
		"initial_caveats": map[string]string{"aud": "github", "act": "repo.read", "res": "org/proj"},
	})

	_, mr := getJSONA(t, h, "/v1/compare/report")
	t.Log("step 2: verify centralized metrics are present")
	if mr["mode"] != "centralized" {
		t.Fatalf("expected centralized report: %#v", mr)
	}
	if _, ok := mr["authorize_latency_ms_avg"]; !ok {
		t.Fatalf("missing authorize latency: %#v", mr)
	}

	_, out := getJSONA(t, h, "/v1/audit/events")
	t.Log("step 3: verify audit chain is valid")
	if out["chain_is_valid"] != true {
		t.Fatalf("invalid audit chain: %#v", out)
	}
}
