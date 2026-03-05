package tests

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"agent_capability_broker/internal/audit"
	authpkg "agent_capability_broker/internal/auth"
	"agent_capability_broker/internal/auth/decentralized"
	"agent_capability_broker/internal/credentials"
	httpserver "agent_capability_broker/internal/http"
)

func newSpecBHandler() http.Handler {
	a := audit.NewStore()
	eng := decentralized.NewEngine(decentralized.NewService("test-secret", a))
	s := httpserver.New("decentralized", map[string]authpkg.Engine{"decentralized": eng}, a, credentials.NewBroker(credentials.NewMemoryStore(), a))
	return s.Handler()
}

func postJSON(t *testing.T, h http.Handler, path string, body any) (int, map[string]any) {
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

func getJSON(t *testing.T, h http.Handler, path string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var out map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	return rr.Code, out
}

func TestPositiveAttenuation(t *testing.T) {
	h := newSpecBHandler()
	exp := strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10)
	t.Log("step 1: exchange root capability token")

	code, ex := postJSON(t, h, "/v1/capabilities/exchange", map[string]any{
		"trace_id":        "t1",
		"initial_caveats": map[string]string{"aud": "gitlab", "act": "repo.read", "res": "*", "exp": exp, "chain_depth": "1"},
	})
	if code != http.StatusOK {
		t.Fatalf("exchange failed: %#v", ex)
	}
	if ex["mode"] != "decentralized" {
		t.Fatalf("unexpected mode: %#v", ex)
	}
	parent := ex["token"].(string)
	t.Log("step 2: attenuate root token to narrower resource")
	code, at := postJSON(t, h, "/v1/capabilities/attenuate", map[string]any{
		"trace_id":                     "t1",
		"parent_macaroon":              parent,
		"requested_additional_caveats": map[string]string{"res": "group/proj"},
	})
	if code != http.StatusOK {
		t.Fatalf("attenuate failed: %#v", at)
	}
	child := at["child_token"].(string)
	t.Log("step 3: verify root+child chain")
	code, vr := postJSON(t, h, "/v1/capabilities/verify", map[string]any{
		"trace_id": "t1", "root_macaroon": parent, "child_macaroon": child,
	})
	if code != http.StatusOK || vr["valid"] != true {
		t.Fatalf("verify failed: %#v", vr)
	}
}

func TestPrivilegeEscalationBlocked(t *testing.T) {
	h := newSpecBHandler()
	exp := strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10)
	_, ex := postJSON(t, h, "/v1/capabilities/exchange", map[string]any{"trace_id": "t2", "initial_caveats": map[string]string{"aud": "gitlab", "act": "repo.read", "res": "*", "exp": exp, "chain_depth": "1"}})
	parent := ex["token"].(string)
	code, out := postJSON(t, h, "/v1/capabilities/attenuate", map[string]any{"trace_id": "t2", "parent_macaroon": parent, "requested_additional_caveats": map[string]string{"act": "repo.write"}})
	if code == http.StatusOK {
		t.Fatalf("expected escalation rejection: %#v", out)
	}
}

func TestAudienceWideningBlocked(t *testing.T) {
	h := newSpecBHandler()
	exp := strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10)
	_, ex := postJSON(t, h, "/v1/capabilities/exchange", map[string]any{"trace_id": "t3", "initial_caveats": map[string]string{"aud": "gitlab", "act": "repo.read", "res": "*", "exp": exp, "chain_depth": "1"}})
	parent := ex["token"].(string)
	code, _ := postJSON(t, h, "/v1/capabilities/attenuate", map[string]any{"trace_id": "t3", "parent_macaroon": parent, "requested_additional_caveats": map[string]string{"aud": "*"}})
	if code == http.StatusOK {
		t.Fatal("expected audience widening rejection")
	}
}

func TestExpiryWideningBlocked(t *testing.T) {
	h := newSpecBHandler()
	baseExp := time.Now().Add(180 * time.Second)
	_, ex := postJSON(t, h, "/v1/capabilities/exchange", map[string]any{"trace_id": "t4", "initial_caveats": map[string]string{"aud": "gitlab", "act": "repo.read", "res": "*", "exp": strconv.FormatInt(baseExp.Unix(), 10), "chain_depth": "1"}})
	parent := ex["token"].(string)
	code, _ := postJSON(t, h, "/v1/capabilities/attenuate", map[string]any{"trace_id": "t4", "parent_macaroon": parent, "requested_additional_caveats": map[string]string{"exp": strconv.FormatInt(baseExp.Add(120*time.Second).Unix(), 10)}})
	if code == http.StatusOK {
		t.Fatal("expected exp widening rejection")
	}
}

func TestChainDepthEnforcement(t *testing.T) {
	h := newSpecBHandler()
	exp := strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10)
	_, ex := postJSON(t, h, "/v1/capabilities/exchange", map[string]any{"trace_id": "t5", "initial_caveats": map[string]string{"aud": "gitlab", "act": "repo.read", "res": "*", "exp": exp, "chain_depth": "0"}})
	parent := ex["token"].(string)
	code, _ := postJSON(t, h, "/v1/capabilities/attenuate", map[string]any{"trace_id": "t5", "parent_macaroon": parent, "requested_additional_caveats": map[string]string{"chain_depth": "1"}})
	if code == http.StatusOK {
		t.Fatal("expected chain depth widening rejection")
	}
}

func TestDischargeCompatibility(t *testing.T) {
	h := newSpecBHandler()
	exp := strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10)
	t.Log("step 1: exchange root token for provider flow")
	_, ex := postJSON(t, h, "/v1/capabilities/exchange", map[string]any{"trace_id": "t6", "initial_caveats": map[string]string{"aud": "confluence", "act": "page.read", "res": "space/*", "exp": exp, "chain_depth": "1"}})
	root := ex["token"].(string)
	t.Log("step 2: add third_party caveat via attenuation")
	_, at := postJSON(t, h, "/v1/capabilities/attenuate", map[string]any{"trace_id": "t6", "parent_macaroon": root, "requested_additional_caveats": map[string]string{"third_party": "confluence"}})
	child := at["child_token"].(string)
	t.Log("step 3: verify should fail without discharge")
	code, _ := postJSON(t, h, "/v1/capabilities/verify", map[string]any{"trace_id": "t6", "root_macaroon": root, "child_macaroon": child})
	if code == http.StatusOK {
		t.Fatal("expected verify deny without discharge")
	}
	t.Log("step 4: issue discharge and verify should pass")
	_, dg := postJSON(t, h, "/v1/capabilities/discharge", map[string]any{"trace_id": "t6", "parent_macaroon": child, "provider": "confluence"})
	discharge := dg["discharge_token"].(string)
	code, out := postJSON(t, h, "/v1/capabilities/verify", map[string]any{"trace_id": "t6", "root_macaroon": root, "child_macaroon": child, "discharge_macaroons": []string{discharge}})
	if code != http.StatusOK || out["valid"] != true {
		t.Fatalf("expected successful verify with discharge: %#v", out)
	}
}

func TestTamperAndReplay(t *testing.T) {
	h := newSpecBHandler()
	exp := strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10)
	_, ex := postJSON(t, h, "/v1/capabilities/exchange", map[string]any{"trace_id": "t7", "initial_caveats": map[string]string{"aud": "gitlab", "act": "repo.read", "res": "*", "exp": exp, "chain_depth": "1"}})
	root := ex["token"].(string)
	_, at := postJSON(t, h, "/v1/capabilities/attenuate", map[string]any{"trace_id": "t7", "parent_macaroon": root, "requested_additional_caveats": map[string]string{"res": "group/proj"}})
	child := at["child_token"].(string)

	decoded, _ := base64.RawURLEncoding.DecodeString(child)
	if len(decoded) > 5 {
		decoded[5] = decoded[5] ^ 0x0F
	}
	tampered := base64.RawURLEncoding.EncodeToString(decoded)
	code, _ := postJSON(t, h, "/v1/capabilities/verify", map[string]any{"trace_id": "t7", "root_macaroon": root, "child_macaroon": tampered})
	if code == http.StatusOK {
		t.Fatal("expected tampered token rejection")
	}

	code, out := postJSON(t, h, "/v1/capabilities/verify", map[string]any{"trace_id": "t7", "root_macaroon": root, "child_macaroon": child})
	if code != http.StatusOK || out["valid"] != true {
		t.Fatalf("first verify must pass: %#v", out)
	}
	code, _ = postJSON(t, h, "/v1/capabilities/verify", map[string]any{"trace_id": "t7", "root_macaroon": root, "child_macaroon": child})
	if code == http.StatusOK {
		t.Fatal("expected replay rejection")
	}
}

func TestAuditIntegrityAndReport(t *testing.T) {
	h := newSpecBHandler()
	exp := strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10)
	t.Log("step 1: build exchange -> attenuate -> discharge flow")
	_, ex := postJSON(t, h, "/v1/capabilities/exchange", map[string]any{"trace_id": "t8", "initial_caveats": map[string]string{"aud": "gitlab", "act": "repo.read", "res": "*", "exp": exp, "chain_depth": "1"}})
	root := ex["token"].(string)
	_, at := postJSON(t, h, "/v1/capabilities/attenuate", map[string]any{"trace_id": "t8", "parent_macaroon": root, "requested_additional_caveats": map[string]string{"res": "group/proj", "third_party": "gitlab"}})
	child := at["child_token"].(string)
	_, dg := postJSON(t, h, "/v1/capabilities/discharge", map[string]any{"trace_id": "t8", "parent_macaroon": child, "provider": "gitlab"})
	_ = dg["discharge_token"].(string)

	t.Log("step 2: assert hash-chained audit validity")
	_, out := getJSON(t, h, "/v1/audit/events")
	if out["chain_is_valid"] != true {
		t.Fatalf("invalid audit chain: %#v", out)
	}

	t.Log("step 3: assert decentralized comparison metrics")
	_, mr := getJSON(t, h, "/v1/compare/report")
	if mr["mode"] != "decentralized" {
		t.Fatalf("expected decentralized mode in report: %#v", mr)
	}
	if _, ok := mr["attenuation_latency_ms_avg"]; !ok {
		t.Fatalf("missing attenuation latency metric: %#v", mr)
	}
	if _, ok := mr["attenuation_failure_rate"]; !ok {
		t.Fatalf("missing attenuation failure metric: %#v", mr)
	}
}
