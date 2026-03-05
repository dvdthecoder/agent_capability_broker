package httpserver

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"sort"
	"strings"
	"time"

	"agent_capability_broker/internal/audit"
	"agent_capability_broker/internal/auth"
	"agent_capability_broker/internal/auth/centralized"
	"agent_capability_broker/internal/auth/decentralized"
	"agent_capability_broker/internal/credentials"
)

type Server struct {
	mux         *http.ServeMux
	engines     map[string]auth.Engine
	defaultMode string
	audit       *audit.Store
	broker      *credentials.Broker
}

func New(defaultMode string, engines map[string]auth.Engine, a *audit.Store, broker *credentials.Broker) *Server {
	s := &Server{mux: http.NewServeMux(), engines: engines, defaultMode: defaultMode, audit: a, broker: broker}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler { return s.mux }

func (s *Server) routes() {
	s.mux.HandleFunc("/v1/capabilities/exchange", s.handleExchange)
	s.mux.HandleFunc("/v1/capabilities/attenuate", s.handleAttenuate)
	s.mux.HandleFunc("/v1/capabilities/discharge", s.handleDischarge)
	s.mux.HandleFunc("/v1/capabilities/verify", s.handleVerify)
	s.mux.HandleFunc("/v1/credentials/register", s.handleRegisterCredential)
	s.mux.HandleFunc("/v1/provider/access", s.handleProviderAccess)
	s.mux.HandleFunc("/v1/compare/report", s.handleCompareReport)
	s.mux.HandleFunc("/v1/compare/dual", s.handleCompareDual)
	s.mux.HandleFunc("/v1/audit/events", s.handleAuditEvents)
	s.mux.HandleFunc("/ui", s.handleUI)
	s.mux.HandleFunc("/v1/ui/run", s.handleUIRun)
	s.mux.HandleFunc("/v1/ui/trace", s.handleUITrace)
	s.mux.HandleFunc("/v1/ui/compare", s.handleUICompare)
}

type exchangeReq struct {
	TraceID        string            `json:"trace_id"`
	Mode           string            `json:"mode,omitempty"`
	InitialCaveats map[string]string `json:"initial_caveats"`
}

type attenuateReq struct {
	TraceID                    string            `json:"trace_id"`
	Mode                       string            `json:"mode,omitempty"`
	ParentMacaroon             string            `json:"parent_macaroon"`
	RequestedAdditionalCaveats map[string]string `json:"requested_additional_caveats"`
}

type dischargeReq struct {
	TraceID        string `json:"trace_id"`
	Mode           string `json:"mode,omitempty"`
	ParentMacaroon string `json:"parent_macaroon"`
	Provider       string `json:"provider"`
}

type verifyReq struct {
	TraceID            string   `json:"trace_id"`
	Mode               string   `json:"mode,omitempty"`
	RootMacaroon       string   `json:"root_macaroon"`
	ChildMacaroon      string   `json:"child_macaroon"`
	DischargeMacaroons []string `json:"discharge_macaroons"`
}

type registerCredentialReq struct {
	TraceID         string `json:"trace_id"`
	ActorID         string `json:"actor_id"`
	Provider        string `json:"provider"`
	ProviderAccount string `json:"provider_account"`
	CapabilityID    string `json:"capability_id"`
	RefreshToken    string `json:"refresh_token"`
	SharedAccount   bool   `json:"shared_account"`
}

type providerAccessReq struct {
	TraceID         string   `json:"trace_id"`
	Mode            string   `json:"mode,omitempty"`
	ActorID         string   `json:"actor_id"`
	Provider        string   `json:"provider"`
	CapabilityID    string   `json:"capability_id"`
	RootToken       string   `json:"root_token"`
	ChildToken      string   `json:"child_token"`
	DischargeTokens []string `json:"discharge_tokens"`
}

func (s *Server) handleExchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req exchangeReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	engine, err := s.resolveEngine(req.Mode)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	resp, err := engine.Exchange(req.TraceID, req.InitialCaveats)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":       resp.Mode,
		"token":      resp.Token,
		"token_type": resp.TokenType,
		"token_id":   resp.TokenID,
		"expires_at": resp.ExpiresAt,
		"meta":       resp.Meta,
	})
}

func (s *Server) handleAttenuate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req attenuateReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	engine, err := s.resolveEngine(req.Mode)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	resp, err := engine.Attenuate(req.TraceID, req.ParentMacaroon, req.RequestedAdditionalCaveats)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":        resp.Mode,
		"child_token": resp.Child,
		"parent_id":   resp.ParentID,
		"child_id":    resp.ChildID,
		"expires_at":  resp.ExpiresAt,
	})
}

func (s *Server) handleDischarge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req dischargeReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	engine, err := s.resolveEngine(req.Mode)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	resp, err := engine.Discharge(req.TraceID, req.ParentMacaroon, req.Provider)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":            resp.Mode,
		"discharge_token": resp.Discharge,
		"discharge_id":    resp.ID,
		"parent_id":       resp.ParentID,
		"expires_at":      resp.ExpiresAt,
	})
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req verifyReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	engine, err := s.resolveEngine(req.Mode)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	result := engine.Verify(req.TraceID, req.RootMacaroon, req.ChildMacaroon, req.DischargeMacaroons)
	if !result.Valid {
		writeJSON(w, http.StatusBadRequest, result)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleRegisterCredential(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if s.broker == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "credential_broker_unavailable"})
		return
	}
	var req registerCredentialReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	binding, err := s.broker.RegisterRefreshToken(req.TraceID, req.ActorID, req.Provider, req.ProviderAccount, req.CapabilityID, req.RefreshToken, req.SharedAccount)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"binding_id":       binding.BindingID,
		"actor_id":         binding.ActorID,
		"provider":         binding.Provider,
		"provider_account": binding.ProviderAcct,
		"capability_id":    binding.CapabilityID,
		"shared_account":   binding.SharedAccount,
		"vault_path":       binding.VaultPath,
	})
}

func (s *Server) handleProviderAccess(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if s.broker == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "credential_broker_unavailable"})
		return
	}
	var req providerAccessReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if req.CapabilityID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing_capability_id"})
		return
	}
	if req.RootToken == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing_root_token"})
		return
	}
	engine, err := s.resolveEngine(req.Mode)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	vr := engine.Verify(req.TraceID, req.RootToken, req.ChildToken, req.DischargeTokens)
	if !vr.Valid {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "capability_verification_failed", "reason_codes": vr.ReasonCodes})
		return
	}
	access, err := s.broker.IssueProviderAccess(req.TraceID, req.ActorID, req.Provider, req.CapabilityID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"provider":              req.Provider,
		"actor_id":              req.ActorID,
		"capability_id":         req.CapabilityID,
		"provider_access_token": access,
		"token_type":            "bearer",
	})
}

func (s *Server) handleCompareReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	engine, err := s.resolveEngine(strings.TrimSpace(r.URL.Query().Get("mode")))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, engine.CompareMetrics())
}

func (s *Server) handleCompareDual(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TraceID        string `json:"trace_id"`
		Mode           string `json:"mode"`
		ActorID        string `json:"actor_id"`
		SourceProvider string `json:"source_provider"`
		SecondProvider string `json:"second_provider"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if req.ActorID == "" {
		req.ActorID = "demo-user"
	}
	if req.SourceProvider == "" {
		req.SourceProvider = "github"
	}
	if req.SecondProvider == "" {
		req.SecondProvider = "confluence"
	}
	if req.TraceID == "" {
		req.TraceID = fmt.Sprintf("compare-%d", time.Now().UnixNano())
	}
	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		mode = "all"
	}
	if mode != "all" && mode != "centralized" && mode != "decentralized" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unsupported_mode:" + mode})
		return
	}
	resp := map[string]any{
		"trace_id": req.TraceID,
		"mode":     mode,
		"inputs": map[string]any{
			"actor_id":        req.ActorID,
			"source_provider": req.SourceProvider,
			"second_provider": req.SecondProvider,
		},
	}
	if mode == "all" || mode == "centralized" {
		resp["centralized"] = s.runDualScenario("centralized", req.TraceID+"-c", req.ActorID, req.SourceProvider, req.SecondProvider)
	}
	if mode == "all" || mode == "decentralized" {
		resp["decentralized"] = s.runDualScenario("decentralized", req.TraceID+"-d", req.ActorID, req.SourceProvider, req.SecondProvider)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuditEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events":         s.audit.List(),
		"chain_is_valid": s.audit.VerifyChain(),
	})
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<!doctype html>
<html>
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>Capability Broker Demo UI</title>
  <script src="https://unpkg.com/htmx.org@1.9.12"></script>
  <style>
    body { font-family: ui-sans-serif, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif; margin: 24px; background: #f7f8fb; color: #1b1f24; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
    .card { background: #fff; border: 1px solid #e5e7eb; border-radius: 10px; padding: 14px; }
    label { display: block; margin: 8px 0 4px; font-size: 13px; color: #4b5563; }
    input, select, button { width: 100%; padding: 8px 10px; border: 1px solid #d1d5db; border-radius: 8px; }
    button { background: #111827; color: #fff; cursor: pointer; }
    .row { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { border-bottom: 1px solid #e5e7eb; text-align: left; padding: 6px; vertical-align: top; }
    .muted { color: #6b7280; font-size: 12px; }
    .ok { color: #065f46; }
    .bad { color: #991b1b; }
  </style>
</head>
<body>
  <h2>Capability Broker Trace Console</h2>
  <p class="muted">Run a multi-tool chain and inspect trace/audit flow.</p>
  <div class="grid">
    <div class="card">
      <h3>Run Flow</h3>
      <form hx-post="/v1/ui/run" hx-target="#run-result" hx-swap="innerHTML">
        <label>Query</label>
        <input name="query" value="which PRs implement the deployment architecture"/>
        <label>Mode</label>
        <select name="mode">
          <option value="all">all</option>
          <option value="decentralized">decentralized</option>
          <option value="centralized">centralized</option>
        </select>
        <div class="row">
          <div>
            <label>Source Provider</label>
            <select name="source_provider">
              <option value="github">github</option>
              <option value="gitlab">gitlab</option>
            </select>
          </div>
          <div>
            <label>Second Provider</label>
            <select name="second_provider">
              <option value="confluence">confluence</option>
            </select>
          </div>
        </div>
        <div class="row">
          <div>
            <label>Actor ID</label>
            <input name="actor_id" value="demo-user"/>
          </div>
          <div>
            <label>Trace ID (optional)</label>
            <input name="trace_id" placeholder="auto-generated if empty"/>
          </div>
        </div>
        <button type="submit">Run Chain</button>
      </form>
      <div id="run-result" class="muted" style="margin-top:10px;">No run yet.</div>
      <hr style="margin:12px 0; border:0; border-top:1px solid #e5e7eb;"/>
      <h3 style="margin-top:0;">Dual Compare</h3>
      <form hx-post="/v1/ui/compare" hx-target="#compare-result" hx-swap="innerHTML">
        <label>Mode</label>
        <select name="mode">
          <option value="all">all</option>
          <option value="decentralized">decentralized</option>
          <option value="centralized">centralized</option>
        </select>
        <div class="row">
          <div>
            <label>Source Provider</label>
            <select name="source_provider">
              <option value="github">github</option>
              <option value="gitlab">gitlab</option>
            </select>
          </div>
          <div>
            <label>Second Provider</label>
            <select name="second_provider">
              <option value="confluence">confluence</option>
            </select>
          </div>
        </div>
        <label>Actor ID</label>
        <input name="actor_id" value="demo-user"/>
        <button type="submit">Run Dual Compare</button>
      </form>
      <div id="compare-result" class="muted" style="margin-top:10px;">No compare run yet.</div>
    </div>
    <div class="card">
      <h3>Trace Viewer</h3>
      <form hx-get="/v1/ui/trace" hx-target="#trace-result" hx-swap="innerHTML">
        <label>Trace ID</label>
        <input name="trace_id" placeholder="paste trace_id from run output"/>
        <button type="submit">Load Trace</button>
      </form>
      <div id="trace-result" class="muted" style="margin-top:10px;">Trace events will appear here.</div>
    </div>
  </div>
</body>
</html>`))
}

func (s *Server) handleUIRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("invalid form"))
		return
	}
	traceID := strings.TrimSpace(r.FormValue("trace_id"))
	if traceID == "" {
		traceID = fmt.Sprintf("trace-%d", time.Now().UnixNano())
	}
	actorID := strings.TrimSpace(r.FormValue("actor_id"))
	if actorID == "" {
		actorID = "demo-user"
	}
	source := strings.TrimSpace(r.FormValue("source_provider"))
	second := strings.TrimSpace(r.FormValue("second_provider"))
	mode := strings.TrimSpace(r.FormValue("mode"))
	if mode == "" {
		mode = "all"
	}
	query := strings.TrimSpace(r.FormValue("query"))
	if query == "" {
		query = "which PRs implement the deployment architecture"
	}
	s.audit.Append(traceID, "query.start", "", "allow", map[string]string{"query": query})

	if mode == "all" {
		c := s.runDualScenario("centralized", traceID+"-c", actorID, source, second)
		d := s.runDualScenario("decentralized", traceID+"-d", actorID, source, second)
		s.audit.Append(traceID, "query.end", "", "allow", map[string]string{"query": query, "mode": "all"})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(fmt.Sprintf(
			`<div class="ok">run complete (all modes)</div><div><b>trace_id:</b> <code>%s</code></div>
			<table><thead><tr><th>Mode</th><th>Status</th><th>Duration(ms)</th></tr></thead><tbody>
			<tr><td>centralized</td><td class="%s">%v</td><td>%.2f</td></tr>
			<tr><td>decentralized</td><td class="%s">%v</td><td>%.2f</td></tr>
			</tbody></table>`,
			html.EscapeString(traceID),
			statusClass(c["status"]), c["status"], c["duration_ms"].(float64),
			statusClass(d["status"]), d["status"], d["duration_ms"].(float64),
		)))
		return
	}
	if err := s.runProviderHop(mode, traceID, actorID, source); err != nil {
		s.audit.Append(traceID, "query.end", "", "deny", map[string]string{"reason": err.Error(), "mode": mode})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(fmt.Sprintf(`<div class="bad">run failed for %s: %s</div><div class="muted">trace_id=%s mode=%s</div>`, html.EscapeString(source), html.EscapeString(err.Error()), html.EscapeString(traceID), html.EscapeString(mode))))
		return
	}
	if err := s.runProviderHop(mode, traceID, actorID, second); err != nil {
		s.audit.Append(traceID, "query.end", "", "deny", map[string]string{"reason": err.Error(), "mode": mode})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(fmt.Sprintf(`<div class="bad">run failed for %s: %s</div><div class="muted">trace_id=%s mode=%s</div>`, html.EscapeString(second), html.EscapeString(err.Error()), html.EscapeString(traceID), html.EscapeString(mode))))
		return
	}
	s.audit.Append(traceID, "query.end", "", "allow", map[string]string{"query": query, "mode": mode})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(fmt.Sprintf(`<div class="ok">run complete</div><div><b>trace_id:</b> <code>%s</code></div><div class="muted">mode=%s now load this trace in the viewer panel.</div>`, html.EscapeString(traceID), html.EscapeString(mode))))
}

func (s *Server) handleUITrace(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	traceID := strings.TrimSpace(r.URL.Query().Get("trace_id"))
	if traceID == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<span class="muted">trace_id is required</span>`))
		return
	}
	events := s.audit.List()
	filtered := make([]audit.Event, 0, len(events))
	for _, e := range events {
		if e.TraceID == traceID {
			filtered = append(filtered, e)
		}
	}
	sort.SliceStable(filtered, func(i, j int) bool { return filtered[i].Ts.Before(filtered[j].Ts) })
	var b strings.Builder
	b.WriteString(`<table><thead><tr><th>Time</th><th>Stage</th><th>Outcome</th><th>Token ID</th><th>Meta</th></tr></thead><tbody>`)
	for _, e := range filtered {
		b.WriteString("<tr>")
		b.WriteString("<td>" + html.EscapeString(e.Ts.Format(time.RFC3339Nano)) + "</td>")
		b.WriteString("<td>" + html.EscapeString(e.Stage) + "</td>")
		b.WriteString("<td>" + html.EscapeString(e.Outcome) + "</td>")
		b.WriteString("<td><code>" + html.EscapeString(e.TokenID) + "</code></td>")
		b.WriteString("<td><code>" + html.EscapeString(fmt.Sprintf("%v", e.Meta)) + "</code></td>")
		b.WriteString("</tr>")
	}
	b.WriteString(`</tbody></table>`)
	b.WriteString(fmt.Sprintf(`<div class="muted" style="margin-top:8px;">events=%d chain_is_valid=%v</div>`, len(filtered), s.audit.VerifyChain()))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

func (s *Server) handleUICompare(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("invalid form"))
		return
	}
	actorID := strings.TrimSpace(r.FormValue("actor_id"))
	if actorID == "" {
		actorID = "demo-user"
	}
	mode := strings.TrimSpace(r.FormValue("mode"))
	if mode == "" {
		mode = "all"
	}
	source := strings.TrimSpace(r.FormValue("source_provider"))
	if source == "" {
		source = "github"
	}
	second := strings.TrimSpace(r.FormValue("second_provider"))
	if second == "" {
		second = "confluence"
	}
	baseTrace := fmt.Sprintf("ui-compare-%d", time.Now().UnixNano())
	var c map[string]any
	var d map[string]any
	if mode == "all" || mode == "centralized" {
		c = s.runDualScenario("centralized", baseTrace+"-c", actorID, source, second)
	}
	if mode == "all" || mode == "decentralized" {
		d = s.runDualScenario("decentralized", baseTrace+"-d", actorID, source, second)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var rows strings.Builder
	if c != nil {
		rows.WriteString(fmt.Sprintf(`<tr><td>centralized</td><td class="%s">%s</td><td>%.2f</td><td><code>%s</code></td></tr>`,
			statusClass(c["status"]), html.EscapeString(fmt.Sprintf("%v", c["status"])), c["duration_ms"].(float64), html.EscapeString(fmt.Sprintf("%v", c["metrics"]))))
	}
	if d != nil {
		rows.WriteString(fmt.Sprintf(`<tr><td>decentralized</td><td class="%s">%s</td><td>%.2f</td><td><code>%s</code></td></tr>`,
			statusClass(d["status"]), html.EscapeString(fmt.Sprintf("%v", d["status"])), d["duration_ms"].(float64), html.EscapeString(fmt.Sprintf("%v", d["metrics"]))))
	}
	_, _ = w.Write([]byte(`<table><thead><tr><th>Mode</th><th>Status</th><th>Duration(ms)</th><th>Metrics</th></tr></thead><tbody>` + rows.String() + `</tbody></table>`))
}

func (s *Server) runProviderHop(mode, traceID, actorID, provider string) error {
	engine, err := s.resolveEngine(mode)
	if err != nil {
		return err
	}
	return runProviderHopWith(engine, s.broker, traceID, actorID, provider)
}

func runProviderHopWith(engine auth.Engine, broker *credentials.Broker, traceID, actorID, provider string) error {
	if provider == "" {
		return fmt.Errorf("provider required")
	}
	initial := map[string]string{
		"aud":         provider,
		"act":         "read",
		"res":         "*",
		"chain_depth": "1",
	}
	ex, err := engine.Exchange(traceID, initial)
	if err != nil {
		return err
	}
	root := ex.Token
	capID := ex.TokenID
	child := ""
	if engine.Mode() == "decentralized" {
		at, err := engine.Attenuate(traceID, root, map[string]string{"res": provider + "/scoped"})
		if err != nil {
			return err
		}
		capID = at.ChildID
		child = at.Child
	}
	if broker == nil {
		return fmt.Errorf("credential broker unavailable")
	}
	_, err = broker.RegisterRefreshToken(traceID, actorID, provider, actorID, capID, "demo_refresh_"+provider, false)
	if err != nil {
		return err
	}
	vr := engine.Verify(traceID, root, child, nil)
	if !vr.Valid {
		return fmt.Errorf("capability_verification_failed:%v", vr.ReasonCodes)
	}
	_, err = broker.IssueProviderAccess(traceID, actorID, provider, capID)
	if err != nil {
		return err
	}
	return nil
}

func (s *Server) runDualScenario(mode, traceID, actorID, source, second string) map[string]any {
	a := audit.NewStore()
	b := credentials.NewBroker(credentials.NewMemoryStore(), a)
	var e auth.Engine
	switch mode {
	case "centralized":
		e = centralized.NewEngine(centralized.NewService(a))
	default:
		e = decentralized.NewEngine(decentralized.NewService("dual-compare-secret", a))
	}
	start := time.Now()
	err1 := runProviderHopWith(e, b, traceID, actorID, source)
	err2 := error(nil)
	if err1 == nil {
		err2 = runProviderHopWith(e, b, traceID, actorID, second)
	}
	status := "ok"
	errText := ""
	if err1 != nil {
		status = "failed"
		errText = err1.Error()
	}
	if err2 != nil {
		status = "failed"
		errText = err2.Error()
	}
	return map[string]any{
		"mode":        mode,
		"status":      status,
		"error":       errText,
		"duration_ms": float64(time.Since(start).Microseconds()) / 1000.0,
		"metrics":     e.CompareMetrics(),
	}
}

func statusClass(status any) string {
	if fmt.Sprintf("%v", status) == "ok" {
		return "ok"
	}
	return "bad"
}

func (s *Server) resolveEngine(mode string) (auth.Engine, error) {
	m := strings.TrimSpace(mode)
	if m == "" {
		m = s.defaultMode
	}
	e, ok := s.engines[m]
	if !ok {
		return nil, fmt.Errorf("unsupported_mode:%s", m)
	}
	return e, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
