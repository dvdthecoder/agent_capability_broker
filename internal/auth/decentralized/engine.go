package decentralized

import (
	"strconv"
	"time"

	"agent_capability_broker/internal/auth"
)

type Engine struct {
	svc *Service
}

func NewEngine(svc *Service) *Engine {
	return &Engine{svc: svc}
}

func (e *Engine) Mode() string { return "decentralized" }

func (e *Engine) Exchange(traceID string, initial map[string]string) (auth.ExchangeResponse, error) {
	tok, parsed, err := e.svc.Exchange(traceID, initial)
	if err != nil {
		return auth.ExchangeResponse{}, err
	}
	exp, _ := strconv.ParseInt(parsed.Caveats["exp"], 10, 64)
	return auth.ExchangeResponse{
		Mode:      e.Mode(),
		Token:     tok,
		TokenType: "macaroon",
		TokenID:   parsed.ID,
		ExpiresAt: time.Unix(exp, 0).UTC().Format(time.RFC3339),
	}, nil
}

func (e *Engine) Attenuate(traceID, parent string, add map[string]string) (auth.AttenuateResponse, error) {
	childTok, child, err := e.svc.Attenuate(traceID, parent, add)
	if err != nil {
		return auth.AttenuateResponse{}, err
	}
	exp, _ := strconv.ParseInt(child.Caveats["exp"], 10, 64)
	return auth.AttenuateResponse{
		Mode:      e.Mode(),
		Child:     childTok,
		ParentID:  child.ParentID,
		ChildID:   child.ID,
		ExpiresAt: time.Unix(exp, 0).UTC().Format(time.RFC3339),
	}, nil
}

func (e *Engine) Discharge(traceID, parent, provider string) (auth.DischargeResponse, error) {
	dtok, d, err := e.svc.Discharge(traceID, parent, provider)
	if err != nil {
		return auth.DischargeResponse{}, err
	}
	exp, _ := strconv.ParseInt(d.Caveats["exp"], 10, 64)
	return auth.DischargeResponse{
		Mode:      e.Mode(),
		Discharge: dtok,
		ID:        d.ID,
		ParentID:  d.ParentID,
		ExpiresAt: time.Unix(exp, 0).UTC().Format(time.RFC3339),
	}, nil
}

func (e *Engine) Verify(traceID, root, child string, discharges []string) auth.VerifyResponse {
	vr := e.svc.Verify(traceID, root, child, discharges)
	return auth.VerifyResponse{Valid: vr.Valid, ReasonCodes: vr.ReasonCodes}
}

func (e *Engine) CompareMetrics() map[string]any {
	m := e.svc.Metrics()
	failureRate := 0.0
	if m.AttenuationRequests > 0 {
		failureRate = float64(m.AttenuationFailures) / float64(m.AttenuationRequests)
	}
	return map[string]any{
		"mode":                       e.Mode(),
		"attenuation_latency_ms_avg": m.AvgAttenuationMs,
		"attenuation_failure_rate":   failureRate,
		"attenuation_requests":       m.AttenuationRequests,
		"attenuation_failures":       m.AttenuationFailures,
	}
}
