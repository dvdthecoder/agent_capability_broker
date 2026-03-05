package centralized

import (
	"fmt"
	"time"

	"agent_capability_broker/internal/auth"
)

type Engine struct {
	svc *Service
}

func NewEngine(svc *Service) *Engine {
	return &Engine{svc: svc}
}

func (e *Engine) Mode() string { return "centralized" }

func (e *Engine) Exchange(traceID string, initial map[string]string) (auth.ExchangeResponse, error) {
	tok, id, exp, err := e.svc.Exchange(traceID, initial)
	if err != nil {
		return auth.ExchangeResponse{}, err
	}
	return auth.ExchangeResponse{
		Mode:      e.Mode(),
		Token:     tok,
		TokenType: "execution_grant",
		TokenID:   id,
		ExpiresAt: time.Unix(exp, 0).UTC().Format(time.RFC3339),
	}, nil
}

func (e *Engine) Attenuate(string, string, map[string]string) (auth.AttenuateResponse, error) {
	return auth.AttenuateResponse{}, fmt.Errorf("not_supported_in_centralized_mode")
}

func (e *Engine) Discharge(string, string, string) (auth.DischargeResponse, error) {
	return auth.DischargeResponse{}, fmt.Errorf("not_supported_in_centralized_mode")
}

func (e *Engine) Verify(traceID, root, _ string, _ []string) auth.VerifyResponse {
	ok, reason := e.svc.Verify(traceID, root)
	if ok {
		return auth.VerifyResponse{Valid: true}
	}
	return auth.VerifyResponse{Valid: false, ReasonCodes: []string{reason}}
}

func (e *Engine) CompareMetrics() map[string]any {
	req, fail, avg := e.svc.Metrics()
	failureRate := 0.0
	if req > 0 {
		failureRate = float64(fail) / float64(req)
	}
	return map[string]any{
		"mode":                     e.Mode(),
		"authorize_latency_ms_avg": avg,
		"authorize_failure_rate":   failureRate,
		"authorize_requests":       req,
		"authorize_failures":       fail,
	}
}
