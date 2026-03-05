package decentralized

import "time"

// Token is a minimal macaroon-like token with caveats and parent linkage.
type Token struct {
	ID       string            `json:"id"`
	ParentID string            `json:"parent_id,omitempty"`
	Caveats  map[string]string `json:"caveats"`
	IssuedAt int64             `json:"issued_at"`
	Sig      string            `json:"sig"`
}

type VerifyResult struct {
	Valid       bool     `json:"valid"`
	ReasonCodes []string `json:"reason_codes,omitempty"`
}

type Metrics struct {
	AttenuationRequests int64   `json:"attenuation_requests"`
	AttenuationFailures int64   `json:"attenuation_failures"`
	AvgAttenuationMs    float64 `json:"avg_attenuation_ms"`
}

type AuditEvent struct {
	ID        string            `json:"id"`
	TraceID   string            `json:"trace_id"`
	Stage     string            `json:"stage"`
	TokenID   string            `json:"token_id,omitempty"`
	Outcome   string            `json:"outcome"`
	Meta      map[string]string `json:"meta,omitempty"`
	Ts        time.Time         `json:"ts"`
	PrevHash  string            `json:"prev_hash,omitempty"`
	EventHash string            `json:"event_hash"`
}
