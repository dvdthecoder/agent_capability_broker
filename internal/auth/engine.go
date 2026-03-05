package auth

type ExchangeResponse struct {
	Mode      string            `json:"mode"`
	Token     string            `json:"token"`
	TokenType string            `json:"token_type"`
	TokenID   string            `json:"token_id"`
	ExpiresAt string            `json:"expires_at"`
	Meta      map[string]string `json:"meta,omitempty"`
}

type AttenuateResponse struct {
	Mode      string `json:"mode"`
	Child     string `json:"child_token"`
	ParentID  string `json:"parent_id"`
	ChildID   string `json:"child_id"`
	ExpiresAt string `json:"expires_at"`
}

type DischargeResponse struct {
	Mode      string `json:"mode"`
	Discharge string `json:"discharge_token"`
	ID        string `json:"discharge_id"`
	ParentID  string `json:"parent_id"`
	ExpiresAt string `json:"expires_at"`
}

type VerifyResponse struct {
	Valid       bool     `json:"valid"`
	ReasonCodes []string `json:"reason_codes,omitempty"`
}

type Engine interface {
	Mode() string
	Exchange(traceID string, initial map[string]string) (ExchangeResponse, error)
	Attenuate(traceID, parent string, add map[string]string) (AttenuateResponse, error)
	Discharge(traceID, parent, provider string) (DischargeResponse, error)
	Verify(traceID, root, child string, discharges []string) VerifyResponse
	CompareMetrics() map[string]any
}
