package decentralized

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"agent_capability_broker/internal/audit"
)

var supportedCaveats = map[string]struct{}{
	"aud":         {},
	"act":         {},
	"res":         {},
	"exp":         {},
	"chain_depth": {},
	"trace_id":    {},
	"nonce":       {},
	"presenter":   {},
	"third_party": {},
	"provider":    {},
	"for":         {},
}

type Service struct {
	secret []byte
	audit  *audit.Store

	mu sync.Mutex

	usedTokenIDs map[string]struct{}
	attReq       int64
	attFail      int64
	attLatency   time.Duration
}

func NewService(secret string, a *audit.Store) *Service {
	return &Service{
		secret:       []byte(secret),
		audit:        a,
		usedTokenIDs: map[string]struct{}{},
	}
}

func (s *Service) Exchange(traceID string, initial map[string]string) (string, Token, error) {
	if err := validateKnown(initial); err != nil {
		s.audit.Append(traceID, "exchange", "", "deny", map[string]string{"reason": err.Error()})
		return "", Token{}, err
	}
	tok := Token{ID: newID(), Caveats: cloneMap(initial), IssuedAt: time.Now().Unix()}
	if tok.Caveats["nonce"] == "" {
		tok.Caveats["nonce"] = newID()
	}
	if tok.Caveats["trace_id"] == "" && traceID != "" {
		tok.Caveats["trace_id"] = traceID
	}
	if tok.Caveats["chain_depth"] == "" {
		tok.Caveats["chain_depth"] = "1"
	}
	if tok.Caveats["exp"] == "" {
		tok.Caveats["exp"] = strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10)
	}
	enc, err := s.encode(tok)
	if err != nil {
		return "", Token{}, err
	}
	s.audit.Append(traceID, "exchange", tok.ID, "allow", nil)
	return enc, tok, nil
}

func (s *Service) Attenuate(traceID string, parentEncoded string, add map[string]string) (string, Token, error) {
	start := time.Now()
	s.mu.Lock()
	s.attReq++
	s.mu.Unlock()

	if err := validateKnown(add); err != nil {
		s.failAtt(traceID, "unknown_caveat")
		return "", Token{}, err
	}

	parent, err := s.decodeAndVerify(parentEncoded)
	if err != nil {
		s.failAtt(traceID, "invalid_parent")
		return "", Token{}, err
	}

	if reason := checkExpiry(parent.Caveats["exp"]); reason != "" {
		s.failAtt(traceID, reason)
		return "", Token{}, fmt.Errorf(reason)
	}

	childC := cloneMap(parent.Caveats)
	for k, v := range add {
		if err := monotonic(parent.Caveats, k, v); err != nil {
			s.failAtt(traceID, err.Error())
			return "", Token{}, err
		}
		childC[k] = v
	}
	child := Token{ID: newID(), ParentID: parent.ID, Caveats: childC, IssuedAt: time.Now().Unix()}
	enc, err := s.encode(child)
	if err != nil {
		s.failAtt(traceID, "encode_failed")
		return "", Token{}, err
	}

	s.mu.Lock()
	s.attLatency += time.Since(start)
	s.mu.Unlock()
	s.audit.Append(traceID, "attenuate", child.ID, "allow", map[string]string{"parent_id": parent.ID})
	return enc, child, nil
}

func (s *Service) Discharge(traceID, parentEncoded, provider string) (string, Token, error) {
	parent, err := s.decodeAndVerify(parentEncoded)
	if err != nil {
		s.audit.Append(traceID, "discharge", "", "deny", map[string]string{"reason": "invalid_parent"})
		return "", Token{}, err
	}
	if provider == "" {
		provider = parent.Caveats["third_party"]
	}
	if provider == "" {
		s.audit.Append(traceID, "discharge", parent.ID, "deny", map[string]string{"reason": "missing_provider"})
		return "", Token{}, fmt.Errorf("missing provider")
	}
	d := Token{
		ID:       newID(),
		ParentID: parent.ID,
		Caveats: map[string]string{
			"provider": provider,
			"for":      parent.ID,
			"exp":      strconv.FormatInt(time.Now().Add(2*time.Minute).Unix(), 10),
			"trace_id": traceID,
		},
		IssuedAt: time.Now().Unix(),
	}
	enc, err := s.encode(d)
	if err != nil {
		return "", Token{}, err
	}
	s.audit.Append(traceID, "discharge", d.ID, "allow", map[string]string{"for": parent.ID, "provider": provider})
	return enc, d, nil
}

func (s *Service) Verify(traceID string, rootEncoded, childEncoded string, discharges []string) VerifyResult {
	root, err := s.decodeAndVerify(rootEncoded)
	if err != nil {
		s.audit.Append(traceID, "verify", "", "deny", map[string]string{"reason": "invalid_root"})
		return VerifyResult{Valid: false, ReasonCodes: []string{"invalid_root"}}
	}
	child, err := s.decodeAndVerify(childEncoded)
	if err != nil {
		s.audit.Append(traceID, "verify", "", "deny", map[string]string{"reason": "invalid_child"})
		return VerifyResult{Valid: false, ReasonCodes: []string{"invalid_child"}}
	}
	if child.ParentID != root.ID {
		s.audit.Append(traceID, "verify", child.ID, "deny", map[string]string{"reason": "invalid_parent_link"})
		return VerifyResult{Valid: false, ReasonCodes: []string{"invalid_parent_link"}}
	}

	for _, c := range []string{"aud", "act", "res", "exp", "chain_depth"} {
		if root.Caveats[c] == "" || child.Caveats[c] == "" {
			return VerifyResult{Valid: false, ReasonCodes: []string{"missing_required_caveat"}}
		}
	}

	if reason := checkExpiry(root.Caveats["exp"]); reason != "" {
		s.audit.Append(traceID, "verify", root.ID, "deny", map[string]string{"reason": reason})
		return VerifyResult{Valid: false, ReasonCodes: []string{reason}}
	}
	if reason := checkExpiry(child.Caveats["exp"]); reason != "" {
		s.audit.Append(traceID, "verify", child.ID, "deny", map[string]string{"reason": reason})
		return VerifyResult{Valid: false, ReasonCodes: []string{reason}}
	}

	if err := enforceMonotonic(root.Caveats, child.Caveats); err != nil {
		s.audit.Append(traceID, "verify", child.ID, "deny", map[string]string{"reason": err.Error()})
		return VerifyResult{Valid: false, ReasonCodes: []string{err.Error()}}
	}

	if p := child.Caveats["third_party"]; p != "" {
		ok := false
		for _, enc := range discharges {
			d, derr := s.decodeAndVerify(enc)
			if derr != nil {
				continue
			}
			if d.ParentID == child.ID && d.Caveats["provider"] == p && d.Caveats["for"] == child.ID {
				if checkExpiry(d.Caveats["exp"]) == "" {
					ok = true
					break
				}
			}
		}
		if !ok {
			s.audit.Append(traceID, "verify", child.ID, "deny", map[string]string{"reason": "discharge_required"})
			return VerifyResult{Valid: false, ReasonCodes: []string{"discharge_required"}}
		}
	}

	s.mu.Lock()
	if _, seen := s.usedTokenIDs[child.ID]; seen {
		s.mu.Unlock()
		s.audit.Append(traceID, "verify", child.ID, "deny", map[string]string{"reason": "replay_detected"})
		return VerifyResult{Valid: false, ReasonCodes: []string{"replay_detected"}}
	}
	s.usedTokenIDs[child.ID] = struct{}{}
	s.mu.Unlock()

	s.audit.Append(traceID, "verify", child.ID, "allow", nil)
	return VerifyResult{Valid: true}
}

func (s *Service) Metrics() Metrics {
	s.mu.Lock()
	defer s.mu.Unlock()
	avg := 0.0
	if s.attReq > 0 {
		avg = float64(s.attLatency.Milliseconds()) / float64(s.attReq)
	}
	fail := s.attFail
	return Metrics{
		AttenuationRequests: s.attReq,
		AttenuationFailures: fail,
		AvgAttenuationMs:    avg,
	}
}

func (s *Service) failAtt(traceID, reason string) {
	s.mu.Lock()
	s.attFail++
	s.mu.Unlock()
	s.audit.Append(traceID, "attenuate", "", "deny", map[string]string{"reason": reason})
}

func (s *Service) encode(t Token) (string, error) {
	t.Sig = s.sign(t)
	b, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (s *Service) decodeAndVerify(encoded string) (Token, error) {
	var t Token
	b, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return t, err
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return t, err
	}
	given := t.Sig
	t.Sig = ""
	expected := s.sign(t)
	if !hmac.Equal([]byte(given), []byte(expected)) {
		return Token{}, fmt.Errorf("signature_mismatch")
	}
	t.Sig = given
	if err := validateKnown(t.Caveats); err != nil {
		return Token{}, err
	}
	return t, nil
}

func (s *Service) sign(t Token) string {
	unsigned := Token{ID: t.ID, ParentID: t.ParentID, Caveats: t.Caveats, IssuedAt: t.IssuedAt}
	b, _ := json.Marshal(unsigned)
	mac := hmac.New(sha256.New, s.secret)
	_, _ = mac.Write(b)
	return hex.EncodeToString(mac.Sum(nil))
}

func validateKnown(c map[string]string) error {
	for k := range c {
		if _, ok := supportedCaveats[k]; !ok {
			return fmt.Errorf("unsupported_caveat:%s", k)
		}
	}
	return nil
}

func monotonic(parent map[string]string, k, v string) error {
	switch k {
	case "aud":
		if pv := parent["aud"]; pv != "" && pv != v {
			return fmt.Errorf("aud_widening")
		}
	case "act":
		if pv := parent["act"]; pv != "" && actionRank(v) > actionRank(pv) {
			return fmt.Errorf("act_escalation")
		}
	case "res":
		if pv := parent["res"]; pv != "" && !isNarrower(pv, v) {
			return fmt.Errorf("res_widening")
		}
	case "exp":
		pv, _ := strconv.ParseInt(parent["exp"], 10, 64)
		nv, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid_exp")
		}
		if pv > 0 && nv > pv {
			return fmt.Errorf("exp_widening")
		}
	case "chain_depth":
		pv, _ := strconv.Atoi(parent["chain_depth"])
		nv, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid_chain_depth")
		}
		if nv > pv {
			return fmt.Errorf("chain_depth_widening")
		}
	case "trace_id":
		if pv := parent["trace_id"]; pv != "" && pv != v {
			return fmt.Errorf("trace_mismatch")
		}
	case "nonce", "presenter", "third_party", "provider", "for":
		// Allowed additive/strict caveats.
	default:
		return fmt.Errorf("unsupported_caveat:%s", k)
	}
	return nil
}

func enforceMonotonic(parent, child map[string]string) error {
	for k, v := range child {
		if _, ok := supportedCaveats[k]; !ok {
			return fmt.Errorf("unsupported_caveat:%s", k)
		}
		if pv, exists := parent[k]; exists {
			if err := monotonic(map[string]string{k: pv, "aud": parent["aud"], "act": parent["act"], "res": parent["res"], "exp": parent["exp"], "chain_depth": parent["chain_depth"], "trace_id": parent["trace_id"]}, k, v); err != nil {
				return err
			}
		}
	}
	if cd, _ := strconv.Atoi(child["chain_depth"]); cd < 0 {
		return fmt.Errorf("chain_depth_invalid")
	}
	return nil
}

func checkExpiry(exp string) string {
	ts, err := strconv.ParseInt(exp, 10, 64)
	if err != nil {
		return "invalid_exp"
	}
	if time.Now().Unix() > ts {
		return "token_expired"
	}
	return ""
}

func newID() string {
	buf := make([]byte, 12)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func cloneMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func actionRank(a string) int {
	l := strings.ToLower(a)
	if strings.Contains(l, "admin") {
		return 3
	}
	if strings.Contains(l, "write") {
		return 2
	}
	if strings.Contains(l, "read") {
		return 1
	}
	return 0
}

func isNarrower(parent, child string) bool {
	if parent == child {
		return true
	}
	if parent == "*" && child != "" {
		return true
	}
	if strings.HasSuffix(parent, "*") {
		prefix := strings.TrimSuffix(parent, "*")
		return strings.HasPrefix(child, prefix)
	}
	return false
}
