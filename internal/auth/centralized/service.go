package centralized

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"sync"
	"time"

	"agent_capability_broker/internal/audit"
)

type grant struct {
	ID       string
	TraceID  string
	Caveats  map[string]string
	Exp      int64
	Consumed bool
}

type Service struct {
	audit *audit.Store
	mu    sync.Mutex

	grants      map[string]*grant
	authReq     int64
	authFail    int64
	authLatency time.Duration
}

func NewService(a *audit.Store) *Service {
	return &Service{audit: a, grants: map[string]*grant{}}
}

func (s *Service) Exchange(traceID string, initial map[string]string) (string, string, int64, error) {
	start := time.Now()
	s.mu.Lock()
	s.authReq++
	s.mu.Unlock()

	required := []string{"aud", "act", "res"}
	for _, k := range required {
		if initial[k] == "" {
			s.fail(traceID, "missing_"+k)
			return "", "", 0, fmt.Errorf("missing_%s", k)
		}
	}
	exp := time.Now().Add(3 * time.Minute).Unix()
	if v := initial["exp"]; v != "" {
		parsed, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			s.fail(traceID, "invalid_exp")
			return "", "", 0, fmt.Errorf("invalid_exp")
		}
		exp = parsed
	}
	if time.Now().Unix() > exp {
		s.fail(traceID, "token_expired")
		return "", "", 0, fmt.Errorf("token_expired")
	}

	id := newID()
	token := newID()
	s.mu.Lock()
	s.grants[token] = &grant{ID: id, TraceID: traceID, Caveats: cloneMap(initial), Exp: exp}
	s.authLatency += time.Since(start)
	s.mu.Unlock()
	s.audit.Append(traceID, "authorize", id, "allow", map[string]string{"mode": "centralized"})
	return token, id, exp, nil
}

func (s *Service) Verify(traceID, token string) (bool, string) {
	s.mu.Lock()
	g, ok := s.grants[token]
	if !ok {
		s.mu.Unlock()
		s.audit.Append(traceID, "verify", "", "deny", map[string]string{"reason": "invalid_grant"})
		return false, "invalid_grant"
	}
	if g.Consumed {
		s.mu.Unlock()
		s.audit.Append(traceID, "verify", g.ID, "deny", map[string]string{"reason": "replay_detected"})
		return false, "replay_detected"
	}
	if time.Now().Unix() > g.Exp {
		s.mu.Unlock()
		s.audit.Append(traceID, "verify", g.ID, "deny", map[string]string{"reason": "token_expired"})
		return false, "token_expired"
	}
	g.Consumed = true
	s.mu.Unlock()
	s.audit.Append(traceID, "verify", g.ID, "allow", map[string]string{"mode": "centralized"})
	return true, ""
}

func (s *Service) Metrics() (int64, int64, float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	avg := 0.0
	if s.authReq > 0 {
		avg = float64(s.authLatency.Milliseconds()) / float64(s.authReq)
	}
	return s.authReq, s.authFail, avg
}

func (s *Service) fail(traceID, reason string) {
	s.mu.Lock()
	s.authFail++
	s.mu.Unlock()
	s.audit.Append(traceID, "authorize", "", "deny", map[string]string{"reason": reason, "mode": "centralized"})
}

func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func cloneMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
