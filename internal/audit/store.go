package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"
)

type Event struct {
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

type Store struct {
	mu     sync.Mutex
	events []Event
}

func NewStore() *Store {
	return &Store{events: make([]Event, 0, 128)}
}

func (s *Store) Append(traceID, stage, tokenID, outcome string, meta map[string]string) Event {
	s.mu.Lock()
	defer s.mu.Unlock()

	prev := ""
	if len(s.events) > 0 {
		prev = s.events[len(s.events)-1].EventHash
	}
	payload := map[string]any{
		"trace_id": traceID,
		"stage":    stage,
		"token_id": tokenID,
		"outcome":  outcome,
		"meta":     meta,
		"ts":       time.Now().UTC().Format(time.RFC3339Nano),
		"prev":     prev,
	}
	b, _ := json.Marshal(payload)
	h := sha256.Sum256(b)
	e := Event{
		ID:        hex.EncodeToString(h[:8]),
		TraceID:   traceID,
		Stage:     stage,
		TokenID:   tokenID,
		Outcome:   outcome,
		Meta:      meta,
		Ts:        time.Now().UTC(),
		PrevHash:  prev,
		EventHash: hex.EncodeToString(h[:]),
	}
	s.events = append(s.events, e)
	return e
}

func (s *Store) List() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Event, len(s.events))
	copy(out, s.events)
	return out
}

func (s *Store) VerifyChain() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.events {
		if i == 0 {
			if s.events[i].PrevHash != "" {
				return false
			}
			continue
		}
		if s.events[i].PrevHash != s.events[i-1].EventHash {
			return false
		}
	}
	return true
}
