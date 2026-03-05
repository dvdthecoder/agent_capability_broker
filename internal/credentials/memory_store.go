package credentials

import "sync"

type MemoryStore struct {
	mu   sync.Mutex
	data map[string]map[string]string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{data: map[string]map[string]string{}}
}

func (m *MemoryStore) Put(path string, value map[string]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]string, len(value))
	for k, v := range value {
		out[k] = v
	}
	m.data[path] = out
	return nil
}

func (m *MemoryStore) Get(path string) (map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[path]
	if !ok {
		return nil, ErrSecretNotFound
	}
	out := make(map[string]string, len(v))
	for k, val := range v {
		out[k] = val
	}
	return out, nil
}
