package credentials

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"agent_capability_broker/internal/audit"
)

var (
	ErrSecretNotFound       = errors.New("secret_not_found")
	ErrBindingNotFound      = errors.New("binding_not_found")
	ErrSharedAccountBlocked = errors.New("shared_account_forbidden")
)

type Binding struct {
	BindingID     string
	CapabilityID  string
	ActorID       string
	Provider      string
	ProviderAcct  string
	SharedAccount bool
	VaultPath     string
	CreatedAt     int64
}

type Broker struct {
	store SecretStore
	audit *audit.Store

	mu       sync.Mutex
	bindings map[string]Binding
}

func NewBroker(store SecretStore, a *audit.Store) *Broker {
	return &Broker{store: store, audit: a, bindings: map[string]Binding{}}
}

func (b *Broker) RegisterRefreshToken(traceID, actorID, provider, providerAcct, capabilityID, refreshToken string, shared bool) (Binding, error) {
	if actorID == "" || provider == "" || capabilityID == "" || refreshToken == "" {
		b.audit.Append(traceID, "credential.register", capabilityID, "deny", map[string]string{"reason": "missing_required_fields"})
		return Binding{}, fmt.Errorf("missing_required_fields")
	}

	bindingID := newID()
	path := fmt.Sprintf("poc/refresh/%s/%s/%s", provider, actorID, capabilityID)
	if err := b.store.Put(path, map[string]string{"refresh_token": refreshToken}); err != nil {
		b.audit.Append(traceID, "credential.register", capabilityID, "deny", map[string]string{"reason": "store_write_failed"})
		return Binding{}, err
	}

	binding := Binding{
		BindingID:     bindingID,
		CapabilityID:  capabilityID,
		ActorID:       actorID,
		Provider:      provider,
		ProviderAcct:  providerAcct,
		SharedAccount: shared,
		VaultPath:     path,
		CreatedAt:     time.Now().Unix(),
	}

	b.mu.Lock()
	b.bindings[key(capabilityID, actorID, provider)] = binding
	b.mu.Unlock()

	b.audit.Append(traceID, "credential.register", capabilityID, "allow", map[string]string{"actor_id": actorID, "provider": provider, "binding_id": bindingID})
	return binding, nil
}

func (b *Broker) IssueProviderAccess(traceID, actorID, provider, capabilityID string) (string, error) {
	b.mu.Lock()
	binding, ok := b.bindings[key(capabilityID, actorID, provider)]
	b.mu.Unlock()
	if !ok {
		b.audit.Append(traceID, "provider.access", capabilityID, "deny", map[string]string{"reason": "binding_not_found", "provider": provider})
		return "", ErrBindingNotFound
	}
	if binding.SharedAccount {
		b.audit.Append(traceID, "provider.access", capabilityID, "deny", map[string]string{"reason": "shared_account_forbidden", "provider": provider})
		return "", ErrSharedAccountBlocked
	}
	secret, err := b.store.Get(binding.VaultPath)
	if err != nil {
		b.audit.Append(traceID, "provider.access", capabilityID, "deny", map[string]string{"reason": "secret_unavailable", "provider": provider})
		return "", err
	}
	if secret["refresh_token"] == "" {
		b.audit.Append(traceID, "provider.access", capabilityID, "deny", map[string]string{"reason": "invalid_secret_shape", "provider": provider})
		return "", ErrSecretNotFound
	}

	// POC-only access token materialized from binding context. Never return refresh token.
	access := fmt.Sprintf("acc_%s_%s", provider, newID())
	b.audit.Append(traceID, "provider.access", capabilityID, "allow", map[string]string{"provider": provider, "actor_id": actorID, "binding_id": binding.BindingID})
	return access, nil
}

func key(capabilityID, actorID, provider string) string {
	return capabilityID + "|" + actorID + "|" + provider
}

func newID() string {
	buf := make([]byte, 12)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}
