package credentials

import "fmt"

// VaultStore is a placeholder adapter for a real Vault integration.
// POC uses MemoryStore by default.
type VaultStore struct {
	Address string
	Token   string
}

func NewVaultStore(address, token string) *VaultStore {
	return &VaultStore{Address: address, Token: token}
}

func (v *VaultStore) Put(path string, value map[string]string) error {
	_ = path
	_ = value
	return fmt.Errorf("vault_store_not_implemented")
}

func (v *VaultStore) Get(path string) (map[string]string, error) {
	_ = path
	return nil, fmt.Errorf("vault_store_not_implemented")
}
