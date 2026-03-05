package credentials

type SecretStore interface {
	Put(path string, value map[string]string) error
	Get(path string) (map[string]string, error)
}
