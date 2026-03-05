# Contributing

## Local validation

```bash
go test ./...
go run ./cmd/orchestrator
```

## Coding rules

- Keep endpoints backward-compatible unless explicitly versioned.
- Keep caveat validation fail-closed.
- Add tests for every auth rule change.
- Preserve audit chain integrity fields.

## PR checklist

- [ ] Tests added/updated
- [ ] `go test ./...` passes
- [ ] README updated if API behavior changed
