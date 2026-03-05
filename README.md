# Agent Capability Broker (POC)

A slim Go prototype for auditable capability-based authorization with two modes:

- `centralized`: broker-issued single-use execution grants.
- `decentralized`: macaroon-style tokens with attenuation + discharge + local verification.

## Features

- `POST /v1/capabilities/exchange`
- `POST /v1/capabilities/attenuate` (decentralized only)
- `POST /v1/capabilities/discharge` (decentralized only)
- `POST /v1/capabilities/verify`
- `POST /v1/credentials/register` (bind provider refresh token to capability+actor)
- `POST /v1/provider/access` (capability verify -> provider access token)
- `GET /v1/compare/report`
- `POST /v1/compare/dual` (side-by-side run: centralized vs decentralized)
- `GET /v1/audit/events`

Audit events are append-only and hash-linked.

## Credential Storage Model (POC)

- Default store: in-memory secret store (`internal/credentials/memory_store.go`).
- Vault-ready adapter: `internal/credentials/vault_store.go` placeholder.
- Refresh tokens are stored by reference path and are never returned in API responses.
- Shared provider accounts are blocked at provider access time.

## Quick Start (Local)

```bash
cd /Users/abhishekdwivedi/programming-projects/agent_capability_broker
go test ./...

# single server with both modes available per request/UI selection
go run ./cmd/orchestrator
```

## Quick Start (Docker)

```bash
cd /Users/abhishekdwivedi/programming-projects/agent_capability_broker
docker compose up --build
```

- server: `http://localhost:8080`

## UI Demo

Start the server, then open:

- `http://localhost:8080/ui`

The UI provides:

- flow runner for multi-tool query patterns
- mode selector (`all`, `centralized`, `decentralized`)
- dual compare runner for centralized vs decentralized
- trace viewer for a specific `trace_id`
- stage-level audit timeline with chain validity status

## Example Flow (decentralized)

```bash
# 1) exchange
curl -s http://localhost:8080/v1/capabilities/exchange \
  -H 'content-type: application/json' \
  -d '{"trace_id":"demo-1","initial_caveats":{"aud":"github","act":"repo.read","res":"*","chain_depth":"1"}}'
```

```bash
# 2) register refresh token binding (POC)
curl -s http://localhost:8080/v1/credentials/register \
  -H 'content-type: application/json' \
  -d '{"trace_id":"demo-1","actor_id":"user-1","provider":"github","provider_account":"user-1","capability_id":"<token_id_or_child_id>","refresh_token":"<secret>","shared_account":false}'
```

```bash
# 3) request provider access (capability verified first)
curl -s http://localhost:8080/v1/provider/access \
  -H 'content-type: application/json' \
  -d '{"trace_id":"demo-1","actor_id":"user-1","provider":"github","capability_id":"<token_id_or_child_id>","root_token":"<token>","child_token":"<optional_child>"}'
```

## Multi-Tool Chain Sequence

```mermaid
sequenceDiagram
    participant Agent
    participant Broker as Capability Broker
    participant Cred as Credential Broker
    participant GitHub as GitHub MCP
    participant Conf as Confluence MCP
    participant Audit as Audit Store

    Agent->>Broker: POST /v1/capabilities/exchange (github)
    Broker-->>Agent: root token + token_id
    Agent->>Broker: POST /v1/capabilities/attenuate (github scope)
    Broker-->>Agent: child token + child_id
    Agent->>Cred: POST /v1/credentials/register (github binding)
    Cred-->>Agent: binding metadata
    Agent->>Cred: POST /v1/provider/access (github, capability)
    Cred->>Broker: verify capability chain
    Cred-->>Agent: provider_access_token
    Agent->>GitHub: query PRs for deployment architecture
    GitHub-->>Agent: PR candidates
    Agent->>Broker: POST /v1/capabilities/exchange (confluence)
    Broker-->>Agent: root token + token_id
    Agent->>Broker: POST /v1/capabilities/attenuate (confluence page scope)
    Broker-->>Agent: child token + child_id
    Agent->>Cred: POST /v1/credentials/register (confluence binding)
    Cred-->>Agent: binding metadata
    Agent->>Cred: POST /v1/provider/access (confluence, capability)
    Cred->>Broker: verify capability chain
    Cred-->>Agent: provider_access_token
    Agent->>Conf: query architecture docs
    Conf-->>Agent: matching pages
    Broker->>Audit: append exchange/attenuate/verify events
    Cred->>Audit: append credential.register/provider.access events
```

## Basic Call Pattern

For each provider hop (`github`, `gitlab`, `confluence`) use this order:

1. `POST /v1/capabilities/exchange`
2. `POST /v1/capabilities/attenuate` (decentralized mode)
3. `POST /v1/credentials/register`
4. `POST /v1/provider/access`
5. Call provider MCP with returned `provider_access_token`
6. `GET /v1/audit/events` to inspect trace and chain validity

For two-hop query patterns like `"which PRs implement the deployment architecture"`:

1. Run the full pattern for GitHub (or GitLab) to get PR/MR candidates.
2. Run the full pattern for Confluence to get architecture docs.
3. Correlate results using the same `trace_id`.

## Modes

- `centralized`
  - broker is authority for issuance + verification
  - attenuation/discharge return not supported
- `decentralized`
  - attenuation and discharge enabled
  - monotonic caveat restrictions enforced

## CI

- GitHub Actions: `.github/workflows/ci.yml`
- GitLab CI: `.gitlab-ci.yml`

Both run `go test ./...`.

## Diagram Source And Preview

- Mermaid source: `docs/flow.mmd`

Render to SVG locally (if Mermaid CLI is installed):

```bash
mmdc -i docs/flow.mmd -o docs/flow.svg
```

Or without global install:

```bash
npx @mermaid-js/mermaid-cli -i docs/flow.mmd -o docs/flow.svg
```
