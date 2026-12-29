# Dify Enterprise RBAC

**English** · [简体中文](README.zh-CN.md)

This standalone role-based access control (RBAC) service manages roles, permissions and access policies for Dify Enterprise. It provides the HTTP API and stores the underlying data.

## License and permitted uses

**Repository license — [Apache License 2.0](LICENSE) (open source).** Commercial use, modification, hosting and redistribution are permitted. When distributing, include the license, mark changed files, preserve applicable notices and follow section 4 for NOTICE attribution. Section 6 limits trademark use.

**Legacy scope.** The restrictions below apply only to files and versions expressly designated by LangGenius in a release notice under the [Legacy licensing rules](legacy/README.md). Existing Apache 2.0 rights remain in effect.

**[Dify Enterprise Legacy License v1.0](legacy/LICENSE) (source available)** imposes the following conditions on covered software.

- **Allowed** — Royalty-free internal production use across tenants and workspaces, private modifications, AI-assisted troubleshooting and paid maintenance. Clients must be able to revoke provider access and retain their deployment.
- **Allowed with conditions** — Charge for access to a specific application such as a support bot if customers only access that application’s functionality. Share copies and public forks for free with the license, applicable notices and marked changes. License distributed changes under the same terms.
- **Written permission from LangGenius required** — Selling, renting, paid sublicensing, commercial bundling or offering a hosted substitute to third parties, even for free or through a white-label service or general-purpose platform API. Do not claim official endorsement without authorization.

The license text governs. Separate component licenses and existing service contracts still apply. The Legacy license itself promises no support or security updates.

## Overview

- Language: Go
- Framework: Kratos v2
- Architecture: service / biz / data
- ORM: Ent
- DI: Google Wire
- API definition: protobuf-first
- Observability: structured logging + internal observability helpers

## Tech Stack

- Go `1.26`
- Kratos v2
- Ent
- Wire
- Protocol Buffers
- PostgreSQL / MySQL 8.0 (and TiDB via MySQL wire protocol)
- Redis

## Project Structure

```text
.
├── cmd/rbac
│   ├── main.go
│   ├── wire.go
│   └── wire_gen.go
├── pkg/apis
│   ├── common
│   ├── enterprise
│   ├── pagination
│   ├── rbac
│   └── rbac-conf
├── pkg/data
│   ├── data.go
│   ├── err.go
│   ├── rbac
│   └── schemautil
├── pkg/rbac
│   ├── biz
│   ├── data
│   ├── errors
│   ├── server
│   └── service
├── pkg/observability
├── pkg/util
├── test/testdb
├── Makefile
└── go.mod
```

Key directories:

- `cmd/rbac`: service entrypoint and Wire bootstrap.
- `pkg/rbac/biz`: RBAC domain logic and use cases.
- `pkg/rbac/data`: RBAC repositories and runtime data bootstrap.
- `pkg/rbac/service`: HTTP service handlers and request/response mapping.
- `pkg/rbac/server`: Kratos server construction.
- `pkg/data/rbac`: Ent schema and generated client for RBAC tables.
- `pkg/apis/rbac`: RBAC API protobuf definitions.
- `pkg/apis/rbac-conf`: runtime config protobuf definitions.
- `pkg/observability`: logging, metrics, tracing helpers.
- `test/testdb`: shared database test helpers.

## Requirements

Before starting the service, make sure you have:

- Go `1.26`
- A reachable PostgreSQL or MySQL `8.0` instance
- A reachable Redis instance
- A config directory passed with `-conf`

The service entrypoint is:

```bash
go run ./cmd/rbac -conf ./configs
```

`cmd/rbac/main.go` loads configuration from the path passed to `-conf`, plus
environment variables through `bootstrap.WithEnvSource()`.

## Configuration

The runtime config type is defined in:

- `pkg/apis/rbac-conf/v1/rbac_conf.proto`

The top-level config sections are:

- `server.http`
- `server.grpc`
- `server.enterprise`
- `data.db_instance`
- `data.enterprise_db`
- `data.redis`

The standalone RBAC service no longer keeps a separate `server.dify` config
block. Runtime configuration is intentionally narrowed to:

- service listener config
- RBAC database config
- Redis config
- service-local auth config such as JWT signing key, inner API secret key,
  and secret-key salt

Review [configs/config.yaml](configs/config.yaml) and supply environment-specific connection settings and credentials before starting the service.

## Ent Generation

RBAC Ent generation is driven by:

- `pkg/data/rbac/generate.go`

The current generate directive is:

```go
//go:generate go run -mod=mod entgo.io/ent/cmd/ent generate --feature sql/upsert ./schema --target ./ent
```

That means:

- source schemas live in `pkg/data/rbac/schema`
- generated code is written to `pkg/data/rbac/ent`

Generate Ent code with:

```bash
go generate ./pkg/data/rbac
```

Or through `make`:

```bash
make ent
```

When to run it:

- after adding a new schema
- after changing fields, indexes, or annotations in `pkg/data/rbac/schema`
- after renaming RBAC entities or relationships

## Proto Generation

Proto source files live under:

- `pkg/apis/common`
- `pkg/apis/pagination`
- `pkg/apis/enterprise/v1`
- `pkg/apis/rbac-conf/v1`
- `pkg/apis/rbac/v1`

Generated outputs include:

- `*.pb.go`
- `*.pb.validate.go`
- `*_grpc.pb.go`
- `*_http.pb.go`
- `openapi.yaml`

Generate proto outputs with:

```bash
make proto
```

The `make proto` target runs `protoc` against all proto files under
`pkg/apis` and generates Go, Kratos HTTP, gRPC, validate, and OpenAPI files.

Requirements for proto generation:

- `protoc` available in `PATH`
- `protoc-gen-go`
- `protoc-gen-go-grpc`
- `protoc-gen-go-http`
- `protoc-gen-validate`
- `protoc-gen-openapi`

The current `Makefile` resolves shared proto dependencies from the local
Kratos module's `third_party` directory.

## How To Start

### Run directly with Go

```bash
GOCACHE=/private/tmp/go-build-cache go run ./cmd/rbac -conf ./configs
```

### Run with Make

```bash
make run CONF=./configs
```

`CONF` defaults to `./configs`, so if your local config lives elsewhere:

```bash
make run CONF=/absolute/path/to/configs
```

## Makefile Commands

The repository uses a small root `Makefile`.

### `make test`

Runs the full repository test suite.

```bash
make test
```

Equivalent command:

```bash
GOCACHE=/private/tmp/go-build-cache go test ./...
```

### `make test-rbac`

Runs only the RBAC domain and entrypoint related tests.

```bash
make test-rbac
```

Equivalent command:

```bash
GOCACHE=/private/tmp/go-build-cache go test ./pkg/rbac/... ./cmd/rbac
```

### `make test-mysql`

Runs the full test suite (`go test -count=1 ./...`) against MySQL `8.0` (requires `TEST_MYSQL_DSN`; each database test creates and drops its own isolated `utf8mb4` database; running `go test ./...` without `TEST_MYSQL_DSN` defaults to in-memory SQLite):

```bash
TEST_MYSQL_DSN='root:rbac_test_password@tcp(127.0.0.1:3306)/?charset=utf8mb4&parseTime=true&loc=UTC' make test-mysql
```

## RBAC: Add a New Permission Key

When adding a new permission key, update the RBAC code and the database seed/configuration together.

### 1. Decide the permission scope

- `workspace.*`: workspace-level functional permission
- `app.create_and_management` / `dataset.create_and_management` / `agent.create`: entry permission for app / dataset / agent creation and management entry points
- `app.acl.*` / `dataset.acl.*` / `agent.acl.*`: resource-level access-policy permission

### 2. Update the RBAC code

The main files are:

- `pkg/rbac/biz/rbac.go`
  - add the new permission key constant
  - update the workspace/app/dataset/agent permission white-lists
  - add or update `resolveRBACCheckAccessRequest` when the gateway scene changes
  - update builtin role permission sets when the default role should inherit the new key
- `pkg/rbac/biz/access_policy.go`
  - update access-policy permission validation
  - update builtin access-policy templates when the default policy should inherit the new key
  - refine error handling for create/update/delete paths if needed
- `pkg/rbac/errors/errors.go`
  - add a specific error code for business rejections instead of returning generic `invalid argument`
- `pkg/rbac/biz/*_test.go`
  - add tests for the new permission key, validation, and default templates

If the new key needs to appear in the enterprise admin UI, also update the consuming repo ([Dify Enterprise](https://github.com/langgenius/dify-enterprise-public/tree/main/web)) files that render RBAC permission names and i18n labels.

### 3. Update the enterprise database

RBAC loads builtin roles and builtin access policies from the enterprise database. If the DB is not updated, new tenants and existing tenants will keep reading the old keys.

Typical tables to update:

- `rbac_roles`
- `rbac_role_templates`
- `rbac_access_policy_templates`
- `rbac_access_policies`

Typical workflow:

```bash
kubectl exec -n default dify-postgresql-0 -- env PGPASSWORD="<password>" psql -U postgres -d enterprise
```

PostgreSQL example for a JSONB `permission_keys` array. Check the target database and back up affected rows before running it.

```sql
begin;

update rbac_access_policy_templates
set permission_keys = '["dataset.api_key.manage"]'::jsonb || permission_keys
where policy_key = 'dataset.full_access'
  and not (permission_keys ? 'dataset.api_key.manage');

update rbac_access_policies
set permission_keys = '["dataset.api_key.manage"]'::jsonb || permission_keys
where policy_key = 'dataset.full_access'
  and not (permission_keys ? 'dataset.api_key.manage');

commit;
```

If you are renaming an existing key, update the role/template tables first, then verify there are no old values left in the live tenant tables.

### 4. Verify

- run `make test-rbac`
- verify the generated permission catalog / UI labels in the consuming repo
- verify the database rows actually contain the new key
- if the gateway scene changed, restart gateway / RBAC and re-check the request path

### `make ent`

Regenerates RBAC Ent code from `pkg/data/rbac/schema`.

```bash
make ent
```

Equivalent command:

```bash
GOCACHE=/private/tmp/go-build-cache go generate ./pkg/data/rbac
```

### `make proto`

Regenerates protobuf-related code and OpenAPI files under `pkg/apis`.

```bash
make proto
```

### `make build`

Builds the service binary.

```bash
make build
```

Output binary:

- `./rbac`

You can override the output name:

```bash
make build BINARY=rbac-server
```

### `make run`

Starts the service through `go run`.

```bash
make run
```

With custom config path:

```bash
make run CONF=/absolute/path/to/configs
```

### `make lint`

Runs `go vet` against the RBAC service packages.

```bash
make lint
```

### `make tidy`

Runs `go mod tidy`.

```bash
make tidy
```

### `make clean`

Removes the built binary.

```bash
make clean
```

## Development Notes

- The module path is `github.com/langgenius/rbac`.
- Run the commands above from the repository root.
- RBAC Ent code lives under `pkg/data/rbac/ent`.
- Config proto definitions live under `pkg/apis/rbac-conf`.
- API proto definitions live under `pkg/apis/rbac`.

## Verification

Common verification flow:

```bash
make ent
make test-rbac
make test
make build
```

## Related repositories

[Enterprise](https://github.com/langgenius/dify-enterprise-public) · [Docker Compose](https://github.com/langgenius/dify-enterprise-docker-compose-public) · [Helm](https://github.com/langgenius/dify-enterprise-helm-public)
