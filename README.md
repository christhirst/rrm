# RRM — Multi-Tenant Cedar Policy & SurrealDB gRPC Authorization Service

`rrm` is a multi-tenant authorization microservice built in Rust with:
- **[Cedar Policy](https://www.cedarpolicy.com/) (`cedar-policy` v4.14)**: Fast, expressive RBAC and ABAC policy evaluation.
- **[SurrealDB](https://surrealdb.com/) (`surrealdb` v4.0.2)**: Multi-tenant entity and policy datastore for **Spaces**, **Policies**, **Users**, and generic **Cedar Entities** supporting embedded (`memory`, `surrealkv://`) and remote (`ws://`, `http://`, `grpc://`) engines.
- **[Tonic gRPC](https://github.com/hyperium/tonic) (`tonic` v0.14 + `tonic-reflection` v0.14)**: Strongly-typed gRPC services (`AdminService`, `PolicyService`, `EntityService`, `AuthorizationService`, and `authzen.authorization.v1.AuthorizationService`) with **unauthenticated gRPC Server Reflection** (`v1` and `v1alpha`).
- **[`config-rs`](https://crates.io/crates/config) (`config` v0.15)**: Layered configuration in `config/default.toml` with `RRM_*` environment variable overrides.

---

## Project Structure

```text
src/
├── main.rs            # Binary entrypoint, 10 MiB Tokio stack, reflection & graceful shutdown
├── lib.rs             # Crate modules, protobuf definitions & reflection FileDescriptorSet
├── config.rs          # Layered TOML + RRM_* environment configuration
├── error.rs           # AppError and SurrealDB / gRPC / HTTP error mappings
├── models.rs          # Domain records and SpaceSnapshot
├── auth/              # Admin Basic Auth, OAuth/OIDC JWT validation (roles & groups) & gRPC guards
├── store/             # SurrealDB 4+ store (spaces, policies, users, entities, health/shutdown)
├── cedar/             # Cedar policy parsing, entity graph construction & evaluation
├── authzen/           # OpenID AuthZEN 1.0 DTOs and batch/single evaluator
├── grpc/              # RRM & AuthZEN Tonic gRPC service implementations
└── http/              # Axum HTTP router, auth & AuthZEN handlers
```

---

## Architecture Overview

```mermaid
flowchart LR
    ReflectClient["gRPC Tooling\n(grpcurl / Postman / Buf)"] -->|"gRPC Reflection v1 & v1alpha\n(No Auth Required)"| GrpcServer["Tonic gRPC Server (rrm)"]
    Admin["RRM Platform Admin"] -->|"Basic Auth or OAuth (admin_role)\nAdminService"| GrpcServer
    AppAdmin["App Admin / Owner"] -->|"OAuth JWT (groups claim) or Admin Basic Auth\nPolicyService + EntityService"| GrpcServer
    ClientApp["Client App / PEP"] -->|"OAuth JWT (groups/space claim) or Admin Basic Auth\nAuthorizationService + AuthZEN"| GrpcServer

    Config["config/default.toml\n+ RRM__* env vars"] --> GrpcServer
    GrpcServer --> Store["SurrealDB Store\n(spaces, policies, users, entities)"]
    GrpcServer --> Engine["Cedar Policy Engine\n(Authorizer + PolicySet + Entities)"]
    Store -->|"Load Space Policies & Entities"| Engine
```

### Authentication Model

| Surface | Authentication | Authorization Rule |
| :--- | :--- | :--- |
| **gRPC Server Reflection** (`grpc.reflection.v1` & `v1alpha`) | **None** | Public schema discovery (`list` / `describe`) |
| **HTTP AuthZEN Discovery** (`/.well-known/authzen-configuration`) | **None** | Public RFC 8615 metadata |
| **`rrm.v1.AdminService`** | **Admin Basic Auth** or **OAuth JWT** | Basic Auth `[auth.admin]`, or OAuth JWT containing `auth.oauth.admin_role` in `roles_claim` |
| **Space-Scoped gRPC** (`PolicyService`, `EntityService`, `AuthorizationService`, `authzen.authorization.v1.AuthorizationService`) & **HTTP AuthZEN Evaluation** | **Admin Basic Auth** or **OAuth JWT** | Admin credentials / `admin_role` (all spaces), or OAuth JWT whose `groups_claim` contains the target `space_id` (respecting `space_group_prefix`) or whose `space_claim` matches `space_id` |

---

## Part 1: Guide for the RRM Platform Admin

### 1. Configuration (`config/` folder)

Configuration is loaded using the `config = "0.15"` crate in the following order (later sources override earlier ones):
1. `config/default.toml`
2. `config/local.toml` (optional, git-ignored for local secrets)
3. Custom file path specified by `RRM_CONFIG_PATH` (optional)
4. Environment variables prefixed with `RRM_` and using `__` as nested key separator.

Default [`config/default.toml`](config/default.toml):
```toml
[server]
listen_addr = "0.0.0.0:50051"
http_listen_addr = "0.0.0.0:8080"

[auth.admin]
username = "admin"
password = "change-me"

# Optional OAuth 2.0 / OIDC Identity Provider (IdP) integration
# Disabled by default so rrm can be tested and operated without an external IdP
[auth.oauth]
enabled = false
issuer = ""
jwks_url = ""
audience = ""
roles_claim = "roles"
admin_role = "rrm-admin"
groups_claim = "groups"
space_group_prefix = ""
space_claim = "space_id"

[surrealdb]
endpoint = "memory"
namespace = "rrm"
database = "authz"
# Optional root credentials when connecting to a remote SurrealDB instance
# username = "root"
# password = "root"
```

> **Security Startup Guard**: `rrm` refuses to start if `auth.admin.password` is empty or still set to the placeholder `"change-me"`, or if `auth.admin.username` is empty or contains `:`. Override the admin credentials via `config/local.toml`, `RRM_CONFIG_PATH`, or the `RRM_AUTH__ADMIN__*` environment variables.

#### Environment Variable Overrides
| Environment Variable | Config Key | Default | Description |
| :--- | :--- | :--- | :--- |
| `RRM_SERVER__LISTEN_ADDR` | `server.listen_addr` | `0.0.0.0:50051` | Socket address the gRPC server binds to |
| `RRM_SERVER__HTTP_LISTEN_ADDR` | `server.http_listen_addr` | `0.0.0.0:8080` | Socket address the AuthZEN HTTP server binds to |
| `RRM_AUTH__ADMIN__USERNAME` | `auth.admin.username` | `admin` | Admin username for HTTP Basic Auth |
| `RRM_AUTH__ADMIN__PASSWORD` | `auth.admin.password` | `change-me` | Admin password for HTTP Basic Auth *(must be overridden before startup)* |
| `RRM_AUTH__OAUTH__ENABLED` | `auth.oauth.enabled` | `false` | Enable OAuth 2.0 / OIDC JWT authentication on gRPC & HTTP endpoints |
| `RRM_AUTH__OAUTH__ISSUER` | `auth.oauth.issuer` | *(unset)* | Expected JWT `iss` claim |
| `RRM_AUTH__OAUTH__JWKS_URL` | `auth.oauth.jwks_url` | *(unset)* | OIDC JWKS endpoint URL for signature verification |
| `RRM_AUTH__OAUTH__AUDIENCE` | `auth.oauth.audience` | *(unset)* | Expected JWT `aud` claim |
| `RRM_AUTH__OAUTH__ROLES_CLAIM` | `auth.oauth.roles_claim` | `roles` | JWT claim for role names (supports dot-paths such as `realm_access.roles`) |
| `RRM_AUTH__OAUTH__ADMIN_ROLE` | `auth.oauth.admin_role` | `rrm-admin` | Role value granting platform admin access (`AdminService` & all spaces) |
| `RRM_AUTH__OAUTH__GROUPS_CLAIM` | `auth.oauth.groups_claim` | `groups` | JWT claim listing spaces/groups the token may govern |
| `RRM_AUTH__OAUTH__SPACE_GROUP_PREFIX` | `auth.oauth.space_group_prefix` | `""` | Optional prefix on group names (e.g. `"/rrm/"` or `"rrm-space:"`) |
| `RRM_AUTH__OAUTH__SPACE_CLAIM` | `auth.oauth.space_claim` | `space_id` | Optional single-space JWT claim (fallback for single-tenant M2M tokens) |
| `RRM_AUTH__OAUTH__SECRET_OR_PUBLIC_KEY` | `auth.oauth.secret_or_public_key` | *(unset)* | Optional static PEM public key or HMAC secret for offline JWT validation |
| `RRM_SURREALDB__ENDPOINT` | `surrealdb.endpoint` | `memory` | SurrealDB connection (`memory`, `surrealkv://path/to/db`, `ws://host:8000`, `http://host:8000`, `grpc://host:8000`) |
| `RRM_SURREALDB__NAMESPACE` | `surrealdb.namespace` | `rrm` | SurrealDB namespace |
| `RRM_SURREALDB__DATABASE` | `surrealdb.database` | `authz` | SurrealDB database name |
| `RRM_SURREALDB__USERNAME` | `surrealdb.username` | *(unset)* | Optional root username for remote SurrealDB |
| `RRM_SURREALDB__PASSWORD` | `surrealdb.password` | *(unset)* | Optional root password for remote SurrealDB |

---

### 2. Running the Service

#### Option A: Run Locally with Cargo
```bash
# Run with embedded in-memory SurrealDB and Admin Basic Auth credentials
RRM_AUTH__ADMIN__USERNAME="admin" \
RRM_AUTH__ADMIN__PASSWORD="local-dev-secret" \
cargo run

# Or run against an external SurrealDB instance with OAuth enabled
RRM_AUTH__ADMIN__USERNAME="admin" \
RRM_AUTH__ADMIN__PASSWORD="prod-admin-secret" \
RRM_AUTH__OAUTH__ENABLED="true" \
RRM_AUTH__OAUTH__ISSUER="https://idp.example.com/realms/master" \
RRM_AUTH__OAUTH__JWKS_URL="https://idp.example.com/realms/master/protocol/openid-connect/certs" \
RRM_AUTH__OAUTH__AUDIENCE="rrm" \
RRM_SURREALDB__ENDPOINT="ws://127.0.0.1:8000" \
RRM_SURREALDB__USERNAME="root" \
RRM_SURREALDB__PASSWORD="root" \
cargo run --release
```

#### Option B: Build and Run with Docker
The container uses Google Distroless (`gcr.io/distroless/cc-debian12:nonroot`) for minimal attack surface, containing only the runtime dependencies and running as the unprivileged user `nonroot` (UID `65532`).

```bash
# Build the container image
docker build -t rrm:latest .

# Run container with Admin Basic Auth configured via Docker ENV
docker run --rm -p 50051:50051 -p 8080:8080 \
  -e RRM_AUTH__ADMIN__USERNAME="admin" \
  -e RRM_AUTH__ADMIN__PASSWORD="prod-admin-secret" \
  rrm:latest

# Or run container with both Admin Basic Auth and OAuth / OIDC IdP enabled
docker run --rm -p 50051:50051 -p 8080:8080 \
  -e RRM_AUTH__ADMIN__USERNAME="admin" \
  -e RRM_AUTH__ADMIN__PASSWORD="prod-admin-secret" \
  -e RRM_AUTH__OAUTH__ENABLED="true" \
  -e RRM_AUTH__OAUTH__ISSUER="https://idp.example.com/realms/master" \
  -e RRM_AUTH__OAUTH__JWKS_URL="https://idp.example.com/realms/master/protocol/openid-connect/certs" \
  -e RRM_AUTH__OAUTH__AUDIENCE="rrm" \
  -e RRM_AUTH__OAUTH__ADMIN_ROLE="rrm-admin" \
  -e RRM_AUTH__OAUTH__GROUPS_CLAIM="groups" \
  -e RRM_AUTH__OAUTH__SPACE_GROUP_PREFIX="/rrm/" \
  rrm:latest
```

#### Option C: Automated Docker Hub Publishing (GitHub Actions)
A GitHub Actions workflow is provided at [`.github/workflows/docker-publish.yml`](.github/workflows/docker-publish.yml) that automatically builds the distroless image and pushes it to Docker Hub on branch pushes, tags, and workflow dispatches.

To enable pushing to your Docker Hub repository:
1. Navigate to your GitHub repository: **Settings** -> **Secrets and variables** -> **Actions**.
2. Add the following repository secrets:
   - `DOCKERHUB_USERNAME`: Your Docker Hub account or organization name.
   - `DOCKERHUB_TOKEN`: A Docker Hub Personal Access Token (PAT) with Read & Write access.

---

### 3. gRPC Server Reflection (No Authentication Required)

Both **gRPC Server Reflection `v1`** and **`v1alpha`** are enabled by default with **no authentication required**, so you can inspect all services, RPCs, and message schemas without local `.proto` files or credentials:

```bash
# List all available gRPC services (no auth header needed)
grpcurl -plaintext localhost:50051 list

# Describe any service or message schema
grpcurl -plaintext localhost:50051 describe rrm.v1.AdminService
grpcurl -plaintext localhost:50051 describe rrm.v1.PolicyService
grpcurl -plaintext localhost:50051 describe authzen.authorization.v1.AuthorizationService
```

Because reflection is active, none of the `grpcurl` method calls below require `-import-path` or `-proto` flags.

---

### 4. Managing Application Spaces (RRM Admin gRPC Endpoints)

All `rrm.v1.AdminService` calls require either:
- **Admin Basic Auth**: `-H "authorization: Basic <base64(username:password)>"`
- **OAuth Admin JWT**: `-H "authorization: Bearer <jwt>"` where the JWT contains `auth.oauth.admin_role` (default `"rrm-admin"`) in `auth.oauth.roles_claim` (default `"roles"`).

Prepare your Basic Auth header once in your shell:
```bash
ADMIN_BASIC=$(printf 'admin:local-dev-secret' | base64)
```

#### Create a Space for an Application
```bash
grpcurl -plaintext \
  -H "authorization: Basic ${ADMIN_BASIC}" \
  -d '{
    "space_id": "orders-app",
    "name": "Orders Service",
    "description": "Authorization space for the Orders microservice"
  }' \
  localhost:50051 rrm.v1.AdminService/CreateSpace
```

Example response:
```json
{
  "space": {
    "spaceId": "orders-app",
    "name": "Orders Service",
    "description": "Authorization space for the Orders microservice",
    "createdAt": "1761865200"
  }
}
```

#### List All Spaces
```bash
grpcurl -plaintext \
  -H "authorization: Basic ${ADMIN_BASIC}" \
  -d '{}' \
  localhost:50051 rrm.v1.AdminService/ListSpaces
```

#### Inspect a Space
```bash
grpcurl -plaintext \
  -H "authorization: Basic ${ADMIN_BASIC}" \
  -d '{"space_id": "orders-app"}' \
  localhost:50051 rrm.v1.AdminService/GetSpace
```

#### Delete a Space (and all its Policies, Users, and Entities)
```bash
grpcurl -plaintext \
  -H "authorization: Basic ${ADMIN_BASIC}" \
  -d '{"space_id": "orders-app"}' \
  localhost:50051 rrm.v1.AdminService/DeleteSpace
```

---

## Part 2: Guide for App Admins & Application Developers

Space-scoped gRPC services (`PolicyService`, `EntityService`, `AuthorizationService`, and `authzen.authorization.v1.AuthorizationService`) authenticate callers via the `authorization` metadata header using either:
- **OAuth 2.0 / OIDC JWT** (`-H "authorization: Bearer <OAUTH_JWT>"`):
  - The caller can govern or evaluate against `space_id` if the JWT's `groups` claim (`auth.oauth.groups_claim`) contains `<space_group_prefix><space_id>` (exact match), OR if the JWT's `space_claim` equals `space_id`, OR if the JWT holds `auth.oauth.admin_role`.
  - Example JWT payload for governing `orders-app`:
    ```json
    {
      "sub": "alice",
      "iss": "https://idp.example.com/realms/master",
      "aud": "rrm",
      "groups": ["orders-app"],
      "exp": 1900000000
    }
    ```
- **Admin Basic Auth** (`-H "authorization: Basic ${ADMIN_BASIC}"`):
  - Works even when `auth.oauth.enabled = false` for local development, testing, or platform administration across any space.

The examples below use `-H "authorization: Bearer <OAUTH_JWT>"` (substitute `-H "authorization: Basic ${ADMIN_BASIC}"` when running without an IdP).

---

### 1. Uploading and Managing Cedar Policies (`PolicyService`)

All Cedar policies are validated for syntax errors before being stored in SurrealDB.

#### Upload a Single Policy (`UpsertPolicy`)
```bash
grpcurl -plaintext \
  -H "authorization: Bearer <OAUTH_JWT>" \
  -d '{
    "space_id": "orders-app",
    "policy_id": "managers-approve-dept-orders",
    "description": "Managers can approve orders in their own department up to their approval limit",
    "cedar_text": "permit(principal in Role::\"manager\", action == Action::\"approve\", resource is Order) when { principal.department == resource.department && resource.amount <= principal.approval_limit };"
  }' \
  localhost:50051 rrm.v1.PolicyService/UpsertPolicy
```

#### Bulk Upload / Replace Policy Set (`UploadPolicySet`)
Set `"replace_existing": true` to atomically replace all existing policies in your space, or `false` to upsert alongside existing policies:
```bash
grpcurl -plaintext \
  -H "authorization: Bearer <OAUTH_JWT>" \
  -d '{
    "space_id": "orders-app",
    "replace_existing": true,
    "policies": [
      {
        "policy_id": "managers-approve-dept-orders",
        "description": "Managers can approve orders in their department",
        "cedar_text": "permit(principal in Role::\"manager\", action == Action::\"approve\", resource is Order) when { principal.department == resource.department && resource.amount <= principal.approval_limit };"
      },
      {
        "policy_id": "owners-view-own-orders",
        "description": "Order owners can view their own orders",
        "cedar_text": "permit(principal, action == Action::\"view\", resource is Order) when { resource.owner == principal };"
      },
      {
        "policy_id": "forbid-frozen-orders",
        "description": "Frozen orders cannot be approved",
        "cedar_text": "forbid(principal, action == Action::\"approve\", resource is Order) when { resource.frozen == true };"
      }
    ]
  }' \
  localhost:50051 rrm.v1.PolicyService/UploadPolicySet
```

#### List or Delete Policies
```bash
# List all policies in your space
grpcurl -plaintext \
  -H "authorization: Bearer <OAUTH_JWT>" \
  -d '{"space_id": "orders-app"}' \
  localhost:50051 rrm.v1.PolicyService/ListPolicies

# Delete a specific policy
grpcurl -plaintext \
  -H "authorization: Bearer <OAUTH_JWT>" \
  -d '{"space_id": "orders-app", "policy_id": "forbid-frozen-orders"}' \
  localhost:50051 rrm.v1.PolicyService/DeletePolicy
```

---

### 2. Storing Users & Entities in SurrealDB (`EntityService`)

#### Put a User into SurrealDB (`UpsertUser`)
Every User stored via `UpsertUser` is automatically projected into Cedar as `User::"<user_id>"` with:
- Parent entity relationships for every entry in `roles` (`Role::"<role>"`) and `groups` (`Group::"<group>"`), enabling Cedar hierarchy rules like `principal in Role::"manager"` or `principal in Group::"procurement"`.
- Attributes from `email`, `roles`, `groups`, and any custom JSON attributes in `attributes_json`.

```bash
grpcurl -plaintext \
  -H "authorization: Bearer <OAUTH_JWT>" \
  -d '{
    "space_id": "orders-app",
    "user_id": "alice",
    "email": "alice@acme.example",
    "roles": ["manager"],
    "groups": ["procurement"],
    "attributes_json": "{\"department\": \"logistics\", \"approval_limit\": 5000}"
  }' \
  localhost:50051 rrm.v1.EntityService/UpsertUser
```

#### Query or Delete Users
```bash
# Get a single user
grpcurl -plaintext \
  -H "authorization: Bearer <OAUTH_JWT>" \
  -d '{"space_id": "orders-app", "user_id": "alice"}' \
  localhost:50051 rrm.v1.EntityService/GetUser

# List all users in the space
grpcurl -plaintext \
  -H "authorization: Bearer <OAUTH_JWT>" \
  -d '{"space_id": "orders-app"}' \
  localhost:50051 rrm.v1.EntityService/ListUsers
```

#### Put Application Resources / Custom Entities into SurrealDB (`UpsertEntity`)
Use `UpsertEntity` to store resources (`Order`, `Document`, `Project`) or hierarchy nodes (`Group`, `Role`, `Folder`) in SurrealDB.
> **Tip**: To reference another Cedar entity inside `attributes_json` (such as an owner reference), use `{"__entity": {"type": "User", "id": "alice"}}`.

```bash
grpcurl -plaintext \
  -H "authorization: Bearer <OAUTH_JWT>" \
  -d '{
    "space_id": "orders-app",
    "uid": {"entity_type": "Order", "entity_id": "ord-100"},
    "parents": [],
    "attributes_json": "{\"department\": \"logistics\", \"amount\": 1200, \"frozen\": false, \"owner\": {\"__entity\": {\"type\": \"User\", \"id\": \"alice\"}}}"
  }' \
  localhost:50051 rrm.v1.EntityService/UpsertEntity
```

---

### 3. Evaluating Authorization Requests (`AuthorizationService`)

Your application calls `rrm.v1.AuthorizationService/Authorize` to check whether a `principal` is allowed to perform an `action` on a `resource`. `rrm` automatically loads your space's Cedar policies and SurrealDB entities (Users + Resources) and evaluates the request.

```bash
grpcurl -plaintext \
  -H "authorization: Bearer <OAUTH_JWT>" \
  -d '{
    "space_id": "orders-app",
    "principal": {"entity_type": "User", "entity_id": "alice"},
    "action": {"entity_type": "Action", "entity_id": "approve"},
    "resource": {"entity_type": "Order", "entity_id": "ord-100"},
    "context_json": "{}"
  }' \
  localhost:50051 rrm.v1.AuthorizationService/Authorize
```

Example response (`ALLOW`):
```json
{
  "allowed": true,
  "decision": "AUTH_DECISION_ALLOW",
  "determiningPolicies": [
    "managers-approve-dept-orders"
  ]
}
```

You can also pass transient `additional_entities` directly in `AuthorizeRequest` for resources that are not persisted in SurrealDB.

---

## 4. OpenID AuthZEN Standard Compliance (HTTP/REST & gRPC)

`rrm` fully implements the **[OpenID Foundation AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html)** standard. Any AuthZEN-compatible Policy Enforcement Point (PEP), API Gateway (e.g., Envoy, Kong, Traefik, Tyk), or language SDK can communicate directly with `rrm`'s Policy Decision Point (PDP).

### Endpoints Overview

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/.well-known/authzen-configuration` | None | OpenID RFC 8615 metadata discovery document |
| `GET` | `/spaces/{space_id}/.well-known/authzen-configuration` | None | Tenant-scoped metadata discovery |
| `POST` | `/access/v1/evaluation` | Basic / OAuth | Evaluates a single Subject-Action-Resource-Context (SARC) request |
| `POST` | `/spaces/{space_id}/access/v1/evaluation` | Basic / OAuth | Explicit space-scoped single evaluation |
| `POST` | `/access/v1/evaluations` | Basic / OAuth | Batch evaluates multiple access requests in a single round-trip |
| `POST` | `/spaces/{space_id}/access/v1/evaluations` | Basic / OAuth | Explicit space-scoped batch evaluations |
| `gRPC` | `authzen.authorization.v1.AuthorizationService` | Basic / OAuth | Canonical AuthZEN Protocol Buffers / gRPC service |

---

### Authentication Modes (gRPC & HTTP)

#### Mode A: Admin Basic Auth (Zero IdP Dependency)
By default, **no external Identity Provider (IdP) is required** (`auth.oauth.enabled = false`). You can test and operate `rrm` completely offline using the configured admin credentials (`[auth.admin]` or `RRM_AUTH__ADMIN__USERNAME` / `RRM_AUTH__ADMIN__PASSWORD`):

```bash
# HTTP curl
curl -u "admin:local-dev-secret" ...

# Or explicit Authorization header (HTTP & gRPC)
-H "Authorization: Basic $(printf 'admin:local-dev-secret' | base64)"
```
When authenticating as admin on `/access/v1/evaluation` or AuthZEN gRPC, specify the target space via the URL path (`/spaces/{space_id}/...`), request payload (`"space_id"`), or `x-space-id` header/metadata.

#### Mode B: OAuth 2.0 / OIDC Identity Provider (IdP)
When integrating with an IdP (such as Keycloak, Okta, Auth0, Authentik, or Entra ID), enable OAuth in `config/default.toml` or via environment variables:

```toml
[auth.oauth]
enabled = true
issuer = "https://idp.example.com/realms/master"
jwks_url = "https://idp.example.com/realms/master/protocol/openid-connect/certs"
audience = "rrm"
roles_claim = "roles"              # supports nested paths like "realm_access.roles"
admin_role = "rrm-admin"           # grants AdminService & cross-space access
groups_claim = "groups"            # spaces this token may govern / evaluate
space_group_prefix = ""            # optional prefix, e.g. "/rrm/" for Keycloak group paths
space_claim = "space_id"           # optional single-space claim for M2M tokens
# secret_or_public_key = "-----BEGIN PUBLIC KEY...-----" # optional static key for testing
```
When enabled, `rrm` validates incoming `Authorization: Bearer <jwt>` tokens against the IdP's JWKS (or static key) and verifies that the caller is authorized for the target space via `groups_claim`, `space_claim`, or `admin_role`. Admin Basic Auth remains available alongside OAuth.

---

### HTTP / curl Examples

#### 1. Discovery Metadata (`/.well-known/authzen-configuration`)
```bash
curl -s http://localhost:8080/.well-known/authzen-configuration | jq .
```
Response:
```json
{
  "policy_decision_point": "http://localhost:8080",
  "access_evaluation_endpoint": "http://localhost:8080/access/v1/evaluation",
  "access_evaluations_endpoint": "http://localhost:8080/access/v1/evaluations"
}
```

#### 2. Single Access Evaluation (`POST /spaces/{space_id}/access/v1/evaluation`)
Evaluates whether a subject is permitted to execute an action on a resource.
> **Note**: Per the AuthZEN specification, access authorization denials return an HTTP `200 OK` with `"decision": false`.

```bash
curl -X POST http://localhost:8080/spaces/orders-app/access/v1/evaluation \
  -H "Authorization: Bearer <OAUTH_JWT>" \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {
      "type": "User",
      "id": "alice",
      "properties": {
        "department": "finance",
        "role": "manager"
      }
    },
    "action": {
      "name": "read"
    },
    "resource": {
      "type": "Document",
      "id": "financial-report-2026",
      "properties": {
        "classification": "confidential",
        "department": "finance"
      }
    },
    "context": {
      "ip_address": "10.0.0.1",
      "network": "internal"
    }
  }' | jq .
```
*(Without an IdP, replace `-H "Authorization: Bearer <OAUTH_JWT>"` with `-u "admin:local-dev-secret"`.)*

Permitted Response (`200 OK`):
```json
{
  "decision": true,
  "context": {
    "reason": "Permitted by policies: [\"finance-managers-read\"]",
    "determining_policies": ["finance-managers-read"],
    "errors": []
  }
}
```

Denied Response (`200 OK`):
```json
{
  "decision": false,
  "context": {
    "reason": "Access denied by policy or default deny",
    "determining_policies": [],
    "errors": []
  }
}
```

#### 3. Batch Access Evaluations (`POST /spaces/{space_id}/access/v1/evaluations`)
Evaluate multiple authorization decisions in a single round-trip. Common attributes at the root are automatically inherited by individual evaluation items:

```bash
curl -X POST http://localhost:8080/spaces/orders-app/access/v1/evaluations \
  -H "Authorization: Bearer <OAUTH_JWT>" \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {
      "type": "User",
      "id": "alice"
    },
    "context": {
      "network": "internal"
    },
    "evaluations": [
      {
        "id": "eval-doc-1",
        "action": { "name": "read" },
        "resource": {
          "type": "Document",
          "id": "doc-public",
          "properties": { "classification": "public" }
        }
      },
      {
        "id": "eval-doc-2",
        "action": { "name": "read" },
        "resource": {
          "type": "Document",
          "id": "doc-secret",
          "properties": { "classification": "top-secret" }
        }
      },
      {
        "id": "eval-doc-3",
        "action": { "name": "delete" },
        "resource": { "type": "Document", "id": "doc-public" }
      }
    ]
  }' | jq .
```

Response (`200 OK`):
```json
{
  "evaluations": [
    {
      "id": "eval-doc-1",
      "decision": true,
      "context": {
        "reason": "Permitted by policies: [\"permit-public-docs\"]",
        "determining_policies": ["permit-public-docs"],
        "errors": []
      }
    },
    {
      "id": "eval-doc-2",
      "decision": false,
      "context": {
        "reason": "Access denied by policy or default deny"
      }
    },
    {
      "id": "eval-doc-3",
      "decision": false,
      "context": {
        "reason": "Access denied by policy or default deny"
      }
    }
  ]
}
```

---

### AuthZEN gRPC Service

You can also evaluate AuthZEN authorization requests over high-performance gRPC (`authzen.authorization.v1.AuthorizationService`, discoverable via reflection):

```bash
grpcurl -plaintext \
  -H "authorization: Bearer <OAUTH_JWT>" \
  -d '{
    "space_id": "orders-app",
    "subject": {"type": "User", "id": "alice"},
    "action": {"name": "read"},
    "resource": {"type": "Document", "id": "doc-public"}
  }' \
  localhost:50051 authzen.authorization.v1.AuthorizationService/AccessEvaluation
```

---

## Testing & Verification

Run formatting, lints, and the unit + end-to-end gRPC/HTTP integration test suite:
```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```
