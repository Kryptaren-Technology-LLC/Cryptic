# Cryptic API Contract (v1)

Binding contract for `api-server` (backend) and `frontend` (Nuxt). Any change to this
document requires the Lead Orchestrator. Backend and frontend agents must not diverge
from it.

---

## 1. Transport & Conventions

- **Base path:** `/api/v1`
- **Content type:** `application/json` for all request and response bodies (except `204 No Content`).
- **Authentication:** `Authorization: Bearer <opaque-session-token>` on every `bearer` endpoint.
  The token is opaque to clients; it is never a JWT and never carries claims.
- **Timestamps:** RFC 3339 / ISO 8601 UTC strings (e.g. `2026-01-31T12:00:00Z`).
- **Identifiers:** UUIDv4 strings.
- **Binary keys:** base64 (standard alphabet, padded) encoding of exactly 32 raw bytes.
- **Tenant isolation:** every query is scoped by the caller's `organization_id`; a resource
  belonging to another organization is reported as `404 not_found`, never `403`.

## 2. Error Envelope

Every non-2xx response uses exactly this shape:

```json
{ "error": { "code": "<code>", "message": "<human readable text>" } }
```

`message` is safe for display. It must never contain secrets, hashes, tokens, SQL, or
internal paths.

### Error codes

| Code | HTTP | Meaning |
|---|---|---|
| `invalid_credentials` | 401 | Email/password (or org slug) rejected. |
| `mfa_required` | 401 | Password accepted, TOTP challenge required. |
| `mfa_invalid` | 401 | TOTP code wrong or outside the ±1 step window. |
| `mfa_replay` | 409 | TOTP code already consumed (`last_used_step`). |
| `unauthorized` | 401 | Missing, malformed, expired or revoked session token. |
| `forbidden` | 403 | Authenticated but lacking the required permission. |
| `not_found` | 404 | Resource absent or outside the caller's tenant. |
| `conflict` | 409 | Uniqueness/state conflict (duplicate email, role name, etc.). |
| `setup_completed` | 409 | Setup wizard already won; second attempt rejected. |
| `validation_error` | 422 | Body failed schema validation. |
| `device_pending` | 403 | Device not yet approved by an admin. |
| `device_revoked` | 403 | Device has been revoked. |
| `grant_expired` | 403 | Connection grant expired or was revoked. |
| `trust_denied` | 403 | Server-computed trust level forbids the action. |
| `internal` | 500 | Unexpected server failure (details only in server logs). |

## 3. Trust Levels

`trust_level` is one of `"green" | "yellow" | "red"`.

- **Always computed server-side** from session, device, MFA and revocation state.
- **Never accepted from the client.** Any client-supplied trust/colour flag is ignored.
- `green`: MFA enrolled and confirmed, device approved, no active revocation.
- `yellow`: degraded (e.g. MFA not yet enrolled, or device pending) — read-only access.
- `red`: fail-closed — all privileged and VPN operations denied (`trust_denied`).

## 4. Endpoints

| Method | Path | Auth | Request body | Success response |
|---|---|---|---|---|
| GET | `/api/v1/health` | public | — | `200 {status:"ok",version}` |
| GET | `/api/v1/setup/status` | public | — | `200 {completed:bool}` |
| POST | `/api/v1/setup/complete` | public | `{org_name,org_slug,admin_email,admin_password,admin_display_name}` | `201 {organization_id,user_id}` / `409 setup_completed` |
| POST | `/api/v1/auth/login` | public | `{org_slug,email,password}` | `200 {mfa_required:bool,challenge_id?:string,session_token?:string,expires_at?:string,trust_level?:string}` |
| POST | `/api/v1/auth/totp/verify` | public | `{challenge_id,code}` | `200 {session_token,expires_at,trust_level}` / `401 mfa_invalid` / `409 mfa_replay` |
| POST | `/api/v1/auth/totp/enroll/begin` | bearer | — | `200 {secret_base32,otpauth_uri}` |
| POST | `/api/v1/auth/totp/enroll/confirm` | bearer | `{code}` | `204` |
| POST | `/api/v1/auth/logout` | bearer | — | `204` |
| GET | `/api/v1/auth/me` | bearer | — | `200 {user:{id,email,display_name,organization_id,is_org_admin},trust_level,permissions:[string],mfa_enrolled:bool}` |
| POST | `/api/v1/devices/enroll` | bearer | `{name,ed25519_public_key,x25519_public_key}` (base64, 32-byte keys) | `201 {device:{id,name,status,created_at}}` |
| GET | `/api/v1/devices` | bearer | — | `200 {devices:[{id,name,status,created_at,approved_at,revoked_at}]}` |
| POST | `/api/v1/admin/devices/{id}/approve` | bearer + `devices.approve` | — | `204` |
| POST | `/api/v1/admin/devices/{id}/revoke` | bearer + `devices.revoke` | — | `204` |
| GET | `/api/v1/services` | bearer | — | `200 {services:[{id,name,protocol,host,port,allowed:bool}]}` |
| POST | `/api/v1/services/{id}/connect` | bearer | `{device_id}` | `201 {grant:{id,service_id,service_name,protocol,host,port,expires_at,gateway_x25519_public_key}}` / `403 forbidden` / `403 device_pending` / `403 trust_denied` |
| POST | `/api/v1/admin/services` | bearer + `services.write` | `{name,protocol,host,port,required_permission}` | `201 {id}` |
| GET | `/api/v1/admin/services` | bearer + `services.read` | — | `200 {services:[...]}` |
| GET | `/api/v1/admin/users` | bearer + `users.read` | — | `200 {users:[{id,email,display_name,status,is_org_admin,trust_level,roles:[string]}]}` |
| POST | `/api/v1/admin/users` | bearer + `users.write` | `{email,display_name,password,role_ids:[uuid]}` | `201 {id}` |
| POST | `/api/v1/admin/users/{id}/suspend` | bearer + `users.write` | — | `204` |
| POST | `/api/v1/admin/users/{id}/reactivate` | bearer + `users.write` | — | `204` |
| GET | `/api/v1/admin/roles` | bearer + `roles.read` | — | `200 {roles:[{id,name,description,is_system,permissions:[string]}]}` |
| POST | `/api/v1/admin/roles` | bearer + `roles.write` | `{name,description,permissions:[string]}` | `201 {id}` |
| PUT | `/api/v1/admin/roles/{id}/permissions` | bearer + `roles.write` | `{permissions:[string]}` | `204` |
| GET | `/api/v1/admin/permissions` | bearer + `roles.read` | — | `200 {permissions:[{code,description}]}` |
| POST | `/api/v1/admin/grants` | bearer + `roles.write` | `{user_id,role_id}` | `201 {id}` |
| DELETE | `/api/v1/admin/grants/{id}` | bearer + `roles.write` | — | `204` |
| GET | `/api/v1/admin/audit-logs?limit=50` | bearer + `audit.read` | — | `200 {logs:[{id,action,target_kind,target_id,outcome,detail,created_at,actor_user_id}]}` |
| GET | `/api/v1/events/revocations` | ws `?token=<session>` | — | server pushes `{type:"revoke",scope:"device"\|"grant"\|"user"\|"session",id,reason,at}` |

### Notes

- `POST /api/v1/auth/login` returns `mfa_required:true` with a short-lived `challenge_id`
  when TOTP is enrolled; otherwise it returns a `session_token` directly.
- `POST /api/v1/services/{id}/connect` issues a **single-target, short-lived** grant.
  The gateway's X25519 public key is returned so the client can derive the tunnel key.
- `GET /api/v1/events/revocations` is a WebSocket upgrade. The session token is passed as
  the `token` query parameter because browsers cannot set headers on WS handshakes.
  The server pushes a `revoke` frame and the client must tear down the tunnel immediately.
- `GET /api/v1/admin/audit-logs` accepts `limit` (default 50, max 200) and optional
  `before` (RFC 3339 cursor).

## 5. Security Invariants

1. **RSA is forbidden.** Only `Ed25519`, `X25519`, `ChaCha20-Poly1305` (or `AES-256-GCM`),
   `Argon2id` and `SHA-256` are permitted. No `rsa`, `jsonwebtoken`, `openssl`,
   `native-tls` or RSA-based `ring` usage anywhere in the workspace.
2. **Secret hygiene.** Passwords, TOTP secrets, private keys, vault secrets and raw session
   tokens never appear in logs, error messages, or the `audit_logs` table.
3. **Single-winner setup.** `POST /api/v1/setup/complete` is atomic at the database level
   (single-row `setup_state`). A second attempt returns `409 setup_completed`.
4. **Single-target VPN grants.** A grant authorises exactly one `service_target`, for a
   short TTL. It never opens the whole network.
5. **Immediate revocation.** Revoking a device, grant, user or session closes any open
   tunnel immediately and emits a `revoke` frame on `/api/v1/events/revocations`.
6. **Tenant isolation.** Every query is scoped by `organization_id`; cross-tenant access
   is indistinguishable from a missing resource.
7. **Fail-closed.** Unverifiable identity, expired/revoked grants, or `yellow`/`red` trust
   deny access at the backend and gateway before the frontend renders anything.

## 6. TOTP Parameters

- Algorithm: **SHA-256** (RFC 6238)
- Digits: **6**
- Step: **30 seconds**
- Skew: **±1 step**
- Replay protection: the accepted step is persisted in `totp_credentials.last_used_step`;
  a code at or below that step is rejected with `409 mfa_replay`.
- Secrets are stored encrypted (`secret_ciphertext` + `secret_nonce`), never in plaintext.

## 7. Session Tokens

- 32 cryptographically random bytes, encoded as **base64url** (no padding).
- Stored server-side **only** as a SHA-256 hash; the raw token is returned once to the client.
- Revocation is immediate: the hash row is deleted/invalidated and a `revoke` frame is pushed.
