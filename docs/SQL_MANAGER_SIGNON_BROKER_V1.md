# SQL Manager Signon Broker v1

**Plugin version:** 0.7.18 (isolated Signon session selection and parallel-session-safe logout)
**Gateway contract:** Application Gateway SQL Signon v1.1.0 + cumulative permission extension v1.2.0
**Plugin Contract / Core API:** 1.0 / 1.1.0
**Registry:** Resource Registry v1

This document defines the host composition required by `flare_sql_manager.signon_broker` and `flare_sql_manager.broker_http`. The 0.7.11 extension supersedes the earlier read-only-only policy below; it does not by itself declare a DEV target active.

## Fixed authorization policy

The read-only Gateway binding remains:

| Field | Value |
|---|---|
| target | `sql-manager.database` |
| plugin | `sql-manager` |
| service key | `sql-manager.sql` |
| permission | `sql-manager:view` |
| resource type | `database` |
| broker ID | `sql-manager-broker` |

`broker_id` and `target_id` are bound by the host mTLS policy and certificate; they are not fields in the normative redeemed claims body. The broker requires the exact operational claims set defined by Gateway v1.1: `plugin_id`, `service_key`, `service_id`, `subject_id`, `account_id`, `resource_id`, `resource_type`, `permission`, `gateway_session_ref`, `broker_claims_expires_at`, and `gateway_session_expires_at`. The current Core implementation also returns `broker_id`, `gateway_id` and `target_id`; SQL Manager 0.7.3 accepts only this exact additive trio and verifies the broker and target IDs against this policy before discarding those redundant fields. Other additional or partial binding fields are rejected.

The read target grants only `SELECT` and `SHOW VIEW`, intersected with the selected SQL principal's current database grants. The broker never infers write or DDL access from `sql-manager:view`.

## SQL Manager 0.7.11 — explicit write target

The plugin declares `sql-manager:sql-write`. This grant is independent from `sql-manager:manage` and is required together with `sql-manager:view`. The host configures a separate Gateway target and path, which isolates Gateway sessions/cookies from the read target:

| Field | Read target | Write target |
|---|---|---|
| target | `sql-manager.database` | `sql-manager.database.write` |
| primary permission | `sql-manager:view` | `sql-manager:sql-write` |
| cumulative permissions | none | `sql-manager:view` |
| resource | one active account-owned `database` | same |

The Core must run Gateway Authorization v1.2 additive extension and check all listed permissions at launch and every request. The write target must not be enabled until the exact policy passes host preflight. The plugin displays a separate write launch form only when the current identity has the explicit capability, the target is host-ready, and at least one account SQL principal has effective write grants on that database. Browser parameters cannot select a mode or privilege set.

For a write receipt, the broker intersects the selected SQL principal's current grants with this fixed set, on the single resolved database only: `SELECT`, `SHOW VIEW`, `INSERT`, `UPDATE`, `DELETE`, `CREATE`, `ALTER`, `DROP`, `INDEX`. The MariaDB adapter refuses all other privileges. No global/system/database-wildcard grants, `GRANT OPTION`, user management, `FILE`, routines, triggers or server administration are issued. `manage` does not imply `sql-write`.

Lease storage migration 2 adds `subject_id` and `permission` metadata (no password). Existing rows migrate as read-only. Revocation locks the exact generated `pma` account first, kills only connections using that exact account, then drops it. A MariaDB server lacking `ACCOUNT LOCK` fails closed before connection termination/drop. A query already executing may finish; in-flight query cancellation/rollback is not guaranteed.

## Host composition ports

The host creates a `CredentialBroker` with these trusted dependencies:

```python
CredentialBroker(
    receipt_redeemer=GatewayReceiptClient(...),
    database_resolver=host_registry_resolver,
    sql_provider=host_sql_provider,
    storage=SQLiteLeaseStorage(host_plugin_storage_adapter),
    audit=host_sanitized_audit,
    lease_seconds=600,
    phpmyadmin_host=trusted_pma_client_origin,
)
```

Required callable signatures and behavior:

- `receipt_redeemer(receipt: str) -> dict`: construct `GatewayReceiptClient(endpoint="https://core-host.example")` with the HTTPS origin only (empty/root path; constructor appends `/application-gateway/v1/receipts/redeem`). Passing a URL already containing the route is rejected at startup to prevent a duplicated path. The client verifies Core CA and hostname, uses mTLS and never caches receipts. Gateway consumes each receipt once and returns the claims above.
- `database_resolver(account_id, resource_id, service_id) -> dict`: resolve using the approved Resource Registry API and host adapter; revalidate owner account, SQL Manager provider, active service association, resource type/status and revision. Resolve physical database name and `server_id` only from trusted SQL Manager configuration. Return exactly the checked values (`account_id`, `resource_id`, `service_id`, `resource_type`, `status`, `database_name`, `server_id`). No SQLite/Core internals, Registry metadata guesses, or browser values.
- `sql_provider.for_server(account_id, server_id) -> MariaDBAdapter`: server ID must map to trusted endpoint/CA/identity and a dedicated non-root SQL administration credential. SQL connections require TLS certificate and identity validation. For cleanup, the host adapter must still resolve a lease's trusted server after service/grant deactivation, so revocation can complete.
- `host_plugin_storage_adapter`: the host-approved isolated SQL Manager Plugin Storage implementation exposing `migrate`, `transaction`, and `connect`. It stores lease metadata only. It must be available to the broker and plugin cleanup worker without exposing another plugin's storage.
- `host_sanitized_audit.emit(event, fields)`: accept only event/result fields; no tokens, receipt, password, SQL username source, or raw errors.

The host must reject startup if any dependency, certificate pin, CA, target policy, provider configuration, or Plugin Storage adapter is absent. The server mapping is fixed and host-owned. The initial PHP Signon integration uses one configured MariaDB server; it does not select a host from user input.

## Broker HTTP API

All routes require TLS 1.2+ and a valid client certificate. The client certificate must match one of two disjoint host-owned SHA-256 allowlists: phpMyAdmin or Core. A reverse proxy must not terminate mTLS and forward a certificate fingerprint through an HTTP header. The WSGI host must pass the certificate DER from the actual TLS socket through `peer_certificate_getter`.

| Method and path | Client role | Request | Success | Failure |
|---|---|---|---|---|
| `GET /health` | Core or phpMyAdmin mTLS | none | `{"status":"ok"}` | TLS/auth failure |
| `POST /v1/principals` | phpMyAdmin | `{"receipt":"opaque"}` | `{"database":"...","principals":[{"username":"...","privileges":["SELECT"]}]}` | `403 {"error":"signon_denied"}` |
| `POST /v1/credentials` | phpMyAdmin | `{"receipt":"opaque","source_username":"..."}` | lease metadata plus temporary `username`, `password`, fixed SQL `host`, `port`, `server_id`, `database`, `expires_at` | `403 {"error":"signon_denied"}` |
| `POST /v1/leases/revoke` | phpMyAdmin | `{"lease_id":"opaque"}` | `{"status":"revoked"}` | `503 {"error":"revoke_pending"}` |
| `POST /v1/sessions/revoke` | Core | `{"broker_id":"sql-manager-broker","gateway_session_ref":"opaque","reason":"authorization_revoked"}` | `{"status":"revoked"}` | `503 {"error":"revoke_pending"}` |
| `POST /v1/leases/cleanup` | Core | `{"limit":100}` (integer 1–1000) | `{"status":"ok","cleaned":N}` | `400 {"error":"cleanup_limit_invalid"}` or `503 {"error":"cleanup_unavailable"}` |

All API responses are `Cache-Control: no-store`. The credentials response exists only on the mTLS channel. The phpMyAdmin PHP client must not relay it to the browser, log it or put it into a URL/cookie. Revoke is idempotent. A revoke failure remains retryable and must cause Gateway authorization to fail closed.

The cleanup endpoint is Core-certificate-only and executes `CredentialBroker.cleanup_expired(limit=...)`. It rejects non-integer values (including booleans), values outside 1–1000, and extra/missing JSON fields. Per-lease failures remain in retryable storage state; the endpoint returns only the number completed and a generic 503 on unexpected broker/storage failure. The periodic plugin task should continue to call the approved `sql-manager.signon.cleanup_expired(limit=100)` host port; this HTTP endpoint is for an Atlas host worker when that port is not composed in-process, not a replacement for synchronous session revocation.

## Sanitized diagnostics

The broker writes internal warning events with only a fixed operation, validation stage and allowlisted error code. Stages for principal discovery include `gateway_redemption`, `claims_validation`, `resource_resolver`, `resource_binding`, `database_mapping`, `sql_provider`, `sql_server_binding`, `sql_user_listing`, `sql_principal_validation` and `sql_privilege_lookup`. The HTTP boundary reports only `untrusted_certificate` or `role_mismatch` for mTLS peer failures. No receipt, certificate fingerprint, account/resource/subject identifier, SQL username, raw exception or upstream body is logged. Browser-facing PHP failures remain generic.

## Lease and privilege rules

- Lease IDs and SQL usernames are generated by the broker. Browser-selected username is only a selector and its current grants are read again from MariaDB.
- The temporary account is `REQUIRE SSL`, scoped to the fixed phpMyAdmin client host, one physical database, and the effective `SELECT`/`SHOW VIEW` intersection. No global or `GRANT OPTION` grants are issued.
- Lease TTL is 30–900 seconds and never exceeds Gateway session expiry. PHP private session inactivity is 15 minutes; gateway authorization is still checked on every HTTP request.
- The broker persists a `pending` lease before SQL creation, marks it `active` only after privilege assignment and marks it `revoked` only after killing its sessions and dropping the account. Partial failure remains pending/revoking for retry.
- Gateway invokes synchronous session revocation on logout, account switch, expiry, account/service/plugin/grant/resource revocation. Broker failure is a 503 to the hook; Gateway blocks the HTTP request and retries through its durable outbox.
- Dropping the temporary SQL principal and killing existing connections prevents later SQL use. A query already handed to MariaDB may finish; the contract does not promise cancellation of in-flight work.
- The plugin cleanup task runs every 60 seconds when the host's periodic worker is installed. It is recovery only; it does not replace synchronous revocation.

## phpMyAdmin 5.2.3 setup

Install/update phpMyAdmin separately from the plugin wheel. Configure `auth_type='signon'`, `SignonScript` as `flare_sql_manager/php/signon_script.php`, `SignonURL` as the Gateway-protected `signon_login.php`, and `LogoutURL` as the separate Gateway-protected `signon_logout.php` endpoint (absolute HTTPS URL at the same protected application prefix). Do not point `LogoutURL` back to `SignonURL`: phpMyAdmin treats it as a post-logout redirect, and the login picker can return HTTP 200 without proving that a lease remains authorized. The logout endpoint revokes only the lease ID from that browser's private Signon session, requires broker response `{"status":"revoked"}`, destroys that session cookie, and redirects to the configured Atlas URL. On broker failure it returns 503, clears the local SQL password, and retains only the lease ID for retry; it never reports successful logout while revocation is pending. Keep one fixed `$cfg['Servers'][$i]['host']`, enable TLS with CA and hostname verification, set `AllowArbitraryServer=false`, and hide connection errors. Keep PHP sessions in a service-owned directory with mode 0700; signon config and client private key with mode 0600. Use Secure, HttpOnly, SameSite cookies scoped to the Gateway target. The direct phpMyAdmin upstream must be blocked from browsers and accept requests only through the Gateway.

The SignonScript returns only `[$username, $password]` to phpMyAdmin as documented for 5.2.3. It does not implement a separate HTTP authentication scheme. The login PHP handler has its own CSRF token because it is an upstream form; the Gateway also revalidates Atlas authorization on that request.

## Release gate

The code and wheel are not proof of operational integration. Before activating the target, Atlas must supply the registry resolver, broker service composition, private mTLS listener, server configuration and credentials, Plugin Storage adapter, periodic worker and synchronous Gateway revoker hook. Then validate on CT 47003 with synthetic resources: real TLS, one-use handoff, SQL login/SELECT, A/B denial, logout/revoke while connected, expiry, reaper and cleanup. The approved `view` target cannot perform `CREATE TABLE` or `INSERT`; a separately approved manage target is required for those tests. CT 247 is outside this scope.
