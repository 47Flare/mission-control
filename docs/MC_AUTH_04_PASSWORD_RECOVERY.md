# MC-AUTH-04 — Password recovery contract

Core password recovery is implemented in `core.password_recovery` and uses the
existing `standalone_admins`, `core_users`, `core_client_credentials`, and
`core_authentication_methods` identities. It accepts only active Superadmins
with a local credential and active clients with a `local_password` method.
Google subjects, memberships, grants, accounts, and roles are left unchanged.

## Public endpoints

All writes require the synchronizer CSRF token from the normal Core session.
The login page already carries that token for the request form. The reset page
can request one using the endpoint below. Responses are `no-store` and use
`Referrer-Policy: no-referrer`.

| Method and path | Input | Result |
| --- | --- | --- |
| `GET /auth/password-reset/csrf` | None | `200 {"csrf_token":"…"}` |
| `POST /auth/password-recovery` | Form or JSON `{ "email": "…" }`, plus CSRF | Always `202 {"status":"accepted","message":"Se a conta puder recuperar password, receberá uma ligação por email."}` |
| `POST /auth/password-reset` | Form or JSON `{ "token":"…", "new_password":"…" }`, plus CSRF | `200 {"status":"password_updated"}` or generic `400 {"error":"reset_link_invalid_or_expired"}` |

## Browser pages

The standalone login links to `GET /dashboard/password-recovery`. That page
posts the email to the recovery endpoint with the Core session CSRF token and
always presents the same accepted message. The reset link opens
`GET /dashboard/reset-password`; its external, same-origin script reads the
bearer token from the URL fragment, removes the fragment from browser history,
and submits the token and new password to the reset endpoint. Invalid and
expired links share the backend's generic error state. Both pages are PT/EN,
responsive, `no-store`, and `no-referrer`; the login keeps its Google link.

The pages use `/static/standalone-auth.css` and `/static/password-recovery.js`
under the existing self-only script policy. They do not use inline scripts,
place the reset token in a query string, or submit a password to a third party.
Fragments are not sent to HTTP servers, access logs, or the `Referer` header.
The backend never accepts reset origins from `Host`, query parameters, or the
browser.

## Delivery and configuration

The existing Core-owned `CoreTransactionalMailer` sends a text-only reset email
through the protected SMTP environment already used by Core invitations. It
does not depend on Maily. The link origin is selected from the explicit,
protected `FLAREBO_PASSWORD_RESET_BASE_URL`; if unset, the Core falls back to
the trusted `FLAREBO_STANDALONE_PUBLIC_HOST` supplied by the HTTPS deployment
profile. The accepted URL must be HTTPS, contain no credentials/query/path, and
is never derived from a request header. On this DEV domain configure
`https://mc.47flare.com`.

The token is generated with `secrets`, stored as SHA-256 only, expires after 30
minutes, and is consumed atomically. A new request invalidates older links for
the same identity. SMTP rejection cancels the newly created token. Public
responses do not reveal whether an identity was found. Source and identity
throttles store only HMAC bucket identifiers derived from the private Core
session key. Audit entries contain no email, token, password, or session data.
Password reset increments the existing session epoch, so all existing local
sessions become invalid; the Google subject and authorization records remain.

## Operational evidence still required

Unit and Flask-client tests prove the contracts and SMTP submission behavior
against a stub transport. They do not prove SMTP acceptance on DEV, delivery
to a controlled synthetic inbox, or that Seth's frontend has been wired to the
contract. Do not describe recovery as operational until a synthetic inbox has
received the link and the full reset/login cycle has been run there.
