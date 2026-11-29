# Core User Preferences v1

## Scope

Core owns a small, identity-wide preference record for language and theme. The
record is keyed by the authenticated Core `Identity.subject_id`; account,
selected context and device are not part of the key. The browser cannot choose
the identity to read or update. Core preferences are presentation settings and
do not grant permissions.

The current standalone composition stores the record in the existing private
`plugin-events.sqlite3`, alongside the Core event/notification store. It uses
its own table and transaction; no parallel database or plugin-owned copy is
created.

## HTTP API

### `GET /api/v1/core/preferences`

Requires a current authenticated `client` or `superadmin` session. Returns
`Cache-Control: no-store` and `Vary: Cookie, Accept-Language`.

```json
{
  "language_preference": "auto",
  "language": "pt-PT",
  "theme": "system",
  "csrf_token": "<session-bound token>"
}
```

`language_preference` is `auto`, `pt-PT` or `en`. `auto` resolves a supported
locale from the current request's `Accept-Language`; unsupported or missing
values fall back to `pt-PT`. `theme` is `system`, `light` or `dark`. System mode
is resolved in the browser using `prefers-color-scheme`.

### `PUT /api/v1/core/preferences`

Requires the same session, `Content-Type: application/json`, and
`X-CSRF-Token` matching the token returned by GET. Body must be a non-empty JSON
object containing only one or both fields:

```json
{"language":"en"}
```

or

```json
{"theme":"dark"}
```

Invalid fields/values and CSRF failures receive HTTP 400. Missing/invalid
identity receives HTTP 401. Storage failure receives HTTP 503. The successful
response is the same snapshot as GET with a freshly available session token.
Updates are audited as `core.user_preferences.updated`; the Core audit sink
pseudonymizes the actor reference. No preference value contains personal data.

## Python / SDK contract

An authenticated `CoreServices` composition may provide the optional
`user_preferences` port. A `PluginContext` exposes it as
`context.preferences`. `current()` returns the current request identity's
snapshot. `update_current()` exists for host integrations and derives identity
from the Core service; it accepts no account or subject identifier. Plugins
should generally use the browser API for user initiated changes and the read
port for server-rendered locale choices.

The Core Dashboard script exposes `window.AtlasPreferences.current()`,
`subscribe(handler)` and `set({language?, theme?})`. The `set` method performs a
same-origin authenticated request using the Core CSRF synchronizer token. The
server is authoritative for authenticated users; the browser language is used
only before the preference response arrives and for anonymous pages. No
localStorage value is read or written, so preferences cannot leak between
identities signed in on the same browser profile.

## Compatibility and rollout

Existing templates and plugins may continue to load
`/dashboard/preferences.js`; its current language/theme behavior remains, but
authenticated user choices are stored centrally. Legacy hosts which do not
compose the optional API retain visual defaults; they do not silently write
local values as if those were global preferences.

Plugins must not implement their own preference endpoints or infer the user's
language solely from query parameters when Core preferences are available.
Migration is progressive: pages should load the Core script and listen for
`atlas:preferences-changed` or call `context.preferences.current()` where the
server needs locale-aware rendering.
