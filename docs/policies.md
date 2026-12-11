# Policy management

## Scope

The authorization module stores JSON policies in the existing PostgreSQL user database,
manages direct user assignments, and resolves the current user's applicable policies.
It does not evaluate application rules or filter data. Groups, a new RBAC engine,
service authentication, `/api/v1/authorization/resolve`, legacy routes, caching,
push invalidation, and visual rule editors are not implemented.

The existing Sinatra application, Slim layout, and English/Russian localization are
used. There is no separate service, deployment, frontend build, or new dependency.

## Database mode and migrations

Configure the existing DB-backed password mode and select only one login strategy:

```sh
cd src
export USERS_DB_URL='postgres://USER:PASSWORD@HOST/DATABASE'
export USERS_YAML=''
export FORWARD_OAUTH_AUTH_URL='/authorize'
export OIDC_ISSUER='https://auth.example.com'
export DB_USER_SEED='false'
bundle exec ruby authorization/migrate.rb
bundle exec falcon serve --bind http://127.0.0.1:9292 --count 1
```

Do not simultaneously configure signature or Telegram login for this DB-mode deployment.
The existing `pgcrypto` user bootstrap is preserved. A clean installation creates
`oauth_users` first; existing users and password hashes are retained. Policy migrations
also run automatically at DB-mode startup. They use Sequel's migrator, the separate
`authorization_schema_info` version table, and a PostgreSQL advisory transaction lock
to serialize migration runs.

Migration `001_policies.rb` adds:

- `authorization_policies`: integer ID, metadata, JSONB actions/definition, revision,
  timestamps, validation constraints, and selector indexes.
- `user_policies`: unique `(user_id, policy_id)` bindings, timestamp, and foreign keys.

No policies or assignments are seeded. The existing opt-in `DB_USER_SEED` mechanism
can create the initial administrator; use its required password configuration only
when intentionally bootstrapping a new installation.

Deleting a user removes their bindings through `ON DELETE CASCADE`; it does not delete
policies. A policy cannot be deleted while enabled or assigned. Policy edits,
assignment operations, and deletion coordinate through a policy row lock.

YAML, signature, Telegram, and custom auth modes do not get transient policy storage.
When the DB-user repository is absent, policy APIs return `503 unavailable` and
`/admin/policies` displays an explicit unavailable state. Other authentication routes
continue to operate.

## Administrator workflow

1. Sign in as an existing database user with current `role = admin`.
2. Open **Policies** from `/admin/users`, or visit `/admin/policies`.
3. Create a named draft, specify resource/actions/effect, and enter a JSON object.
   New drafts are disabled. The example button requires confirmation before replacement.
4. Save, search for existing users, and assign them by stable database ID.
5. Enable the policy after reviewing the affected bindings.

The policy page follows the directory of `DB_USER_ADMIN_PATH`: setting it to
`/map/admin/users` places policies at `/map/admin/policies`. Navigation, login callbacks,
browser API calls (`/data`, `/users`), and CSS/JS all use that policy path. Forward the
whole prefix unchanged to Auth Slim, just as for the users page:

```ruby
ingress path: '/map/admin/users', host: '*'
ingress path: '/map/admin/policies', host: '*'
env DB_USER_ADMIN_PATH: '/map/admin/users'
```

No extra API or asset ingress is required for the UI. The versioned APIs below remain
available separately; through Fleetwatch's existing stripped `/map_oauth_slim` prefix,
the runtime endpoint is `/map_oauth_slim/api/v1/me/policies`.

The list supports search, filters, pagination, open/edit, disabled duplication,
enable/disable, and guarded deletion. Duplicates have new IDs and no assignments.
The editor uses schema version `1` without exposing a fixed-value selector.
The editor replaces the entire definition, keeps unsaved content after failures and
revision conflicts, and guards navigation with unsaved changes. Large JSON integers
are preserved in browsers supporting JSON source text access; older browsers reject
unsafe integer edits instead of silently rounding them.

Admin writes check the current database role rather than trusting an old JWT role.
The existing user-admin checks also reload the user, so a demoted administrator
cannot restore privileges using an old cookie. Deleted/soft-deleted subjects are
rejected. DB login cookie reuse preserves the database ID.

## Authentication and trust boundary

The runtime and admin APIs accept an EdDSA access token signed by this application
through `Authorization: Bearer ...`, or the existing auth cookie. A supplied invalid
Authorization header does not fall back to the cookie. ID tokens are not accepted.

Policy requests validate signature, expiry, issuer, subject, current database account,
and the existing configured revocation hook. Hook failures return `503`; revocation
returns `401`. Revocation hooks using `get_token` see the selected bearer token or
cookie, so a different cookie cannot bypass bearer-token revocation. Issuer must
match `OIDC_ISSUER` (without its trailing slash), falling back
to `FORWARD_OAUTH_AUTH_URL`. `sub` must identify the database user; if `uid` is present,
it must agree with `sub`.

Existing first-party session/access tokens have no audience claim and remain accepted
within this application's trust domain. If a token contains `aud`, it must include
`POLICY_API_AUDIENCE`, which defaults to the expected issuer. This is an explicit
compatibility contract, not a new audience-scoped OAuth grant or delegation protocol.
Do not forward a token intended exclusively for another API.

Cookie-authenticated admin mutations require `X-CSRF-Token`, obtained from the
authenticated policy page and tied to its Rack session. Bearer-authenticated writes
use their explicit header credential. All policy responses use `Cache-Control: no-store`.
An outer middleware removes the shared StackServiceBase credentialed CORS headers
from the policy page and APIs; this UI is same-origin only.

An ordinary user cannot retrieve another user's policies. There is no service
credential or arbitrary-subject resolution endpoint in this release. Action
names such as `read` are selectors, not automatically granted OAuth scopes.

## Runtime API

```http
GET /api/v1/me/policies?resource_type=resource&action=read
Authorization: Bearer <this-application-user-access-token>
```

```json
{
  "subject": {"id": 42},
  "resource_type": "resource",
  "action": "read",
  "complete": true,
  "policy_set_version": "opaque-sha256-of-canonical-response",
  "data": [
    {
      "id": 7,
      "name": "Example policy",
      "description": "Application-defined rules",
      "resource_type": "resource",
      "actions": ["read"],
      "effect": "allow",
      "active": true,
      "priority": 1.0,
      "schema_version": 1,
      "revision": 2,
      "created_at": "2026-10-07T12:00:00.000000+00:00",
      "updated_at": "2026-10-07T12:05:00.000000+00:00",
      "definition": {"example": {"values": ["value"]}},
      "assigned_via": [{"type": "user", "id": 42}]
    }
  ]
}
```

Both selectors are required and matched exactly. Extra query parameters, including
`user_id`, are rejected. The principal exclusively determines the subject; request
bodies cannot override it. All enabled direct assignments matching both selectors
are returned once, in ascending priority then ID order. This is delivery order only;
it defines no evaluation precedence.

`resource` and `read` are editable example selectors. The sample `definition` is
placeholder JSON; the consuming application defines its schema and meaning.

There is no runtime pagination or cache. A repeatable-read transaction covers the
subject and applicable policy records. The version hashes that same materialized
response, including full policies and provenance. Edits and effective assignment/state
changes change the version. Returning to an identical effective snapshot may return
the same hash. Changes that do not affect the response do not need a new version.

No matches returns `200` with `complete: true` and `data: []`; that means no permitting
policy was supplied, not unrestricted access. Storage or resolution failures never
return a successful empty or partial set.

### Definitions only

```http
GET /api/v1/me/policies/definitions?resource_type=resource&action=read
Authorization: Bearer <this-application-user-access-token>
```

```json
[{"test": 1}]
```

This endpoint uses the same authentication, exact selectors, and complete set of
enabled policies assigned to the current user. It returns an array of definition
objects in the same priority/ID order, with no envelope or policy metadata. It does
not merge definitions or omit matching deny policies. No matches returns `[]`;
authentication, validation, and storage errors keep their normal non-200 responses.
Use the full endpoint when the consumer needs `effect`, `priority`, schema versions,
or the policy-set version to interpret the policies.

Fleetwatch's public path is
`/map_oauth_slim/api/v1/me/policies/definitions?resource_type=resource&action=read`.

### One definition

```http
GET /api/v1/me/policies/definition?resource_type=map_settings&action=read
```

For a `single` type, this returns the active, assigned definition for the requested
action as a JSON object, for example `{"theme":"dark"}`. A missing match returns
`404`. A `multiple` type returns `400`. Use `/me/policies/definitions` to get an
array for either mode.

## Management API

All routes below require a current administrator. The versioned API namespace is fixed.
The browser uses the same handlers beneath its policy page: `/data` replaces
`/api/v1/admin/policies`, and `/users` replaces `/api/v1/admin/policy-users`.
Both route forms enforce identical authentication, permissions, and CSRF checks.

| Method | Path | Result |
| --- | --- | --- |
| GET | `/api/v1/admin/policies` | Paginated metadata and assignment counts; no definitions |
| POST | `/api/v1/admin/policies` | Create; `201` with the record and Location |
| GET | `/api/v1/admin/policies/{id}` | One policy |
| GET, PUT | `/api/v1/admin/policies/cardinality?resource_type=map_settings` | Read or set cardinality for the whole resource type |
| PATCH | `/api/v1/admin/policies/{id}` | Edit, replace definition, or change active state |
| DELETE | `/api/v1/admin/policies/{id}` | Delete a disabled, unassigned policy |
| GET | `/api/v1/admin/policies/{id}/assignments` | Paginated user IDs, logins, and names |
| PUT | `/api/v1/admin/policies/{id}/assignments/users/{userId}` | Idempotent assignment |
| DELETE | `/api/v1/admin/policies/{id}/assignments/users/{userId}` | Idempotent binding removal |
| GET | `/api/v1/admin/policy-users` | Authorized, paginated user lookup |

Lists return `{total, limit, offset, data}`. Default limit is 25, maximum 100.
`assignment_count` is included only in the policy list; individual policy responses
contain the policy itself. The assignments endpoint supplies its own `total`.
Policy filters: `search` (name substring), `active=true|false`,
`resource_type`, and `action`. User lookup accepts a login/name substring `search`.
Assignments use integer IDs rather than logins or email addresses.
Removing an assignment is idempotent, including for soft-deleted or missing users;
adding one requires an existing active user. Fetch a single policy to read its definition.

Migration 002 adds per-type cardinality. All types default to `multiple`, including
existing types. An administrator can PUT `{"cardinality":"single"}` to the cardinality
route above. Each user may then have at most one active policy of this type for each
action. Different users may have different policies. Switching to `single`, assigning,
activating, or editing a policy returns `409 cardinality_conflict` if it would create
an overlap. The transaction rolls back. PUT `{"cardinality":"multiple"}` to allow overlaps.

The policy list shows the cardinality of each resource type. In the policy editor,
choose `single` or `multiple` under **Scope → Type cardinality**, then confirm.
This saves the setting for all policies of that type, independently of pending edits to the policy.

Create with `Content-Type: application/json`:

```json
{
  "name": "Example policy",
  "resource_type": "resource",
  "actions": ["read"],
  "effect": "allow",
  "definition": {"example": {"values": ["value"]}}
}
```

Defaults: `active=false`, `priority=0`, `schema_version=1`, `description=""`.
`resource_type` identifies the protected resource. Policy objects have no `type` field;
create and update requests reject it as an unknown field. The existing database
`policy_type` column stays internal and is set to `filter` when creating records.
PATCH and policy DELETE require a JSON `expected_revision` integer. For example:

```json
{"expected_revision": 1, "active": true}
```

PATCH `definition` replaces the complete object; it never recursively merges stale
fields. Every successful PATCH increments the revision atomically. Stale PATCH/DELETE
returns `409 stale_revision` with `current_revision`. Binding changes are independent
of policy revision and do not overwrite content. API writes log action, actor ID,
policy ID, and subject ID without logging bearer tokens.

## Validation and errors

Only schema version `1` is supported. Validation covers required metadata,
allow/deny, boolean state, finite numeric priority, a nonempty action set, and an object
definition. Actions are deduplicated. Names/selectors are bounded to 200 characters,
descriptions to 4000, and action lists to 100 entries.

`POLICY_MAX_PAYLOAD_BYTES` defaults to 262144; `POLICY_MAX_DEFINITION_DEPTH` defaults to
32. Definitions retain nested arrays, conditions, numeric values, Unicode, optional
fields, and array ordering. PostgreSQL JSONB may reorder object keys. The server
uses Ruby's normal JSON numeric representation; floating-point precision follows Ruby
Float. The consuming application validates rule semantics. Definitions are never
evaluated as SQL, code, or templates.

Errors use `{error, code, fields}` with optional `current_revision`:

| Status | Meaning |
| --- | --- |
| 400 | Invalid JSON, selectors, identifiers, or missing expected revision |
| 401 | Missing, invalid, expired, revoked token, or missing current user |
| 403 | Missing current admin privilege or CSRF validation failed |
| 404 | Policy or assignment subject does not exist |
| 409 | Stale revision, overlapping single assignments, or policy deletion blocked by state/bindings |
| 413 | Request exceeds payload limit |
| 415 | Mutation body is not application/json |
| 422 | Invalid policy metadata/definition structure |
| 503 | DB mode unavailable, storage failure, or revocation check failure |

## Consumer integration contract

Future integration using `/me/policies` must have a suitable validated user access
token for this application's trust domain. A trusted ForwardAuth `X-Token` identity
header alone is not a credential for the policy API. Service authentication remains
deferred until an actual backend integration needs it.

```text
authenticate the incoming user request
obtain that user's access token accepted by the policy API
GET /api/v1/me/policies with exact resource_type and action
require success, complete=true, and the expected subject/selectors
validate supported schema versions and application rule semantics
evaluate all returned rules under an explicitly agreed evaluation contract
deny on retrieval/validation failure or absence of a permitting policy
apply the result before pagination, counting, export, or stream delivery
```

Default denial when no permitting policy exists is the new integration baseline,
not a claim about undocumented legacy behavior. Allow/deny combination, priority
direction, and filter-section interactions still require agreement with the consumer.
Preserved metadata and delivery order do not implement first-match or deny-override.
Long-lived streams must re-resolve on an agreed interval or use a future invalidation
contract. A still-valid login token does not make an old policy snapshot current.

## Verification

```sh
cd src
bundle exec rspec
POLICY_TEST_DATABASE_URL='postgres://USER:PASSWORD@HOST/oauth2_slim_policy_test' bundle exec rspec
DB_USER_ADMIN_PATH=/map/admin/users POLICY_TEST_DATABASE_URL='postgres://USER:PASSWORD@HOST/oauth2_slim_policy_test' bundle exec rspec spec/integration/policies_spec.rb
node --test spec/ui/*.cjs
```

Use a disposable PostgreSQL database ending in `_test`: integration tests clear its
policy and user tables. Without that variable, database tests are explicitly skipped.
The suite covers migrations, cross-process persistence, JSON round trips, permissions,
CSRF, token checks, exact complete-set resolution, versions, concurrent edits,
assignment/deletion races, existing login/admin behavior, and existing ForwardAuth tests.
The definitions endpoint is checked for exact selection, complete ordered results,
current-user isolation, revocation, and storage failures. Policy requests and responses
omit the internal fixed type, while nested definition fields remain unchanged.
The JavaScript tests cover numeric preservation, overlapping editor requests,
disabled duplication, confirmation handling, and failed saves that preserve edits.

Manually exercise `/admin/policies` in a local DB-mode app: empty/loading/error states,
create/edit/invalid JSON, assignment, enable/disable confirmations, disabled duplication,
revision conflicts, and navigation with unsaved edits. No deployment is needed.
