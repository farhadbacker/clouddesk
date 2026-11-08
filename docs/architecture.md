# CloudDesk Architecture

## Overall architecture and reasoning
Use a modular monolithic Flask application with one PostgreSQL database. Flask serves browser pages and REST-style JSON endpoints; Docker Compose runs the app and database locally. For 150 employees and a junior team this keeps deployment, debugging, and data consistency simple. Microservices, Kubernetes, and additional infrastructure are unnecessary for release one; module boundaries provide room to grow.

```mermaid
flowchart LR
    Browser[Employee/support browser\nHTML CSS JavaScript]
    App[Flask application\nPages API access control]
    DB[(PostgreSQL\nUsers tickets comments activity audit)]
    Browser -->|HTTPS in production| App
    App -->|SQL| DB
```

## Frontend, backend, database responsibilities
- Frontend: accessible HTML templates, responsive CSS, focused JavaScript, clear errors, same-origin requests, and CSRF tokens on state-changing requests. Never put credentials in browser assets.
- Backend: authenticate, authorize by role and ticket ownership, validate input, apply business rules/transactions, serve pages and versioned JSON, create activity/audit records, return consistent errors without secrets or stack traces.
- Database: PostgreSQL is source of truth. Use migrations, foreign keys, uniqueness/check constraints, UTC timestamps, and indexes for queue queries.

## Flask application architecture
Suggested starting structure:
    app/
      __init__.py       application factory/extensions
      config.py         environment configuration
      extensions.py     database, migrations, login, CSRF
      models/           ORM models and relationships
      auth/             sign-in, setup/reset, account routes
      tickets/          ticket routes and services
      admin/            user and role administration
      templates/        Jinja pages
      static/           CSS and JavaScript
      errors.py         common error handling
    migrations/         versioned schema changes
Use an application factory and blueprints. Keep rules in focused service functions, not large route handlers. SQLAlchemy and Flask-Migrate/Alembic are suitable; choose one migration path and pin versions when coding begins.

## REST API communication
Version JSON endpoints under /api/v1/ alongside page routes.

| Purpose | Example endpoint | Access |
|---|---|---|
| Obtain CSRF token | GET /api/v1/auth/csrf | Public |
| Sign in | POST /api/v1/auth/login | Public, rate-limited, CSRF protected |
| Current user | GET /api/v1/auth/me | Authenticated |
| Logout | POST /api/v1/auth/logout | Authenticated, CSRF protected |
| Set initial password | POST /api/v1/auth/password/setup | Public with valid setup token, CSRF protected |
| Request password reset | POST /api/v1/auth/password/reset/request | Public, generic response, CSRF protected |
| Confirm password reset | POST /api/v1/auth/password/reset/confirm | Public with valid reset token, CSRF protected |
| List/create users | GET/POST /api/v1/admin/users | Administrator |
| Read/update/deactivate user | GET/PATCH /api/v1/admin/users/{user_id} | Administrator |
| List roles | GET /api/v1/admin/roles | Administrator |
| Assign/remove role | PUT/DELETE /api/v1/admin/users/{user_id}/roles/{role_name} | Administrator |
| Create ticket | POST /api/v1/tickets | Authenticated requester; ticket.create |
| List tickets | GET /api/v1/tickets | Requester sees own tickets; agents and administrators see support queue |
| Retrieve ticket | GET /api/v1/tickets/{ticket_id} | Own ticket or support access; inaccessible requester IDs are concealed |
| Assign/unassign ticket | POST /api/v1/tickets/{ticket_id}/assign | Agent or administrator; ticket.assign |
| Change priority | PATCH /api/v1/tickets/{ticket_id}/priority | Agent or administrator; ticket.change_priority |
| Change status | PATCH /api/v1/tickets/{ticket_id}/status | Dispatches by target status to the dedicated transition service and permission |
| List/add comments | GET/POST /api/v1/tickets/{ticket_id}/comments | Authenticated and authorized for the ticket |
| Read activity | GET /api/v1/tickets/{ticket_id}/activity | Authenticated and authorized for the ticket |

These are examples; pages may call the same services. Mutation fields are role-specific. Never accept actor IDs, timestamps, password hashes, session versions, or audit fields from clients.

### API behavior
- Filter support queue tickets by status, priority, category, assignee_id, and requester_id. Category is one of Hardware, Software, Network, Access, or Other. Requester ownership for requester ticket lists comes strictly from the authenticated identity and is enforced in database queries; requesters cannot filter by requester_id.
- Paginate ticket, comment, and activity lists with a default page size of 20 and maximum of 100. Return pagination metadata.
- Reject request bodies over 1 MB. Validate required fields, title (150 characters max), description (10,000 max), comment body (5,000 max), UUIDs, controlled values, and legal transitions. Reject protected/unknown fields and return clear field-level errors.
- Ticket endpoints use HTTP 200 for successful reads and updates, 201 for ticket/comment creation, 400 for invalid input or CSRF failure, 401 for unauthenticated requests, 403 for insufficient permissions, 404 for missing or concealed resources, 409 for lifecycle conflicts, and 503 when database or authorization dependencies are unavailable. Keep the JSON error shape stable.

### Ticket REST API status dispatch

The PATCH /api/v1/tickets/{ticket_id}/status endpoint accepts a JSON object containing only status. The route dispatches in_progress and waiting_for_requester to change_ticket_status, resolved to resolve_ticket, closed to close_ticket, and open to reopen_ticket. The selected service enforces the actor's permission, ticket ownership, current status, and transition rules. All cookie-authenticated mutations require the global CSRF token. Ticket, comment, and activity responses serialize explicit DTO fields rather than ORM objects.

## Ticket lifecycle

Only these status transitions are valid:

| From | To | Actor |
|---|---|---|
| open | in_progress | Agent |
| open | waiting_for_requester | Agent |
| in_progress | waiting_for_requester | Agent |
| waiting_for_requester | in_progress | Agent |
| in_progress | resolved | Agent |
| resolved | closed | Requester who owns the ticket |
| resolved | open | Requester who owns the ticket, reopening it |

Closed is terminal in release one. A closed issue requires a new ticket. On resolution, set resolved_at; on requester closure, retain resolved_at and set closed_at. Reopening a resolved ticket clears both timestamps so a later resolution gets a new resolved_at.

## Authentication, account lifecycle, and authorization

### Bootstrap and user lifecycle
There is no public registration. A protected Flask CLI command creates the first administrator and refuses to run if an administrator already exists. Prompt for password without echo, confirm it, enforce a 12-character minimum and 128-character maximum, hash it, and never log it.

Administrators create users and assign roles. Password setup and reset use cryptographically random, single-use tokens; store only each token hash with its user, purpose, expiry, and consumed time. Tokens expire after 30 minutes, older outstanding tokens of the same purpose are invalidated, and consumption is atomic. Users may request a self-service reset by email; only active accounts with an existing password receive reset tokens. Return the same HTTP 202 acknowledgment for unknown, inactive, ineligible, rate-limited, and eligible addresses. Limit issuance to five reset tokens per account in 15 minutes with a two-minute cooldown. In local development, print the one-time link to terminal output only; Docker output is sensitive, and raw tokens must not enter application logs. Production delivery is a future extension, and no reset tokens are issued there until a delivery provider exists. Reset confirmation validates the 12-to-128-character password, consumes the token, updates the hash, and increments session_version in one transaction.

### Sessions and authorization
Use an HTTP-only Flask session cookie with Secure in production, SameSite=Lax (or stricter if compatible), Path=/, no broad Domain, and an 8-hour lifetime. Keep the signing key in secret configuration, rotate through a planned secret change, and never commit it. Require CSRF tokens for all cookie-authenticated mutations, including JSON and logout. SameSite is defense-in-depth, not a replacement for CSRF. Set an issue timestamp and enforce an absolute eight-hour age in request validation; do not extend the lifetime on activity. The session helper stores only user UUID, session_version, and issue time as application identity claims. Flask adds its permanent-session marker, and Flask-WTF stores its CSRF comparison secret in the signed cookie when a CSRF token is rendered. Flask signs but does not encrypt cookie contents, so none of these values should contain sensitive profile data. Enable Flask-WTF CSRF protection globally without exempting API blueprints. Server-rendered pages expose the token with csrf_meta_tag(); JavaScript reads the csrf-token meta value and sends it in the X-CSRFToken header for every state-changing request.

Store a session_version integer on each user and include it in the signed session. Check it and is_active on every authenticated request. Increment it on deactivation, logout, and password reset; reject stale cookies. Logout also clears the current cookie. Incrementing the version invalidates all active sessions for that account, including sessions on other devices. This avoids a separate session service. Password reset updates the password hash and increments session_version in the same database transaction; if either write fails, both must roll back. The deactivation service already increments the version atomically with deactivation.

Enforce requester, agent, and administrator permissions in backend routes/services and check access for tickets, comments, and activity. Requesters access only their own tickets. Agents with ticket.read_any can view all tickets in the support queue. Agents use ticket.change_status for non-resolution status transitions and ticket.resolve specifically for resolution. Requesters comment, close resolved tickets, and reopen resolved tickets. Administrators manage accounts/roles and have support access. Authentication alone does not grant a role. New assignments must target an active user with the agent or administrator role; deactivation retains existing ticket assignments. Removing the agent role is rejected while any non-closed ticket remains assigned to that user.

## Security controls
- Hash passwords with Werkzeug or equivalent vetted facility. Enforce a minimum of 12 and maximum of 128 characters; reject common/compromised choices where practical and never store plaintext.
- Limit sign-in to 5 failed attempts per account in a 15-minute window. Return generic authentication messages; throttle further attempts for the remainder of the window.
- Rate-limit setup/reset token attempts to prevent guessing. Return generic messages and avoid permanent account lockout.
- Set a maximum request body size of 1 MB and enforce title 150, description 10,000, and comment 5,000 character limits. Reject oversized payloads and unexpected content types.
- Keep local secrets in an untracked environment file; examples use fake values. Production secrets come from an approved secret manager. Never bake secrets into images or logs.
- Log security-relevant events with actor, target, event, timestamp, and correlation ID. Redact passwords, tokens, cookies, session IDs, database credentials, and sensitive ticket/comment content. Sanitize untrusted fields and restrict log access.
- In production require TLS and enable Content-Security-Policy, X-Content-Type-Options, clickjacking protection via frame-ancestors or equivalent, Referrer-Policy, and HSTS only over HTTPS. Disable debug mode.
- Protect backups with access controls and encryption; define retention and restoration checks before production.

## PostgreSQL and Docker Compose development
Compose has Flask web and PostgreSQL services on a private network. The app connects to hostname db; publish the web port only to localhost. Use a named development database volume and health check; web waits/retries for readiness. Keep local credentials in an untracked .env; an example uses fake values only. Pin images/dependencies. Production containers run non-root and use a production WSGI server. No microservices or Kubernetes are needed.

## Future AWS deployment
No AWS resources are created by this design. If deployment is approved later, evaluate stateless Flask containers on ECS Fargate and Amazon RDS for PostgreSQL in private subnets behind an HTTPS Application Load Balancer. Use an approved secret manager, centralized logs/metrics, and least-privilege task roles. Choose availability, scaling, edge filtering, backup, retention, encryption, and recovery targets based on customer needs. Test recovery before production. Add a worker only when a concrete need justifies it.

### Authentication API and CSRF token rotation

The release-one authentication endpoints are under `/api/v1/auth`: `GET /csrf` issues a CSRF token, `POST /login` establishes a session, `GET /me` returns the validated identity and current database-backed roles, and `POST /logout` invalidates the account's sessions. Cookie-authenticated state-changing requests must send the token in the `X-CSRFToken` header (or the other configured standard header). The frontend should call `GET /api/v1/auth/csrf` before its first mutation and keep the returned token in memory. Login rotates the session and CSRF state, so its success response includes a fresh token; clients must replace their previous token with it. After any other operation that replaces or clears the session, call `/csrf` again. CSRF responses are not cacheable.

### Password setup API

`POST /api/v1/auth/password/setup` accepts JSON with exactly `token` and `password`, for example `{"token":"<one-time setup token>","password":"<new password>"}`. Send the CSRF token in the `X-CSRFToken` header; obtain it from `GET /api/v1/auth/csrf` before the request. This endpoint is public and does not require an authenticated user, but global CSRF protection remains enabled. The setup service enforces the 12-to-128-character password policy, consumes the token once, stores only a password hash, and invalidates previous sessions in one transaction.

On success, the endpoint returns HTTP 200 with `{"status":"ok","data":{"message":"Password set."}}`, only after the transaction commits. Invalid input or a password outside policy returns HTTP 400. Invalid, expired, consumed, wrong-purpose, and inapplicable tokens all return the same HTTP 400 response and message. CSRF failures return HTTP 400. Unexpected internal failures return a generic error response without request values or exception details. Password setup does not sign the user in; the user must authenticate separately.
### Password reset API

`POST /api/v1/auth/password/reset/request` accepts JSON containing exactly `email` and requires a CSRF token in `X-CSRFToken`. It returns HTTP 202 with the same message for unknown, inactive, ineligible, rate-limited, and eligible addresses. Only active accounts with an existing password receive reset tokens. The issuance limit is five tokens per account in a rolling 15-minute window, with at least two minutes between successful issuances. PostgreSQL locks the account row while checking token history and issuing, so concurrent requests cannot exceed these limits. A new token invalidates any earlier outstanding reset token; only the latest link remains usable. Token history must be retained long enough to enforce the window. Until a production delivery provider is added, production returns the same neutral acknowledgment but does not issue an undeliverable token.

In local development, the reset link is printed to the server terminal only after the token transaction commits. The token is in the URL fragment, is never returned by the API, and must not be written to application logs. Treat Docker container output as sensitive. No terminal delivery or token issuance is enabled in production until a production delivery provider is implemented.

`POST /api/v1/auth/password/reset/confirm` accepts JSON containing exactly `token` and `password`, and also requires CSRF. It shares the 12-to-128-character policy with password setup. A reset token is consumed, the new scrypt hash is saved, and `session_version` is incremented in one transaction. Success returns HTTP 200 only after commit and does not sign the user in. Invalid, expired, consumed, wrong-purpose, and inapplicable tokens all return the same generic HTTP 400 response. No additional database table or migration is required; the existing token rows provide issuance history.


## Server-side authorization foundation

Authorization uses a closed permission map in `app/security/authorization.py`. The only initial roles are `requester`, `agent`, and `administrator`; unknown roles or permission names grant nothing. A user with multiple roles receives the union of the permissions mapped to those roles. Administrators inherit agent support permissions, but do not receive requester-only ticket creation, closing, or reopening permissions.

Route decorators (`permission_required` and `roles_required`) handle coarse access checks. Services use `require_permission` for request-scoped operations that must not be callable without authorization. These checks use the validated `g.current_user` identity and roles loaded from PostgreSQL through the session security layer. Roles are cached only for the current request and are never taken from cookie claims. If role lookup fails, access is denied with HTTP 503; there is no stale or cookie-based fallback. Resource ownership and lifecycle checks remain separate service-level rules and must be enforced for each record, including comments and activity.

| Permission | Requester | Agent | Administrator |
|---|---:|---:|---:|
| `profile.read` | Yes | Yes | Yes |
| `ticket.create` | Yes | No | No |
| `ticket.read_own` | Yes | Yes | Yes |
| `ticket.read_any` | No | Yes | Yes |
| `ticket.assign` | No | Yes | Yes |
| `ticket.change_priority` | No | Yes | Yes |
| `ticket.change_status` | No | Yes | Yes |
| `ticket.resolve` | No | Yes | Yes |
| `ticket.comment_own` | Yes | No | No |
| `ticket.comment_support` | No | Yes | Yes |
| `ticket.close_own` | Yes | No | No |
| `ticket.reopen_own` | Yes | No | No |
| `user.manage` | No | No | Yes |
| `role.manage` | No | No | Yes |
| `audit.read` | No | No | Yes |

API authorization errors use 401 for missing/invalid identity, 403 for an authenticated user without permission, 404 for nonexistent or deliberately concealed resources, and 503 when authorization data cannot be validated. Existing auth blueprint responses retain their established format. Ticket ownership must be enforced with scoped database queries; a requester must not be able to retrieve another user's ticket, comment, or activity by changing an identifier. Authorization failures must occur before mutation, and sensitive administrative services should validate the actor's current permission within the mutation transaction where practical.


### Ticket foundation decisions

The ticket schema uses `tickets`, `ticket_comments`, and `ticket_activity`. Ticket references are produced from the PostgreSQL `ticket_reference_seq` sequence and protected by a unique constraint. Sequence gaps after rolled-back transactions are expected. Comments and activity are retained through restrictive foreign keys. A composite activity/comment foreign key ensures a comment event cannot refer to a comment on a different ticket. Status, priority, category, and activity values are constrained in PostgreSQL.

The ticket status permission is separate from resolution: `ticket.change_status` permits agent-managed transitions among open, in-progress, and waiting-for-requester states; `ticket.resolve` permits the transition to resolved. Requester close and reopen operations retain their separate own-ticket permissions. Assignment services must lock the candidate assignee's user row while checking activity and agent/administrator role; role-removal operations use the same lock and reject removal while non-closed assignments exist. Deactivation preserves assignments.
