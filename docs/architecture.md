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
| Sign in | POST /api/v1/auth/session | Public, rate-limited |
| Logout | DELETE /api/v1/auth/session | Authenticated, CSRF protected |
| Set/reset password | POST /api/v1/auth/password-setup or /api/v1/auth/password-reset | Public with valid one-time token |
| List/create users | GET/POST /api/v1/admin/users | Administrator |
| Read/update/deactivate user | GET/PATCH /api/v1/admin/users/{user_id} | Administrator |
| Issue password reset | POST /api/v1/admin/users/{user_id}/password-reset | Administrator |
| List roles | GET /api/v1/admin/roles | Administrator |
| Assign/remove role | PUT/DELETE /api/v1/admin/users/{user_id}/roles/{role_name} | Administrator |
| Create/list tickets | POST/GET /api/v1/tickets | Authenticated; listing permission-scoped |
| Assign ticket | PATCH /api/v1/tickets/{ticket_id}/assignee | Agent |
| Update priority or agent-managed status | PATCH /api/v1/tickets/{ticket_id} | Agent; only valid agent transitions |
| Close/reopen resolved ticket | POST /api/v1/tickets/{ticket_id}/close or /reopen | Requester owning the ticket |
| List/add comments | GET/POST /api/v1/tickets/{ticket_id}/comments | Authenticated and ticket-authorized |
| Read activity | GET /api/v1/tickets/{ticket_id}/activity | Authenticated and ticket-authorized |

These are examples; pages may call the same services. Mutation fields are role-specific. Never accept actor IDs, timestamps, password hashes, session versions, or audit fields from clients.

### API behavior
- Filter ticket lists by status, priority, category, requester_id, and assignee_id. Category is one of Hardware, Software, Network, Access, or Other. Apply requester ownership restrictions server-side even when filters are supplied.
- Paginate ticket, comment, and activity lists with a default page size of 20 and maximum of 100. Return pagination metadata.
- Reject request bodies over 1 MB. Validate required fields, title (150 characters max), description (10,000 max), comment body (5,000 max), UUIDs, controlled values, and legal transitions. Reject protected/unknown fields and return clear field-level errors.
- Use 200 success, 201 created, 400 invalid input, 401 unauthenticated, 403 forbidden, 404 missing/concealed, 409 conflict, and 429 rate limited; keep error shape stable.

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

Administrators create users and assign roles. For password setup/reset, generate a cryptographically random, single-use token; store only its hash with user, purpose, expiry, and consumed time. Tokens expire after 30 minutes, older outstanding tokens are invalidated, and consumption is atomic. In local development, print the one-time link to terminal output only; protect terminal access and do not copy raw tokens to application logs. Production email delivery is a future extension. Do not reveal whether an account exists to unauthenticated callers. On reset, validate the 12-to-128-character password, update its hash, and invalidate prior sessions.

### Sessions and authorization
Use an HTTP-only Flask session cookie with Secure in production, SameSite=Lax (or stricter if compatible), Path=/, no broad Domain, and an 8-hour lifetime. Keep the signing key in secret configuration, rotate through a planned secret change, and never commit it. Require CSRF tokens for all cookie-authenticated mutations, including JSON and logout. SameSite is defense-in-depth, not a replacement for CSRF. Set an issue timestamp and enforce an absolute eight-hour age in request validation; do not extend the lifetime on activity. The session helper stores only user UUID, session_version, and issue time as application identity claims. Flask adds its permanent-session marker, and Flask-WTF stores its CSRF comparison secret in the signed cookie when a CSRF token is rendered. Flask signs but does not encrypt cookie contents, so none of these values should contain sensitive profile data. Enable Flask-WTF CSRF protection globally without exempting API blueprints. Server-rendered pages expose the token with csrf_meta_tag(); JavaScript reads the csrf-token meta value and sends it in the X-CSRFToken header for every state-changing request.

Store a session_version integer on each user and include it in the signed session. Check it and is_active on every authenticated request. Increment it on deactivation, logout, and password reset; reject stale cookies. Logout also clears the current cookie. Incrementing the version invalidates all active sessions for that account, including sessions on other devices. This avoids a separate session service. A future password-reset operation must update the password hash and increment the session_version value in the same database transaction; if either write fails, both must roll back. The deactivation service already increments the version atomically with deactivation.

Enforce requester, agent, and administrator permissions in backend routes/services and check access for tickets, comments, and activity. Requesters access only their own tickets. Agents triage, assign, set priority, and resolve. Requesters comment, close resolved tickets, and reopen resolved tickets. Administrators manage accounts/roles and have support access. Authentication alone does not grant a role.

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
