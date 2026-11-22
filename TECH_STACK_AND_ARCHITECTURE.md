# CloudDesk: Tech Stack, Architecture & System Mechanics

## 1. Executive Summary

**CloudDesk** is an enterprise-grade IT Helpdesk and Incident Management Platform developed for organizations (such as TechNova Solutions) to centralize, track, and resolve internal IT support requests. It replaces disconnected support channels (email, direct messages, spreadsheets) with a deterministic, auditable, and secure ticketing system.

The application is structured as a **modular monolith** that concurrently exposes both **server-rendered web views (HTML/Jinja2)** and a **versioned JSON REST API (`/api/v1`)**, all driven by a shared backend domain and service layer.

---

## 2. Complete Technology Stack: What, Why & How

| Technology | Category | Role in CloudDesk | Implementation Details |
|---|---|---|---|
| **Python 3.11** | Runtime & Language | Core application language | Powers all application logic, typed domain models, services, CLI tools, and test suites with strict typing and `__future__.annotations`. |
| **Flask 3.1.3** | Web Framework | Monolithic application backbone | Implemented via the Application Factory pattern (`create_app()`). Organizes endpoints using 10 modular blueprints (5 API blueprints and 5 web view blueprints). |
| **PostgreSQL 17** | Relational Database | Single source of truth | Enforces relational integrity, UUID primary keys, check constraints, foreign key deletion cascades/restrictions, and native atomic sequence generation (`ticket_reference_seq`). |
| **SQLAlchemy 2.0.55 & Flask-SQLAlchemy 3.1.1** | ORM / Persistence Layer | Data modeling & database interaction | Declares ORM models (`User`, `Role`, `Ticket`, `TicketComment`, `TicketActivity`, etc.), executes transactional writes, and manages row-level locks (`with_for_update`) during concurrent operations. |
| **psycopg 3.3.6 (Binary)** | DB Driver | PostgreSQL connection driver | Native, high-performance PostgreSQL 3.x driver connecting SQLAlchemy to PostgreSQL over `postgresql+psycopg://`. |
| **Alembic & Flask-Migrate 4.1.0** | Database Migrations | Schema evolution tracking | Tracks versioned schema migrations (`migrations/versions/`) ensuring repeatable, zero-drift database provisioning across local, test, and CI environments. |
| **Werkzeug 3.1.9** | Security & HTTP Utilities | Cryptographic password hashing & HTTP controls | Provides secure, salted `scrypt` password hashing (`generate_password_hash`, `check_password_hash`), 1 MB request payload size enforcement (`MAX_CONTENT_LENGTH`), and HTTP request processing. |
| **Flask-WTF 1.3.0** | CSRF Protection | Cross-Site Request Forgery security | Globally enforces CSRF tokens across both server-rendered HTML forms and AJAX/JSON API endpoints via the `X-CSRFToken` request header. |
| **Jinja2, HTML5 & CSS3** | User Interface (SSR) | Web presentation layer | Server-rendered templates (`app/templates/`) featuring role-tailored dashboards, ticket submission forms, agent triage queues, and administrative panels. Styles are powered by a custom vanilla design system (`app/static/css/app.css`). |
| **Vanilla JavaScript (ES6)** | Frontend Interactivity | Client-side scripting | Manages asynchronous form submissions, dynamic CSRF header synchronization, and client-side password validation (`app/static/js/auth.js`) without heavy frontend frameworks. |
| **Docker & Docker Compose** | Containerization & Orchestration | Development & test environment parity | Containerizes application services (`Dockerfile`). `compose.yaml` orchestrates Flask and PostgreSQL with health checks and persistent volumes. `compose.test.yaml` provides an isolated test harness. |
| **pytest 9.2.0** | Automated Testing | Quality assurance & regression suite | Runs 28 comprehensive test suites covering unit models, services, authorization rules, CLI bootstrap, API endpoints, views, and concurrency safety. |
| **GitHub Actions** | CI/CD | Continuous Integration automation | Automated pipeline (`.github/workflows/ci.yml`) that boots ephemeral PostgreSQL services, runs database migrations, and executes the entire test suite on every commit and PR. |
| **AWS (Target Architecture)** | Cloud Infrastructure | Production deployment target | Architectural blueprint designed for containerized deployment on AWS ECS Fargate, Amazon RDS PostgreSQL, Application Load Balancer (ALB), and AWS Secrets Manager. |

---

## 3. Detailed Technology Breakdown & Usage

### 3.1 Backend Application & Framework
- **Application Factory Pattern (`app/__init__.py`)**: `create_app()` initializes extensions, validates configuration (such as production `SECRET_KEY` strength), registers error handlers, binds blueprints, and registers CLI commands.
- **Dual Blueprints Architecture**:
  - **API Blueprints (`app/api/`)**: `auth`, `admin`, `tickets`, `dashboard`, `health`. Return structured JSON with consistent error envelopes (`{"error": {"code": ..., "message": ...}}`).
  - **View Blueprints (`app/views/`)**: `views_auth`, `views_tickets`, `views_agent`, `views_admin`, `views_dashboard`. Render Jinja2 HTML templates for end-users.
- **Service Layer Pattern (`app/services/`)**: Routes never execute raw database logic directly. Dedicated services (`tickets.py`, `users.py`, `password_reset.py`, `password_setup.py`, `bootstrap.py`, `dashboard.py`) encapsulate business rules, permission checks, and transaction boundaries.

### 3.2 Database & Data Modeling
- **Relational Integrity (`app/models/`)**:
  - `User`: Handles identity, lowercase normalized email, `password_hash`, `is_active` status, and `session_version`.
  - `Role` & `UserRole`: Many-to-many relationship supporting roles: `requester`, `agent`, and `administrator`.
  - `Ticket`: Contains unique reference numbers (`CD-000001`), title, description, category, status, priority, requester, assignee, and resolution/closure timestamps.
  - `TicketComment`: Immutable public comments associated with tickets.
  - `TicketActivity`: Append-only audit trail capturing state changes, assignments, priority shifts, and comment additions with minimal JSON diffs (`old_value`, `new_value`).
  - `PasswordSetupToken`: Stores SHA-256 hashes of single-use onboarding and password reset tokens with explicit expiration timestamps.
  - `LoginAttempt`: Tracks rolling failed login attempts per account to prevent brute-force attacks.
  - `AdministrativeAudit`: Tracks user creation, role changes, and deactivation events.

### 3.3 Security & Cryptography
- **Password Security**: Passwords must be 12 to 128 characters long. Passwords are saved only as salted `scrypt` hashes via Werkzeug. Plaintext passwords are never logged or stored.
- **CSRF Defense**: `Flask-WTF` CSRF protection is active globally. Web views include CSRF meta tags, while JavaScript automatically injects the `X-CSRFToken` header on state-changing API calls.
- **Session Versioning & Invalidation**: Flask session cookies are HTTP-only, secure (in production), and scoped with `SameSite=Lax`. Sessions contain an account `session_version` counter. When a user logs out, resets their password, or is deactivated by an administrator, their `session_version` is incremented in PostgreSQL, instantly invalidating active sessions across all devices.
- **Brute-Force Rate Limiting**: The platform enforces a maximum of 5 failed login attempts per 15-minute rolling window per account. Reset token generation is limited to 5 requests per 15 minutes with a strict 2-minute cooldown between tokens.

---

## 4. Actual Working of the Software

### 4.1 System Initialization & First Admin Bootstrap
CloudDesk has **no public registration**. Accounts cannot be created anonymously.
1. When CloudDesk is first deployed, the database schema is brought up via Alembic (`flask db upgrade`).
2. The initial administrator is provisioned through a protected Flask CLI command:
   ```bash
   flask account create-admin
   ```
3. The command prompts for email, display name, and password (hidden without terminal echo).
4. The service confirms no administrator exists yet, validates password complexity, generates the `administrator` role, hashes the password, and creates the root administrator account. Future attempts to run the command are permanently rejected.

```mermaid
sequenceDiagram
    autonumber
    actor Admin as System Operator
    participant CLI as Flask CLI (accounts.py)
    participant Svc as Bootstrap Service
    participant DB as PostgreSQL
    
    Admin->>CLI: flask account create-admin
    CLI->>Admin: Prompt email, name, password (hidden)
    CLI->>Svc: create_first_administrator(...)
    Svc->>DB: Check if any administrator exists
    alt Admin already exists
        DB-->>Svc: Found administrator
        Svc-->>CLI: Raise BootstrapError
        CLI-->>Admin: Abort command
    else No admin exists
        Svc->>DB: Insert User, assign administrator role
        DB-->>Svc: User created
        Svc-->>CLI: Return user ID
        CLI-->>Admin: "First administrator account created successfully."
    end
```

---

### 4.2 User Onboarding & Password Setup Workflow
1. An administrator signs in and creates an employee account via the Admin portal (`POST /api/v1/admin/users`) specifying email, display name, and initial roles (`requester`, `agent`, or `administrator`).
2. The system generates a cryptographically secure random token (URL-safe string).
3. The system computes the SHA-256 hash of the token and records it in `password_setup_tokens` with a 30-minute expiration. The raw token is never saved in the database.
4. In local development, the setup link (`http://127.0.0.1:5000/auth/setup-password#token=...`) is printed to the terminal console (production email delivery is prepared as a future adapter).
5. The employee opens the setup link, types their desired password (12–128 characters), and submits.
6. The backend verifies the token hash, ensures it is unconsumed and not expired, hashes the password with `scrypt`, sets `is_active=True`, marks the token as consumed, and increments `session_version` in a single atomic transaction.

---

### 4.3 Authentication, Session & Access Control Mechanics

CloudDesk enforces a server-side **Closed Permission Model** (`app/security/authorization.py`). Permissions are derived directly from PostgreSQL user roles on every request and are never stored inside client-side cookies.

#### Permission Mapping Table

| Permission | Requester | Agent | Administrator |
|---|:---:|:---:|:---:|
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

- **Requesters**: Can submit tickets, view their own tickets, post public comments on their tickets, close resolved tickets, or reopen resolved tickets. Requesters are strictly prevented from querying tickets submitted by others.
- **Agents**: Can view the entire support queue, filter tickets, assign/reassign tickets, adjust triage priorities (Low, Medium, High, Urgent), post support responses, and transition tickets through resolution.
- **Administrators**: Inherit all agent support permissions, plus full user management (creation, activation, deactivation, role assignments) and administrative audit log inspection.

---

### 4.4 Ticket Lifecycle & State Machine

Ticket status transitions are strictly governed by state machine rules implemented in `app/services/tickets.py`. Any attempt to perform an unauthorized or out-of-order transition fails with a validation error and results in zero state change.

```mermaid
stateDiagram-v2
    [*] --> open : Requester creates ticket
    
    open --> in_progress : Agent assigns / begins work
    open --> waiting_for_requester : Agent requests details
    
    in_progress --> waiting_for_requester : Agent requests details
    waiting_for_requester --> in_progress : Agent resumes work
    
    in_progress --> resolved : Agent resolves ticket
    
    resolved --> open : Requester reopens ticket
    resolved --> closed : Requester closes ticket
    
    closed --> [*] : Terminal state (Immutable)
```

#### Transition Rules:
1. **Creation**: When a requester submits a ticket, its status is set to `open`, priority defaults to `medium`, and an atomic sequence generates its human-readable reference number (`CD-000001`).
2. **Triage & Progress**:
   - Agents transition `open` $\rightarrow$ `in_progress` or `open` $\rightarrow$ `waiting_for_requester`.
   - Agents transition `in_progress` $\leftrightarrow$ `waiting_for_requester` as communication progresses.
3. **Resolution**: Only an Agent or Administrator can mark an `in_progress` ticket as `resolved`. This action timestamps `resolved_at`.
4. **Closure & Reopening (Requester Exclusive)**:
   - Only the ticket owner (Requester) can close a `resolved` ticket, setting `closed_at` and moving it to `closed`.
   - If the issue persists, the Requester can reopen a `resolved` ticket back to `open`, clearing resolution timestamps.
5. **Terminal State**: Once a ticket reaches `closed`, it is **terminal**. Neither agents, requesters, nor administrators can reopen a closed ticket. A new ticket must be filed.

---

### 4.5 Atomic Auditing & Comment System
- **Immutable Comments**: When a user adds a comment, it cannot be modified or deleted via the application.
- **Atomic Double-Write**: Adding a comment simultaneously inserts a row into `ticket_comments` and a corresponding event row into `ticket_activity` within a single database transaction:
  ```python
  # Comment and Activity are inserted atomically
  comment = TicketComment(ticket_id=ticket.id, author_id=actor_id, body=body)
  db.session.add(comment)
  db.session.flush()

  activity = TicketActivity(
      ticket_id=ticket.id,
      actor_user_id=actor_id,
      event_type="comment_added",
      comment_id=comment.id,
      new_value={"body": body}
  )
  db.session.add(activity)
  db.session.commit()
  ```
- **Foreign Key Safety**: A composite foreign key constraint ensures an activity record cannot reference a comment belonging to a different ticket.

---

## 5. Project Directory Structure

```text
clouddesk/
├── app/
│   ├── __init__.py               # Flask application factory (create_app)
│   ├── config.py                 # Configuration classes (Development, Testing, Production)
│   ├── extensions.py             # SQLAlchemy, Migrate, and CSRF instance initialization
│   ├── health.py                 # Liveness & readiness health probe routes (/healthz)
│   ├── api/                      # REST API endpoints (/api/v1)
│   │   ├── admin.py              # User & role administration endpoints
│   │   ├── auth.py               # Authentication, CSRF, login, logout, password reset
│   │   ├── dashboard.py          # Summary metrics and ticket counts
│   │   ├── errors.py             # Global API JSON error handlers
│   │   └── tickets.py            # Ticket CRUD, assignment, status, priority, comments
│   ├── cli/                      # Flask command line tools
│   │   └── accounts.py           # First administrator bootstrap command
│   ├── models/                   # SQLAlchemy ORM models
│   │   ├── administrative_audit.py
│   │   ├── login_attempt.py
│   │   ├── password_setup_token.py
│   │   ├── role.py
│   │   ├── ticket.py
│   │   ├── ticket_activity.py
│   │   ├── ticket_comment.py
│   │   └── user.py
│   ├── security/                 # Security, session, and authorization engines
│   │   ├── authentication.py     # Login credentials verification and attempt throttling
│   │   ├── authorization.py      # Closed permission model and route decorators
│   │   ├── passwords.py          # Password strength validation & scrypt hashing
│   │   ├── sessions.py           # Session lifecycle, version verification, cookie security
│   │   └── tokens.py             # Single-use cryptographic token utilities
│   ├── services/                 # Domain business services (Pure business logic)
│   │   ├── bootstrap.py          # Admin bootstrap logic
│   │   ├── dashboard.py          # Metric aggregation service
│   │   ├── password_delivery.py  # Link output (terminal for dev)
│   │   ├── password_reset.py     # Reset token issuance, rate limits & confirmation
│   │   ├── password_setup.py     # Setup token redemption
│   │   ├── session_lifecycle.py  # Session version incrementation
│   │   ├── tickets.py            # Ticket creation, transitions, triage & activity logs
│   │   └── users.py              # User creation, deactivation, and role assignments
│   ├── static/                   # Static browser assets
│   │   ├── css/app.css           # Responsive stylesheet design system
│   │   └── js/auth.js            # CSRF header injection & authentication helper scripts
│   ├── templates/                # Jinja2 HTML views
│   │   ├── base.html             # Common responsive layout, nav & flash messaging
│   │   ├── admin/                # User management & audit trail templates
│   │   ├── agent/                # Support queue & ticket resolution views
│   │   ├── auth/                 # Login, password reset & setup pages
│   │   ├── dashboard/            # Role-tailored dashboard views
│   │   └── tickets/              # Requester ticket creation, list & detail views
│   └── views/                    # Web view route blueprints (Server-side rendering)
│       ├── admin.py
│       ├── agent.py
│       ├── auth.py
│       ├── dashboard.py
│       └── tickets.py
├── docs/                         # Specifications & design documentation
│   ├── architecture.md           # Architecture specifications & API design
│   ├── database-design.md        # Database schema, entities & constraints
│   ├── requirements.md           # Functional & non-functional requirements
│   └── testing.md                # Test execution instructions
├── migrations/                   # Alembic database schema migration history
│   └── versions/                 # Versioned migration scripts
├── tests/                        # 28 Pytest automated test suites
│   ├── conftest.py               # Shared test database fixtures & safety checks
│   ├── test_account_cli.py       # Bootstrap CLI tests
│   ├── test_admin_api.py         # Admin REST API tests
│   ├── test_auth_api.py          # Authentication API tests
│   ├── test_authorization.py     # RBAC & permission matrix tests
│   ├── test_ticket_api.py        # Ticket REST API tests
│   ├── test_ticket_services.py   # Ticket business logic & transition tests
│   └── ...                       # Additional view, model, and security test files
├── .github/workflows/ci.yml      # GitHub Actions CI workflow
├── compose.yaml                  # Local development Docker Compose configuration
├── compose.test.yaml             # Dedicated test environment Docker Compose configuration
├── Dockerfile                    # Multi-stage production-ready container definition
├── requirements.txt              # Production Python dependencies
└── requirements-dev.txt          # Development & test Python dependencies
```

---

## 6. How to Run & Verify the Application

### 6.1 Starting Local Development Services
1. Copy the example environment file and configure secrets:
   ```bash
   cp .env.example .env
   ```
2. Start the database and web service using Docker Compose:
   ```bash
   docker compose up -d --build
   ```
3. Run the database migrations:
   ```bash
   docker compose exec web flask db upgrade
   ```
4. Create the initial administrator account:
   ```bash
   docker compose exec web flask account create-admin
   ```
5. Open your browser and navigate to `http://localhost:5000/auth/login`.

### 6.2 Running the Automated Test Suite
CloudDesk requires an isolated PostgreSQL instance for running tests to protect development data:
```bash
docker compose -f compose.test.yaml up -d --wait test-db
docker compose -f compose.test.yaml run --rm --no-deps test-runner pytest -v
docker compose -f compose.test.yaml stop test-db
```
*(All 28 test suites run in isolation against `clouddesk_test` and validate data migrations, concurrency, and security policies).*
