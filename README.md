# CloudDesk

An enterprise IT Helpdesk and Incident Management Platform built with Flask and PostgreSQL. CloudDesk provides a secure, auditable, and traceable system for handling internal IT support tickets, user access lifecycle, and triage workflows.

---

## Table of Contents

- [Overview](#overview)
- [Key Features](#key-features)
- [Technology Stack](#technology-stack)
- [System Architecture](#system-architecture)
- [Ticket Lifecycle & State Machine](#ticket-lifecycle--state-machine)
- [User Roles & Permissions](#user-roles--permissions)
- [Quick Start Guide](#quick-start-guide)
  - [Prerequisites](#prerequisites)
  - [1. Environment Setup](#1-environment-setup)
  - [2. Start Containers](#2-start-containers)
  - [3. Apply Database Migrations](#3-apply-database-migrations)
  - [4. Bootstrap Initial Administrator](#4-bootstrap-initial-administrator)
  - [5. Access Application](#5-access-application)
- [Running Tests](#running-tests)
- [Project Directory Layout](#project-directory-layout)
- [Documentation Index](#documentation-index)

---

## Overview

CloudDesk replaces unstructured IT support channels (such as emails, direct chats, and spreadsheets) with a deterministic, role-governed platform. It ensures clear ownership, unambiguous status visibility, strict lifecycle enforcement, and an immutable historical audit trail for every change.

The system serves both:
1. **Web Views (SSR)**: Responsive HTML5/CSS3/JavaScript interface rendered by Flask and Jinja2.
2. **RESTful JSON API**: Versioned endpoints (`/api/v1/`) with standardized error envelopes and CSRF protection.

---

## Key Features

### Authentication & Access Control
- **No Public Registration**: Self-registration is disabled. The root administrator is provisioned once via a protected Flask CLI bootstrap command.
- **Role-Based Administration**: Administrators create users, manage accounts, and assign roles (`requester`, `agent`, `administrator`).
- **Cryptographic Setup & Reset Tokens**: Single-use 30-minute tokens (stored only as SHA-256 hashes) for password creation and self-service reset.
- **Brute-Force & Rate Limiting**: Account sign-in is throttled after 5 failed attempts per rolling 15-minute window. Password reset issuance enforces a 2-minute cooldown.
- **Active Session Versioning**: 8-hour HTTP-only session cookies tied to a database-backed `session_version`. Logout, password reset, or account deactivation instantly invalidates active sessions across all devices.
- **Global CSRF Protection**: Enforced on all state-changing requests across both HTML forms and JSON API calls (`X-CSRFToken` header).

### Ticket Handling & Triage
- **Sequential Ticket Identifiers**: Automatic, human-readable references generated from a PostgreSQL sequence (e.g., `CD-000001`).
- **Support Queue & Filtering**: Agents and Admins can filter the queue by status, priority, category, assignee, and requester. Requesters are strictly restricted to their own tickets.
- **Strict State Transitions**: Only valid lifecycle transitions are allowed (see [Ticket Lifecycle](#ticket-lifecycle--state-machine)). Terminal states prevent tampering with closed tickets.
- **Atomic Auditing & Comments**: Comments are public and immutable. Every status transition, priority adjustment, assignment, and comment atomically records a `ticket_activity` log entry with JSON diffs.

---

## Technology Stack

| Layer | Technologies |
|---|---|
| **Backend Framework** | Python 3.11, Flask 3.1.3 |
| **Database & ORM** | PostgreSQL 17, SQLAlchemy 2.0.55, Flask-SQLAlchemy 3.1.1, psycopg 3.3.6 |
| **Migrations** | Alembic, Flask-Migrate 4.1.0 |
| **Security & Utilities** | Werkzeug 3.1.9 (`scrypt` password hashing), Flask-WTF 1.3.0 (CSRF protection) |
| **Frontend** | Jinja2, HTML5, CSS3 (Custom design system in `app/static/css/app.css`), ES6 JavaScript |
| **Containerization** | Docker, Docker Compose |
| **Testing & CI** | pytest 9.2.0, GitHub Actions |
| **Target Cloud Architecture** | AWS (ECS Fargate, Amazon RDS PostgreSQL, Application Load Balancer) |

---

## System Architecture

CloudDesk is structured as a **modular monolith** with a decoupled service layer:

```mermaid
flowchart TD
    Client[Browser / HTTP Client] -->|HTTP / HTTPS| App[Flask Modular Monolith]
    
    subgraph App [Flask Application Factory]
        Views[Web View Blueprints\napp/views]
        API[JSON API Blueprints\napp/api]
        Security[Security & Session Layer\napp/security]
        Services[Domain Services\napp/services]
    end
    
    Views --> Services
    API --> Services
    Services --> Security
    Services --> DB[(PostgreSQL 17 Database)]
```

---

## Ticket Lifecycle & State Machine

Ticket status transitions are strictly validated at the database/service layer. Unauthorized or out-of-order transitions are rejected without modifying state.

```mermaid
stateDiagram-v2
    [*] --> open : Requester creates ticket
    open --> in_progress : Agent starts triage/work
    open --> waiting_for_requester : Agent requests info
    in_progress --> waiting_for_requester : Agent requests info
    waiting_for_requester --> in_progress : Agent resumes work
    in_progress --> resolved : Agent marks resolved
    resolved --> closed : Requester confirms resolution
    resolved --> open : Requester reopens ticket
    closed --> [*] : Closed is terminal
```

- **Open / In Progress / Waiting for Requester**: Managed by Agents and Admins (`ticket.change_status`).
- **Resolved**: Handled exclusively via `ticket.resolve` by Agents and Admins.
- **Closed / Reopened**: Exclusively controlled by the Requester who owns the ticket.
- **Terminal State**: Once marked `closed`, a ticket cannot be reopened. Any follow-up requires filing a new ticket.

---

## User Roles & Permissions

| Permission | Description | Requester | Agent | Administrator |
|---|---|:---:|:---:|:---:|
| `profile.read` | View personal profile | Yes | Yes | Yes |
| `ticket.create` | Submit new IT support tickets | Yes | No | No |
| `ticket.read_own` | View own submitted tickets | Yes | Yes | Yes |
| `ticket.read_any` | View all tickets in the support queue | No | Yes | Yes |
| `ticket.assign` | Assign or reassign tickets | No | Yes | Yes |
| `ticket.change_priority` | Triage and update priority (Low/Med/High/Urgent) | No | Yes | Yes |
| `ticket.change_status` | Advance ticket between open/in_progress/waiting | No | Yes | Yes |
| `ticket.resolve` | Mark ticket as resolved | No | Yes | Yes |
| `ticket.comment_own` | Add public comment to own ticket | Yes | No | No |
| `ticket.comment_support` | Add support comment to any ticket | No | Yes | Yes |
| `ticket.close_own` | Close resolved own ticket | Yes | No | No |
| `ticket.reopen_own` | Reopen resolved own ticket | Yes | No | No |
| `user.manage` | Create, edit, and deactivate users | No | No | Yes |
| `role.manage` | Assign and remove user roles | No | No | Yes |
| `audit.read` | View administrative audit logs | No | No | Yes |

---

## Quick Start Guide

### Prerequisites
- [Docker](https://docs.docker.com/get-docker/) (24.0+) & Docker Compose
- *Optional for local development outside Docker*: Python 3.11+, PostgreSQL 17

### 1. Environment Setup
Copy the example environment configuration:
```bash
cp .env.example .env
```
Update `.env` with a strong random secret key:
```env
SECRET_KEY=replace-with-a-secure-random-secret-key-32-chars-minimum
POSTGRES_PASSWORD=clouddesk-secure-db-password
```

### 2. Start Containers
Build and run the web application and PostgreSQL database:
```bash
docker compose up -d --build
```

### 3. Apply Database Migrations
Initialize the database schema:
```bash
docker compose exec web flask db upgrade
```

### 4. Bootstrap Initial Administrator
Run the protected interactive CLI command:
```bash
docker compose exec web flask account create-admin
```
Follow the interactive prompts to configure the root administrator's email, display name, and password.

### 5. Access Application
Open your browser and navigate to:
```text
http://localhost:5000/auth/login
```
Sign in with your newly bootstrapped administrator credentials to start inviting users and managing tickets.

---

## Running Tests

CloudDesk includes 28 automated test suites covering CLI bootstrap, ORM constraints, permission security, services, APIs, and views.

Tests must run against an isolated test database (`clouddesk_test`) to prevent corruption of development data.

### Option A: Via Docker Compose (Recommended)
```bash
# 1. Start the dedicated test database
docker compose -f compose.test.yaml up -d --wait test-db

# 2. Run the test suite in the test runner container
docker compose -f compose.test.yaml run --rm --no-deps test-runner pytest -v

# 3. Stop the test database
docker compose -f compose.test.yaml stop test-db
```

### Option B: Directly with Local Python
If you have a local PostgreSQL instance running for testing:
```bash
export PYTHONPATH=.
export APP_ENV=development
export SECRET_KEY=clouddesk-test-only-signing-key
export CLOUDDESK_TEST_DATABASE_URL=postgresql+psycopg://clouddesk_test_user:clouddesk-test-only-password@127.0.0.1:5432/clouddesk_test

pytest -v
```

---

## Project Directory Layout

```text
clouddesk/
├── app/
│   ├── __init__.py               # Flask application factory
│   ├── config.py                 # Environment configuration
│   ├── extensions.py             # SQLAlchemy, Migrate, CSRF extensions
│   ├── health.py                 # Health probe endpoints (/healthz)
│   ├── api/                      # REST API endpoints (/api/v1/...)
│   ├── cli/                      # Interactive CLI commands (bootstrap admin)
│   ├── models/                   # SQLAlchemy domain models
│   ├── security/                 # Authentication, authorization, session controls
│   ├── services/                 # Business logic and transaction services
│   ├── static/                   # CSS and JavaScript assets
│   ├── templates/                # Jinja2 server-rendered HTML templates
│   └── views/                    # Web view route blueprints
├── docs/                         # Architecture, database, requirements & testing specs
├── migrations/                   # Alembic schema migrations
├── tests/                        # 28 Pytest automated test suites
├── .github/workflows/ci.yml      # GitHub Actions CI workflow
├── compose.yaml                  # Local development compose file
├── compose.test.yaml             # Dedicated test environment compose file
├── Dockerfile                    # Production container image definition
├── pytest.ini                    # Pytest discovery and pythonpath configuration
├── requirements.txt              # Production Python dependencies
├── requirements-dev.txt          # Development and test dependencies
└── TECH_STACK_AND_ARCHITECTURE.md # Detailed technical specifications document
```

---

## Documentation Index

For in-depth technical documentation, refer to:
- [TECH_STACK_AND_ARCHITECTURE.md](TECH_STACK_AND_ARCHITECTURE.md) — Comprehensive technical reference, technology usage breakdown, and internal mechanics.
- [docs/requirements.md](docs/requirements.md) — Detailed functional and non-functional requirements (FR-01 to FR-19).
- [docs/architecture.md](docs/architecture.md) — System architecture, security controls, and REST API specification.
- [docs/database-design.md](docs/database-design.md) — Database schema, entity relationships, indexes, and constraints.
- [docs/testing.md](docs/testing.md) — Test suite design, isolation strategy, and execution instructions.
