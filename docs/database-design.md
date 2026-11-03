# CloudDesk Database Design

## Design decisions
PostgreSQL is source of truth. Every primary key is UUID. Timestamps use TIMESTAMPTZ and are written/read in UTC. Use versioned migrations and foreign keys with deletion restrictions to retain history. Prefer deactivation over hard deletion.

Use a unique human-readable reference such as CD-000123, separate from the UUID. Generate atomically from a PostgreSQL sequence or another concurrency-safe mechanism; never count existing tickets.

Statuses and priorities use CHECK constraints. Roles are stored in a roles table constrained to requester, agent, administrator; admins assign/remove these roles but cannot create arbitrary privilege names in release one. Event types are controlled too. Change allowed values through reviewed migrations.

## Entities

### users
| Field | Type | Constraints and purpose |
|---|---|---|
| id | UUID | Primary key |
| email | Text | Required, lowercase-normalized, unique |
| display_name | Text | Required, non-empty, bounded |
| password_hash | Text | Nullable until password setup; hash only |
| is_active | Boolean | Required, default true |
| session_version | Integer | Required, default 1; increment to invalidate sessions |
| created_at, updated_at | TIMESTAMPTZ | Required, UTC |

Enforce password length (minimum 12, maximum 128 characters) in the application before hashing; plaintext is not stored. Never return password_hash or session_version through APIs. Null password_hash means password authentication is unavailable until setup completes.

### roles
| Field | Type | Constraints and purpose |
|---|---|---|
| id | UUID | Primary key |
| name | Text | Required, unique, CHECK limited to requester, agent, administrator |
| description | Text | Optional |

Seed roles repeatably through a migration.

### user_roles
| Field | Type | Constraints and purpose |
|---|---|---|
| user_id | UUID | Required FK to users.id |
| role_id | UUID | Required FK to roles.id |
| assigned_at | TIMESTAMPTZ | Required, UTC |
| assigned_by_user_id | UUID | Nullable FK to users.id for CLI bootstrap |

Use (user_id, role_id) as primary key. Insert/delete assignment and its administrative audit row in one transaction.

### password_setup_tokens
| Field | Type | Constraints and purpose |
|---|---|---|
| id | UUID | Primary key |
| user_id | UUID | Required FK to users.id |
| token_hash | Text | Required, unique; never raw token |
| purpose | Text | Controlled: setup or reset |
| expires_at | TIMESTAMPTZ | Required, UTC |
| consumed_at | TIMESTAMPTZ | Nullable, UTC |
| created_at | TIMESTAMPTZ | Required, UTC |
| created_by_user_id | UUID | Nullable FK to users.id |

Generate high-entropy tokens, store only a cryptographic hash, expire after exactly 30 minutes, and consume atomically once. In local development, print setup/reset links to terminal output only; production email delivery is a future extension. A new token invalidates prior outstanding tokens for that user/purpose. Retain or clean expired tokens under a documented policy.

### tickets
| Field | Type | Constraints and purpose |
|---|---|---|
| id | UUID | Primary key |
| ticket_number | VARCHAR(20) | Required, unique human-readable reference such as CD-000123; sequence-generated atomically |
| requester_id | UUID | Required FK to users.id |
| assignee_id | UUID | Nullable FK to users.id |
| title | VARCHAR(150) | Required, trimmed, non-empty; maximum 150 characters |
| description | VARCHAR(10000) | Required, non-empty; maximum 10,000 characters; render safely |
| category | VARCHAR(20) | Required CHECK: Hardware, Software, Network, Access, Other |
| status | Text | Required CHECK: open, in_progress, waiting_for_requester, resolved, closed |
| priority | Text | Required CHECK: low, medium, high, urgent |
| created_at, updated_at | TIMESTAMPTZ | Required, UTC |
| resolved_at | TIMESTAMPTZ | Nullable resolution time |
| closed_at | TIMESTAMPTZ | Nullable closure time |

Each ticket has one requester and zero/one assignee. App logic verifies assignee is active agent/admin. Index status/priority/updated_at and requester_id/assignee_id. Do not hard-delete referenced users or tickets.

### comments
| Field | Type | Constraints and purpose |
|---|---|---|
| id | UUID | Primary key |
| ticket_id | UUID | Required FK to tickets.id |
| author_id | UUID | Required FK to users.id |
| body | VARCHAR(5000) | Required, trimmed, non-empty; maximum 5,000 characters |
| created_at | TIMESTAMPTZ | Required, UTC |

Comments are public and immutable in release one. No visibility field is needed because internal notes are out of scope. Only users authorized for a ticket may read/create comments. Restrict deletion and edits. Index (ticket_id, created_at).

### ticket_activity
| Field | Type | Constraints and purpose |
|---|---|---|
| id | UUID | Primary key |
| ticket_id | UUID | Required FK to tickets.id |
| actor_user_id | UUID | Required FK to users.id |
| event_type | Text | Controlled: created, assigned, status_changed, priority_changed, comment_added |
| comment_id | UUID | Nullable FK to comments.id; set for comment_added |
| old_value | JSONB | Nullable minimal prior value |
| new_value | JSONB | Nullable minimal resulting value |
| created_at | TIMESTAMPTZ | Required, UTC |

Ticket activity remains associated with tickets. Keep append-only through the app and restrict deletion of referenced rows. For comment_added, insert the comment and activity in one database transaction; roll back both if either fails. The API applies the same ticket authorization before returning comments/activity.

### administrative_audit
| Field | Type | Constraints and purpose |
|---|---|---|
| id | UUID | Primary key |
| actor_user_id | UUID | Nullable FK to users.id; null only for trusted CLI bootstrap/system action |
| target_user_id | UUID | Required FK to users.id |
| role_id | UUID | Nullable FK to roles.id; set for role changes |
| event_type | Text | Controlled: user_created, user_activated, user_deactivated, role_assigned, role_removed |
| created_at | TIMESTAMPTZ | Required, UTC |
| details | JSONB | Optional minimal metadata; no secrets |

Write account/role mutation and audit row in one transaction. This mechanism is separate from ticket activity. Restrict audit updates/deletion through application and suitable database permissions. Do not record passwords, raw tokens, or unrelated personal data.

## Relationships
```mermaid
erDiagram
    USERS ||--o{ USER_ROLES : has
    ROLES ||--o{ USER_ROLES : assigned
    USERS ||--o{ TICKETS : requests
    USERS o|--o{ TICKETS : assigned_to
    TICKETS ||--o{ COMMENTS : contains
    USERS ||--o{ COMMENTS : writes
    TICKETS ||--o{ TICKET_ACTIVITY : records
    USERS ||--o{ TICKET_ACTIVITY : performs
    COMMENTS o|--o{ TICKET_ACTIVITY : referenced_by
    USERS o|--o{ ADMINISTRATIVE_AUDIT : acts
    USERS ||--o{ ADMINISTRATIVE_AUDIT : target
    ROLES o|--o{ ADMINISTRATIVE_AUDIT : concerns
    USERS ||--o{ PASSWORD_SETUP_TOKENS : receives
```
A user requests many tickets and may be assigned many. Each ticket has one requester and zero/one assignee. Tickets have many comments/activity events. Users and roles are many-to-many through user_roles. Administrative audit identifies actor and target; role reference is set for role events. Tokens belong to one user.

## Lifecycle and consistency
Allowed transitions:
- open → in_progress (agent)
- open → waiting_for_requester (agent)
- in_progress → waiting_for_requester (agent)
- waiting_for_requester → in_progress (agent)
- in_progress → resolved (agent)
- resolved → closed (requester)
- resolved → open (requester reopening)

Enforce transitions in backend logic and record each in ticket_activity in the same transaction. On in_progress → resolved, set resolved_at to current UTC and leave closed_at null. On resolved → closed, retain resolved_at and set closed_at to current UTC. On resolved → open, clear both timestamps; a later resolution sets a new resolved_at. Closed tickets are terminal in release one; a closed issue requires a new ticket.

Use deletion restrictions for user, ticket, role, comment, token, and audit foreign keys by default. Deactivate user accounts instead of deleting. Enforce normalized unique email, required values, title (150), description (10,000), comment body (5,000) character limits, ticket-reference uniqueness, category/status/priority/role values in PostgreSQL and at the app boundary. Reject request bodies over 1 MB. Return UTC timestamps as ISO 8601. Paginate lists with a default page size of 20 and maximum of 100; index common queries. Keep audit details minimal.

## Release-one scope
No attachments, email ingestion, internal notes, SLA calendars, assets, organizations, notification delivery, or user-defined roles. Add these only after access and retention decisions.
