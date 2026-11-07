# CloudDesk Requirements

## Customer and business problem
TechNova Solutions has 150 employees and needs an internal IT Helpdesk and Incident Management Platform. Disconnected request channels can cause missed or duplicated issues, unclear ownership and priority, weak status visibility, and incomplete history. These are initial assumptions; confirm current channels, support hours, service targets, identity provider, retention, and reporting with TechNova before production.

## Business objectives
- Provide a consistent, traceable way to request IT help.
- Make ticket owner, priority, status, and progress visible to permitted users.
- Give IT staff a shared queue for triage and resolution.
- Preserve who changed a ticket and when.
- Keep release one maintainable and achievable for a junior team.
- Establish a secure foundation for future SSO and AWS hosting.

## User roles
| Role | Responsibilities and access |
|---|---|
| Requester | Create tickets, see own tickets and history, comment, close resolved tickets, reopen resolved tickets |
| Agent | View support queue, triage, assign, set priority/status, resolve tickets, communicate |
| Administrator | Create/deactivate users, assign/remove roles, and perform support operations |

A user may have multiple roles. Enforce authorization on the server for every protected operation; hiding a UI control is not access control.

## Functional requirements

### Accounts and access
- FR-01: No public registration. Create the first administrator once using a protected Flask CLI command.
- FR-02: Administrators create users and issue one-time password setup links. In local development, print the link to terminal output only; production email delivery is a future extension.
- FR-03: Users set passwords with single-use setup links and may request a self-service reset by email. Reset requests do not reveal account existence. Setup/reset tokens expire after 30 minutes and are stored only as hashes. Reset issuance is limited to five per account per rolling 15 minutes with a two-minute cooldown. In local development, reset links are printed to terminal output only; production delivery is a future extension.
- FR-04: Passwords must be 12 to 128 characters and are stored as hashes, never plaintext.
- FR-05: Administrators activate/deactivate users and assign/remove requester, agent, and administrator roles.
- FR-06: Inactive users cannot authenticate or receive reset tokens. Logout, account deactivation, and password reset invalidate active sessions.
- FR-07: Limit sign-in to 5 failed attempts per 15 minutes per account. Sessions last 8 hours. The request body limit is 1 MB. Session cookies, CSRF, secrets, logging, and production headers follow architecture.md.

### Ticket handling
- FR-08: Requesters create tickets with a title of at most 150 characters, a description of at most 10,000 characters, and one category: Hardware, Software, Network, Access, or Other.
- FR-09: Each ticket receives a unique human-readable reference and records requester and creation time.
- FR-10: Agents and administrators can view all tickets in the support queue. Agents filter the queue by status, priority, category, requester, and assignee.
- FR-11: Agents and administrators assign/reassign tickets and update priority. New assignees must be active users with an agent or administrator role. Deactivation retains existing assignments; removing the agent role is rejected while non-closed assigned tickets exist.
- FR-12: Requesters see only their own tickets; agents and administrators access tickets according to support permissions.
- FR-13: Only users authorized for a ticket may read or comment on it.
- FR-14: Comments are public only in release one and immutable after creation.
- FR-15: Ticket creation, assignment, status/priority changes, and comments create chronological ticket activity with actor/time. Comment and activity writes are atomic.
- FR-16: Allowed status transitions only:
  - open → in_progress (agent)
  - open → waiting_for_requester (agent)
  - in_progress → waiting_for_requester (agent)
  - waiting_for_requester → in_progress (agent)
  - in_progress → resolved (agent)
  - resolved → closed (requester)
  - resolved → open (requester reopening)
  Closed is terminal in release one. A closed issue requires a new ticket.
- FR-17: Agents perform triage, assignment, priority changes, and resolution. The ticket.change_status permission covers agent-managed non-resolution transitions; ticket.resolve remains separate for resolution. Requesters comment, close resolved tickets, and reopen resolved tickets through their separate own-ticket permissions. No other transition is allowed.
- FR-18: Priority is low, medium, high, or urgent. Agents set or change it during triage.
- FR-19: Comment bodies are limited to 5,000 characters. Lists use a default page size of 20 and a maximum of 100 records per page.

## Non-functional requirements
- Security: server-side authentication/authorization; vetted password hashing; CSRF; validation; parameterized SQL; safe output escaping; secrets excluded from source/logs; TLS in production.
- Privacy: apply ticket access rules to comments and activity. No internal notes in release one.
- Reliability: transactions for multi-step changes; define and test backups/restores and recovery goals before production.
- Maintainability: modular Flask monolith, migrations, automated quality checks; no premature microservices.
- Performance: support 150 employees with indexed, paginated queries; agree response targets with customer.
- Scalability: stateless web processes; future uploads stored outside containers.
- Accessibility: keyboard-usable forms, clear errors, readable labels, responsive layout.
- Compatibility: support current evergreen browsers used by TechNova; confirm exact list.

## Application features and initial scope
Account sign-in and administration; requester ticket creation/list; agent queue/search/filter/assignment; ticket detail, public comments, and activity; responsive HTML/CSS/JavaScript UI; REST-style JSON endpoints with server-rendered pages initially.
Knowledge base, assets, email/chat integrations, SLA automation, on-call scheduling, analytics, and external portals are later candidates.

## Initial-release acceptance criteria
- The first administrator is created only through the protected CLI bootstrap; no public registration route exists.
- Admins create users and assign roles. Setup/reset links are single-use, expire after 30 minutes, and fail if expired or consumed. In local development, links are printed to the terminal only; production email delivery is a future extension.
- Inactive users cannot authenticate or receive reset tokens. Reset requests return an identical acknowledgment for known, unknown, inactive, ineligible, and rate-limited addresses. Local reset links appear in terminal output only; production delivery is a future extension. Reset consumes one token, changes the password hash, and invalidates existing sessions atomically.
- Requesters create tickets with unique references and cannot fetch another user's ticket by changing an identifier.
- Agents view all tickets in the support queue, filter, assign to eligible active agents/administrators, prioritize, and perform only allowed transitions. Administrators can reassign tickets. Deactivated agents retain existing assignments; agent-role removal is blocked while non-closed tickets remain assigned.
- Requesters comment, close resolved tickets, and reopen resolved tickets; closed tickets are terminal, so a closed issue requires a new ticket. Invalid transitions fail without state change.
- Requests over 1 MB are rejected. Title, description, and comment limits are 150, 10,000, and 5,000 characters respectively; pagination defaults to 20 and caps at 100.
- Only authorized users read/comment on a ticket. Comments cannot be edited/deleted through the application.
- Ticket changes and comments appear in activity with actor/time. Comment and activity are created or rolled back together.
- Invalid input gives a clear error and creates no partial record.
- Backend code enforces permissions independently of UI.
- Developers run Flask and PostgreSQL using documented Compose steps, with no real secrets committed.
- Versioned migrations create/evolve the schema; docs explain local setup and release-one scope.
