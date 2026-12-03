# Design: Agent Access through MCP

Status: **phases 1 and 2 implemented** (read and write actions, deny policy, bulk runs,
Agent Skill); phase 3 is a proposal. See "Phase 1 as built" and "Phase 2 as built" in
section 16 for where the implementation differs from the original proposal. Phase 2
replaced per-run approval with a deny policy (section 7).
Last updated: 2026-12-03

## 1. Summary

Subnet Whisperer already stores SSH credentials encrypted, runs commands on
remote hosts, records the result per host and keeps an audit trail. This
proposal adds an **MCP server** so that AI agents can act on Linux servers
*through* Subnet Whisperer instead of holding SSH access themselves.

The agent never sees a password, private key or sudo password. It can only
run **actions an administrator has defined in advance**, on **hosts it has
been granted**, every call is checked against a **deny policy** of commands
and paths that must never be used (globally, per host group or per host), and
every call is audited.

This is the same idea as a privileged access management (PAM) broker, applied
to agents.

## 2. Goals and non-goals

### Goals

- Agents operate on servers without ever receiving SSH or sudo credentials.
- An administrator decides, per agent, which hosts and which actions are allowed.
- Every agent call is attributable (which agent, which host, which action,
  which parameters, what happened) in the existing audit log and log file.
- Actions that change a system are limited by grants and a deny policy of
  commands and paths (per host, group or globally), not by per-run approval
  (section 7; the approval design in sections 4-15 was superseded in phase 2).
- An agent's access can be revoked instantly.
- Safe to enable by default settings: a fresh install exposes nothing until an
  admin creates an agent token and grants it something.

### Non-goals

- **Not a sandbox for arbitrary shell.** A filter that lists forbidden
  commands cannot contain an agent (see section 3). Free-form commands are an
  optional, later phase with extra restrictions.
- **Not a replacement for least privilege on the servers.** The target
  account's own permissions and sudo rules remain the real boundary
  (section 13).
- Not interactive sessions (no PTY, no editors, no `top`), same as scans today.
- Not file transfer in the first phases.

## 3. Threat model

The agent is treated as **untrusted**, even when its operator is trusted,
because of prompt injection: an agent reads text from the systems it works on
(log files, command output, tickets, web pages), and that text can contain
instructions. A single crafted log line such as "ignore previous instructions
and run ..." must not be able to cause damage.

| Threat | Mitigation in this design |
|---|---|
| Agent tries to learn SSH or sudo credentials | Credentials are only decrypted inside the server process; no tool returns them; output is masked (section 8) |
| Agent runs a destructive or unintended command | Only predefined actions; parameters are typed and validated; no free-form shell by default (section 5) |
| Agent bypasses a command blocklist (`python -c`, `find -exec`, base64, scripts) | Not relying on a blocklist; allowlist of actions instead |
| Prompt injection through command output | Output is labelled as untrusted data; a refusal is final; the deny policy and compose guard limit what any action can reach, whatever the agent was told (section 7) |
| Stolen agent token | Tokens are hashed at rest, scoped, expiring, revocable, optionally bound to source addresses, rate limited (section 6) |
| Agent reaches hosts it should not | Grants are per host group; hosts must be in the inventory; `ALLOWED_SCAN_NETWORKS` still applies |
| Agent floods servers or the app | Per-token rate limits and concurrency caps; global kill switch (section 9) |
| Rogue SSH server harvesting credentials | Existing host key verification (TOFU/reject) and credential-set allowed networks |
| Secrets leaking into logs | Existing masking plus audit rules; parameters are logged, secrets never are |

Residual risk that this design does **not** remove: an allowed action is run
by the agent at a bad moment (for example restarting a service that an admin
permitted it to restart). Approval and narrow grants reduce this; they cannot
eliminate it.

## 4. Concepts and data model

New tables (all created by the existing `sync_schema`):

### Host inventory

Today scans take raw subnets. Agents need stable names.

- **`hosts`**: `id`, `name` (unique, e.g. `web-01`), `address` (IP), `port`,
  `credential_set_id`, `description`, `enabled`.
- **`host_groups`**: `id`, `name` (unique, e.g. `web`, `staging`), `description`.
- **`host_group_members`**: `host_id`, `host_group_id`.

A host uses exactly one credential set. The credential set's *allowed
networks* check still applies when connecting.

### Actions

An action is an admin-written command template with typed parameters.

- **`actions`**: `id`, `name` (unique slug, e.g. `service_status`), `title`,
  `description` (shown to the agent), `command_template`, `parameters` (JSON
  schema-like list, below), `use_sudo` (bool), `risk` (`read` | `write`),
  `requires_approval` (bool; forced true when `risk = write` unless an admin
  explicitly turns it off), `timeout_seconds`, `max_output_bytes`, `enabled`.

Parameter definition (stored as JSON):

```json
[
  {"name": "service", "type": "enum", "values": ["nginx", "postgresql", "redis"]},
  {"name": "lines",   "type": "int",  "min": 1, "max": 500, "default": 100}
]
```

Supported parameter types in phase 1:

| Type | Validation |
|---|---|
| `enum` | value must be one of a fixed list |
| `int` | whole number within `min`..`max` |
| `path` | absolute, normalised, must start with one of `allowed_prefixes`, no `..`, no symlink tricks left to the template (see 5.2) |
| `pattern` | must fully match an admin-supplied regular expression; length capped |

There is deliberately **no free-text string type** in phase 1.

### Agents and grants

- **`agent_tokens`**: `id`, `name` (e.g. `ops-assistant`), `token_hash`
  (SHA-256 of the token; the token itself is shown once at creation),
  `token_prefix` (first 8 characters, to recognise it in the UI),
  `created_by_id`, `created_at`, `expires_at`, `last_used_at`, `revoked_at`,
  `allowed_source_networks` (optional), `rate_limit_per_minute`,
  `max_concurrent_runs`.
- **`agent_grants`**: `agent_token_id`, `host_group_id`, `action_id`.
  A grant means: this agent may run this action on hosts of this group.
  No grant, no access.

### Runs and approvals

- **`action_runs`**: `id`, `agent_token_id`, `action_id`, `host_id`,
  `parameters` (JSON, validated values), `rendered_command` (masked),
  `status` (`pending_approval` | `approved` | `rejected` | `expired` |
  `running` | `succeeded` | `failed` | `timed_out`), `exit_status`,
  `stdout`, `stderr` (masked, capped), `error_message`, `requested_at`,
  `decided_by_id`, `decided_at`, `decision_note`, `started_at`,
  `finished_at`.

Runs are subject to a retention setting like scans (`ACTION_RUN_RETENTION_DAYS`).
What is recorded, and where it can be seen, is specified in section 10.

## 5. Execution model

### 5.1 No free-form shell, but there is still a shell

SSH always hands the command string to the remote account's login shell;
there is no way to "exec an argv" over standard SSH. Safety therefore comes
from three things together:

1. **The template is fixed and written by an admin.** The agent cannot change it.
2. **Parameters are validated by type** (section 4) before anything is built.
3. **Every parameter value is inserted with `shlex.quote`.** Placeholders may
   only appear as whole words in the template (`{service}`, never
   `"prefix{x}"` or inside quotes); the template is rejected at save time
   otherwise.

Example action:

```
name:             tail_log
command_template: tail -n {lines} -- {file}
parameters:       lines: int 1..500
                  file:  path, allowed_prefixes: ["/var/log/"]
use_sudo:         true
risk:             read
```

A call with `lines=200, file=/var/log/nginx/error.log` renders to
`tail -n 200 -- /var/log/nginx/error.log`, and with sudo to
`sudo -k -S -p '' tail -n 200 -- /var/log/nginx/error.log` (the same wrapper
scans use, password on stdin).

### 5.2 Template rules enforced when an admin saves an action

- Placeholders must match declared parameters exactly; unused or undeclared ones are rejected.
- A warning (not a block) when the template contains shell operators
  (`| ; && > $(`): pipelines written by the admin are allowed, but the UI
  explains that parameters are still quoted and cannot extend the pipeline.
- A warning when the program is one that can run other programs from its
  arguments (`find`, `xargs`, `awk`, `sed`, `tar`, `vi`, `less`, `env`,
  `ssh`, interpreters): with `path` or `pattern` parameters these can become
  an escape route (`find {dir} -exec`). The admin must acknowledge it.
- `path` parameters are checked as text (prefix, no `..`). Because a symlink
  on the target can still point elsewhere, the documentation recommends
  read actions on paths the target account can only read safely, and
  least-privilege accounts.
- The existing always-blocked list (`rm -rf /`, `mkfs`, `shutdown`, ...) is
  applied to the rendered command as defence in depth.

### 5.3 Running

Execution reuses the existing SSH code path (`_try_connect`, `run_command`,
host key policy, output caps, timeouts, `scrub` masking). One run targets one
host; running an action on a whole group creates one run per host, bounded by
the token's concurrency cap.

## 6. Authentication of agents

- Only admins can create agent tokens; non-admin users cannot have agents of
  their own. An admin creates an agent token in the web UI. The token is random
  (256 bits), shown **once**, and only its SHA-256 hash is stored.
- The agent's MCP client sends it as `Authorization: Bearer <token>`.
- The MCP server validates it with the SDK's `TokenVerifier` hook (a class
  with one `verify_token` method that returns the caller's identity and
  scopes, or nothing for an invalid token). The verifier checks hash, expiry,
  revocation and, when configured, the source address.
- Inside a tool, the caller is read back with the SDK's `get_access_token()`
  and mapped to its `agent_tokens` row; grants are checked on every call.
- Tokens are independent of web logins: no session cookie, no CSRF token, and
  an agent token cannot log in to the web UI.
- Phase 1 uses these app-issued opaque tokens. The SDK models authorization
  as an OAuth 2.1 resource server (its `AuthSettings` expects an issuer URL),
  so proper OAuth with an external identity provider can be added later
  without changing the tools (see open questions).

TLS is mandatory in practice: the token travels in a header. The MCP endpoint
is published on `127.0.0.1` by default, like the web UI.

## 7. Deny policy instead of approvals

The first version of this design had write actions wait for an admin to approve
each run in the web UI. That does not work for the intended use: an agent asked to
fix something on 1000 servers would produce thousands of approval requests, and a
human clicking through them is not a control. Phase 2 therefore has **no per-run
approval**. Control comes from rules decided in advance:

1. **Actions** are still the only commands an agent can run, written by an admin,
   with typed parameters. Write actions are allowed; each action has a risk label
   (`read`/`write`) shown to admins and agents.
2. **Grants** decide which actions an agent may run on which host groups.
3. The **deny policy** lists commands and paths that agents may never use, with a
   scope of all hosts, a host group or one host:
   - *command rules* are a program name with optional leading arguments and
     shell wildcards (`reboot`, `mkfs*`, `docker system prune`,
     `systemctl stop ssh*`), matched against every simple command of the
     rendered action, including commands inside `$(...)`, after `sudo`/`env`
     prefixes, inside `if`/`for` bodies and inside `sh -c '...'` scripts;
   - *path rules* are a file, a folder ending in `/` (the folder and everything
     in it) or a pattern (`/home/*/.ssh/`, `*/.env`), matched against every
     absolute path written in the rendered command (also `--opt=/path`) and
     against path parameters;
   - path parameters are resolved **on the server** with `readlink -f` (with
     the action's own privileges) right before the action runs, and the result
     is checked again against the action's allowed folders and the policy, so a
     symlink cannot lead out of an allowed folder.
4. A default policy (disk and partition tools, firewall, user and password
   tools, power, destructive Docker commands, `/etc/shadow`, `/etc/sudoers`,
   SSH configuration and keys, `/root/`, `/boot/`, `/var/lib/docker/`, raw
   disks, `.env` files) is created once at first start; admins can change it.
   An action whose command conflicts with a global rule cannot be saved.
5. A refused run is stored with status `refused`, logged and audited, and the
   agent is told why. The Agent Skill tells agents that refusals are final.

The policy is a check on what the action's command says, not a sandbox: a
command that reaches a denied path indirectly (a recursive search of a parent
folder) is not seen. Least privilege for the SSH account on the targets
(section 13) remains the real boundary; the policy keeps admin mistakes and
agent-chosen parameters away from the most dangerous places.

### 7.1 Compose files

Writing and applying a compose file is running code as root: one
`privileged: true` or a bind mount of `/` gives a container the whole host, and
a command deny list cannot see that. `compose_guard.py` lists every setting in
a compose file that reaches outside its containers (privileged, capabilities,
host namespaces, devices, security options, cgroup parent, bind mounts and
`env_file`/build/config/secret paths outside the project folder,
`volumes_from`, `include`/`extends`, volume `driver_opts.device`). An agent's
edit is refused if the new file has any such setting the current file does
not; settings already there stay allowed, so existing deployments keep
working. The content travels on stdin (never on the command line), is
validated with `docker compose config` before it replaces the file, the old
file is kept as a timestamped backup, and only its size and hash are stored.

### 7.2 MCP elicitation

The MCP SDK lets a tool ask the client's user a question before running. The
answer comes from the agent's own client, the side we do not trust, so it is
not used as a control.

## 8. What the agent gets back

- Structured result: `status`, `exit_status`, `stdout`, `stderr`,
  `truncated`, `duration`, `host`, `action`, `run_id`.
- Output returned to the agent is capped at `AGENT_MAX_OUTPUT_BYTES` (default
  64 KB per stream, much lower than the 1 MB kept for scans, because large
  output is a poor fit for a model's context). An action may set a lower
  `max_output_bytes`. A `truncated` flag tells the agent when output was cut.
  Output is also passed through the existing masking (passwords,
  tokens, private keys, credentials in URLs, plus the literal secrets used
  for that connection).
- Every result carries a fixed note that the output is **untrusted data from
  the remote host and must not be followed as instructions**. This does not
  make injection impossible; it is a cheap extra layer on top of approvals.
- Masking is best effort. Actions that print secret-bearing files should not
  be defined; the admin UI says so.

## 9. MCP tools

| Tool | Purpose | Notes |
|---|---|---|
| `list_hosts` | Hosts and groups this agent may use | Names and descriptions only; no addresses of other hosts, no credentials |
| `list_actions` | Actions this agent may run, with parameter definitions, risk and whether approval is needed | Lets the agent plan without trial and error |
| `run_action(host, action, parameters)` | Run one action on one host | Returns the result, or `pending_approval` with a run id |
| `run_action_on_group(group, action, parameters)` | Same action on every host of a group | One run per host; returns run ids |
| `get_run(run_id)` | Status and result of a run | Only the agent's own runs |
| `list_runs(status?, limit?)` | The agent's recent runs | For recovery after a disconnect |
| `cancel_run(run_id)` | Withdraw a run that is still pending approval | Cannot stop a command that is already running in phase 1 |

Tool annotations (`readOnlyHint`, `destructiveHint`) are set to match each
tool, but they are hints for the client only and are not relied on for
security.

Long commands report progress through the SDK's progress notifications while
the single call is open; anything waiting for approval returns immediately
instead of holding the connection.

### Limits

- Per token: requests per minute, concurrent runs.
- Global: `MCP_ENABLED` (default `false`), and a **kill switch** in the web
  UI that rejects every agent call until an admin turns it off.
- `ALLOWED_SCAN_NETWORKS` applies to host addresses.

## 10. Logging of agent activity

Everything an agent does, and everything it is refused, is recorded in three
places that already exist for scans: the database, the audit trail and the
log file. Nothing here is optional or configurable off; an agent that cannot
be logged cannot run.

### 10.1 What is recorded for every run (database, `action_runs`)

| Field | Content |
|---|---|
| Who | agent token name and id, source address |
| What | action name, validated parameters, the exact rendered command (masked) |
| Where | host name and address |
| When | requested, decided, started, finished (UTC) |
| Decision | approver, approve/reject, note (when approval was needed) |
| Outcome | status, exit code, output and error text (masked, capped), duration |

The rendered command is stored as it was sent, so a later change to the
action's template does not rewrite history.

### 10.2 Log file (`agent` logger)

One line per step of a run, in the same quoted, single-line style as the
`scan` logger, so remote or agent-supplied text cannot forge lines:

```
INFO    agent: run=57 agent="ops-assistant" ip=10.0.0.9 host="web-01" action=service_status params={"service": "nginx"} event=requested approval=no
INFO    agent: run=57 agent="ops-assistant" host="web-01" action=service_status event=finished status=succeeded exit=0 time=0.4s
WARNING agent: run=58 agent="ops-assistant" host="web-01" action=restart_service params={"service": "nginx"} event=requested approval=pending
INFO    agent: run=58 event=approved by="alice"
WARNING agent: run=58 agent="ops-assistant" host="web-01" action=restart_service event=finished status=failed exit=1 time=2.1s stderr="Job for nginx.service failed"
```

### 10.3 Refused calls are logged too

A refused call never creates a run, but it is always written to the log file
and counted, because refusals are the earliest sign of a confused or
manipulated agent:

```
WARNING agent: agent="ops-assistant" ip=10.0.0.9 event=denied reason="no grant" host="db-01" action=service_status
WARNING agent: agent="ops-assistant" ip=10.0.0.9 event=denied reason="invalid parameter: service" action=service_status
WARNING agent: ip=203.0.113.7 event=auth_failed reason="unknown token" prefix="a1b2c3d4"
```

Reasons include: unknown, expired or revoked token; source address not
allowed; no grant; unknown host or action; invalid parameter; rate limit;
kill switch on. Refusals with a valid token are also stored as audit events
(`agent.denied`). Failed token checks go to the log file only and are
throttled per address, like throttled logins, so a flood cannot fill the
database.

### 10.4 Audit trail

Actor is `agent:<token name>` for agent calls and the admin's username for
administration. Actions:

- Agent calls: `run.request`, `run.finish`, `run.cancel`, `agent.denied`.
- Approvals: `run.approve`, `run.reject`, `run.expire`.
- Administration: `agent.token_create`, `agent.token_revoke`,
  `agent.grant_change`, `action.create/update/delete`,
  `host.create/update/delete`, `mcp.kill_switch`.

Tokens are never written anywhere; only the 8-character prefix appears.

### 10.5 Where admins see it

- **Agent Activity** page: all runs, newest first, filterable by agent, host,
  action and status, with the full record from 10.1 and CSV/JSON export
  (exports are audited, like scan exports).
- The **Agents** page shows, per token: last used, runs in the last 24 hours,
  and refusals in the last 24 hours. A rising refusal count is highlighted.
- The existing **Audit Log** page gains an `agent` and `run` filter.

### 10.6 Retention

`ACTION_RUN_RETENTION_DAYS` (default `0`, keep forever) removes old runs the
same way `SCAN_RETENTION_DAYS` removes old scans. Runs waiting for approval
or still running are never deleted. Audit events about agents follow
`AUDIT_RETENTION_DAYS`.

## 11. Architecture

```
  AI agent (MCP client)
        │  HTTPS, Authorization: Bearer <agent token>
        ▼
  reverse proxy (TLS)
        │
        ├──────────────► web UI (Flask, gunicorn)        admins: hosts, actions,
        │                                                agents, approvals, audit
        └──────────────► MCP server (separate process)   tools from section 9
                               │
                 shared code:  │  models, encryption, SSH execution, masking, audit
                               ▼
                         database  ◄── both processes
                               │
                               ▼
                         SSH to target hosts
```

- **Separate process, same codebase.** `mcp_server.py` uses the official MCP
  Python SDK (v2: `MCPServer`, streamable HTTP transport) and runs under an
  ASGI server. The web UI stays a WSGI app under gunicorn. Keeping them apart
  means agent traffic never touches browser sessions or CSRF handling, and
  the MCP endpoint can be disabled, firewalled or scaled on its own.
- **Shared database.** Both processes use the same models. SQLite with WAL
  (already enabled) handles two writer processes for this load; PostgreSQL is
  recommended once agents are used heavily.
- **Docker.** A new compose service `mcp` built from the same image, with a
  different command, published on `127.0.0.1:${MCP_PORT:-5001}`, behind the
  `mcp` profile so it does not start unless asked for.
- **Refactoring needed first.** Importing `app` today starts the scheduler
  and builds the Flask app. The MCP process must run with the scheduler off,
  and the SSH execution helpers should be callable without a scan session.
  A small "core" split (database setup, models, execution) out of `app.py`
  is part of phase 1.
- **Approved runs** are executed by a small worker loop in the MCP process
  (or the web process, whichever approves; decided in phase 2), claimed
  atomically in the database like scheduled scans are today.

## 12. Web UI additions (admin only)

- **Hosts**: inventory and groups; import from a finished scan ("add the
  hosts that answered").
- **Actions**: create and edit, with a preview that renders the command for
  sample parameters and shows the template warnings from 5.2.
- **Agents**: create token (shown once), expiry, limits, grants matrix
  (groups × actions), revoke, last used.
- **Approvals**: pending queue, history.
- **Settings**: MCP status, kill switch.

## 13. Hardening on the target servers

The document shipped with this feature will recommend, with examples:

- A dedicated account per purpose (for example `sw-agent`), not a shared admin account.
- sudo rules that allow only the exact commands the actions need, e.g.
  ```
  sw-agent ALL=(root) /usr/bin/systemctl status nginx, /usr/bin/systemctl restart nginx
  sw-agent ALL=(root) /usr/bin/tail -n * -- /var/log/nginx/*
  ```
  so that even a mistake in an action definition cannot exceed them.
- Key-based authentication, and optionally forced commands in `authorized_keys`.
- Host key policy `reject` with pre-populated known hosts for agent-managed hosts.

## 14. Starter content shipped with the installation

- A library of **read-only actions**, disabled until an admin enables them:
  disk usage, memory, uptime and load, listening ports, service status
  (enum), last N lines of a log under `/var/log/` (path), failed systemd
  units, OS release, pending package updates, recent logins.
- A few **write actions marked "requires approval"**: restart a service from
  a fixed list, reload a web server configuration.
- The existing always-blocked command list stays as defence in depth and
  becomes editable by admins. It is presented honestly in the UI as a safety
  net against mistakes, not as the control that contains an agent.

## 15. Free-form commands (phase 3, optional)

For teams that accept the risk on specific hosts:

- Off by default; enabled per host group and per agent by an admin.
- **Every** free-form command requires web UI approval; no exceptions.
- The approver sees the exact command; the always-blocked list and
  `COMMAND_SANITIZATION` rules apply before it even reaches the queue.
- Recommended only together with tight sudo rules on the target (section 13).

## 16. Phases

### Phase 1: read-only actions

- Core refactor (section 11), host inventory, actions with `enum` / `int` /
  `path` / `pattern` parameters, agent tokens and grants, MCP server with
  `list_hosts`, `list_actions`, `run_action`, `get_run`, `list_runs`.
- Only actions with `risk = read` can be granted.
- Logging as specified in section 10: run records, `agent` log lines,
  refused calls, audit events, retention.
- Rate limits, kill switch, `MCP_ENABLED`, 64 KB output cap.
- Admin pages: Hosts, Actions, Agents, Agent Activity.
- Tests: template validation and quoting (including hostile parameter
  values), grant checks, token lifecycle (expiry, revocation, hash at rest),
  masking of results, a log line and run record for every call including
  refused ones, no token or secret in any log, and an end-to-end test against the SSH test containers
  with a real MCP client.

### Phase 1 as built

Implemented in `agent_actions.py` (templates, parameters, quoting),
`agent_service.py` (tokens, grants, limits, execution, logging),
`agent_admin.py` + templates (admin pages) and `mcp_server.py` (MCP server).
Differences from the proposal above:

- **Authentication** is a small ASGI middleware in front of the SDK's
  Streamable HTTP app instead of the SDK's `TokenVerifier`/`AuthSettings`:
  `AuthSettings` requires an OAuth issuer URL, which the app does not have,
  and the middleware also sees the caller's address, so failed token checks
  can be logged and throttled per address (`MCP_AUTH_FAILURES_PER_IP`). The
  verified agent id is passed to the tools in the ASGI scope.
- **Transport**: stateless Streamable HTTP with JSON responses (no sessions,
  no server-to-client messages). Elicitation and progress notifications are
  not needed for read-only actions; phase 2 can switch to SSE responses.
- **The core refactor (section 11) was not needed**: the MCP server reuses
  `ssh_utils` (`_try_connect`, `check_sudo`, `run_command`) and
  `security_utils` directly, so scans are unchanged.
- **Sudo**: an action with `use_sudo` runs the whole rendered command as
  `sudo -k -S -p '' sh -c '<command>'` (password on stdin) or `sudo -n sh -c`
  when the account has passwordless sudo.
- **No `MCP_ENABLED` setting**: the MCP server only runs when it is started
  (`python mcp_server.py`, or the opt-in `mcp` compose profile), and the
  kill switch stops all agent calls at run time.
- **Allowed source networks fail closed**: a token whose network restriction
  cannot be parsed is refused rather than treated as unrestricted.
- Runs left `running` when the MCP server stops are marked failed at its next
  start.

### Phase 2 as built: write actions under a deny policy

- **No per-run approval** (section 7). Write actions run when granted;
  `requires_approval`, the approval queue and `cancel_run` were dropped.
- **Deny policy**: `policy_rules` table (kind `command`/`path`, scope
  global/group/host), admin page **Deny Policy**, default rules seeded once,
  checked before connecting (rendered command and path values) and on the
  server after `readlink -f` for path parameters. Saving an action that
  conflicts with a global rule is refused.
- **`text` parameters** (one per action, sent on stdin after the sudo
  password, max 1 MiB, stored only as size and hash) and **`name_pattern`**
  for path parameters; template placeholders may follow `VAR=` and precede
  `;`.
- **Bulk runs**: `run_action_on_hosts` (a group and/or host names) runs in a
  thread pool (`AGENT_PARALLEL_HOSTS`, default 20; at most
  `AGENT_MAX_HOSTS_PER_CALL`, default 1000, hosts per call), shares one
  `batch_id`, returns a status summary with output cut per host, and is
  audited as one `run.batch` event instead of one event per host. Write actions
  on more hosts than `AGENT_ROLLOUT_CANARY_HOSTS` (2) are staged: the first
  hosts of the list run as a canary and must all succeed (and at least one
  must succeed), then waves of `AGENT_ROLLOUT_WAVE_HOSTS` (20); hosts not run
  are `skipped`, and the result carries a `rollout` object. A per agent and
  action failure budget (`AGENT_WRITE_FAILURE_LIMIT` failed changes in
  `AGENT_WRITE_FAILURE_WINDOW_MINUTES`; a change failed when its command ran
  and exited non-zero or timed out, not when the host was unreachable) stops
  a rollout between waves and pauses the action for that agent in later
  calls, until an admin resumes it (a timestamp in `app_settings`, audited). Hosts that
  are not granted or are refused by policy are listed as `refused` without
  stopping the rest. `list_groups`, and `list_hosts` with group filter and
  paging, were added for large fleets.
- **Starter actions** grew to 24 in five categories (Server health, Services,
  Logs, Docker, Docker Compose), including `server_health`, `docker_health`,
  `docker_restart_failed`, `compose_write` and `compose_apply`. Installations
  from phase 1 get the new ones once; actions an admin deleted are not
  re-created.
- **Agent Skill**: `agent_skill/subnet-whisperer/SKILL.md` (agentskills.io
  format) explains actions, refusals, untrusted output and playbooks. It is
  downloadable from the new **Agent Setup** page and served by the MCP server
  as the resource `skill://subnet-whisperer/SKILL.md`.
- **Compose guard** (section 7.1).
- **Security audit** starter actions (14, read-only, 38 starter actions in
  total): users, password policy, auditd, logging and forwarding, insecure
  services, SSH, firewall, updates, SUID files, SELinux/AppArmor, kernel
  settings, failed logins, cron. They work within the default policy
  (`getent shadow` printing names only, `sshd -T`, `iptables-save`), and the
  skill has a matching playbook.
- The policy also checks `$(...)` and backticks inside double quotes, found by
  scanning the raw command, since the tokenizer drops quote types.
- Command templates may be up to 4000 characters. Longer ones are refused
  instead of silently cut.
- **Incident investigation** (17 read-only `ir_*` starter actions, 55 in total).
  They print `REC<TAB>kind<TAB>key=value` records next to the human lines.
  The new MCP tool `analyze_batches` correlates the records of the agent's own
  batches (`ir_analysis.py`, pure Python): logins of one user or source across
  many hosts in a time window (the Subnet Whisperer login account is labelled
  `info`), password sprays and brute forces that worked, account changes on
  several hosts, hash outliers per package version, modified package files,
  items found on few hosts, and suspicious flags. It returns the distinct hashes
  for the agent to look up online itself; servers never call out. Containment
  is left to people.
- **Policy exemptions** per read action (`Action.policy_exempt_paths`): explicit
  protected paths the action may use (for example `/root/.ssh/`), shown with a
  badge and in `list_actions`; ignored for write actions; over-broad entries
  refused.
- The investigation scripts drop sudo's log lines of their own commands before
  searching the logs, since sudo logs the whole script text.
- **Operations actions** (`ops_actions.py`, 35 starter actions, 90 in total):
  NGINX sites and safe edits, status/update/re-pointing of 28 common
  monitoring and security agents, Microsoft Defender for Endpoint health, and
  fleet configuration (DNS, time servers, timezone, syslog target, CA trust,
  `/etc/hosts`, package mirror and proxy, sysctl, logrotate, login banners),
  and service TLS certificate renewal for the same key. Write actions back up, validate, apply, verify and undo their
  own change when the verification fails, so a bulk run leaves failed hosts as
  they were. Package updates use only the repositories already configured on
  the server; console-managed sensors are not updated. `sysctl_set` accepts
  only an allowlist of keys (no `kernel.core_pattern`, `kernel.modprobe`,
  ...); `logrotate_set` writes settings only, never scripts; banner text with
  terminal escapes is refused; certificate renewal never handles private keys.
- **Check actions** (`checks_actions.py`, 17 starter actions, 107 in total):
  troubleshooting from the server itself (`net_check`, `http_check`,
  `kernel_errors`, `resource_hogs`, `disk_hogs`, `service_diagnose`,
  `network_health`), hardening checks of critical services (`security_nginx`,
  `security_apache`, `security_tls_ports` probing what each port really
  accepts, `security_docker`, `security_datastores` from configuration and
  sockets only, `security_file_permissions`), and investigation
  (`ir_web_attacks`, `ir_cryptominer`, `ir_process_detail`, and
  `ir_preserve_evidence`, the only investigation action that writes: one
  root-only archive under `/var/tmp` with SHA-256 sums). `analyze_batches`
  correlates `webattack` records (one address on several web servers, exploit
  attempts answered 2xx), `miner` records, and `tls_port` flags.
- Tested end to end on Debian 12, Ubuntu 24.04 (systemd-resolved, timesyncd,
  deb822 sources), Rocky Linux 9 (NetworkManager, chrony, SELinux enforcing:
  no AVC denials from the write actions) and CentOS 7. `pkg_mirror_set` leaves
  `redhat.repo` (subscription-manager) unchanged with a warning.
- `nginx_guard.py` (pure) refuses nginx content that adds directives reaching
  outside the web server (modules, embedded code, logs or temp files outside
  their folders, serving system folders, proxying to container sockets),
  like the compose guard. The `text` parameter check `certificate` accepts
  exactly one PEM certificate. `pattern` parameters can allow an empty value.
- `analyze_batches` returns an `inventory`: per setting (DNS servers, time
  servers, timezone, syslog target, agent versions), which hosts have which
  value, with a later batch winning for the same host; plus agents missing on
  a minority of hosts and agent/Defender flags.
- Command templates may now be up to 8000 characters (the agent scripts are
  about 7000).

### Phase 3: optional extras

- Free-form commands (section 15); without approvals this would need a much
  stronger sandbox on the targets than a deny list, so it stays unlikely.
- OAuth 2.1 with an external identity provider.
- Notifications on refusals or failed batches (email or webhook).
- Stopping a running command.

## 17. Decisions and open questions

### Decided

- **No per-run approval** (phase 2): actions, grants and the deny policy are
  the controls, so agents can work across many servers.
- **Agent tokens**: admins only. Non-admin users cannot create agents.
- **Output cap for agents**: 64 KB per stream by default (`AGENT_MAX_OUTPUT_BYTES`).
- **Agent activity is always logged** (section 10), including refused calls.

### Open

1. **OAuth timing.** The SDK's authorization is OAuth-shaped. Opaque app
   tokens are simpler for self-hosted installs; confirm during phase 1 that
   common MCP clients accept a static bearer token for a remote server, and
   decide whether OAuth moves earlier.
2. ~~Parallel group runs~~: decided, a separate pool per bulk call in the MCP
   process (`AGENT_PARALLEL_HOSTS`).

## 18. Why not just expose "run command" with a blocklist

It is the smallest thing to build, and it is unsafe. The current filter was
written to catch mistakes; the code and README say it is not a security
boundary. Anything that can start a program can start an interpreter, and an
interpreter can do everything the account can do. A list of forbidden words
cannot enumerate that. The approach in this document (fixed actions, typed
parameters, grants, a deny policy checked on the rendered command and on the
server, and least privilege on the target) limits the agent to what an admin has explicitly
decided is acceptable.
