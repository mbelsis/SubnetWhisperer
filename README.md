# Subnet Whisperer

![Subnet Whisperer Logo](generated-icon.png)

A web-based tool for scanning subnets, running commands over SSH and analysing the results, with multi-threaded scanning, encrypted credential storage, scheduled scans and server profiling.

## Features

- **User Authentication**: login-protected interface with admin and non-admin roles
- **Subnet Scanning**: scan IPv4 and IPv6 addresses, CIDR subnets and ranges in parallel
- **SSH Connection**: password or private-key authentication (with or without a key passphrase), sudo with or without a password, on a configurable port
- **Command Execution**: run custom commands or predefined templates, with a best-effort command filter
- **Server Profiling**: collect basic or detailed information about remote servers
- **Result Analysis**: view and filter scan results with charts and statistics
- **Export**: CSV (protected against spreadsheet formula injection), JSON or PDF
- **Scheduled Scans**: recurring scans run by a background scheduler
- **Agent Access (MCP)**: AI agents check and fix servers (health, troubleshooting, services, logs, Docker, Docker Compose, security audit and hardening checks, incident investigation, fleet-wide configuration) through admin-defined actions on an MCP server, limited by grants and a deny policy, without ever seeing SSH credentials; includes an Agent Skill (see [MCP.md](MCP.md))
- **What you can ask your agent**: a plain-language guide for non-technical users, organised by goal (audit security, investigate a break-in, fix problems, change a setting on many servers, renew certificates), with example requests and what the agent will never do: [docs/what-you-can-ask.md](docs/what-you-can-ask.md)
- **Encrypted Credential Storage**: SSH passwords, keys, key passphrases and sudo passwords are encrypted with Fernet
- **Multiple Credential Sets**: saved credential sets are tried in priority order
- **Customizable Theme**: dark and light mode

## Quick Start

Pick one of the two ways below. Both give you the web app with a SQLite database stored in `instance/`.

### A. Docker (recommended)

Requires Docker with the Compose plugin.

```bash
git clone https://github.com/mbelsis/SubnetWhisperer.git
cd SubnetWhisperer
cp .env.example .env                 # optional settings; the defaults work
./docker-start.sh                    # or: make run   (builds the image on first run)
```

Open http://localhost:5000. On **macOS**, port 5000 is used by the AirPlay Receiver: add `HOST_PORT=5050` to `.env` and open http://localhost:5050 instead.

Get the first admin password (user `admin`):

```bash
cat instance/initial_admin_password
# or: docker compose logs web | grep "initial admin"
```

### B. Local Python install (Linux and macOS)

Requires Python 3.11 or newer (`python3 --version`; on macOS install it with `brew install python@3.12`).

```bash
git clone https://github.com/mbelsis/SubnetWhisperer.git
cd SubnetWhisperer
./setup.sh                           # or: PYTHON=python3.12 ./setup.sh
source .venv/bin/activate
set -a; . ./.env; set +a             # load your settings
python main.py                       # macOS: PORT=5050 python main.py
```

Open http://127.0.0.1:5000 (or the port you chose). The first admin password is printed by `setup.sh` and saved in `instance/initial_admin_password`.

### Then

1. Log in as `admin` with that password. You are asked to choose a new password (at least 8 characters); the `initial_admin_password` file is deleted automatically afterwards.
2. Follow the [Usage Guide](#usage-guide): add credentials, create a template, run a scan.

## System Requirements

- Python 3.11 or newer
- SQLite (default) or PostgreSQL
- Basic understanding of SSH and network operations

## Project Structure

```
SubnetWhisperer/
├── app.py                    # Flask application and routes
├── main.py                   # Development entry point (python3 main.py)
├── models.py                 # Database models (User, ScanSession, ScheduledScan, ...)
├── forms.py                  # Flask-WTF form definitions
├── encryption_utils.py       # Fernet key management and credential encryption
├── security_utils.py         # Command filter and sensitive-data masking
├── ssh_utils.py              # SSH connections, host-key policy, scan workers
├── subnet_utils.py           # IPv4/IPv6 subnet, range and CSV parsing
├── scheduler.py              # Background scheduler for recurring scans
├── mcp_server.py             # MCP server for AI agents (separate process, python mcp_server.py)
├── agent_actions.py          # Action templates: typed parameters, validation, quoting
├── agent_service.py          # Agent tokens, grants, limits, execution and agent logging
├── agent_admin.py            # Admin pages: agents, hosts, actions, deny policy, setup, Agent Activity
├── compose_guard.py          # Refuses agent compose edits that add host access
├── ir_actions.py             # Incident-investigation starter actions (read-only)
├── checks_actions.py         # Troubleshooting, service hardening and more investigation actions
├── ir_analysis.py            # Correlates investigation results across hosts (analyze_batches)
├── agent_skill/subnet-whisperer/SKILL.md  # Agent Skill template (downloadable, also an MCP resource)
├── MCP.md                    # Agent access guide
├── docs/what-you-can-ask.md  # What agents can do, in plain words
├── audit.py, retention.py    # Audit trail and retention clean-up
├── run_migrations.py         # Creates/updates the schema explicitly (non-zero exit on failure)
├── migrations/               # Schema sync (adds missing tables and columns)
├── static/
│   ├── css/                  # Custom styling and dark/light theme
│   └── js/                   # Page scripts (common helpers, scan, results, theme)
├── templates/                # Jinja2 HTML templates
├── tests/                    # Unit smoke tests and Docker SSH integration tests
│   └── e2e/                  # Agent access end to end: lab, run.sh, optional VMs
│   ├── test_app.py
│   ├── test_docker_integration.py
│   ├── run_docker_integration.py
│   ├── docker-compose.integration.yml
│   ├── docker/               # SSH target images and test-only keys
│   └── README.md
├── instance/                 # Runtime data, created on first start, NOT in git
│   ├── subnet_whisperer.db   #   SQLite database (default)
│   ├── .encryption_key       #   Fernet key (if ENCRYPTION_KEY is not set): back it up
│   ├── .secret_key           #   Session secret (if SESSION_SECRET is not set)
│   ├── known_hosts           #   SSH host keys recorded by the TOFU policy
│   └── initial_admin_password  # First admin password (only if ADMIN_PASSWORD was unset)
├── logs/                     # Application logs (subnet_whisperer.log, mcp_server.log)
├── Dockerfile                # Multi-stage image, runs gunicorn
├── docker-compose.yml        # SQLite and PostgreSQL deployments
├── docker-start.sh           # Compose wrapper (SQLite or postgres)
├── .dockerignore
├── Makefile                  # Docker shortcuts (run `make` for help)
├── setup.sh                  # Local installation script
├── .env.example              # Documented configuration variables
├── pyproject.toml            # Project metadata and dependencies
├── uv.lock                   # Pinned dependency versions
├── TESTING.md                # Testing guide
└── .replit, replit.nix       # Replit configuration
```

## Installation

### Prerequisites

- Python 3.11 or newer, with pip
- Windows only: Microsoft Visual C++ 14.0 or newer may be needed for some dependencies

### Option 1: Setup Script (Linux and macOS)

```bash
./setup.sh                      # uses python3
PYTHON=python3.12 ./setup.sh    # or choose the interpreter
```

The script:
- checks for Python 3.11+ and stops with a clear error on older versions
- uses the active virtualenv, or creates and uses `.venv/` (system and Homebrew Pythons refuse global `pip install`)
- installs the dependencies (exact versions from `uv.lock` if `uv` is installed, otherwise the ranges in `pyproject.toml`)
- creates `instance/` and `logs/`
- creates `.env` from `.env.example` if it doesn't exist and appends a `SESSION_SECRET` if one is missing. An existing `.env` is never overwritten, and existing values are never changed
- creates or updates the database schema (`run_migrations.py`), creates the first admin account, and stops with an error if anything fails

It is safe to run again, for example after pulling a new version.

### Option 2: Manual Installation

```bash
python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
# with uv (exact versions from uv.lock):
uv export --frozen --no-dev --no-emit-project --no-hashes -o requirements.txt && pip install -r requirements.txt
# or, without uv, install the dependencies listed in pyproject.toml:
pip install "email-validator>=2.2.0" "flask-wtf>=1.2.2" "flask>=3.1.0" "flask-sqlalchemy>=3.1.1" \
    "gunicorn>=23.0.0" "pandas>=2.2.3" "paramiko>=3.5.1" "psycopg2-binary>=2.9.10" "wtforms>=3.2.1" \
    "flask-login>=0.6.3" "matplotlib>=3.10.1" "sqlalchemy>=2.0.40" "bcrypt>=4.3.0" "cryptography>=44.0.2"

mkdir -p instance logs
python run_migrations.py   # optional: the schema is also synced when the app starts
```

## Running the Application

### Development server

```bash
source .venv/bin/activate
python main.py
```

`main.py` starts Flask's development server (the database schema is created or updated automatically when the app is imported) on `FLASK_HOST` (default `127.0.0.1`) and `PORT` (default `5000`), so it is only reachable from the local machine by default. Debug mode (the Werkzeug debugger) is enabled only with `FLASK_DEBUG=true`. Never enable it on an address other people can reach: the debugger allows remote code execution.

The app does not read `.env` by itself. To use it outside Docker, export it first:

```bash
set -a; . ./.env; set +a
python main.py
```

If port 5000 is busy (on macOS it is used by the AirPlay Receiver), choose another: `PORT=5050 python main.py`.

### Production (gunicorn)

```bash
gunicorn --bind 0.0.0.0:5000 --workers 1 --threads 4 main:app
```

Use one worker per instance: each process starts its own scheduler (see [Scheduled Scans](#scheduled-scans)). Put a TLS-terminating reverse proxy in front and set `SESSION_COOKIE_SECURE=true`.

### First Login

On first start (when the database has no users) an `admin` account is created:

- The password is the value of `ADMIN_PASSWORD`, if it is set when the database is first created.
- Otherwise a random password is generated. It is logged once at WARNING level and written to `instance/initial_admin_password` (mode 600):
  ```bash
  cat instance/initial_admin_password
  ```

Either way, you must change the password at first login: until you do, every page redirects to **Change Password**. Passwords must be at least 8 characters. Once an admin has changed the password, `instance/initial_admin_password` is deleted automatically.

Only a bcrypt hash of each user's password is stored, in the `users` table of the database. Lost the admin password? Another admin can reset it on **User Management**; if there is no other admin, stop the app, delete the database (`instance/subnet_whisperer.db`, which also deletes scans, templates, schedules and saved credentials), and start again to get a new first-run password.

## Docker Deployment

### Docker Compose (recommended)

```bash
cp .env.example .env      # then edit .env
./docker-start.sh         # SQLite
./docker-start.sh postgres  # PostgreSQL (POSTGRES_PASSWORD must be set)
```

Or with Make (run `make` on its own to list the targets):

```bash
make build          # Build the image
make run            # Run with SQLite
make run-postgres   # Run with PostgreSQL (needs POSTGRES_PASSWORD)
make stop           # Stop all containers
make clean          # Remove this project's containers, networks and volumes (including the PostgreSQL data volume)
make prune          # Host-wide 'docker system prune', asks for confirmation first
```

The Makefile uses `docker compose`. For the legacy binary run `make COMPOSE=docker-compose <target>`.

Compose reads `.env` from the project folder and passes these variables to the app: `ENCRYPTION_KEY`, `FLASK_SECRET_KEY` (legacy, no default), `SESSION_SECRET`, `ADMIN_PASSWORD`, `SESSION_COOKIE_SECURE`, `COMMAND_SANITIZATION`, `SSH_HOST_KEY_POLICY`, `MAX_SCAN_IPS`, `MAX_CONCURRENCY`, `START_SCHEDULER`, `ALLOWED_SCAN_NETWORKS`, `TRUSTED_PROXY_COUNT`, `LOGIN_MAX_FAILURES_PER_USER`, `LOGIN_MAX_FAILURES_PER_IP`, `LOGIN_LOCKOUT_MINUTES`, `SQLITE_WAL` and `DATABASE_URL`. Empty values count as unset.

- **Port binding**: the app is published on `127.0.0.1` only (`HOST_BIND`, default `127.0.0.1`), because it speaks plain HTTP and SSH passwords and keys are entered in it. To reach it from other machines, put an HTTPS reverse proxy in front (and set `SESSION_COOKIE_SECURE=true` and `TRUSTED_PROXY_COUNT=1`), or set `HOST_BIND=0.0.0.0` on a network you trust.

- **Encryption key**: if `ENCRYPTION_KEY` is not set, the app creates `instance/.encryption_key` in the bind-mounted `./instance` folder on first start. Back it up.
- **PostgreSQL**: the `postgres` profile takes `POSTGRES_USER` (default `postgres`), `POSTGRES_PASSWORD` (required) and `POSTGRES_DB` (default `subnet_whisperer`) and builds `DATABASE_URL` from them. The database port is **not** published on the host; only the app container can reach it. Use a password without URL-special characters (`@ : / ? #`).

The app is available at http://localhost:5000, or on the port set with `HOST_PORT` in `.env` (for example `HOST_PORT=5050` on macOS, where port 5000 is used by the AirPlay Receiver). To follow the logs: `docker compose logs -f web`. To stop: `make stop` or `docker compose down`.

### Docker directly

```bash
docker build -t subnet-whisperer .
docker run -p 5000:5000 \
  -e ENCRYPTION_KEY="<fernet key>" \
  -e DATABASE_URL="postgresql://user:password@host/dbname" \
  -v "$(pwd)/instance:/app/instance" \
  -v "$(pwd)/logs:/app/logs" \
  subnet-whisperer
```

### Docker Image

- Multi-stage build on `python:3.11-slim`. Compilers and `-dev` headers are used only in the build stage; the runtime image contains the virtualenv, `openssh-client` and the app code.
- Dependencies are installed at the exact versions pinned in `uv.lock`.
- `tests/` (including its test-only SSH key), `instance/`, `.env` and docs are excluded by `.dockerignore`.
- Runs as the non-root user `appuser` (uid 1000) with gunicorn on `0.0.0.0:5000`, 1 worker and 4 threads, without `--reload`.

### Persistent Storage

- `instance/` (bind mount): SQLite database, `.encryption_key`, `.secret_key`, `known_hosts`, `initial_admin_password`
- `logs/` (bind mount): application logs
- PostgreSQL data: the named volume `postgres_data`

On Linux, the container user (uid 1000) must be able to write to `./instance` and `./logs`. If your host user has a different uid, run `sudo chown -R 1000:1000 instance logs`.

## Configuration

All settings are environment variables. [.env.example](.env.example) documents each one. The **Settings** page in the app shows the values the running instance is using (read-only).

| Variable | Default | Purpose |
|---|---|---|
| `ENCRYPTION_KEY` | unset | Fernet key for stored credentials (see [Encryption Key](#encryption-key)) |
| `FLASK_SECRET_KEY` / `SECRET_KEY` | unset | Legacy encryption-key derivation only |
| `SESSION_SECRET` | `instance/.secret_key` | Flask session signing secret |
| `ADMIN_PASSWORD` | random | First admin password (first start only) |
| `DATABASE_URL` | `sqlite:///instance/subnet_whisperer.db` | SQLAlchemy database URL |
| `FLASK_DEBUG` | `false` | Werkzeug debugger (`main.py` only) |
| `FLASK_HOST` | `127.0.0.1` | Bind address (`main.py` only) |
| `PORT` | `5000` | Port (`main.py` only) |
| `HOST_PORT` | `5000` | Host port published by docker compose |
| `HOST_BIND` | `127.0.0.1` | Host address docker compose publishes on |
| `SESSION_COOKIE_SECURE` | `false` | Send the session cookie over HTTPS only |
| `TRUSTED_PROXY_COUNT` | `0` | Number of reverse proxies whose `X-Forwarded-*` headers are trusted |
| `LOGIN_MAX_FAILURES_PER_USER` | `5` | Failed logins per username before it is locked out for a while |
| `LOGIN_MAX_FAILURES_PER_IP` | `20` | Failed logins per client address before it is locked out for a while |
| `LOGIN_LOCKOUT_MINUTES` | `15` | Window for the two limits above |
| `COMMAND_SANITIZATION` | `enabled` | Command filter mode (`enabled` or `disabled`) |
| `SSH_HOST_KEY_POLICY` | `tofu` | `tofu`, `reject` or `warn` |
| `SSH_KNOWN_HOSTS_FILE` | `instance/known_hosts` | Known-hosts file used by the app |
| `SSH_COMMAND_TIMEOUT` | `60` | Per-command timeout in seconds |
| `SSH_CONNECT_TIMEOUT` | `10` | SSH connect, banner and auth timeout in seconds |
| `SSH_MAX_OUTPUT_BYTES` | `1048576` | Output kept per stream per command (truncated beyond this) |
| `MAX_SCAN_IPS` | `65536` | Maximum IP addresses per scan |
| `MAX_CONCURRENCY` | `100` | Maximum concurrent connections per scan (minimum 1) |
| `ALLOWED_SCAN_NETWORKS` | unset | Networks any scan may target (CIDR/addresses/ranges); unset = any |
| `SQLITE_WAL` | `true` | SQLite WAL journaling (set `false` on filesystems without support) |
| `LOG_TO_FILE` | `true` | Also write logs to a rotating file |
| `LOG_FILE` | `logs/subnet_whisperer.log` | Log file path |
| `LOG_MAX_BYTES` / `LOG_BACKUP_COUNT` | `10485760` / `5` | Rotate the log file at this size; keep this many old files |
| `SCAN_RETENTION_DAYS` | `0` | Delete finished scans older than this many days (`0` = keep forever) |
| `AUDIT_RETENTION_DAYS` | `0` | Delete audit events older than this many days (`0` = keep forever) |
| `ACTION_RUN_RETENTION_DAYS` | `0` | Delete finished agent runs older than this many days (`0` = keep forever) |
| `MCP_HOST` / `MCP_PORT` | `127.0.0.1` / `8765` | Where the MCP server listens (`python mcp_server.py`) |
| `MCP_ALLOWED_HOSTS` | *(empty)* | Host names the MCP server answers to (e.g. `mcp.example.com,mcp.example.com:*`). Empty: localhost only when bound to localhost, any host otherwise (every request still needs a token) |
| `AGENT_MAX_OUTPUT_BYTES` | `65536` | Output returned to an agent per stream (stdout, stderr) |
| `MCP_AUTH_FAILURES_PER_IP` | `20` | Failed token checks from one address before it is refused for 15 minutes |
| `DOCKER_LOG_MAX_SIZE` / `DOCKER_LOG_MAX_FILE` | `10m` / `5` | Size limit of the containers' own Docker logs |
| `START_SCHEDULER` | `true` | Set to `false` to disable the background scheduler |
| `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB` | `postgres`, required, `subnet_whisperer` | docker compose `postgres` profile |

## Database Setup

Subnet Whisperer uses SQLAlchemy, so the same code runs on SQLite (default, a file in `instance/`) or PostgreSQL.

To use your own PostgreSQL server:

1. Create a database and user:
   ```bash
   sudo -u postgres psql
   postgres=# CREATE DATABASE subnet_whisperer;
   postgres=# CREATE USER myuser WITH ENCRYPTED PASSWORD 'mypassword';
   postgres=# GRANT ALL PRIVILEGES ON DATABASE subnet_whisperer TO myuser;
   postgres=# \q
   ```
2. Set `DATABASE_URL`:
   ```bash
   export DATABASE_URL="postgresql://myuser:mypassword@localhost/subnet_whisperer"
   ```
3. Run `./setup.sh` (or `python3 run_migrations.py`). The schema is also created or updated automatically when the app starts.

## Usage Guide

A typical first session: log in, (admin) save your SSH credentials as credential sets, create a command template, run a scan, look at the results, then schedule it.

### 1. Log In and Manage Users

- Log in with your username and password. New users must change their password at first login.
- **Change Password** is in the user menu (top right).
- **User Management** (admin only, in the user menu): create users, optionally with admin rights; reset a user's password (they must change it at next login, and their open sessions are signed out); delete users (not yourself, and not the last admin).

See [Authentication and Roles](#authentication-and-roles) for what admins and other users can do.

### 2. SSH Authentication Options

Every combination of login method and sudo is supported:

| SSH login | Sudo on the target | What to enter |
|---|---|---|
| Password | needs a password | username, SSH password, **sudo password** |
| Password | no password (`NOPASSWD`) | username, SSH password (leave sudo password empty) |
| Private key | needs a password | username, private key, **sudo password** |
| Private key | no password (`NOPASSWD`) | username, private key |
| Private key with a passphrase | either | as above, plus the **key passphrase** |
| any | no sudo rights | works; `sudo` commands fail and root-only details are skipped |

- **Private keys**: Ed25519, RSA, ECDSA and DSA, in OpenSSH (`-----BEGIN OPENSSH PRIVATE KEY-----`) or PEM format. Paste the whole private key, including the BEGIN/END lines. If the key has a passphrase, enter it in **Key Passphrase**; if you forget, the scan fails with "Private key is passphrase-protected; enter the key passphrase".
- **Sudo password**: used only when sudo actually asks for one. With `NOPASSWD` sudo it is never sent.
- **Root access without sudo** (saved credential sets, **Root access** field): when the login account is not in sudoers, choose how commands that need root run:

  | Root access | How | Password field |
  |---|---|---|
  | `sudo` (default) | `sudo -n`, or `sudo -S` with the password on stdin | sudo password (optional) |
  | `dzdo` | Centrify DirectAuthorize, like sudo | dzdo password (optional) |
  | `doas` | `doas -n`: needs a `permit nopass` rule (doas reads passwords only from a terminal) | none |
  | `su` | `su root -c` with the **root password**, typed into a terminal after su's prompt and never logged | root password |
  | `none` | never: agent actions that need root are refused on hosts that only have this set; scan lines starting with `sudo ` run as the user, marked "ran without root" | none |

  In scans, write commands as `sudo …` as usual: with another method the rest of the line runs as root that way (`sudo` options such as `-u` need the sudo method). With `su`, a command's error output comes back mixed into its normal output (one terminal). Limit `su` sets to few hosts with **Usable on**: the root password is the most valuable secret here. PowerBroker (`pbrun`) is not supported: its prompts are site-specific.
- **Port**: the SSH port (default 22).
- The SSH, sudo and key passphrases are never shown in results, exports or logs.

### 3. Save Credential Sets (admin)

On **Credentials**, click **Add New Credential Set** and enter: username; authentication type (password or SSH key); the password, or the private key and its optional passphrase; an optional sudo password; a priority (higher is tried first); and a description.

- Secrets are encrypted in the database (see [Where Credentials Are Stored](#where-credentials-are-stored)). They are never shown again: when you edit a set, leave the secret fields blank to keep the stored values. If you paste a new key, also enter its passphrase (blank means the new key has none).
- A scan can use **one** set, or **all** sets: each host is then tried with every set in priority order until one logs in. This is useful when different servers use different accounts.
- **Allowed networks** (optional): with password authentication, the password is sent to whichever SSH server answers, and a host seen for the first time is trusted automatically (TOFU). A rogue or compromised machine in a scanned range could therefore collect every password that is tried against it, and the sudo password. Limit each set to the networks where its account actually exists: the set is then never tried against other hosts. Prefer SSH keys, which are never revealed to the server.
- A set that is used by a schedule can't be deleted until the schedule is changed. A set that is the only one of a host can't be deleted either; on hosts that have other sets, it is just taken off their list.
- **Deny policy** (AI Agents › Deny policy): commands and paths that agents, scans or both may never use, on all hosts, hosts with a tag, one host or a list of hosts. Scan commands that match are blocked per host and shown as blocked. A tag can be **protected** (shield button on Hosts › Tags): its hosts are never scanned, scheduled or reached by agents, even when their address is typed.
- **Usable on**: all hosts (default), or only Host Repository hosts with some tags. A set limited to tags is only sent to hosts that have one of them (and are inside its allowed networks), for scans and AI agents alike: a database password is then never tried on a web server. A typed address that is a repository host counts as that host; other addresses never get the set. A host can't be given a set its tags don't allow, and a tag that limits a set can't be deleted (that would let the set be used everywhere).
- **Hosts** in the Host Repository have an ordered list of credential sets (for example a personal admin account, then a break-glass account). Scans and agents try them in that order, starting with the one that worked last time. Set the list on the host's page, or in bulk on the Hosts list.

### 4. Create Command Templates

**Templates** lists reusable command lists that anyone can use in a scan. Admins can create them (name, description, one command per line), edit them (pencil button, then **Update Template**) and delete them. Names must be unique. Commands from a template run first, followed by any custom commands entered on the scan form.

### 5. Run a Scan

Open **Scan**:

1. **Targets**: choose **hosts from the Host Repository** or **addresses I type**.
   - **Hosts**: all hosts, hosts with some tags (any or all of them), or hosts by name (paste a list), optionally **except** hosts with some tags (for example `dont-touch`). A live line shows "These commands will run on N hosts", which hosts, how many disabled hosts were left out, and a link to the list. Each host is reached on its own SSH port. Admins can tick **Use each host's own credential sets** (and optionally "if they fail, also try the other saved sets"); other users type credentials as usual.
   - **Addresses**: one per line or comma-separated. Single addresses (`192.168.1.10`, `2001:db8::5`), CIDR subnets (`192.168.1.0/24`, `2001:db8::/120`) or ranges (`192.168.1.1-192.168.1.10`, the short form `192.168.1.1-10`, or `2001:db8::1-2001:db8::20`). Click **Validate Subnets** to see how many addresses will be scanned, a sample, and any invalid entries. Or use the **CSV Import** tab: upload a CSV with a column named `ip`, `ip_address`, `subnet`, `address` or `network` (otherwise the first column is used); the addresses are loaded into the form for review, and invalid rows are reported.
2. **Credentials**: enter them manually (see [SSH Authentication Options](#2-ssh-authentication-options)) or, as an admin, tick **Use Saved Credential Sets** and pick one set or all of them.
3. **Commands**: pick a template and/or type custom commands, one per line. To run a command as root, start it with `sudo`, for example `sudo cat /var/log/syslog`. The [command filter](#command-filtering) rejects dangerous commands and, by default, pipes, redirects and chaining (`|`, `>`, `;`, `&&`); rejected commands are shown as **Blocked** in the results and are not run.
4. **Server information**: tick **Collect Server Information** for the basic profile, and also **Collect Detailed Server Profile** for the detailed one (see below).
5. **Concurrency** (hosts scanned at the same time, 1 to `MAX_CONCURRENCY`) and **Port**, then **Start Scan**.

A progress dialog shows how many hosts are done. You can close it: the scan keeps running on the server. When it finishes, click **View Results**.

Each command runs with a time limit (`SSH_COMMAND_TIMEOUT`, default 60 seconds) and its output is capped (`SSH_MAX_OUTPUT_BYTES`, default 1 MB per stream). Commands are run in a non-interactive session, so commands that wait for input (editors, `top`, prompts) time out. A single scan can include at most `MAX_SCAN_IPS` addresses (default 65536).

### Server Information Collection

- **Basic**: hostname, OS, kernel, CPU, memory, disk usage, network interfaces, uptime.
- **Detailed**: also DNS configuration, running services, listening network connections, network cards, default gateway, virtualization, login accounts, load average, installed packages (first 100; dpkg, rpm or apk) and firewall rules.

Firewall rules (`iptables`/`nft`) and hardware details (`lshw`) need root: they are read through sudo when the account has sudo rights (with or without a sudo password); otherwise those sections stay empty. Running services need systemd (or OpenRC/`service`). Sections whose tools are missing on a host are shown as not available.

### 6. View and Export Results

Open **Results**:

- The **Recent Scans** table lists every scan session with its status (running, completed or failed) and success and failure counts. Click a session to see its hosts.
- Filter hosts by status or sudo access, or search. Click the eye button to open a host's details:
  - **Commands**: each command with its exit code, output and errors. Blocked commands are marked **Blocked**.
  - **Server Info**: the collected profile.
  - **Errors**: connection or authentication errors.
- **Export** the session as **CSV** (one row per host), **JSON** (everything, including command output and server info) or **PDF** (summary charts and the first 20 hosts).
- Admins can delete finished scans.

Times are stored in UTC and shown in your browser's local time.

### 7. Schedule Recurring Scans (admin)

On **Schedules**, click **New Schedule** and fill in:

- **Name and targets**: hosts from the Host Repository (all, by tag, or by name, with "except" tags) or addresses, as on the scan page. A schedule keeps the **selection**, not a list: a host tagged `web` today is included in tonight's run.
- **Credentials**: each host's own credential sets (for Host Repository targets), username and password or key (with optional passphrase), **or** a saved credential set. Optionally a sudo password and the SSH port (addresses only: hosts use their own port).
- **Commands**: a template and/or custom commands, plus the server-information options and concurrency.
- **Frequency**: hourly, daily, weekly, monthly (same day each month) or every N minutes (custom, minimum 5).
- **Start and end dates, in UTC.** The first run happens at the start date. The end date is optional, and a schedule whose end date has passed cannot be activated.

The schedule list shows each schedule's next run. Use the buttons to view, edit, deactivate/activate (pause and play icons) or delete a schedule. Each run appears as a normal scan session on **Results**.

The scheduler runs in the background inside the web process and checks for due schedules every 60 seconds. It starts with the app unless `START_SCHEDULER=false`. Each run is claimed atomically in the database, so even if several processes run a scheduler, a schedule is not run twice. The default single-worker gunicorn setup is still recommended. If the app was down when runs were due, the missed runs are skipped (not replayed) and the schedule continues at its next regular time.

### 8. Settings

**Settings** shows the configuration the running instance uses: command-filter mode, host-key policy, timeouts, limits, scheduler status, database type and where the encryption key comes from. It is read-only: settings are environment variables (see [Configuration](#configuration)), and changes need a restart. The theme (light or dark) is switched with the button in the navigation bar.

### 9. Agent Access (MCP)

AI agents (Claude Code, Claude Desktop or any MCP client) can check and fix your servers through Subnet Whisperer's **MCP server**, without ever seeing an SSH password, key or sudo password. Think of it as a PAM broker for agents:

- **Actions** are the only commands an agent can run. An admin writes them as command templates with typed parameters; the agent picks one and fills in the values. 107 starter actions are included, created disabled:
  - server health, disk, memory, services and logs;
  - **troubleshooting** from the server itself: can it reach a host and port (DNS, route, refused or dropped, TLS certificate), check a URL with timings, kernel errors (out of memory, disk and filesystem errors, hardware), what uses CPU, memory and I/O, what fills a disk (including deleted files still held open), why a service fails, network counters;
  - Docker container health, logs and restarting failed containers;
  - safe Docker Compose read, edit and apply;
  - a **security audit**: users and empty passwords, password policy, auditd, logging and log forwarding, insecure services (telnet, ftp, ...), SSH settings, firewall, updates, SUID files, SELinux/AppArmor, kernel settings, failed logins and cron; plus **hardening checks of critical services**: nginx and Apache (version shown, TLS versions and ciphers, security headers, folder listings, hidden files, risky modules), the TLS versions and ciphers every listening port really accepts, the Docker daemon and containers (API without TLS, privileged containers, mounted Docker socket), databases and caches reachable without a password (MySQL/MariaDB, PostgreSQL, Redis, MongoDB, Elasticsearch, Memcached), and system file permissions;
  - **fleet operations** for admins of large networks, each change backed up, verified and undone by the action itself if the check fails:
    - **NGINX**: list sites and ports, add a server block on another port, enable or disable a site, with `nginx -t` and a reload;
    - **agents**: status and version of 28 common agents (Wazuh, Zabbix, Nagios NRPE, Elastic Beats and Agent, Splunk, Datadog, Defender, CrowdStrike, SentinelOne, ...); update an agent only where it is older than a given version, then restart it and check it is connected; point agents to a new manager;
    - **Microsoft Defender for Endpoint** health: real-time protection, cloud, network protection, signature age, PUA protection, weekly scan;
    - **DNS, time servers, timezone, syslog/SIEM target, internal CA certificates and `/etc/hosts`** on all servers at once;
    - **package mirror and proxy**, **kernel settings** (sysctl), **log rotation** and **login banners**;
    - **service TLS certificates**: list them with days left, and renew one (same key) with a configuration test, reload and a check of what the port serves.

    For example: *"move all Linux servers to the new DNS servers 10.1.1.10 and 10.1.1.11"*. Then `analyze_batches` shows which servers still have the old setting.
  - **incident investigation** (read-only) to find break-ins across many servers: suspicious processes and network sockets, backdoor users and SSH keys, persistence, kernel modules, web shells, modified packages and binary hashes, log, audit and firewall tampering, logins, attacks in web server logs (SQL injection, traversal, Log4Shell, web shells, scanners, brute force), cryptominers, one process in depth; and `ir_preserve_evidence` saves volatile evidence with hashes before anything is cleaned up. The `analyze_batches` tool correlates the results: the same user or address logging in to many servers within minutes, one address attacking several web servers, brute forces that worked, binaries whose hash differs from the other servers, things found on only a few servers. The agent reports, people decide.
- **Hosts** (one shared Host Repository, filled by hand, from CSV or by discovery, and kept current by **Sync**: a button or a daily/weekly schedule re-checks the hosts and the saved networks and proposes new hosts, hosts not answering and OS changes for an admin to apply) and **tags** define where agents may work. Network and OS tags are set automatically. **Tokens** identify each agent. **Grants** say which actions an agent may run on which tags, including write actions.
- A **deny policy** lists commands and paths no agent may ever use, globally, per group or per host, for example `reboot`, `docker system prune`, `/etc/shadow` or `/root/`.
  - Paths are checked again on the server after following symlinks.
  - A read action can be given explicit **policy exemptions** for the protected paths it needs (for example `authorized_keys` for the investigation actions).
  - Compose edits that would add host access, such as privileged mode or host mounts, are refused.
  - NGINX edits that reach outside the web server, such as a log file in `/etc/cron.d/` or a proxy to the Docker socket, are refused.
- **Bulk runs**: one call can run an action on a whole group of servers in parallel. There is no per-run approval: control comes from the rules above.
- **Staged rollout**, enforced by the server for write actions: a canary of the first hosts must succeed before the others start, then waves; a rollout stops when changes keep failing, and an action that fails repeatedly is paused for that agent until an admin resumes it. See [MCP.md, 6.5](MCP.md#65-staged-rollout-on-many-servers).
- **Agent Skill**: [`agent_skill/subnet-whisperer/SKILL.md`](agent_skill/subnet-whisperer/SKILL.md) teaches agents the workflow, the safety rules and playbooks. Download it from **AI Agents › Connect an agent** or let agents read it from the MCP server.
- Every call and every refusal is logged (**Agent Activity**, the audit log, `logs/mcp_server.log`). A **kill switch** stops all agents at once.

```bash
docker compose --profile mcp up -d web mcp          # start the MCP server on 127.0.0.1:8765
claude mcp add --transport http subnet-whisperer http://127.0.0.1:8765/mcp \
  --header "Authorization: Bearer swa_..."           # connect Claude Code with an agent token
```

**In plain words: [What you can ask your AI agent to do](docs/what-you-can-ask.md)**, with example requests for auditing, investigating and changing servers.

**Full guide: [MCP.md](MCP.md)**. It covers how it works, creating tokens and giving them to agents, writing actions, allowing write commands, the deny policy, the Agent Skill, what agents can and cannot do, and settings.

### Where Credentials Are Stored

| What | Where | How |
|---|---|---|
| App user passwords (including `admin`) | `users` table in the database | bcrypt hash only |
| First admin password (generated) | `instance/initial_admin_password`, mode 600 | plain text, deleted after the first password change |
| SSH passwords, private keys, key passphrases, sudo passwords (credential sets and schedules) | database | encrypted with Fernet |
| Encryption key for the above | `ENCRYPTION_KEY` or `instance/.encryption_key` | **back it up**, never commit it |
| Passwords typed on the scan form | memory only, for that scan | not stored |
| SSH host keys (TOFU) | `instance/known_hosts` | plain text (public keys) |

The database is `instance/subnet_whisperer.db` by default, or the PostgreSQL database in `DATABASE_URL`.

## Security

Subnet Whisperer stores SSH credentials and runs commands on remote hosts. Run it on a trusted network, behind TLS, and give admin rights only to people who should be able to use every stored credential.

### Authentication and Roles

- All pages require login (Flask-Login, bcrypt password hashes, 8 characters to 72 bytes).
- Failed logins are throttled: after `LOGIN_MAX_FAILURES_PER_USER` failures for a username, or `LOGIN_MAX_FAILURES_PER_IP` from one address, within `LOGIN_LOCKOUT_MINUTES`, further attempts get HTTP 429 until the window passes. The counters are kept in memory (per process). Behind a reverse proxy set `TRUSTED_PROXY_COUNT`, otherwise all clients share the proxy's address.
- The first admin's password comes from `ADMIN_PASSWORD` or is generated (see [First Login](#first-login)). A password change is forced at first login.
- **Admins** can: manage users; view and manage credential sets (`/credentials` and the credential API); use saved credential sets in scans; create, edit, activate and delete schedules; create, edit and delete command templates; delete scans.
- **Non-admins** can: run scans with manually entered credentials; view results and exports **of their own scans only** (admin and scheduled scans may contain output gathered with saved credentials); list templates and use them in scans; change their own password. They cannot scan loopback, link-local, multicast or reserved addresses.
- `ALLOWED_SCAN_NETWORKS` limits the targets of every scan, including admin and scheduled scans. Without it, any logged-in user can make the server open SSH connections to any address and port it can reach, which also reveals which ports are open there.
- CSRF protection covers all forms and AJAX requests. Tokens last as long as the session.
- Logout is a POST request with a CSRF token. Session cookies are `SameSite=Lax`, and `Secure` when `SESSION_COOKIE_SECURE=true`.
- The session is signed with `SESSION_SECRET`, or with a secret generated once and stored in `instance/.secret_key`.

### Encryption Key

SSH passwords, private keys, key passphrases and sudo passwords are encrypted with Fernet. The key is chosen in this order:

1. **`ENCRYPTION_KEY`**, or **`ENCRYPTION_KEY_FILE`** (a file holding it, such as a Docker secret). It must be a valid Fernet key; if it isn't, the app refuses to start with a clear error. Generate one with:
   ```bash
   python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```
2. **`instance/.encryption_key`**, if the file exists.
3. **Legacy**: a key derived (PBKDF2) from `FLASK_SECRET_KEY` or `SECRET_KEY`. A warning is logged. Use this only to keep reading credentials from an old install.
4. Otherwise a new key is generated and saved to `instance/.encryption_key` with mode 600.

**Keep and back up the key** (the `ENCRYPTION_KEY` value or `instance/.encryption_key`). If it is lost or changes, stored credentials can't be decrypted: decryption fails with an error and the credentials must be re-entered. Never commit the key or the `instance/` folder.

Server information and command output are stored **unencrypted** (after masking), so be careful with commands that print secrets, unless the whole database is encrypted (next section).

### Protecting the Inventory (database encryption)

The Host Repository is a map of your network: addresses, hostnames, operating systems, tags such as `db` or `pci`, and scan output. With **SQLite**, the whole database file can be encrypted with **SQLCipher** (AES-256), so a copied database file, disk image or backup is useless without its key:

1. Choose a key of at least 16 characters, **different from the credential key**:
   `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`.
2. Give it to the app as **`DATABASE_KEY_FILE`** (a secrets file, preferred) or `DATABASE_KEY`.
3. An existing database is encrypted once, with the app and MCP server stopped:
   ```bash
   DATABASE_KEY_FILE=/path/to/db_key python db_crypto.py encrypt
   ```
   The unencrypted original is kept as `instance/subnet_whisperer.db.plain-backup`: start the app, check it works, then delete that file securely (or pass `--delete-plain`). A new install with the key set is encrypted from the start.
4. Other commands: `python db_crypto.py status`, `rekey` (current key in `DATABASE_KEY`, new one in `NEW_DATABASE_KEY`), `decrypt` (back to a plain file, for example before moving to PostgreSQL).

The app refuses to start when the key and the file don't match: a key set but a plain file, an encrypted file without a key, or a wrong key. **Back up the database key separately from the database**: without it the database can't be opened.

**Settings › Data protection** shows whether the file is encrypted and where both keys come from, with warnings such as a credential key stored in `instance/` next to the data, or keys passed as environment variables (visible to `docker inspect`; prefer the `_FILE` variants).

What this does not do: anyone who controls the Subnet Whisperer server while it runs can use both keys, decrypt the credentials and read the inventory. Treat the server as a **tier-0 system** (like a domain controller or a password vault): few administrators, its own network segment, patched, monitored, encrypted backups. With **PostgreSQL**, use an encrypted volume, encrypted backups and TLS between the app and the database; `DATABASE_KEY` applies to SQLite only. Encrypting single columns (such as the addresses) is not offered: hostnames, tags and outputs reveal the same picture, and the key would sit next to the data.

### Backup and Restore (disaster recovery)

**Admin menu › Backup & Restore** downloads one file with the whole configuration: hosts with their tags and ordered credential sets, tags (including protected ones), networks, credential sets, deny policy, actions (custom ones and changes to built-in ones), agents and their grants, schedules, command templates, user accounts and settings. Tick *Include history* to add scan results, agent runs, syncs and the audit log.

Inside the file:

- `csv/`: readable copies for people (`hosts.csv`, `tags.csv`, `networks.csv`, `credential_sets.csv`, `deny_policy.csv`, `actions.csv`, `agents.csv`, `agent_grants.csv`, `schedules.csv`, `command_templates.csv`). `hosts.csv` starts with the *Hosts › Import CSV* columns, so it can be imported as is. Credential secrets never appear in the CSV files.
- `data/`: every row of every table, used by the restore.

**Passphrase.** With a passphrase (12+ characters, recommended) the whole file is encrypted (PBKDF2 + Fernet) and saved as `.swbackup`; without one it is a plain `.zip`. To read the CSV files of an encrypted backup: `python backup.py decrypt FILE --out plain.zip`.

**Credential key.** Stored SSH passwords, keys and root passwords stay encrypted with the server's credential key (`ENCRYPTION_KEY`) inside the backup. The restore checks the key's fingerprint (shown on the page) and refuses a different key, unless you choose to restore anyway and enter the credential passwords again. **Back up the credential key separately from the backups**; agent tokens and user passwords keep working after a restore.

**Regular backups** from the server, for cron or a systemd timer (`--keep N` deletes all but the newest N files in the folder):
```bash
BACKUP_PASSPHRASE_FILE=/run/secrets/backup_pass python backup.py export --out /backups --keep 14
# in Docker:
docker compose exec web python backup.py export --out /app/instance/backups --keep 14
```
Copy the backups off the server.

**Restore:**

- On a **new install**: sign in with the first admin, open *Backup & Restore*, upload the file. You are then signed out; sign in with an account from the backup and restart the MCP server.
- Over an **existing** configuration (everything in it is replaced; the audit log is kept and records the restore), with the app and MCP server stopped:
  ```bash
  python backup.py restore subnet-whisperer-backup-20261204-020000.swbackup --replace
  ```

A backup can be restored into SQLite or PostgreSQL, whichever the new server uses. Every export and restore is in the audit log.

### SSH Host Key Verification

Set with `SSH_HOST_KEY_POLICY`:

- **`tofu`** (default): trust on first use. The key of a host seen for the first time is recorded in `SSH_KNOWN_HOSTS_FILE` (default `instance/known_hosts`). If a known host later presents a different key, the connection is **rejected**. If a host's key legitimately changes, remove its line from that file.
- **`reject`**: only connect to hosts already listed in the system known_hosts or the app's known_hosts file.
- **`warn`**: legacy behavior. Any key is accepted and nothing is recorded, so there is no protection against man-in-the-middle attacks.

### Logs, Audit Trail and Retention

**Scan results** (database): every host gets a result with its status, the error (for example which credentials were tried and why each failed, timeouts, host key mismatches) and, per command, the exit code, output and whether the command filter blocked it. They are kept until the scan is deleted, or until `SCAN_RETENTION_DAYS` removes them.

**Log file**: besides the console (`docker compose logs web`), the app writes `logs/subnet_whisperer.log` (`LOG_FILE`), rotated at `LOG_MAX_BYTES` with `LOG_BACKUP_COUNT` old files kept. Text that comes from users or remote hosts is quoted, so it cannot forge extra log lines. Useful loggers:

- `scan`: one line when a scan starts and finishes, one per host, and one per failed or blocked command:
  ```
  WARNING scan: scan=12 host=10.0.0.5:22 by="alice" status=failed ssh=no sudo=no commands_ok=0 commands_failed=0 commands_blocked=0 time=10.0s error="Connection to 10.0.0.5:22 timed out"
  WARNING scan: scan=12 host=10.0.0.6:22 command="rm -rf /" exit=-2 blocked=yes stderr="Command rejected due to security concerns: ..."
  ```
  `by` is the user who started the scan, or `schedule:<id>` for scheduled runs.
- `audit`: one line per audited action (see below).
- Failed and throttled logins, blocked commands, and errors.

**Audit trail** (admin menu > **Audit Log**, also in the log file): who did what, when, from which address. Recorded actions: logins (successful, failed, and throttled, the latter in the log file only), logout, password changes and resets, user creation and deletion, scan start (targets, commands, credentials used), scan export and deletion, credential set, schedule and template changes, scheduled runs and retention clean-ups. Secrets are never recorded: credential changes are logged as flags such as `password_changed`, and command text is masked like scan output. Audit events survive the deletion of the user who caused them.

**Retention**: `SCAN_RETENTION_DAYS`, `AUDIT_RETENTION_DAYS` and `ACTION_RUN_RETENTION_DAYS` (default `0`, keep forever) delete finished scans, audit events and agent runs older than that many days. The clean-up runs at startup and hourly while the scheduler runs; running scans are never deleted.

**Docker logs**: compose limits each container's own log to `DOCKER_LOG_MAX_FILE` files of `DOCKER_LOG_MAX_SIZE` (default 5 x 10 MB).

### Output and Log Masking

Passwords, private keys (including PKCS#8 and encrypted keys), tokens and similar values are masked in command output before it is stored or shown, and in the commands and messages written to the logs. The sudo password is masked wherever it appears. Masking is pattern-based, so treat it as a safety net, not a guarantee.

### Command Filtering

The command filter is a **best-effort guardrail against mistakes, not a security boundary**. Anyone who can run arbitrary commands over SSH with a set of credentials can do whatever those credentials allow, and a determined user can find commands the filter doesn't recognise. Control access with roles and with the permissions of the remote accounts.

Commands are tokenized like a shell (shlex) and checked before they are sent. A rejected command is simply not run; the result shows it as blocked. There is no approval workflow.

**Always blocked** (in every mode):

- `rm` recursive deletes of `/`, `/*` or `~`, in any flag order (`-rf`, `-fr`, `-r -f`, `--recursive --force`, `--no-preserve-root`)
- `find / ... -delete`
- `mkfs` and its variants (`mkfs.ext4`, ...)
- `dd`, `shred` or `wipefs` writing to block devices (`/dev/sd*`, `/dev/hd*`, `/dev/nvme*`, `/dev/vd*`, `/dev/xvd*`, `/dev/mmcblk*`)
- fork bombs
- `curl` or `wget` piped into `sh` or `bash`
- `shutdown`, `reboot`, `halt`, `poweroff`, `init 0`/`init 6`, `telinit 0`/`telinit 6` when used as commands (a word such as `halting-problem` is fine)
- `sudo -i`, `sudo -s`, `sudo su`
- access to `/etc/shadow` (`cat /etc/passwd` is allowed)

These checks also apply inside shell wrappers such as `bash -c "..."` or `sudo sh -c "..."`. Interpreters (`python -c`, `perl -e`, ...) are not inspected.

**Also blocked when `COMMAND_SANITIZATION=enabled`** (the default):

- shell operators and substitutions: `;`, `&&`, `||`, a single `&`, `|`, `>`, `<`, backticks, `$(`, `${` and newlines
- restricted commands, matched on the command name (after any `sudo`), for example `systemctl`, `chmod`, `useradd` and the rest of `RESTRICTED_COMMANDS` in `security_utils.py`. So `systemctl status nginx` is rejected in enabled mode.

With `COMMAND_SANITIZATION=disabled`, pipes, redirects, chaining and restricted commands are allowed; only the always-blocked list applies.

Examples in enabled mode:

| Command | Result |
|---|---|
| `uname -a`, `df -h`, `free -m`, `uptime`, `ls -la /var/log/` | allowed |
| `cat /etc/os-release`, `cat /etc/passwd` | allowed |
| `sudo apt list --installed` | allowed |
| `ps aux \| grep nginx` | blocked (pipe) |
| `cd /var/log; cat syslog` | blocked (`;`) |
| `echo hi > /tmp/x` | blocked (redirect) |
| `echo $(id)` | blocked (command substitution) |
| `systemctl status nginx` | blocked (restricted command) |
| `rm -fr /`, `sudo reboot` | blocked in every mode |

To run pipelines while keeping the filter enabled, put them in a script on the target and run the script as a single command, or set `COMMAND_SANITIZATION=disabled`.

## Upgrading from Earlier Versions

- **`instance/` is no longer tracked in git.** Pulling the change that untracked it deletes `instance/.encryption_key` and `instance/subnet_whisperer.db` from your working copy. **Back up `instance/` before you pull** (`cp -a instance instance.backup`) and restore it afterwards. Keep your existing `instance/.encryption_key`: it is the key your stored credentials are encrypted with.
- **The committed key is public.** The `.encryption_key` that used to be in the repository is known to anyone with access to it. If your install used that file, rotate the SSH credentials you stored, then start with a new key (delete `instance/.encryption_key` and set a fresh `ENCRYPTION_KEY`, or let the app generate a new file) and re-enter the credentials.
- **docker-compose no longer sets `FLASK_SECRET_KEY`.** Old compose files defaulted it to `default_dev_key_please_change_in_production`, and the encryption key was derived from it. That key is public too. To read the old credentials once, either:
  - set `ENCRYPTION_KEY` to the legacy derived key:
    ```bash
    python3 -c "import base64,sys; from cryptography.hazmat.primitives import hashes; from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC; print(base64.urlsafe_b64encode(PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b'subnet_whisperer_secure_salt_v2', iterations=480000).derive(sys.argv[1].encode())).decode())" 'default_dev_key_please_change_in_production'
    ```
  - or set `FLASK_SECRET_KEY` to the old value and move `instance/.encryption_key` out of the way (the key file takes priority over `FLASK_SECRET_KEY`).

  Either way, plan to rotate the credentials and move to a fresh key, or simply re-enter them.
- **PostgreSQL in compose** now needs `POSTGRES_PASSWORD`, and port 5432 is no longer published. If your existing `postgres_data` volume was initialised with `postgres`/`postgres`, set `POSTGRES_PASSWORD=postgres` (or change the password inside the database first).
- **Python 3.11** is now required.
- **Schedules** are interpreted in UTC. Check the start and end times of existing schedules.
- **Scan visibility**: scans now record who started them. Non-admin users only see scans they started after this upgrade; older scans and scheduled scans are visible to admins only.
- **Docker port**: compose now publishes on `127.0.0.1` by default. Set `HOST_BIND=0.0.0.0` to keep the old behaviour (preferably behind HTTPS).
- **Built-in agent actions** are not changed by an upgrade, so fixes to them do not reach an existing installation by themselves. After upgrading, open **AI Agents › Actions**: built-in actions that differ from the new release are marked *update*. Use **Update all** or **Reset to built-in version** on an action ([MCP.md, 5.1](MCP.md#51-starter-actions)).
- **Passwords** longer than 72 bytes can no longer be set (bcrypt ignores the rest). Existing longer passwords keep working.
- **Logging**: the app now writes `logs/subnet_whisperer.log` (set `LOG_TO_FILE=false` to disable) and records an audit trail. On Linux hosts the bind-mounted `./logs` folder must be writable by uid 1000 (`docker-start.sh` and `make run` create it).
- **Interrupted scans**: scans left in "running" by a restart are marked failed automatically (within 5 minutes of their last heartbeat) and can then be deleted.

## Testing

See [TESTING.md](TESTING.md) and [tests/README.md](tests/README.md). Tests set `START_SCHEDULER=false`.

Agent access is tested end to end against a lab of Debian, Ubuntu, Rocky Linux, CentOS, Alpine and Docker hosts: [tests/e2e/](tests/e2e/README.md). Unit tests and the end-to-end test run in GitHub Actions on every push and pull request.

## Troubleshooting

- **"Address already in use" / port 5000 busy**: on macOS the AirPlay Receiver uses port 5000. Use `PORT=5050 python main.py`, or set `HOST_PORT=5050` in `.env` for Docker (or turn off AirPlay Receiver in System Settings).
- **`setup.sh`: "Python 3.11 or higher is required"**: install a newer Python (`brew install python@3.12`, or your distribution's package) and run `PYTHON=python3.12 ./setup.sh`.
- **Where is the admin password?** `cat instance/initial_admin_password` (first start only, until it is changed), or the `ADMIN_PASSWORD` you set. See [First Login](#first-login).
- **"Host key verification FAILED"**: the host's key changed since it was first recorded (TOFU). Verify the change, then remove the host's line from `instance/known_hosts`.
- **"Private key is passphrase-protected; enter the key passphrase"**: fill in **Key Passphrase**. "wrong passphrase, or unsupported or malformed key": check the passphrase and that you pasted the complete key.
- **`sudo` commands fail**: enter the sudo password (unless the account has `NOPASSWD` sudo) and check that the account is allowed to use sudo on the target (`sudo -l`).
- **Firewall rules or network cards are empty**: they need root; give the account sudo rights and the sudo password.
- **Command shows "Blocked"**: the command filter rejected it; see [Command Filtering](#command-filtering).
- **Command "timed out"**: it ran longer than `SSH_COMMAND_TIMEOUT` or waited for input; raise the timeout or make the command non-interactive.
- **App won't start, "Invalid encryption key from ENCRYPTION_KEY"**: the value isn't a Fernet key. Generate one as shown in [Encryption Key](#encryption-key), or unset it to use `instance/.encryption_key`.
- **"could not be decrypted (encryption key changed?)"**: restore the old key, or re-enter the credentials.
- **Permission denied on `instance/` in Docker (Linux)**: see [Persistent Storage](#persistent-storage).
- **"Too many IP addresses"**: split the scan, or raise `MAX_SCAN_IPS`.
- **Slow scans**: unreachable addresses wait for `SSH_CONNECT_TIMEOUT` (10 s); raise the concurrency or scan smaller ranges.

## Copyright and License

**Copyright © 2025 Meletis Belsis**

This project is free for any use as long as you include the original copyright statement and a link to the author's GitHub account.

### Disclaimer

**USE AT YOUR OWN RISK**: This application implements security best practices including credential encryption, but may still contain bugs or security vulnerabilities. By using this software, you assume all associated risks.

## Screenshots

#### Dashboard View
![Dashboard View](attached_assets/whisperer1.png)

#### Subnet Scanner Interface
![Subnet Scanner Interface](attached_assets/whisperer2.png)

#### Scheduled Scans Manager
![Scheduled Scans Manager](attached_assets/whisperer3.png)

## Website

Project page: **[mbelsis.github.io/SubnetWhisperer](https://mbelsis.github.io/SubnetWhisperer/)**: features, how credentials are stored, and what AI agents can do through MCP.
