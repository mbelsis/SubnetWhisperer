# Agent Access through MCP

Subnet Whisperer can act as a gateway between AI agents and your Linux servers. An agent such
as Claude Code, Claude Desktop or any other MCP client connects to the Subnet Whisperer **MCP
server**. The agent can then check and fix servers without ever holding an SSH password, a
private key or a sudo password.

It works like a privileged access management (PAM) broker for agents:

- the agent gets a **token**, not credentials;
- it can only run **actions** (commands an admin wrote, with typed parameters);
- it can only use them on the **host groups** an admin granted;
- a **deny policy** refuses dangerous commands and paths on top of that;
- every call is **logged and audited**, and a **kill switch** stops all agents at once.

There is **no per-run approval**. An agent working on 1000 servers is controlled by rules you
decide in advance, not by someone clicking "approve" thousands of times.

All agent pages are in the admin menu (top right, under **Agent access (MCP)**) and only
admins can use them.

---

## Contents

1. [How it fits together](#1-how-it-fits-together)
2. [Quick start](#2-quick-start)
3. [Start the MCP server](#3-start-the-mcp-server)
4. [Hosts and host groups](#4-hosts-and-host-groups)
5. [Actions: the commands agents can run](#5-actions-the-commands-agents-can-run)
6. [Allowing write commands](#6-allowing-write-commands)
7. [The deny policy](#7-the-deny-policy)
8. [Agent tokens and grants](#8-agent-tokens-and-grants)
9. [Giving the token to an agent](#9-giving-the-token-to-an-agent)
10. [The Agent Skill](#10-the-agent-skill)
11. [What an agent can and cannot do](#11-what-an-agent-can-and-cannot-do)
12. [MCP tools reference](#12-mcp-tools-reference)
13. [Logging, activity and audit](#13-logging-activity-and-audit)
14. [Emergency stop and revoking](#14-emergency-stop-and-revoking)
15. [Network and deployment](#15-network-and-deployment)
16. [Settings reference](#16-settings-reference)
17. [Hardening the target servers](#17-hardening-the-target-servers)
18. [Troubleshooting](#18-troubleshooting)

---

## 1. How it fits together

```
 AI agent (Claude Code, ...)
      │  MCP over HTTP, "Authorization: Bearer swa_..."
      ▼
 Subnet Whisperer MCP server  (mcp_server.py, port 8765)
      │  checks: token → kill switch → rate limit → grant → parameters
      │          → deny policy → (on the server) symlinks, compose guard
      ▼
 SSH with the host's saved credential set (decrypted only here)
      ▼
 Linux server
```

| Concept | Where | What it is |
|---|---|---|
| **Host** | Admin › Hosts | A named server: address, port, one saved credential set. Agents see only the name and description. |
| **Host group** | Admin › Hosts | A set of hosts, for example `web`, `db`, `docker-prod`. Grants and policy rules use groups. |
| **Action** | Admin › Actions | A command template with typed parameters. This is the only thing an agent can run. |
| **Agent token** | Admin › Agents | The agent's identity. Only its hash is stored. |
| **Grant** | An agent's page | "This agent may run this action on this host group." |
| **Deny policy** | Admin › Deny Policy | Commands and paths no agent may use, for all hosts, a group or one host. |
| **Agent Skill** | Admin › Agent Setup | Instructions that teach the agent how to work with all of the above. |

The MCP server is a separate process. It uses the same database and the same encryption key as
the web app, so whatever you configure in the web UI applies straight away, without a restart.

---

## 2. Quick start

1. **Start the MCP server**: `docker compose --profile mcp up -d web mcp` (see [section 3](#3-start-the-mcp-server)).
2. **Add a credential set** (menu **Credentials**) that can log in to your servers, with its
   sudo password if actions need root.
3. **Create a host group and hosts** under **Admin › Hosts** (for example group `web`, hosts `web-01`, `web-02`).
4. **Enable actions** under **Admin › Actions**. For example, open `server_health`, tick
   **Enabled** and save.
5. **Review the deny policy** under **Admin › Deny Policy**. The defaults are a reasonable start.
6. **Create a token** under **Admin › Agents** and copy it. It is shown only once.
7. **Grant actions**: on the agent's page, tick the actions it may run on each host group and
   save.
8. **Connect the agent and install the skill** (**Admin › Agent Setup**):
   ```bash
   claude mcp add --transport http subnet-whisperer http://127.0.0.1:8765/mcp \
     --header "Authorization: Bearer swa_..."
   unzip subnet-whisperer-skill.zip -d ~/.claude/skills/
   ```
9. Ask the agent: *"Check the health of all servers in the web group."*

---

## 3. Start the MCP server

**Docker** (the `mcp` service only starts with the `mcp` profile):

```bash
docker compose --profile mcp up -d web mcp
```

It listens on `127.0.0.1:8765` by default. Change this with `MCP_BIND` and `MCP_HOST_PORT` in
`.env`. With PostgreSQL, also set `MCP_DATABASE_URL` to the same database as the web app.

**Local install:**

```bash
uv run python mcp_server.py        # or: python3 mcp_server.py
```

It listens on `MCP_HOST:MCP_PORT`, by default `127.0.0.1:8765`. The endpoint is
`http://<host>:8765/mcp`, and `GET /healthz` is a health check. The server writes its log to
`logs/mcp_server.log`.

---

## 4. Hosts and host groups

Agents never work on IP addresses directly. They work on hosts an admin registered.

1. **Admin › Hosts › Add group**: give it a name (for example `docker-prod`) and a description.
   Agents see both, so a useful description helps them.
2. **Admin › Hosts › Add host** needs:
   - **Name**: what the agent uses, for example `web-01`;
   - **Address** and **Port**;
   - **Credential set**: the SSH login, from **Credentials**;
   - **Groups**: one or more;
   - **Enabled**.

Notes:
- A host can be in several groups. It gets the actions granted on any of its groups.
- Disabled hosts are invisible to agents.
- Host addresses must be inside `ALLOWED_SCAN_NETWORKS`, if you set it.
- A credential set that hosts use cannot be deleted until no host uses it.
- Agents never see the address, user name or any secret. They see only host names,
  descriptions, groups and the allowed actions.

---

## 5. Actions: the commands agents can run

An action is a **command template** with **typed parameters**. Agents pick an action and fill in
its parameters. They never write commands themselves.

### 5.1 Starter actions

On first start, 55 actions are created **disabled**. Review them and enable the ones you want.
After an upgrade, new starter actions are added once; actions you deleted are not re-created.

| Category | Actions |
|---|---|
| Server health | `server_health` (everything in one call), `disk_usage`, `memory_usage`, `uptime_load`, `os_release`, `listening_ports`, `recent_logins` |
| Services | `running_services`, `failed_units`, `service_status`, `service_restart` *(write)* |
| Logs | `tail_log` (files under `/var/log/`) |
| Docker | `docker_containers`, `docker_health`, `docker_stats`, `docker_logs`, `docker_log_errors`, `docker_restart` *(write)*, `docker_restart_failed` *(write)* |
| Docker Compose | `compose_projects`, `compose_read`, `compose_validate`, `compose_write` *(write)*, `compose_apply` *(write)* |
| Security audit | `security_audit` (summary in one call), `security_users`, `security_password_policy`, `security_auditd`, `security_logging`, `security_insecure_services`, `security_ssh`, `security_firewall`, `security_updates`, `security_suid_files`, `security_mac`, `security_kernel`, `security_failed_logins`, `security_cron` |
| Incident investigation | `ir_triage` (one call), `ir_processes`, `ir_network`, `ir_sessions`, `ir_users`, `ir_ssh_keys`, `ir_persistence`, `ir_kernel_modules`, `ir_web_shells`, `ir_package_integrity`, `ir_binary_hashes`, `ir_recent_changes`, `ir_log_tampering`, `ir_audit_tampering`, `ir_firewall_tampering`, `ir_auth_events`, `ir_containers` |

### 5.2 Security audit actions

All 14 are read-only and run as root. Their output lines start with `OK`, `WARN`, `FAIL` or `INFO`, so a person or an agent can scan them. `security_audit` checks the most important item of each area in one call and ends with `== summary: N FAIL, N WARN, N OK`. Run it on a whole group with `run_action_on_hosts`, then use the detail actions where it finds problems:

| Action | Checks |
|---|---|
| `security_users` | Accounts with a login shell, extra UID 0 accounts, sudo/wheel/admin members, empty passwords, locked accounts, last logins |
| `security_password_policy` | `login.defs` ageing, pwquality, PAM lockout (`pam_faillock`) and history, expiry per user (`chage`) |
| `security_auditd` | auditd installed, running and enabled; rule count; rules for passwd/group/shadow/sudoers, time changes, logins |
| `security_logging` | rsyslog / syslog-ng / syslogd / journald running, **forwarding to a remote server and where**, journald storage, logrotate |
| `security_insecure_services` | Telnet, FTP, TFTP, r-services, rpcbind/NFS, SNMP, NIS, X11: listening ports, services, processes, installed packages |
| `security_ssh` | Effective sshd settings (`sshd -T`): root and password login, empty passwords, MaxAuthTries, X11, weak ciphers, MACs, key exchange |
| `security_firewall` | Active firewall services, chain policies and rule counts (`iptables-save`) |
| `security_updates` | Pending (security) updates for apt, dnf/yum, zypper, apk, from the lists as last refreshed; reboot required |
| `security_suid_files` | Unusual SUID/SGID programs, world-writable folders without sticky bit, world-writable files, files without owner (root filesystem; can take a minute) |
| `security_mac` | SELinux mode or AppArmor profiles |
| `security_kernel` | ASLR, pointer and dmesg restrictions, ptrace, protected links, SUID core dumps, SYN cookies, redirects, source routing, rp_filter, IP forwarding |
| `security_failed_logins` | Failed SSH logins in the last `hours` (default 24), top source addresses and user names, successful logins, current sessions |
| `security_cron` | `/etc/crontab`, `cron.d`, cron folders, user crontabs, cron files changed in 7 days, systemd timers |

They work with the default deny policy without exceptions:
- **Password status** is read with `getent shadow`, not by opening `/etc/shadow`. Only user names are printed, never password hashes.
  - This means the action reaches data the policy protects by path. If you do not want that, leave `security_users` disabled, or add the command rule `getent shadow`.
  - On Alpine (musl), `getent` has no shadow database, so the check reports "not available".
- **SSH settings** come from `sshd -T`, not from `/etc/ssh/`.
- **Firewall rules** come from `iptables-save`, because `iptables`, `nft` and `ufw` are denied. Rules managed only by nftables are not listed.
- **Cron** is read from the cron files, because `crontab` is denied.
- **Sudo rules** are not read, because `/etc/sudoers` is denied.

Output that looks like a secret (`password: ...`) is masked like all output. Crontabs can contain secrets, so think about who gets `security_cron`.

### 5.3 Incident investigation actions

17 read-only actions help a security team find signs of a break-in on many servers at once. They
change nothing: no process is killed, no service restarted, nothing that would warn an attacker.
Each prints human lines (`OK`, `WARN`, `FAIL`, `INFO`) and **records** for correlation:

```
REC<TAB>proc<TAB>pid=812<TAB>user=root<TAB>comm=.k<TAB>exe=/var/tmp/.k<TAB>flag=deleted_exe,tmp_exe,fake_kthread<TAB>args=[kworker/u8:2] -lk 4444
```

| Action | Looks for |
|---|---|
| `ir_triage` | The strongest signs in one call: programs running from deleted files, temporary folders or disguised as `[kernel threads]`, `ld.so.preload`, extra UID 0 accounts, shells with network sockets, `authorized_keys` and persistence files changed in 7 days, auditing off, emptied logs, history linked to `/dev/null`, promiscuous interfaces. Ends with a FAIL/WARN/OK count. |
| `ir_processes` | Every running program with flags `deleted_exe`, `tmp_exe`, `fake_kthread`, `ld_preload_env`, `hidden_proc` (in `/proc` but not in `ps`); `ld.so.preload`; top CPU (miners) |
| `ir_network` | Listeners and established connections with their program; shells or interpreters with sockets (reverse and bind shells); connections to common mining/backdoor ports; promiscuous interfaces; `/etc/hosts` and DNS servers |
| `ir_sessions` | Who is logged in, SSH, screen and tmux sessions, last logins |
| `ir_users` | Login and flagged accounts (`uid0`, `empty_password`, `system_shell`, `sudo_member`, `recent` password change); account changes found in the logs (new users, group additions, password changes). Never prints password hashes. |
| `ir_ssh_keys` | Every `authorized_keys` of root and the users: fingerprint, type, comment, options (`command=` flagged), change date. Never prints the keys. |
| `ir_persistence` | One record per file in systemd units, init scripts, `rc.local`, cron and at, shell startup files, `ld.so.preload`, udev, MOTD, sudoers, PAM; flags `recent`, `tmp_target` (runs something from `/tmp`, `/dev/shm`, a hidden folder), `suspicious_command` (reverse shells, download-and-run, base64); sudo `NOPASSWD` rules; timers |
| `ir_kernel_modules` | Kernel taint; modules that are out-of-tree, unsigned or outside the kernel folder; modules in `/sys/module` but missing from `/proc/modules` |
| `ir_web_shells` | Scripts changed recently under web roots and files with typical web-shell code |
| `ir_package_integrity` | Files that differ from their package (`dpkg --verify`, `rpm -V`, `apk audit`), configuration excluded. Slow: minutes. |
| `ir_binary_hashes` | SHA-256 of critical programs (sshd, sudo, su, login, ps, ls, ss, bash, cron, systemd, curl, ...) and `pam_unix.so`, with package and version |
| `ir_recent_changes` | Timeline of files changed in the last `hours` in `/etc`, program and library folders, `/usr/local`, `/opt`, spools, `/boot`; every SUID/SGID file; file capabilities |
| `ir_log_tampering` | Empty or missing `wtmp` and auth logs, journal verification, history files linked to `/dev/null` or emptied, suspicious commands in history (matching lines only), history disabled in startup files |
| `ir_audit_tampering` | Auditing disabled or without rules, auditd start/stop times, `CONFIG_CHANGE` and `DAEMON_END` events, commands that stopped auditd |
| `ir_firewall_tampering` | Filter policies and rule count, an `INPUT` rule accepting everything, firewall services started or stopped, firewall files changed, firewall commands in the logs |
| `ir_auth_events` | Accepted SSH logins (user, source, method, key fingerprint), failed logins summed per source, sudo commands, su sessions |
| `ir_containers` | Docker containers with privileged mode, host namespaces, `/` or Docker socket mounts; images |

**Correlating many servers.** Run the actions on a group with `run_action_on_hosts`, then pass
the batch ids to the MCP tool **`analyze_batches`**. It reads the records of the agent's own runs
and returns findings across hosts, each with a severity, the hosts and the evidence:

| Finding | Meaning |
|---|---|
| `login_spread` | The same user logged in to at least `min_hosts` hosts within `window_minutes`. A service or automation account, or someone moving between servers. Logins by the account Subnet Whisperer itself uses on those hosts are marked `own_account` with severity `info`. |
| `source_spread` | One source address logged in to several hosts (`high` if the address is public) |
| `password_spray`, `brute_force_success` | One source failing on several hosts; failures followed by a successful login |
| `account_spread`, `account_change` | The same new user or group change on several hosts; one on a single host |
| `hash_outlier`, `hash_mismatch` | A program whose SHA-256 differs from other hosts with the same package version |
| `package_modified` | A file that differs from its package |
| `rare` | A user, SSH key, listener, persistence file, program, module, SUID file or capability present on only a few hosts of the group (at most 20% of at least 3) |
| `flag:<name>` | Suspicious properties reported by the hosts, merged across hosts |

`analyze_batches` also returns `hashes_to_check`: the distinct hashes with path, package and
version. **Servers never call out.** If the agent can browse the web, it looks the hashes up
itself (for example VirusTotal, CIRCL hashlookup, the distribution's package checksums). Only
hashes are sent, never files.

Findings are leads, not verdicts. The agent reports them; people decide on containment. The
skill's playbook "Investigate a possible break-in" walks an agent through this.

**Protected paths.** Some checks must read places the default deny policy protects:
`authorized_keys` under `/root/.ssh/` and `/home/*/.ssh/`, root's shell files and history,
`/etc/sudoers`, and `/boot/`. These actions name the paths they need as **policy exemptions**
(section 7), visible on the action's page. They print fingerprints, metadata and matching
evidence lines, not key material or password hashes.

**Limits.** A rootkit can make a server lie to `ps`, `ss`, `ls` and `sha256sum`: a clean result
is weaker evidence than a dirty one, and differences between servers are the strongest signal.
Log lines and file names may be written by an attacker; the agent treats them as data.

### 5.4 Creating your own action

Go to **Admin › Actions › New action** and fill in:

| Field | Meaning |
|---|---|
| **Name** | What agents call, for example `nginx_reload`. Lowercase letters, digits and `_`. |
| **Title** and **Description** | Shown to the agent. Say what the action does and how to read its output. |
| **Category** | Groups actions in the list and for agents, for example `Docker`. |
| **Command template** | The command, with `{parameter}` placeholders. One line, at most 4000 characters. |
| **Parameters (JSON)** | The parameter definitions, see below. |
| **Risk** | `read` (only looks) or `write` (changes something). Shown to admins and agents. |
| **Run as root (sudo)** | The whole command runs through `sudo sh -c`. The sudo password comes from the host's credential set and is sent on stdin. |
| **Timeout**, **Max output** | Per run. |
| **Enabled** | New actions start disabled. |

When you save, the form shows the exact command that would be sent, filled in with sample
values, and any errors or warnings.

**Example: tail a log**

```
Command template:  tail -n {lines} -- {file}
Parameters:
[
  {"name": "file",  "type": "path", "allowed_prefixes": ["/var/log/"]},
  {"name": "lines", "type": "int",  "min": 1, "max": 500, "default": 100}
]
```

### 5.5 Parameter types

| Type | Definition | Accepts |
|---|---|---|
| `enum` | `{"name": "service", "type": "enum", "values": ["nginx", "cron"]}` | One of the listed values |
| `int` | `{"name": "lines", "type": "int", "min": 1, "max": 500}` | A whole number in range |
| `path` | `{"name": "file", "type": "path", "allowed_prefixes": ["/var/log/"], "name_pattern": "[a-z]+\\.log"}` | An absolute, normalised path (no `..`) under one of the folders, whose file name matches the optional `name_pattern` |
| `pattern` | `{"name": "unit", "type": "pattern", "regex": "[a-z0-9@._-]+", "max_length": 64}` | Text that fully matches the regular expression |
| `text` | `{"name": "content", "type": "text", "max_length": 65536}` | Free text, for example a file's new content. See below. |

Optional keys for all types: `description` (shown to the agent) and `default`.

**Template rules**, enforced when you save:
- Write a placeholder as a separate word (`tail -n {lines} -- {file}`) or after an assignment
  (`f={file}; cat -- "$f"`). It cannot be inside quotes or glued to other text.
- Every value is shell-quoted automatically, so `/var/log/x; rm -rf /` stays one harmless file
  name.
- Use `--` before parameters so a value cannot be read as an option.
- Write `{{` and `}}` for literal braces, for example in Docker `--format` templates.
- Pipes, `;`, `&&` and `||` are allowed in templates you write; you get a warning to confirm.
- The always-blocked command list (for example `rm -rf /`) still applies.
- An action whose command breaks a **global** deny rule cannot be saved.

**`text` parameters** carry free text such as the content of a configuration file:
- the value is sent on **stdin**, never on the command line, so it cannot appear in the
  template (read it with `cat > "$tmp"` or similar);
- an action can have at most one, of up to 1 MiB;
- only its size and a hash are stored and logged, never the content;
- add `"check": "compose"` (with exactly one `path` parameter) to apply the compose guard
  ([section 6.3](#63-safe-compose-edits)).

---

## 6. Allowing write commands

Write actions (restart a service or container, change a compose file, apply it) run **without
asking anyone** once an agent is granted them. You control them with four layers:

1. **What exists.** An agent can only run actions an admin wrote. There is no "run any
   command" tool.
2. **Who and where.** A grant gives one agent one action on one host group.
3. **What is never allowed.** The [deny policy](#7-the-deny-policy) refuses commands and paths
   for all hosts, a group or a single host, even inside a granted action.
4. **What the account can do.** The SSH account on the server: least privilege, sudo rules
   ([section 17](#17-hardening-the-target-servers)).

### 6.1 Recipe: let an agent fix Docker on the Docker servers only

1. **Admin › Hosts**: create a group `docker-prod` and put the Docker hosts in it.
2. **Admin › Actions**: enable `docker_containers`, `docker_health`, `docker_logs`,
   `docker_log_errors` (read) and `docker_restart_failed` (write).
3. **Admin › Agents** › the agent: tick these five actions in the `docker-prod` column only,
   then save.
4. Optional: **Admin › Deny Policy**, add the command `docker restart` scoped to the host
   `db-primary`, so even this agent can never restart containers there.

Read and write actions together form your **command group** for a job. Grant the read actions
widely, and the write actions only on the groups where automatic changes are acceptable.

### 6.2 Recipe: a write action of your own

Restart one of a fixed list of services:

```
Name:      service_restart_web
Risk:      write
Sudo:      yes
Template:  systemctl restart -- {service} && systemctl is-active -- {service}
Parameters:
[{"name": "service", "type": "enum", "values": ["nginx", "php8.2-fpm"]}]
```

Prefer `enum` and narrow `path` folders over broad `pattern` parameters for write actions. The
narrower the parameter, the less an agent, or a prompt injection, can do with it.

### 6.3 Safe compose edits

`compose_write` takes the file path and the **full new content**. It:

1. reads the current file on the server and runs the **compose guard**. The edit is refused if
   the new file adds anything that reaches outside the containers that the current file does
   not already have:
   - `privileged`, `cap_add`, `devices`, `security_opt`, `cgroup_parent`;
   - host `pid`, `ipc`, `network_mode`, `userns_mode`, `uts` or `cgroup`;
   - bind mounts, `env_file`, build contexts, configs or secrets outside the project folder;
   - `volumes_from`, `include`/`extends`, and volume `driver_opts.device`.
2. validates the new file with `docker compose config`; an invalid file leaves the old one
   untouched;
3. keeps the old file as `<file>.bak-<timestamp>` and writes the new one.

`compose_apply` then runs `docker compose up -d`. Compose files may only live under `/opt/`,
`/srv/`, `/home/`, `/var/www/` or `/docker/` and be named `compose*.yml`, `compose*.yaml`,
`docker-compose*.yml` or `docker-compose*.yaml`. Edit the action's parameters to change this.

---

## 7. The deny policy

**Admin › Deny Policy** lists what agents may **never** do, whatever action they run.

| Field | Values |
|---|---|
| Type | `command` or `path` |
| Value | See below |
| Applies to | All hosts, one host group, or one host |
| Why | Optional note |

**Command rules** are a program name with optional first arguments, and may use `*`:

| Rule | Refuses | Still allows |
|---|---|---|
| `reboot` | `reboot`, `/sbin/reboot`, `sudo reboot`, `sh -c "reboot"` | `echo reboot` |
| `mkfs*` | `mkfs.ext4 /dev/sdb` | |
| `docker system prune` | `docker system prune -af` | `docker system df` |
| `systemctl stop ssh*` | `systemctl stop sshd` | `systemctl stop nginx` |

Rules are matched against every command in an action:
- after `;`, `&&`, `|`;
- inside `$(...)`;
- after `sudo` or `env`;
- inside `if` and `for` bodies;
- inside `sh -c '...'` scripts.

**Path rules** are a file, a folder ending in `/`, or a pattern:

| Rule | Refuses | Still allows |
|---|---|---|
| `/etc/shadow` | `/etc/shadow` | `/etc/shadow.bak` |
| `/root/` | `/root`, `/root/.bashrc` | `/rootfs` |
| `/home/*/.ssh/` | `/home/bob/.ssh/id_rsa` | `/home/bob/notes` |
| `*/.env` | `/opt/app/.env` | |

Path rules are matched against every absolute path written in the command (also
`--file=/path`) and against path parameters. **Path parameters are resolved on the server**
with `readlink -f`, with the action's own privileges, right before the action runs. A symlink
such as `/var/log/x → /etc/shadow` is therefore refused, and so is a link out of the action's
allowed folders.

**Default policy.** Created once on first start; edit it freely. Deleted rules are not
re-created.
- **Commands:**
  - disk and partition tools: `mkfs*`, `dd`, `fdisk`, `parted`, `wipefs`, `shred`;
  - firewall: `iptables`, `nft`, `ufw`, `firewall-cmd`;
  - users and passwords: `useradd`, `usermod`, `passwd`, `visudo`, `crontab`;
  - power: `reboot`, `shutdown`, `poweroff`;
  - Docker: `docker system prune`, `docker rm`, `docker rmi`, `docker volume rm`,
    `docker compose down`;
  - systemd: `systemctl disable`, `systemctl mask`, `systemctl stop ssh*`.
- **Paths:** `/etc/shadow`, `/etc/sudoers`, `/etc/sudoers.d/`, `/etc/ssh/`, `/root/`,
  `/home/*/.ssh/`, `/boot/`, `/etc/ssl/private/`, `/var/lib/docker/`, raw disks, `*/.env`.

**Scopes.** A rule for a group or a host is added to the global rules for that host only.
Example: allow `docker_restart` everywhere, but add `docker restart` for the host `db-primary`.

**When a rule matches**, the run is refused: status `refused`, a log line and an audit event.
The agent is told why. In a bulk run, only that host is refused; the others run.

**Policy exemptions.** A **read** action can list paths it may use even though a global path
rule denies them, in the field **Policy exemptions** of the action form (one path per line, the
same syntax as path rules). Example: `ir_ssh_keys` lists `/root/.ssh/` and `/home/*/.ssh/` so it
can print key fingerprints.
- An exemption covers only the listed paths; any other denied path in the same command is still
  refused, and command rules still apply.
- Write actions cannot have exemptions; if an action is changed to `write`, its exemptions stop
  applying.
- Entries that cover everything (`/`, `*`, `/**`) are refused. At most 30 per action.
- Actions with exemptions show a **policy exempt** badge in the action list and on the agent's
  page, and the exemptions are returned by `list_actions`.
- Path parameters resolved on the server (`readlink -f`) are checked against the same
  exemptions.

**Limit.** The policy checks what the command *says*. A command that reaches a denied path
indirectly (for example `grep -r password /etc`) is not seen. Do not grant such broad actions,
and keep the SSH account's own permissions tight.

---

## 8. Agent tokens and grants

### 8.1 Create a token

**Admin › Agents › Create token:**

| Field | Default | Meaning |
|---|---|---|
| Name | | Shown in logs and the audit trail, for example `claude-ops` |
| Expires after (days) | 90 | `0` = never |
| Allowed source networks | empty (anywhere) | Networks the agent may connect from, for example `10.0.0.0/24, 192.168.1.5` |
| Calls per minute | 30 | Rate limit for the token |
| Parallel runs | 2 | Single runs or bulk calls running at the same time |

The token (`swa_...`) is **shown once**. Copy it into the agent's configuration straight away.
Only a hash is stored. If it is lost, create a new token and revoke the old one.

Create **one token per agent or use**, for example one for a monitoring agent with only read
actions and one for an operations agent with Docker write actions. Each gets its own limits,
grants and log trail.

### 8.2 Grant actions

On the agent's page (**Admin › Agents** › the name) there is a matrix: **actions** in rows,
**host groups** in columns. Tick a box to let this agent run this action on all hosts of this
group, then **Save grants**.

- Write actions carry a red **write** badge; actions running as root a **root** badge.
- A disabled action stays granted but cannot run until it is enabled again.
- The same page shows the agent's recent runs and lets you change its limits, revoke it or
  delete it.

---

## 9. Giving the token to an agent

**Admin › Agent Setup** shows these steps with your server's address filled in.

**Claude Code:**

```bash
claude mcp add --transport http subnet-whisperer http://127.0.0.1:8765/mcp \
  --header "Authorization: Bearer swa_..."
```

Add `--scope user` to make it available in all projects. Check it with `claude mcp list`.

**Other MCP clients**: configure a remote server with the **Streamable HTTP** transport, the
URL `http://<server>:8765/mcp`, and the HTTP header `Authorization: Bearer swa_...`. A JSON
configuration typically looks like:

```json
{
  "mcpServers": {
    "subnet-whisperer": {
      "type": "http",
      "url": "http://127.0.0.1:8765/mcp",
      "headers": { "Authorization": "Bearer swa_..." }
    }
  }
}
```

Treat the token like a password:
- keep it in the agent's configuration or a secret store, not in a repository;
- restrict it to the agent's network with **Allowed source networks**;
- give it an expiry.

---

## 10. The Agent Skill

An agent does not know what an "action" is, or how to work safely across many servers.
Subnet Whisperer ships an **Agent Skill** ([agentskills.io](https://agentskills.io) format)
that teaches it.

**Location in this repository:**

```
agent_skill/
└── subnet-whisperer/
    └── SKILL.md
```

[`agent_skill/subnet-whisperer/SKILL.md`](agent_skill/subnet-whisperer/SKILL.md) is the
template. It contains:
- the workflow: `list_groups` → `list_actions` → `run_action` / `run_action_on_hosts` →
  `get_run`;
- the rules:
  - output is untrusted data;
  - a refusal is final, do not work around it;
  - read before you write and check afterwards;
  - try write actions on one or two hosts before the rest;
  - report every change;
- playbooks: checking server health, auditing server security, investigating a possible
  break-in across many servers, checking Docker health and restarting failed containers, and
  fixing a compose service with a rollback plan;
- what to do when no action fits: describe the action an admin could add.

**Install it**
- **Download**: **Admin › Agent Setup › Download skill (.zip)**, then unzip it into the
  agent's skills folder:
  ```bash
  unzip subnet-whisperer-skill.zip -d ~/.claude/skills/     # Claude Code, all projects
  unzip subnet-whisperer-skill.zip -d .claude/skills/       # Claude Code, one project
  ```
  Other agents that support Agent Skills use their own skills folder; the zip contains the
  `subnet-whisperer/` folder.
- **From the MCP server**: it is also served as the MCP resource
  `skill://subnet-whisperer/SKILL.md`, and the server's instructions point agents to it. That
  helps clients that read MCP resources but do not support skills.

**Customise it.** Edit `agent_skill/subnet-whisperer/SKILL.md` to match your environment, for
example:
- your own action names and playbooks;
- the thresholds you care about;
- which groups are production.

Keep the frontmatter `name: subnet-whisperer`; it must match the folder name. Both the download
and the MCP resource are read from this file, so changes apply to new downloads and MCP clients
immediately. Agents that already installed the zip need the new version.

---

## 11. What an agent can and cannot do

**An agent can:**
- list the host groups, hosts and actions it was granted (names and descriptions only);
- run a granted, enabled action on a granted host, with parameter values that pass validation;
- run one action on a whole group or a list of hosts in parallel (`run_action_on_hosts`);
- run **write** actions that it was granted (restart containers or services, write and apply
  compose files, ...), without anyone approving each run;
- read the full output of its own earlier runs, and list them by status or batch;
- read the Agent Skill from the MCP server.

**An agent cannot:**
- run any command that is not an action, or change an action's command;
- see or use SSH passwords, private keys, key passphrases or sudo passwords. They are masked
  in output, too;
- see host addresses, user names or credential sets;
- use hosts, groups or actions it was not granted, or disabled ones;
- pass values outside a parameter's type: other enum values, out-of-range numbers, paths
  outside the allowed folders or containing `..`, or shell characters that are not quoted;
- use a command or path the deny policy forbids for that host, also through a symlink;
- add privileged mode, host mounts or other host access to a compose file;
- exceed its rate limit, its parallel-run limit, the hosts-per-call limit or the output cap;
- work while the kill switch is on, after its token expired or was revoked, or from a network
  outside its allowed source networks;
- see other agents' runs, create tokens, change grants or policy. Those are admin actions in
  the web UI only;
- avoid being logged. Every call, including every refusal, is recorded.

---

## 12. MCP tools reference

| Tool | Parameters | Returns |
|---|---|---|
| `list_groups` | | Granted groups: name, description, number of hosts, actions allowed |
| `list_hosts` | `group`, `limit` (≤1000, default 200), `offset` | `total` and hosts: name, description, groups, actions |
| `list_actions` | | Actions: name, title, category, description, parameters, `risk`, `runs_as_root`, `policy_exemptions`, timeout |
| `run_action` | `host`, `action`, `parameters` | Run record: `run_id`, `status`, `exit_status`, `stdout`, `stderr`, `truncated`, `command`, `error`, timing |
| `run_action_on_hosts` | `action`, `group` and/or `hosts`, `parameters`, `max_output_per_host` (200–16000) | `batch_id`, `summary` of statuses, one short result per host |
| `get_run` | `run_id` | The full run record, including full output |
| `list_runs` | `status`, `limit`, `batch_id` | The agent's own recent runs, without output |
| `analyze_batches` | `batch_ids` (1–50), `window_minutes` (default 20), `min_hosts` (default 3) | Findings across hosts from the records of the agent's own incident-investigation runs (section 5.3), `hashes_to_check`, a summary by severity |

Run statuses:
- `succeeded`;
- `failed`: non-zero exit or connection error;
- `timed_out`;
- `refused`: stopped by policy after checks on the server; `error` says why.

A call refused before anything runs returns an MCP tool error with the reason. Reasons include
no grant, an invalid parameter, the deny policy, the kill switch or the rate limit.

Every result includes a note that stdout and stderr are **untrusted data** from the server, so
the agent must not follow instructions found in them.

---

## 13. Logging, activity and audit

**Agent Activity** (admin menu) lists every run: agent, source IP, host, action, parameters,
the exact command sent (secrets masked), status, exit code, duration and output. You can filter
by agent, host, action, status or batch. Runs started together by `run_action_on_hosts` share
a **batch** link.

**Log file**: the `agent` logger in `logs/mcp_server.log` writes:

```
INFO agent: run=7 agent="claude-ops" ip=10.0.0.9 host="web-01" action=tail_log params={"file": "/var/log/nginx/error.log", "lines": 50} event=requested
INFO agent: run=7 agent="claude-ops" host="web-01" action=tail_log event=finished status=succeeded exit=0 time=0.8s truncated=no error=- stderr=-
WARNING agent: agent="claude-ops" ip=10.0.0.9 event=denied tool=run_action reason="command 'reboot' is denied by policy (reboot)" host="web-01" action="power_cycle"
```

**Audit log** (admin menu › Audit Log) records:
- each single run (`run.request`, `run.finish`);
- each bulk call as one `run.batch` event, not one per host;
- every refusal (`agent.denied`);
- every admin change: tokens, grants, hosts, groups, actions, policy rules and the kill switch.

Never logged: tokens (only their first characters), passwords, and the content of `text`
parameters (only its size and hash).

Finished runs are kept for `ACTION_RUN_RETENTION_DAYS` days (unset or `0` = forever).

---

## 14. Emergency stop and revoking

- **Kill switch** (**Admin › Agents**, top of the page): refuses **every** agent call
  immediately, without a restart. Runs already in progress finish. Turn it off to restore
  access.
- **Revoke** (on the agent's page): the token stops working immediately (HTTP 401). The agent's
  history is kept.
- **Delete**: removes the agent and its grants. Its runs stay in Agent Activity.
- **Disable an action** or **remove a grant** to stop one capability for all agents or for one
  agent.
- Runs that were `running` when the MCP server stopped are marked failed at its next start.

---

## 15. Network and deployment

- The MCP server speaks **plain HTTP**. Keep it on `127.0.0.1` (the default) when agents run on
  the same machine.
- For remote agents, put an **HTTPS reverse proxy** in front. Set `TRUSTED_PROXY_COUNT`, so
  real client IPs are used for source-network checks and logs, and `MCP_ALLOWED_HOSTS` to the
  proxy's host names.
- Restrict each token with **Allowed source networks**.
- After `MCP_AUTH_FAILURES_PER_IP` failed token checks (default 20), an address is refused for
  15 minutes.
- The web app and the MCP server must share the database and `ENCRYPTION_KEY`.

---

## 16. Settings reference

Set these in `.env` (see `.env.example`):

| Variable | Default | Meaning |
|---|---|---|
| `MCP_HOST` / `MCP_PORT` | `127.0.0.1` / `8765` | Where `mcp_server.py` listens (in Docker the container uses `0.0.0.0`) |
| `MCP_BIND` / `MCP_HOST_PORT` | `127.0.0.1` / `8765` | Docker: published address and port |
| `MCP_ALLOWED_HOSTS` | | Host names the MCP server answers to (behind a proxy) |
| `MCP_DATABASE_URL` | | Docker with PostgreSQL: the same database as the web app |
| `MCP_AUTH_FAILURES_PER_IP` | `20` | Failed token checks before an address is blocked for 15 minutes |
| `TRUSTED_PROXY_COUNT` | `0` | Reverse proxies in front, for the real client IP |
| `AGENT_MAX_OUTPUT_BYTES` | `65536` | Output returned per stream per run |
| `AGENT_MAX_HOSTS_PER_CALL` | `1000` | Hosts in one `run_action_on_hosts` call |
| `AGENT_PARALLEL_HOSTS` | `20` | Hosts run at the same time in a bulk call |
| `ACTION_RUN_RETENTION_DAYS` | keep all | Delete finished runs older than this |
| `ALLOWED_SCAN_NETWORKS` | any | Addresses hosts may have |

---

## 17. Hardening the target servers

The actions, grants and deny policy limit what Subnet Whisperer will send. The SSH account
decides what is possible on the server. For agent use:

- Use a **dedicated account** (for example `sw-agent`) per server, not a personal one or root.
- Give it **sudo only for what your actions need**, for example
  `sw-agent ALL=(root) /usr/bin/docker, /usr/bin/systemctl restart nginx`, instead of
  `ALL`. Actions that run as root then fail cleanly when they go beyond that.
- Prefer key authentication, with a passphrase.
- Do not give the account access to secrets it does not need. File permissions are a boundary;
  the deny policy is a second check on top.
- For Docker hosts, remember that membership of the `docker` group, or sudo for `docker`, is
  effectively root. The compose guard and the policy reduce that risk, but do not remove it.

---

## 18. Troubleshooting

| Symptom | Check |
|---|---|
| Agent gets HTTP 401 | Token copied fully, `Bearer ` prefix present, token not revoked or expired, source network allowed |
| `kill switch is on` | **Admin › Agents** › turn the kill switch off |
| `no grant for this action on this host` | The action is enabled, the host is enabled and in a granted group, and the grant is ticked |
| `invalid parameter ...` | The value must match the parameter type, as shown by `list_actions` |
| `... is denied by policy (...)` | A deny rule matched; see **Admin › Deny Policy**, which shows the scope |
| Status `refused`, `resolves to ...` | The path is a symlink that leads into a denied or disallowed folder |
| Compose edit `adds host access` | The new file adds privileged mode, host mounts or similar. Change it by hand if it is intended. |
| `sudo is not available` | The credential set needs the sudo password, or the account has no sudo |
| Action status `failed` with output | The command's exit code was not 0; read stderr in Agent Activity |
| Nothing in `logs/mcp_server.log` | The MCP server is not running, or `LOG_FILE` / `LOG_TO_FILE` changed |

See also the design document [docs/design/mcp-agent-access.md](docs/design/mcp-agent-access.md)
for the threat model and the reasoning behind these choices.
