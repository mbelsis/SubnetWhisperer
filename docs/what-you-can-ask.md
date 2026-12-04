# What you can ask your AI agent to do

This guide explains, in plain words, what an AI agent (such as Claude Code) can do on your
servers through Subnet Whisperer, and how to ask for it. For the technical details of each
action, see [MCP.md](../MCP.md).

## How do I know what my agent can do?

Your agent can only do what an administrator **enabled and granted** to its token. There are
three ways to see it:

1. **Ask the agent.** For example: *"What can you do on my servers?"* or *"Which servers and
   actions do you have access to?"* It answers from the `list_groups` and `list_actions`
   tools, which show exactly what this token was granted. Nothing else is possible.
2. **Look in the web app** (administrators): **Agents** → open the agent → the grants table
   shows, per server group, which actions it may run. Read actions and write actions (ones
   that change something) are marked differently.
3. **Read this guide.** It describes all 107 actions that come with Subnet Whisperer. They are
   all disabled until an administrator turns them on.

When you ask for something the agent was not granted, it tells you which action is missing.
It cannot work around that.

## Ground rules that always apply

- The agent **never sees passwords or SSH keys**. It picks a server by name and an action by
  name. Subnet Whisperer connects and runs a command that an administrator approved.
- It can only run **prepared actions**. It cannot type its own commands.
- A **deny policy** blocks commands and folders for every agent, even for actions it was
  granted. Examples: `reboot`, `/etc/shadow`, `/root/`, `/etc/ssh/`.
- **Everything is logged**, including refused attempts.
- Changes are made by actions that **back up, check, and undo themselves** if the check
  fails. For example, if new DNS servers do not answer, the old ones are put back.

---

## Audit the security of your servers

**Ask for example:**
- *"Run a security audit on all web servers and tell me the worst problems first."*
- *"Which servers allow root to log in over SSH?"*
- *"Do all servers send their logs to the SIEM? Which ones don't?"*
- *"Is Microsoft Defender healthy everywhere: real-time protection on, signatures up to date?"*
- *"Which servers have pending security updates or need a reboot?"*
- *"Check the hardening of nginx and Apache on the web servers."*
- *"Which ports still accept TLS 1.0, or have certificates about to expire?"*
- *"Is any Redis or database reachable from the network without a password?"*

**What the agent does:** it runs a quick audit on every server of the group at once. Each
line is marked **OK**, **WARN** or **FAIL**. Where something fails, it looks closer with the
detailed check for that area, then summarises.

**What is checked:**

| Area | In plain words |
|---|---|
| Users | Who can log in, extra administrator (root) accounts, accounts without a password, who has sudo |
| Passwords | Password expiry and strength rules, lockout after failed logins |
| SSH | Can root log in, are passwords allowed, weak encryption |
| Logging | Is a logging service running, are logs sent to a central server (and where), log rotation |
| Audit trail | Is auditd running, does it record changes to users, passwords and sudo |
| Old, insecure services | Telnet, FTP, TFTP, rsh, NFS, SNMP and similar |
| Firewall | Is there a firewall and what it allows by default |
| Updates | Pending security updates, reboot needed |
| Risky files | Unusual programs that run as root, files anyone can change |
| SELinux / AppArmor | Is it on |
| Kernel hardening | Protections against common attacks (address randomisation, SYN cookies, ...) |
| Failed logins | Password guessing in the last hours, where it comes from |
| Scheduled jobs | Cron jobs and timers, recently changed ones |
| Microsoft Defender | Healthy, connected to the cloud, real-time protection, signatures age, weekly scan |
| Certificates | Website and mail certificates that have expired or expire within 30 days |
| nginx and Apache | Version hidden, old TLS versions and weak encryption, security headers (HSTS and others), public folder listings, `.git` and `.env` reachable, status pages, risky modules, private key permissions |
| TLS on every port | What each listening port **really** accepts (TLS 1.0 to 1.3, weak ciphers), expired or self-signed certificates, short keys. This is the result, not what a file says. |
| Docker | The Docker API open on the network, containers that are privileged or have the Docker socket, host folders mounted, database ports published to everyone |
| Databases and caches | MySQL/MariaDB, PostgreSQL, Redis, MongoDB, Elasticsearch, Memcached: reachable from the network without a password, logins without a password, no encryption. The agent reads settings only; it never logs in to a database. |
| File permissions | System files, cron, service files and home folders that others can change, `/tmp` settings |

**What you get:** a short report: how many servers passed, the problems sorted by severity,
and which servers have each one. The audit **only reads**; it changes nothing. Fixing is
a separate request, and only possible with write actions.

**What it cannot see:** password hashes (it only reports *whether* an account has a
password), the sudo rules file, and the contents of `/etc/ssh/`. These are protected.

---

More audit questions:
- *"Who can become root on the database servers, and how?"*
- *"Which servers need a reboot to finish their updates, and which CVEs are still open?"*
- *"Are there private keys or password files lying around that everyone can read?"*
- *"Which servers have a different SSH or sudo configuration than the rest of their group?"*

## Investigate a possible break-in

**Ask for example:** *"Check the web servers for signs of a break-in."* or *"Has anyone logged
in from an unusual address in the last day?"*

The agent looks for hidden programs, suspicious network connections, new users and SSH keys,
programs that restart by themselves, web shells, changed system programs, deleted or edited
logs, attacks in the web server logs (and whether any were answered with success), and
cryptominers. It then **compares all servers**: the same login on many servers within
minutes, a program that differs from the same program on the other servers, things found on
only one server. It **reports and changes nothing**; you decide what to do.

More examples:
- *"Which addresses attacked our web servers this week? Did any attack get a 200 answer?"*
- *"web-03 is slow and the CPU is at 100%: is it a cryptominer?"*
- *"Tell me everything about process 4242 on app-02."*
- *"Before we touch app-02, preserve the evidence."* This is the one investigation action that
  writes: it saves a snapshot of processes, connections, logins and recent logs into one
  archive under `/var/tmp`, readable by root only, and gives you its fingerprint (SHA-256) so you
  can prove later that it was not changed.

  When the first check finds a serious sign on a server, the agent does this **by itself**,
  before looking further, so the evidence is captured as it was. It does so only on servers
  where your administrator granted this action, and lists the archives in its report.

Following a lead:
- *"We found 203.0.113.77 in the logs of web-03. Is that address anywhere else in the fleet?"*
  The same works for a file hash, a domain or a file name.
- *"What happened on app-02 between 02:00 and 04:00 last night?"* One list in time order:
  files, logins, sudo commands, services, packages.
- *"Tell me everything about the file /tmp/.x on web-03."* and *"What has the account deploy
  done in the last two weeks?"*
- *"If web-03 is compromised, where can the attacker go from there?"* The agent looks for
  private keys on that server and reports which other servers accept them.

Containment, only when you ask for it and your administrator granted it:
- *"Freeze process 4242 on app-02."* The process stops but keeps its memory and connections
  as evidence. *"Kill it"* ends it, after saving its details and a copy of the program.
- *"Quarantine /tmp/.x on web-03."* The file is moved to a locked folder, not deleted, and can
  be put back.

The agent must name the process or file by its fingerprint as well, so it cannot hit the wrong
one. Isolating a server, blocking an address and locking an account are not offered: the agent
recommends them and people do them.

## Check health and fix problems

- *"The shop worked yesterday. What changed on web-02 since then?"*
- *"Search the nginx error log on the web servers for 'upstream timed out'."*
- *"Is the database on db-01 healthy? Connections, slow queries, replication?"* For
  PostgreSQL, MySQL or MariaDB, and Redis. The agent reads statistics, never your data.
- *"The nightly backup did not run on app-04. Why?"* and *"Are the disks of db-02 healthy?"*
- *"Which servers are low on disk or memory?"*
- *"app-07 cannot reach the database db1 on port 5432. Why?"* The agent checks from app-07
  itself: does the name resolve, which route, is the port refused (nothing listening) or
  silently dropped (a firewall), and for encrypted ports the certificate.
- *"Is https://shop.corp.lan/health answering from the web servers, and how fast?"*
- *"Why does php-fpm keep failing on web-02?"* State, restarts, the last log lines, failed
  dependencies and the configuration test.
- *"The disk is full on app-07 but I can't find big files."* Often a program still holds a
  deleted log open; the agent finds it and tells you which program to restart.
- *"Any memory, disk or hardware errors in the kernel log of the database servers?"*
- *"What is eating CPU on app-03?"* and *"Any network errors or dropped connections on lb-01?"*
- *"Which services have failed on db-02? Restart nginx there."*
- *"The shop containers keep crashing on docker-02, find out why and fix it."* The agent reads
  the container logs and the compose file, fixes the setting, keeps a backup, restarts and
  checks the container is healthy.

## Troubleshoot applications: Docker Swarm, Java and Python

- *"How healthy is our Swarm?"* Nodes up and down, whether the managers still have quorum,
  how many services run all their replicas, failed tasks.
- *"Why is the payments service 0/3?"* The agent finds the cause: no node meets its
  constraints, not enough memory reserved, the image can't be pulled, the program crashes
  (with the error from its logs), or a node is down.
- *"Do we have room for two more replicas of the API?"* Reserved CPU and memory per node.
- *"The order service (Java) is slow since this morning."* Time spent in garbage collection,
  a heap that is nearly full, the busiest threads and what they do.
- *"The order service hangs."* Deadlocks and the lock everyone waits for, and who holds it.
- *"Is the order service leaking memory?"* Heap use, OutOfMemoryErrors in its log, and (if
  you allow the short pause) which kind of object grows.
- *"What errors does the shop API (Python) throw?"* Tracebacks grouped by the line of code
  that fails, how often, and a hint (for example: the database refuses connections).
- *"Why do gunicorn workers time out?"* Where each request is stuck right now.
- *"Did the last deployment break the shop's dependencies?"* Conflicting or missing packages.

The agent reads and explains; it does not change Swarm services or restart applications
with these actions.

## Change a setting on many servers at once

**Ask for example:** *"Move all Linux servers to the new DNS servers 10.1.1.10 and
10.1.1.11."*

The agent first shows how many servers have which setting now. It changes one or two
servers, checks them, and then does the rest. It reports any server where the change did not
work. On such a server the action has already put the old setting back.

Subnet Whisperer also enforces this itself, so it does not depend on the agent being careful:
the first servers are changed first, and the rest only if those worked. If changes keep
failing, it stops, leaves the remaining servers untouched, and blocks that change for the agent
until an administrator looks at it and presses **Resume** on the agent's page.

For example, if you ask for a new DNS server on 50 servers and that DNS server does not answer:

- the first 2 servers try it, see that names no longer resolve, and put the old setting back;
- the other 48 are not touched, and the agent tells you which servers failed and why;
- if the agent keeps trying and failing, Subnet Whisperer blocks that change for it until an
  administrator presses **Resume**.

If the change works on the first 2, the other 48 follow in groups of 20. The details and settings are
in [MCP.md, section 6.5](../MCP.md#65-staged-rollout-on-many-servers).

What can be changed this way:

| Setting | Example request |
|---|---|
| DNS servers | *"Use 10.1.1.10 and 10.1.1.11 as DNS servers everywhere."* |
| Time servers and timezone | *"Point all servers to ntp.corp.lan and set Europe/Athens."* |
| Central logging (SIEM) | *"Send all logs to siem.corp.lan port 6514 over TCP."* On servers with SELinux only the standard syslog ports work (514/udp, 601, 6514, 10514, 20514); for another port the agent stops and tells you what an administrator must allow first. |
| Internal CA certificate | *"Trust our new internal root CA on all servers."* |
| /etc/hosts entries | *"Add db1.corp.lan → 10.9.9.9 on the app servers."* |
| Package mirror | *"Download packages from nexus.corp.lan instead of the internet mirror."* (apt, dnf, yum, zypper, apk) |
| Package proxy | *"All servers should download packages through proxy.corp.lan:3128."* (apt, dnf, yum) |
| Kernel settings | *"Set vm.swappiness to 10 on the database servers."* (only safe settings; never ones that can run programs) |
| Login banner | *"Show our legal notice before login on every server."* |

## Monitoring and security agents

- *"Which servers run the Wazuh agent, which version, and is it connected?"* (28 common
  agents are recognised: Wazuh, Zabbix, Nagios NRPE, Elastic, Splunk, Datadog, Defender,
  CrowdStrike, SentinelOne, ...)
- *"Update the Wazuh agent to 4.8.1 wherever it is older."* Only from the repositories the
  server already uses. The agent is restarted and must reconnect, otherwise it is reported.
- *"Point all Zabbix agents to the new server zbx2.corp.lan."*

## Web servers and certificates

- *"Which sites does nginx serve on web-01 and on which ports?"*
- *"Add a site on port 8080 that forwards to the app on port 3000."* The configuration is
  tested before reload and undone if the test fails. Settings that could reach outside the
  web server are refused.
- *"Which certificates expire this month?"* and *"Install this renewed certificate."* The
  renewed certificate must belong to the same private key. The agent tests the configuration,
  reloads nginx, Apache or Postfix, and checks that the port now serves the new certificate.
  **Private keys are never sent or read.**

## Logs filling a disk

- *"Why is /var full on app-07? Make sure it does not happen again."* The agent finds logs
  that are not rotated or too large. It adds or tightens a rotation rule (how often, how
  many to keep, maximum size, compression), and can rotate them right away.

---

## What the agent will not do

These are not offered, on purpose:

- change SSH keys or SSH server settings;
- change the firewall, isolate a server or block an address;
- lock accounts or change passwords;
- reboot or shut down servers, or delete data in bulk;
- read password files, private keys, or anything under `/root/`;
- run commands that were not prepared as actions.

Your administrator can add more actions of their own (see
[Creating your own action](../MCP.md#56-creating-your-own-action)). The same rules apply to
them.
