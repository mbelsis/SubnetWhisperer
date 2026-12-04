# Design: a shared Host Repository with tags

Status: **proposal, for review**. Nothing here is built yet.

## 1. Why

Today Subnet Whisperer has two separate ideas of "a server":

- **Scans** (Scan page, Schedules) take IP addresses, ranges or subnets typed by the user
  or read from a CSV file. Nothing is remembered about a server between scans.
- **Agents** use named **hosts** in **host groups** (AI Agents › Hosts and groups). Every
  host is typed in by hand.

Neither works well for an organisation with hundreds of servers in several VLANs: agents
need 600 hosts typed in, scans cannot target "all database servers", and a server that must
never be touched has to be excluded in two different ways (or cannot be at all).

The proposal: **one Host Repository** used by scans, schedules, agents, credential sets and
the deny policy, organised with **tags**.

## 2. Concepts

| Concept | Meaning |
|---|---|
| **Host** | One server: name, address, SSH port, an ordered list of credential sets, enabled, OS, last seen. The name is unique (agents use it). |
| **Tag** | A label on hosts. A host can have many. Tags are how every feature selects hosts. |
| **Network** | A named address range, e.g. `vlan20` = `10.20.0.0/24`. Hosts inside it get its tag automatically. |
| **Target selection** | "All hosts / these hosts / hosts with these tags, except these tags". Used by Scan, Schedules, agent grants, credential sets and the deny policy. |

Tags come in three kinds:

| Kind | Set by | Example | Changes by itself? |
|---|---|---|---|
| `network` | Automatically from the Networks list | `vlan20`, `dmz` | Yes: a new host in the range gets it |
| `os` | Automatically at import or sync, editable | `ubuntu-24.04`, `rocky-9`, `windows` | Yes, at import or sync |
| `custom` | Users, one host or many at once | `web`, `db`, `pci`, `do-not-touch` | No |

A tag can be marked **protected**: its hosts are never scanned, never selected by any target
selection and never reachable by agents, whatever else says so. It is the "do not touch"
switch, and it wins over everything.

## 3. Screens

### 3.1 Hosts (new main menu item)

- A list for thousands of hosts: paged, filtered by name, address, tag, OS, network, enabled,
  last seen. Tick boxes and "select all N matching".
- **Bulk actions** on the selection: add tag, remove tag, set credential set, enable,
  disable, delete. Each bulk action shows how many hosts it changes and is audited once.
- **Add host** (one), **Import CSV**, **Discover**, **Sync**.
- A host's page: its fields, tags (with the kind shown), which agents can reach it with which
  actions, which credential sets may be used on it, recent scans and agent runs.

### 3.2 Import from CSV

Columns: `address` (required), `name`, `port`, `tags` (separated by `;`), `credential_set`,
`description`. A preview shows new hosts, hosts that would be updated (same address and port,
or same name) and rejected rows with the reason, before anything is saved.

### 3.3 Discover and import

1. Enter subnets or ranges (or pick saved Networks), pick credential sets to try.
2. Discovery runs like a scan with no commands: who answers on SSH, which credential set
   logs in, hostname, OS (`/etc/os-release`), sudo.
3. A result table with a tick per host; hosts already in the repository are marked and
   updated rather than duplicated. Names come from the hostname, made unique with a suffix.
4. Import: the hosts are saved with the credential set that worked, their network and OS
   tags, and any tags chosen on the form.

Also **Import from scan results**: the same table, filled from a finished scan.

**Sync** re-runs discovery for the saved Networks and offers new hosts, hosts that stopped
answering and OS changes. It runs from a button, and on a schedule (for example nightly). A
scheduled sync changes nothing: it leaves a **pending review** ("12 new hosts, 3 not answering,
2 OS changes") on the Hosts page and in the audit log, and an admin accepts or rejects each
item.

### 3.4 Networks and tags

- **Networks**: name, ranges, description. Adding or changing one retags hosts at once and
  shows the hosts affected first.
- **Tags**: name, kind, description, colour, protected. A tag's page shows its hosts and
  everything that uses it: agent grants, deny rules, credential sets, schedules.

### 3.5 Choosing targets (Scan and Schedules)

The address box stays, for a one-off look at machines that are not in the repository.
Next to it, a **target selection**:

- All hosts / these hosts (search and pick) / hosts with **any** or **all** of these tags.
- Except hosts with these tags.
- A live line: **"These commands will run on 143 hosts"**, with a link to the list. Protected
  and disabled hosts are left out and counted separately ("3 protected hosts left out").

Each host is reached on its own SSH port, with its own credential sets in their order, then
(for scans only) the other credential sets allowed on it, in priority order.

Schedules store the **selection**, not the list: a host tagged `web` tomorrow is included in
tonight's run. Each run records the hosts it resolved to.

## 4. Credentials

### 4.1 Several credential sets per host

A host has an **ordered list** of credential sets, for example a personal admin account first
and a break-glass account second. Scans and agent runs try them in that order and remember
which one worked last (`last_credential_set`), so the next run starts with it. Discovery fills
the list with the set that logged in.

### 4.2 Getting root: sudo, su, or none

Today a credential set has an optional sudo password, and commands that need root run through
`sudo -S`. Many companies do not allow the login account in sudoers, so a credential set gets a
**privilege method**:

| Method | How root is obtained | Stored secret |
|---|---|---|
| `none` | Never. Only commands that work as a normal user run; actions that need root are refused on this host with "this host's credentials have no root access", and scans run their sudo commands without it (marked) | none |
| `sudo` (today) | `sudo -S`, or passwordless sudo | sudo password (optional) |
| `su` | `su -c` with the **root password**, through a pseudo-terminal, because `su` does not read the password from standard input | root password, encrypted like the others |
| `dzdo` / `pbrun` | Centrify or PowerBroker, which some enterprises use instead of sudo; same pattern as sudo | password (optional) |

Discovery reports per host which method works, so the import can pick a credential set that
gives root where it is needed. The agent's action list marks actions that need root, and
`list_hosts` tells an agent which hosts have root access, so it does not try what cannot work.

`su` needs care: the root password is the most valuable secret in the tool, it is typed into a
pseudo-terminal (so prompts and their language must be matched), and it is logged nowhere. It
is a separate credential set from the login account, so it can be limited to few hosts or tags.

### 4.3 Credential sets limited to tags

A credential set gets **Usable on**: all hosts (default), or hosts with these tags. Together
with the existing **Allowed networks**, both must allow a host before its secrets are sent:

- Scans only try a credential set on hosts it is allowed on, so a database password is
  never sent to a web server.
- A host can only be given a credential set that is allowed on it; the host page warns when
  a tag change makes its credential set no longer allowed, and that host is then skipped
  with a clear reason rather than tried.
- Ad-hoc address scans use the network limit as today; they have no tags.

## 5. Agents

- **Grants are given on tags** instead of groups (action × tag). Existing groups become
  `custom` tags with the same names, so existing grants keep working.
- The MCP tools keep working: `list_groups` lists tags that have grants, and the `group`
  parameter of `run_action_on_hosts` accepts a tag name (a `tag` parameter is added as the
  new name).
- The agent's page shows **reach**: how many hosts each grant covers now, and warns when a
  grant uses a tag of kind `network` or `os`, because hosts join those by themselves.

## 6. Deny policy

- A rule applies to **all hosts, hosts with a tag, or a list of hosts** (today: all, a group
  or one host).
- A rule applies to **agents**, **scans**, or **both**. For scans, command rules are checked
  against the scan's commands before it starts, per host.
- Protected tags need no rule: their hosts are out of reach entirely.

## 7. Safety rules

1. **Tags are permissions.** Adding a tag can give agents and credential sets reach to a host.
   So: only admins change tags, networks and host fields; every change is audited
   (`host.*`, `tag.*`, `network.*`, with the hosts affected); bulk changes that widen agent
   reach show "this gives agent X reach to N more hosts" before saving.
2. **Deny wins.** Protected tags and deny rules win over grants, selections and credential
   scopes. No combination of tags can undo them.
3. **No silent additions.** Discovery and Sync never add hosts by themselves; schedules and
   grants only ever reach hosts that are in the repository and enabled.
4. **No duplicates.** A host is identified by address and port; importing it again updates it.
5. **Non-admin users** see the repository **read-only** (hosts, tags, OS, last seen; never
   credentials) and can choose targets from it. They keep today's address scanning within
   `ALLOWED_SCAN_NETWORKS`; a setting can limit them to repository hosts, or to some tags.

## 8. Data model

New tables: `tags` (name, kind, description, colour, protected), `host_tags` (host, tag,
source: manual/network/os), `networks` (name, ranges, tag), `credential_set_tags`,
`schedule_targets` (the stored selection), `scan_targets` (the hosts a scan resolved to),
`host_credential_sets` (host, credential set, position) and `sync_reviews` (pending changes
from a scheduled sync). `credential_sets` gains `privilege_method` and an encrypted
`privilege_password` (the root password for `su`; today's sudo password moves there).

Changed: `hosts` gains `os_name`, `os_version`, `last_seen_at`, `discovered_hostname`,
`last_credential_set_id` (its single `credential_set_id` moves into `host_credential_sets`);
`agent_grants` and `policy_rules` point to tags (and `policy_rules` gains `applies_to`);
`scan_results` gains an optional `host_id`.

**Migration**, automatic and audited: every host group becomes a `custom` tag with the same
name and members; grants and group-scoped rules move to those tags; `host_groups` is kept
read-only for one release, then removed.

## 9. Protecting the inventory

The repository becomes a map of the company: addresses, hostnames, operating systems, which
servers are databases. An attacker who copies the database learns the architecture. What
helps, and what does not:

**What an attacker on the Subnet Whisperer server can already do.** The app must decrypt the
SSH credentials to use them, so its key is on the same machine (a file in `instance/` or the
`ENCRYPTION_KEY` variable). Anyone who controls that server can decrypt the credentials and log
in to every host. Hiding the addresses from that attacker is not possible, and the credentials
are the bigger risk. **This server is a tier-0 system**, like a domain controller or a password
vault, and must be protected as one (section 17 of MCP.md lists the basics).

**Encrypting only the IP address column** would protect little: hostnames, tags (`vlan20`,
`db`, `pci`), OS and the scan outputs reveal the same architecture, and the key sits next to
the data. It would also stop the database from searching, sorting and matching networks. Not
recommended on its own.

**What is worth doing:**

1. **Encrypt the whole database at rest**, so a stolen database file, disk image or backup is
   useless without the key:
   - SQLite: an option to use **SQLCipher** (the whole file encrypted with a key that is not
     stored in the file);
   - PostgreSQL: an encrypted volume, encrypted backups, and TLS between app and database;
   - document full-disk encryption (LUKS, BitLocker, cloud volume encryption) for the server.
2. **Keep the key away from the data.** `ENCRYPTION_KEY` from a secrets manager or the
   container's secret store rather than a file beside the database, and a separate key for
   the database file and for credentials.
3. **Encrypt the sensitive columns too** (optional, `ENCRYPT_INVENTORY=true`): host
   addresses, hostnames, OS details, discovery and scan output, with a keyed hash (HMAC) next
   to the address so duplicates can still be found. Searching by address then works on exact
   matches only, and network tags are computed when a host is saved. This protects database
   dumps and database-only access (for example a separate PostgreSQL server or its backups).
4. **Keep less.** Discovery stores only what the repository needs; raw outputs follow the
   retention settings (`SCAN_RETENTION_DAYS`); exports of the host list are admin-only and
   audited.

## 10. Scale

Built for 10,000 hosts: indexes on address, name and tags; target selections resolved in SQL;
paged lists; bulk changes in one statement; agent calls keep `AGENT_MAX_HOSTS_PER_CALL`.

## 11. Phases

Each phase is usable on its own, with unit tests and checks in the end-to-end lab.

1. **Repository and tags**: hosts page, manual add, CSV import, discover and import (from
   subnets and from scan results), networks with automatic tags, OS tags, bulk tagging.
   Groups migrate to tags; agent grants use tags. **Done.** Groups became tags in place
   (`host_groups` gains `kind` and `colour`; memberships gain `source`), so grants and rules
   needed no migration. One credential set per host for now (several come with phase 2).
2. **Scan and Schedules** use target selections, per-host port and credential set, the
   "runs on N hosts" count. **Done.** Also: an ordered list of credential sets per host
   (`host_credential_sets`, with `last_credential_set_id`), used by scans and agents. Schedules
   store the selection as JSON on `scheduled_scans` (not a separate table); scan results record
   `host_id`. "Also try the other credential sets" is off by default (failed logins can lock
   accounts). Protected tags come with phase 4.
3. **Credential sets** limited to tags. **Done.** Stricter than first written: a typed address
   gets a tag-limited set only when it is a repository host with one of the tags (so discovery
   of new hosts uses unlimited or network-limited sets). Checked right before secrets are sent,
   in the scan engine and in agent runs; tags that limit a set cannot be deleted.
4. **Deny policy** by tag or host list, for agents, scans or both; protected tags. **Done.**
   Existing rules stay agent rules. Deleting a host takes it off host-list rules (a rule left
   with no host is removed).
5. **Sync**, from a button and on a schedule, with pending review. **Done.** Both the button and
   the schedule leave a review (none apply anything by themselves); a newer sync supersedes an
   unreviewed one. Stored in `sync_runs`; the schedule is claimed with a conditional update so only
   one process starts it.
6. **Privilege methods** (`none`, `su`, `dzdo`, `pbrun`) for credential sets. **Done** as sudo,
   dzdo, doas (passwordless), su (root password through a pseudo-terminal) and none; `pbrun` left
   out (site-specific prompts). The stored sudo password is the method's password (no migration);
   `list_hosts` reports `root_access`. Discovery's per-method report is the existing root column.
7. **Inventory protection**: SQLCipher option, separate keys, optional column encryption. **Done**
   for SQLCipher (`DATABASE_KEY(_FILE)`, `db_crypto.py encrypt|decrypt|rekey|status`, start-up
   checks), separate keys (`ENCRYPTION_KEY_FILE`, refused when equal) and the Settings status.
   Column encryption not built: with whole-file encryption it adds little and costs search,
   sorting and network matching.
8. **Backup and restore** (added on request): `backup.py` and Admin › Backup & Restore. One
   file (optionally passphrase-encrypted) with every configuration table as JSON for the
   restore and readable CSV files (hosts.csv in the import format). Restore into a new install
   from the page, or `--replace` from the command line; credential-key fingerprint checked.

## 12. Decisions

1. Non-admin users see the repository read-only and choose targets from it.
2. A host has an ordered list of credential sets.
3. Sync runs from a button and on a schedule; a scheduled sync only proposes changes.
4. Root without sudo: privilege methods per credential set (section 4.2).
5. Inventory protection: whole-database encryption first; column encryption optional
   (section 9).
