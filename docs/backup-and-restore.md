# Backup and restore

Setting up Subnet Whisperer can take days: the hosts and their tags, credential sets, deny
policy, custom actions, agents and their grants, schedules. A backup keeps all of it in **one
file**. If the server is lost, you install Subnet Whisperer again, load the file, and everything
is back as it was.

This guide is for administrators. Only admin accounts can make or restore backups.

---

## 1. What you must keep

You need **three things** to recover. Keep them in **three different places**, and never only on
the Subnet Whisperer server.

| What | Why | Where it is |
|---|---|---|
| **The backup file** | Your whole configuration | Downloaded from the app, or made by the backup command |
| **The backup passphrase** | Opens an encrypted backup | Chosen by you when you make the backup |
| **The credential key** (`ENCRYPTION_KEY`) | Unlocks the stored SSH passwords and keys | The `ENCRYPTION_KEY` setting, `ENCRYPTION_KEY_FILE`, or the file `instance/.encryption_key` |

A good place for the passphrase and the credential key is your password manager or vault. A
good place for the backup files is a backup server or storage your team already backs up.

> **Without the credential key,** a restore still brings back every host, tag, rule, action and
> agent, but the stored SSH passwords and keys can't be read. You then have to type the
> credential passwords again.

---

## 2. What a backup contains

| Always included | Only with "Include history" |
|---|---|
| Hosts, with their tags and credential sets (in order) | Scan results |
| Tags (including protected tags) and networks | Agent runs |
| Credential sets (secrets stay encrypted) | Sync reviews |
| Deny policy | The audit log |
| Actions: your custom actions and your changes to built-in ones | |
| Agents and their grants | |
| Schedules and command templates | |
| User accounts and settings | |

Inside the file there are two folders:

- **`csv/`**: copies you can open in Excel or LibreOffice: `hosts.csv`, `tags.csv`,
  `networks.csv`, `credential_sets.csv`, `deny_policy.csv`, `actions.csv`, `agents.csv`,
  `agent_grants.csv`, `schedules.csv`, `command_templates.csv`. Passwords and keys never appear
  in these files. `hosts.csv` starts with the same columns as **Hosts › Import CSV**, so you can
  import it on any server.
- **`data/`**: every row of every table. This is what the restore uses. Don't edit it.

---

## 3. Making a backup

### From the web page

1. Sign in as an admin.
2. Open the menu under your user name (top right) › **Backup & Restore**.
3. Type a **passphrase** twice (at least 12 characters). This encrypts the whole file.
   You can leave it empty, but then anyone who gets the file can read your host inventory.
4. Tick **Include history** only if you also want scan results, agent runs and the audit log.
   The file gets larger.
5. Click **Download backup**.

The file is named like `subnet-whisperer-backup-20261204-020000.swbackup`. It's `.swbackup`
with a passphrase and `.zip` without one. Move it off the server.

### Automatically, every night

Run the backup command from the Subnet Whisperer folder, with the same settings as the app.

1. Put the passphrase in a file that only the backup user can read:
   ```bash
   install -m 600 /dev/null /etc/subnet-whisperer/backup_pass
   nano /etc/subnet-whisperer/backup_pass        # type the passphrase, save
   ```
2. Try the command once:
   ```bash
   BACKUP_PASSPHRASE_FILE=/etc/subnet-whisperer/backup_pass \
     python backup.py export --out /var/backups/subnet-whisperer --keep 14
   ```
   `--keep 14` keeps the 14 newest backups in the folder and deletes older ones.
3. Add it to cron (here every night at 02:00):
   ```
   0 2 * * *  cd /opt/subnet-whisperer && BACKUP_PASSPHRASE_FILE=/etc/subnet-whisperer/backup_pass .venv/bin/python backup.py export --out /var/backups/subnet-whisperer --keep 14
   ```
4. Copy `/var/backups/subnet-whisperer` to another machine or to storage, for example with your
   existing backup software or with `rsync`.

**With Docker Compose**, run the command inside the web container. Here the backups go to the
`instance` folder, which is mounted from the host:
```bash
docker compose exec -e BACKUP_PASSPHRASE='…' web \
  python backup.py export --out /app/instance/backups --keep 14
```
(or mount the passphrase as a Docker secret and use `BACKUP_PASSPHRASE_FILE=/run/secrets/...`).

Options of `backup.py export`:

| Option | Meaning |
|---|---|
| `--out DIR` | Folder to write to (default: the current folder) |
| `--keep N` | Keep only the newest N backups in that folder |
| `--history` | Also include scan results, agent runs, syncs and the audit log |
| `--passphrase-file FILE` | Read the passphrase from this file (or set `BACKUP_PASSPHRASE` / `BACKUP_PASSPHRASE_FILE`) |
| `--no-passphrase` | Don't encrypt the file (not recommended) |

Every backup is recorded in **Audit Log** (`backup.export`).

### Reading the CSV files of an encrypted backup

```bash
python backup.py decrypt subnet-whisperer-backup-20261204-020000.swbackup --out backup.zip
```
It asks for the passphrase. Then open `backup.zip` and look in `csv/`. Delete `backup.zip` when
you're done: it isn't encrypted.

---

## 4. Restoring after a disaster

### Step 1: install Subnet Whisperer again

Install it as described in the README (Docker or Python). Before the first start, set the
**same credential key** as on the old server:

- `ENCRYPTION_KEY=…` (or `ENCRYPTION_KEY_FILE=…`), **or**
- copy the old `instance/.encryption_key` file into the new `instance/` folder.

If the old server used database encryption, also set a `DATABASE_KEY_FILE`. It can be a new
database key; it doesn't have to be the old one.

Start the app. Sign in with the first admin account (`ADMIN_PASSWORD`) and set its new password
when asked.

### Step 2: load the backup

1. Open the menu under your user name › **Backup & Restore**.
2. The **Restore** box offers an upload, because this is a new install.
3. Choose the backup file and type its passphrase.
4. Click **Restore** and confirm.

You're signed out. **Sign in with an account from the backup**, using its old password. The
temporary first admin account from step 1 no longer exists.

### Step 3: check and restart

- **Hosts**: your hosts and tags are there.
- **Credentials**: open a credential set. If the credential key was the same, nothing needs
  to be done.
- **Agents**: the agents are there and their existing tokens work. Nothing has to change on
  the agents' side.
- **Audit Log**: shows `backup.restore`.
- **Restart the MCP server** (`docker compose restart mcp`, or your service manager) so it
  reads the restored configuration.

### When the restore is refused

| Message | What to do |
|---|---|
| *Wrong passphrase* | Type the passphrase used when the backup was made. |
| *The credential key differs* | Set the old server's `ENCRYPTION_KEY` (or copy its `.encryption_key`) and restart. If the key is lost, tick **Restore even if the credential key differs**, then type the credential passwords again under **Credentials**. |
| *This database already holds a configuration* | The page restores only into a new install. Use the command below instead. |
| *Not a Subnet Whisperer backup file* | The file is damaged or isn't a backup. Try an older backup. |

---

## 5. Restoring over an existing installation

Use this to go back to an earlier state on a server that is still running, for example after a
wrong bulk change. **Everything in the database is replaced** by the backup. The audit log is
kept (unless the backup has its own copy), and the restore is recorded in it.

1. Stop the app and the MCP server.
2. Run, from the Subnet Whisperer folder, with the app's settings:
   ```bash
   python backup.py restore subnet-whisperer-backup-20261204-020000.swbackup --replace
   ```
   It asks for the passphrase (or reads `BACKUP_PASSPHRASE` / `--passphrase-file`). Add
   `--ignore-key-mismatch` only if the credential key is lost.
3. Start the app and the MCP server again.

With Docker Compose:
```bash
docker compose stop web mcp
docker compose run --rm -e BACKUP_PASSPHRASE='…' web \
  python backup.py restore /app/instance/backups/subnet-whisperer-backup-20261204-020000.swbackup --replace
docker compose start web mcp
```

---

## 6. Good habits

- **Back up every night** and copy the files off the server. Keep a few weeks.
- **Test a restore** now and then on a spare machine or VM (sections 4.1–4.3). A backup you
  have never restored is a guess.
- **Make a backup before big changes**: bulk edits, imports, upgrades.
- **Keep the credential key and the backup passphrase apart from the backup files**, in your
  password manager or vault.
- A backup can be restored into **SQLite or PostgreSQL**, whichever the new server uses.
- Treat backup files like the server itself: they describe your whole network.
