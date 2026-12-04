"""Backup and restore of the whole configuration, for disaster recovery.

A backup is one ZIP file:
  manifest.json            version, date, row counts, fingerprint of the credential key
  data/<table>.json        every row of every configuration table (used by restore)
  csv/*.csv                the same, readable: hosts (with tags and credential sets, in the
                           Hosts › Import CSV format), tags, networks, credential sets (no
                           secrets), deny policy, actions, agents and grants, command templates,
                           schedules
With --history (or "include history"), scan results, the audit log and agent runs too.

Stored secrets (SSH passwords, keys, sudo/root passwords) stay encrypted with the credential
key (ENCRYPTION_KEY): they are restorable only where the same key is set. Back the key up
separately. With a passphrase, the whole backup file is encrypted as well (recommended: the
host inventory is a map of the network).

Command line (run from the project folder, with the same environment as the app):
  python backup.py export [--out DIR] [--keep N] [--history] [--passphrase-file FILE | --no-passphrase]
  python backup.py restore FILE [--passphrase-file FILE] [--replace] [--ignore-key-mismatch]
  python backup.py decrypt FILE --out FILE.zip     (to read the CSV files of an encrypted backup)
The passphrase can also come from BACKUP_PASSPHRASE or BACKUP_PASSPHRASE_FILE. --keep N deletes all
but the newest N backups in the folder (for cron). Restore expects an empty database
(a new install), or --replace to overwrite the configuration of an existing one.
"""
import base64
import csv
import hashlib
import io
import json
import os
import sys
import zipfile
from datetime import date, datetime

FORMAT_VERSION = 1
MAGIC = b'SWBACKUP1\n'
PBKDF2_ITERATIONS = 600_000
try:
    MAX_UNPACKED_BYTES = max(int(os.environ.get('BACKUP_MAX_UNPACKED_MB') or 2048), 1) * 1024 * 1024
except ValueError:
    MAX_UNPACKED_BYTES = 2048 * 1024 * 1024

# Rows that are history rather than configuration: only with include_history
HISTORY_TABLES = ('scan_sessions', 'scan_results', 'scan_session_credentials', 'scheduled_scan_sessions',
                  'audit_events', 'action_runs', 'sync_runs')
# What a new install creates by itself (the first admin, starter actions, default deny rules)
SEEDED_TABLES = ('users', 'actions', 'policy_rules', 'app_settings', 'audit_events')


# ---------------------------------------------------------------------------
# Passphrase encryption of the backup file
# ---------------------------------------------------------------------------

def _fernet(passphrase, salt):
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITERATIONS)
    return Fernet(base64.urlsafe_b64encode(kdf.derive(passphrase.encode('utf-8'))))


def encrypt_bytes(data, passphrase):
    salt = os.urandom(16)
    return MAGIC + base64.b64encode(salt) + b'\n' + _fernet(passphrase, salt).encrypt(data)


def is_encrypted(data):
    return data.startswith(MAGIC)


def decrypt_bytes(data, passphrase):
    from cryptography.fernet import InvalidToken
    if not is_encrypted(data):
        return data
    if not passphrase:
        raise ValueError('This backup is encrypted: give its passphrase.')
    salt_line, token = data[len(MAGIC):].split(b'\n', 1)
    try:
        return _fernet(passphrase, base64.b64decode(salt_line)).decrypt(token)
    except InvalidToken:
        raise ValueError('Wrong passphrase (or the file is damaged).') from None


def key_fingerprint():
    """A short, one-way fingerprint of the credential key, to check a restore will be able to
    decrypt the stored credentials. It does not reveal the key."""
    from encryption_utils import ENCRYPTION_KEY
    key = ENCRYPTION_KEY if isinstance(ENCRYPTION_KEY, bytes) else str(ENCRYPTION_KEY).encode()
    return hashlib.sha256(b'subnet-whisperer-backup:' + key).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------

def _plain(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, bytes):
        return {'$b64': base64.b64encode(value).decode()}
    if hasattr(value, 'value') and not isinstance(value, (str, int, float, bool)):
        return value.value  # Enum
    return value


def _tables(include_history):
    from app import db
    return [t for t in db.metadata.sorted_tables if include_history or t.name not in HISTORY_TABLES]


def _csv(rows, columns):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(columns)
    for row in rows:
        writer.writerow(['' if row.get(c) is None else _csv_safe(row.get(c)) for c in columns])
    return out.getvalue()


def _csv_safe(value):
    """Keep spreadsheet programs from running a cell as a formula."""
    text = str(value)
    return "'" + text if text[:1] in ('=', '+', '-', '@', '\t', '\r') else text


def _readable_csvs():
    """{file name: CSV text} of the things an admin configures, for people (restore uses data/)."""
    import host_repository
    from models import (Action, AgentGrant, AgentToken, CommandTemplate, CredentialSet, Host, HostGroup,
                        Network, PolicyRule, ScheduledScan)
    out = {}
    creds = {c.id: c for c in CredentialSet.query.all()}
    cred_name = {i: (c.description or c.username) for i, c in creds.items()}
    hosts = Host.query.order_by(Host.name).all()
    tags_of = host_repository.host_tags([h.id for h in hosts])
    cred_lists = host_repository.credential_ids([h.id for h in hosts])
    rows = []
    for h in hosts:
        listed = host_repository.listed_credential_ids(h)
        rows.append({
            'address': h.address, 'name': h.name, 'port': h.port,
            'tags': ';'.join(t.name for t, source in tags_of.get(h.id, []) if source == 'manual'),
            'credential_set': ';'.join(cred_name.get(i, str(i)) for i in listed),
            'description': h.description,
            'enabled': 'yes' if h.enabled else 'no',
            'all_tags': ';'.join(f'{t.name}' + ('' if source == 'manual' else f' ({source})')
                                 for t, source in tags_of.get(h.id, [])),
            'os': h.os_name, 'hostname': h.discovered_hostname,
            'last_seen_utc': h.last_seen_at.isoformat() if h.last_seen_at else None,
            'credential_tried_first': cred_name.get((cred_lists.get(h.id) or [None])[0]),
        })
    # The first six columns are the Hosts › Import CSV format: this file can be imported as is
    out['hosts.csv'] = _csv(rows, ['address', 'name', 'port', 'tags', 'credential_set', 'description', 'enabled',
                                   'all_tags', 'os', 'hostname', 'last_seen_utc', 'credential_tried_first'])
    from sqlalchemy import func
    from models import db, host_group_members
    counts = dict(db.session.query(host_group_members.c.host_group_id, func.count())
                  .group_by(host_group_members.c.host_group_id).all())
    out['tags.csv'] = _csv([{'name': t.name, 'kind': t.kind, 'protected': 'yes' if t.protected else 'no',
                             'colour': t.colour, 'description': t.description, 'hosts': counts.get(t.id, 0)}
                            for t in HostGroup.query.order_by(HostGroup.name)],
                           ['name', 'kind', 'protected', 'colour', 'description', 'hosts'])
    out['networks.csv'] = _csv([{'name': n.name, 'ranges': n.ranges, 'description': n.description}
                                for n in Network.query.order_by(Network.name)], ['name', 'ranges', 'description'])
    limits = host_repository.credential_tags(list(creds))
    out['credential_sets.csv'] = _csv([{
        'name': cred_name[c.id], 'username': c.username, 'auth_type': c.auth_type, 'priority': c.priority,
        'root_access': c.privilege_method or 'sudo', 'usable_on': ';'.join(sorted(limits.get(c.id, {}).values()))
        or 'all hosts', 'allowed_networks': c.allowed_networks,
        'has_password': 'yes' if c.password_encrypted else 'no',
        'has_private_key': 'yes' if c.private_key_encrypted else 'no',
        'has_sudo_or_root_password': 'yes' if c.sudo_password_encrypted else 'no'}
        for c in sorted(creds.values(), key=lambda c: cred_name[c.id])],
        ['name', 'username', 'auth_type', 'priority', 'root_access', 'usable_on', 'allowed_networks',
         'has_password', 'has_private_key', 'has_sudo_or_root_password'])
    out['deny_policy.csv'] = _csv([{'who': r.audience_label(), 'where': r.scope_label(), 'type': r.kind,
                                    'value': r.value, 'why': r.description,
                                    'hosts': ';'.join(h.name for h in r.hosts)}
                                   for r in PolicyRule.query.order_by(PolicyRule.id)],
                                  ['who', 'where', 'type', 'value', 'why', 'hosts'])
    import agent_service
    out['actions.csv'] = _csv([{
        'name': a.name, 'title': a.title, 'category': a.category, 'risk': a.risk,
        'runs_as_root': 'yes' if a.use_sudo else 'no', 'enabled': 'yes' if a.enabled else 'no',
        'origin': ('custom' if agent_service.builtin_spec(a.name) is None
                   else 'built-in, changed' if agent_service.builtin_differences(a) else 'built-in'),
        'timeout_seconds': a.timeout_seconds, 'command_template': a.command_template,
        'parameters': a.parameters, 'policy_exempt_paths': a.policy_exempt_paths, 'description': a.description}
        for a in Action.query.order_by(Action.category, Action.name)],
        ['name', 'title', 'category', 'risk', 'runs_as_root', 'enabled', 'origin', 'timeout_seconds',
         'command_template', 'parameters', 'policy_exempt_paths', 'description'])
    tags = {t.id: t.name for t in HostGroup.query}
    actions = {a.id: a.name for a in Action.query}
    agents = AgentToken.query.order_by(AgentToken.name).all()
    out['agents.csv'] = _csv([{'name': a.name, 'description': getattr(a, 'description', None),
                               'expires_at': a.expires_at.isoformat() if getattr(a, 'expires_at', None) else None,
                               'revoked': 'yes' if getattr(a, 'revoked_at', None) else 'no'}
                              for a in agents], ['name', 'description', 'expires_at', 'revoked'])
    names = {a.id: a.name for a in agents}
    out['agent_grants.csv'] = _csv(sorted(({'agent': names.get(g.agent_token_id), 'tag': tags.get(g.host_group_id),
                                            'action': actions.get(g.action_id)} for g in AgentGrant.query),
                                          key=lambda r: (str(r['agent']), str(r['tag']), str(r['action']))),
                                   ['agent', 'tag', 'action'])
    out['command_templates.csv'] = _csv([{'name': t.name, 'description': t.description, 'commands': t.commands}
                                         for t in CommandTemplate.query.order_by(CommandTemplate.name)],
                                        ['name', 'description', 'commands'])
    out['schedules.csv'] = _csv([{
        'name': s.name, 'active': 'yes' if s.is_active else 'no',
        'frequency': _plain(s.schedule_frequency), 'targets': s.subnets if (s.target_source or 'addresses')
        != 'hosts' else s.target_selection, 'next_run_utc': s.next_run.isoformat() if s.next_run else None}
        for s in ScheduledScan.query.order_by(ScheduledScan.name)],
        ['name', 'active', 'frequency', 'targets', 'next_run_utc'])
    return out


def export_archive(include_history=False, passphrase=None):
    """The backup as bytes (a ZIP, encrypted when a passphrase is given) and its manifest."""
    from app import db
    buffer = io.BytesIO()
    manifest = {'format': FORMAT_VERSION, 'application': 'Subnet Whisperer',
                'created_at': datetime.utcnow().isoformat() + 'Z', 'include_history': bool(include_history),
                'credential_key_fingerprint': key_fingerprint(), 'database': db.engine.dialect.name,
                'tables': {}}
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
        for table in _tables(include_history):
            rows = [{k: _plain(v) for k, v in row._mapping.items()}
                    for row in db.session.execute(table.select()).fetchall()]
            manifest['tables'][table.name] = len(rows)
            archive.writestr(f'data/{table.name}.json', json.dumps(rows, ensure_ascii=False, indent=0))
        for name, text in _readable_csvs().items():
            archive.writestr(f'csv/{name}', text)
        archive.writestr('manifest.json', json.dumps(manifest, indent=2))
        archive.writestr('README.txt', (
            'Subnet Whisperer backup.\n\ncsv/ holds readable copies (hosts.csv can be imported on Hosts > Import CSV).\n'
            'data/ holds every row, for: python backup.py restore <this file>\n\n'
            'Stored credentials are encrypted with the credential key (ENCRYPTION_KEY) of the server that made\n'
            'this backup: a restore needs the same key to use them.\n'))
    data = buffer.getvalue()
    return (encrypt_bytes(data, passphrase) if passphrase else data), manifest


# ---------------------------------------------------------------------------
# Restore
# ---------------------------------------------------------------------------

def _value(column, value):
    from sqlalchemy import Date, DateTime
    if value is None:
        return None
    if isinstance(value, dict) and '$b64' in value:
        return base64.b64decode(value['$b64'])
    if isinstance(column.type, DateTime) and isinstance(value, str):
        return datetime.fromisoformat(value.rstrip('Z'))
    if isinstance(column.type, Date) and isinstance(value, str):
        return date.fromisoformat(value)
    if hasattr(column.type, 'enum_class') and column.type.enum_class is not None:
        return column.type.enum_class(value)
    return value


def read_archive(data, passphrase=None):
    """(manifest, {table: rows}) from backup bytes."""
    data = decrypt_bytes(data, passphrase)
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ValueError('This is not a Subnet Whisperer backup file.') from None
    with archive:
        try:
            manifest = json.loads(archive.read('manifest.json'))
        except KeyError:
            raise ValueError('This is not a Subnet Whisperer backup file (no manifest).') from None
        if not isinstance(manifest, dict) or manifest.get('format') != FORMAT_VERSION:
            raise ValueError(f"Unsupported backup format {manifest.get('format') if isinstance(manifest, dict) else '?'}.")
        if not isinstance(manifest.get('tables'), dict):
            raise ValueError('This is not a Subnet Whisperer backup file (no table list).')
        # A small file can unpack to gigabytes: check the sizes the archive declares first
        if sum(info.file_size for info in archive.infolist()) > MAX_UNPACKED_BYTES:
            raise ValueError(f'The backup unpacks to more than {MAX_UNPACKED_BYTES // (1024 * 1024)} MB '
                             f'(set BACKUP_MAX_UNPACKED_MB to allow it).')
        try:
            tables = {name: json.loads(archive.read(f'data/{name}.json')) for name in manifest['tables']}
        except KeyError as e:
            raise ValueError(f'The backup is incomplete: {e}') from None
    return manifest, tables


def restore(data, passphrase=None, replace=False, ignore_key_mismatch=False):
    """Load a backup into this database. Returns {table: rows restored}. Raises ValueError."""
    from sqlalchemy import func, select, text
    from app import db
    manifest, tables = read_archive(data, passphrase)
    if manifest.get('credential_key_fingerprint') != key_fingerprint() and not ignore_key_mismatch:
        raise ValueError('The credential key (ENCRYPTION_KEY) differs from the one of the server that made the '
                         'backup, so the stored credentials could not be decrypted. Set the same key, or restore '
                         'anyway with --ignore-key-mismatch and enter the credential passwords again.')
    db.create_all()
    every = list(db.metadata.sorted_tables)
    order = [t for t in every if t.name in tables]
    if not replace:
        busy = [t.name for t in every if t.name not in SEEDED_TABLES
                and db.session.execute(select(func.count()).select_from(t)).scalar()]
        if db.session.execute(select(func.count()).select_from(db.metadata.tables['users'])).scalar() > 1:
            busy.append('users')
        if busy:
            raise ValueError('The database is not empty (' + ', '.join(busy[:5]) + '). Restore into a new install, '
                             'or use --replace to overwrite everything in it.')
    restored = {}
    try:
        # Empty every table (children first), so no old row points at a host or set that is
        # gone; then insert the backup (parents first) with the original ids
        # The audit log is kept (it records who did what, including this restore) unless the
        # backup brings its own copy
        for table in reversed(every):
            if table.name == 'audit_events' and table.name not in tables:
                continue
            db.session.execute(table.delete())
        for table in order:
            rows = tables[table.name]
            columns = {c.name: c for c in table.columns}
            clean = [{k: _value(columns[k], v) for k, v in row.items() if k in columns} for row in rows]
            for start in range(0, len(clean), 500):
                if clean[start:start + 500]:
                    db.session.execute(table.insert(), clean[start:start + 500])
            restored[table.name] = len(clean)
        if db.engine.dialect.name == 'postgresql':
            # Rows came with their ids: move each id sequence past the highest one
            for table in order:
                pk = [c for c in table.primary_key.columns if c.autoincrement is True or
                      (c.autoincrement == 'auto' and c.type.python_type is int)]
                if len(pk) == 1 and len(table.primary_key.columns) == 1:
                    db.session.execute(text(
                        f"SELECT setval(pg_get_serial_sequence('{table.name}', '{pk[0].name}'), "
                        f"COALESCE((SELECT MAX({pk[0].name}) FROM {table.name}), 0) + 1, false)"))
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise
    import audit
    audit.record('backup.restore', 'backup', None, created_at=manifest.get('created_at'), replace=replace,
                 tables={k: v for k, v in restored.items() if v}, key_matches=not ignore_key_mismatch)
    return restored


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def _write_private(path, data):
    """Write a file only its owner can read, private from the first byte (not chmod afterwards)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    os.chmod(path, 0o600)  # an existing file keeps its old mode otherwise


def _passphrase(args, required):
    if '--passphrase-file' in args:
        with open(args[args.index('--passphrase-file') + 1], encoding='utf-8') as f:
            return f.read().strip()
    import db_crypto
    value, _ = db_crypto.read_secret('BACKUP_PASSPHRASE')  # or BACKUP_PASSPHRASE_FILE
    if value:
        return value
    if required:
        import getpass
        value = getpass.getpass('Backup passphrase: ')
        return value or None
    return None


def _prune(folder, keep):
    """Delete the oldest backups in folder beyond the newest `keep` (names sort by date)."""
    names = sorted(n for n in os.listdir(folder) if n.startswith('subnet-whisperer-backup-')
                   and n.endswith(('.zip', '.swbackup')))
    old = names[:-keep] if keep > 0 else []
    for name in old:
        os.remove(os.path.join(folder, name))
    return old


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] not in ('export', 'restore', 'decrypt'):
        print(__doc__)
        return 2
    command = args[0]
    if command == 'decrypt':
        source, out = args[1], args[args.index('--out') + 1]
        with open(source, 'rb') as f:
            data = decrypt_bytes(f.read(), _passphrase(args, True))
        _write_private(out, data)
        print(f'Wrote {out}')
        return 0
    os.environ.setdefault('START_SCHEDULER', 'false')
    from app import app
    with app.app_context():
        if command == 'export':
            passphrase = None if '--no-passphrase' in args else _passphrase(args, sys.stdin.isatty())
            data, manifest = export_archive('--history' in args, passphrase)
            folder = args[args.index('--out') + 1] if '--out' in args else '.'
            os.makedirs(folder, exist_ok=True)
            stamp = datetime.utcnow().strftime('%Y%m%d-%H%M%S')
            path = os.path.join(folder, f"subnet-whisperer-backup-{stamp}.{'swbackup' if passphrase else 'zip'}")
            _write_private(path, data)
            removed = _prune(folder, int(args[args.index('--keep') + 1])) if '--keep' in args else []
            if removed:
                print(f'Removed {len(removed)} older backup(s)')
            import audit
            audit.record('backup.export', 'backup', None, via='command line', encrypted=bool(passphrase),
                         include_history='--history' in args, rows=sum(manifest['tables'].values()))
            print(f"Wrote {path}: {sum(manifest['tables'].values())} rows in {len(manifest['tables'])} tables"
                  + ('' if passphrase else ' (NOT encrypted: keep it somewhere safe)'))
            return 0
        source = args[1]
        with open(source, 'rb') as f:
            data = f.read()
        try:
            restored = restore(data, _passphrase(args, is_encrypted(data)), replace='--replace' in args,
                               ignore_key_mismatch='--ignore-key-mismatch' in args)
        except ValueError as e:
            print(f'Restore refused: {e}', file=sys.stderr)
            return 1
        print('Restored: ' + ', '.join(f'{k} {v}' for k, v in restored.items() if v))
        print('Restart the app (and the MCP server).')
        return 0


if __name__ == '__main__':
    sys.exit(main())
