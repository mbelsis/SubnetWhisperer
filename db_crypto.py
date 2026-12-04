"""Whole-database encryption for SQLite with SQLCipher.

The Host Repository is a map of the company (addresses, hostnames, operating systems, which
servers are databases). With DATABASE_KEY set, the SQLite file is encrypted as a whole
(SQLCipher, AES-256), so a copied database file, disk image or backup is useless without
the key. The key is not stored in the file.

  DATABASE_KEY / DATABASE_KEY_FILE      the database passphrase (at least 16 characters)
  ENCRYPTION_KEY / ENCRYPTION_KEY_FILE  the credential key (see encryption_utils): must differ

Keep both keys outside the instance/ folder (a secrets manager, Docker secrets), so that the
data and the keys are not taken together.

Command line (stop the app first):
  python db_crypto.py status
  python db_crypto.py encrypt [--delete-plain]   encrypt the existing plain database
  python db_crypto.py decrypt                    back to a plain file (e.g. to move to PostgreSQL)
  python db_crypto.py rekey                      change the key: old in DATABASE_KEY(_FILE),
                                                 new in NEW_DATABASE_KEY(_FILE)
For PostgreSQL, use an encrypted volume, encrypted backups and TLS: DATABASE_KEY is for SQLite.
"""
import logging
import os
import shutil
import sqlite3
import sys
from urllib.parse import quote

logger = logging.getLogger(__name__)

PLAIN_HEADER = b'SQLite format 3\x00'
MIN_KEY_LENGTH = 16
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_URI = 'sqlite:///instance/subnet_whisperer.db'


class DatabaseKeyError(RuntimeError):
    """The database key is missing, wrong or not allowed."""


def read_secret(name):
    """(value, source) from NAME, or from the file named by NAME_FILE (Docker/K8s secrets)."""
    value = os.environ.get(name)
    if value:
        return value.strip(), name
    path = os.environ.get(f'{name}_FILE')
    if path:
        try:
            with open(path, encoding='utf-8') as f:
                return f.read().strip(), f'{name}_FILE'
        except OSError as e:
            raise DatabaseKeyError(f'{name}_FILE is set but cannot be read: {e}') from None
    return None, None


def database_key():
    """The database passphrase, or None when whole-database encryption is off."""
    key, _ = read_secret('DATABASE_KEY')
    if not key:
        return None
    if len(key) < MIN_KEY_LENGTH:
        raise DatabaseKeyError(f'DATABASE_KEY must have at least {MIN_KEY_LENGTH} characters.')
    credential_key, _ = read_secret('ENCRYPTION_KEY')
    if credential_key and credential_key == key:
        raise DatabaseKeyError('DATABASE_KEY must differ from ENCRYPTION_KEY: one stolen key must not '
                               'open both the database and the credentials.')
    return key


def sqlite_path(uri):
    """The file path of a sqlite:/// URI (absolute), or None for other databases and :memory:."""
    for prefix in ('sqlite:///', 'sqlite+pysqlcipher://'):
        if uri.startswith(prefix):
            path = uri[len(prefix):]
            if prefix.endswith('//') and '@/' in path:
                path = path.split('@/', 1)[1]
            path = path.split('?', 1)[0]
            if not path or ':memory:' in path:
                return None
            return path if os.path.isabs(path) else os.path.join(BASE_DIR, path)
    return None


def is_plain(path):
    """True: an unencrypted SQLite file; False: encrypted (or not SQLite); None: missing or empty."""
    try:
        with open(path, 'rb') as f:
            header = f.read(16)
    except OSError:
        return None
    if not header:
        return None
    return header == PLAIN_HEADER


def _quote_key(key):
    return "'" + key.replace("'", "''") + "'"


def _open(path, key):
    import sqlcipher3
    conn = sqlcipher3.connect(path, timeout=30)
    if key:
        conn.execute(f'PRAGMA key = {_quote_key(key)}')
    return conn


def check_key(path, key):
    """Raise DatabaseKeyError when `key` does not open the encrypted file."""
    try:
        conn = _open(path, key)
        try:
            conn.execute('SELECT count(*) FROM sqlite_master').fetchone()
        finally:
            conn.close()
    except DatabaseKeyError:
        raise
    except Exception:
        raise DatabaseKeyError('DATABASE_KEY does not open the database (wrong key, or the file is damaged).') from None


def configure(uri):
    """The URI the app should use, after checking that the key and the file agree."""
    key = database_key()
    path = sqlite_path(uri)
    if path is None:
        if key and not uri.startswith('sqlite'):
            logger.warning('DATABASE_KEY is for SQLite only and is ignored for %s. Protect PostgreSQL with an '
                           'encrypted volume, encrypted backups and TLS.', uri.split(':', 1)[0])
        return uri
    state = is_plain(path)
    if key is None:
        if state is False:
            raise DatabaseKeyError(f'The database {path} is encrypted: set DATABASE_KEY (or DATABASE_KEY_FILE).')
        return uri
    if state is True:
        raise DatabaseKeyError(f'DATABASE_KEY is set but {path} is not encrypted. Stop the app and run '
                               f'"python db_crypto.py encrypt" to encrypt it.')
    if state is False:
        check_key(path, key)
    return 'sqlite+pysqlcipher://:' + quote(key, safe='') + '@/' + path


def status(uri=None):
    """Data protection status for the settings page (no secrets)."""
    uri = uri or os.environ.get('DATABASE_URL') or DEFAULT_URI
    out = {'engine': 'postgresql' if uri.startswith('postgres') else 'sqlite', 'encrypted': False,
           'database_key_source': None, 'credential_key_source': None, 'warnings': []}
    try:
        key, out['database_key_source'] = read_secret('DATABASE_KEY')
    except DatabaseKeyError as e:
        key = None
        out['warnings'].append(str(e))
    path = sqlite_path(uri)
    if path is not None:
        out['encrypted'] = is_plain(path) is False
        out['path'] = path
    try:
        cred_key, source = read_secret('ENCRYPTION_KEY')
    except DatabaseKeyError as e:
        cred_key, source = None, None
        out['warnings'].append(str(e))
    out['credential_key_source'] = source or ('instance/.encryption_key file' if os.path.exists(
        os.path.join(BASE_DIR, 'instance', '.encryption_key')) else 'derived from the secret key')
    if out['engine'] == 'sqlite' and not out['encrypted']:
        out['warnings'].append('The database file is not encrypted: a copy of it (or of a backup) shows every '
                               'host, tag and scan result. Set DATABASE_KEY and run "python db_crypto.py encrypt".')
    if out['engine'] == 'postgresql':
        out['warnings'].append('PostgreSQL: protect the data with an encrypted volume, encrypted backups and TLS '
                               'between the app and the database (DATABASE_KEY applies to SQLite only).')
    if not source:
        out['warnings'].append('The credential key is stored in the instance/ folder, next to the database. '
                               'Set ENCRYPTION_KEY or ENCRYPTION_KEY_FILE from a secrets store instead.')
    for name, source in (('DATABASE_KEY', out['database_key_source']), ('ENCRYPTION_KEY', source)):
        if source == name:
            out['warnings'].append(f'{name} is passed as an environment variable, which other processes and '
                                   f'"docker inspect" can read; prefer {name}_FILE (a secrets file).')
    if key and cred_key and key == cred_key:
        out['warnings'].append('DATABASE_KEY and ENCRYPTION_KEY are the same: use two different keys.')
    return out


# ---------------------------------------------------------------------------
# Command line: encrypt, decrypt, rekey, status
# ---------------------------------------------------------------------------

def _require_unlocked(path, key=''):
    """Refuse to convert a database that another process (the app) has open for writing;
    fold the write-ahead log into the file first."""
    import sqlcipher3
    conn = _open(path, key)
    try:
        conn.execute('PRAGMA busy_timeout = 1000')
        conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        conn.execute('BEGIN EXCLUSIVE')
        conn.rollback()
    except (sqlite3.OperationalError, sqlcipher3.OperationalError):
        raise SystemExit('The database is in use: stop the app (and the MCP server) first.') from None
    finally:
        conn.close()


def _counts(conn, schema='main'):
    tables = [r[0] for r in conn.execute(f"SELECT name FROM {schema}.sqlite_master WHERE type='table' "
                                         f"AND name NOT LIKE 'sqlite_%' ORDER BY name")]
    return {t: conn.execute(f'SELECT count(*) FROM {schema}."{t}"').fetchone()[0] for t in tables}


def _export(src_path, src_key, dst_path, dst_key):
    """Copy a whole database into a new file with another key ('' = plain) and check the copy."""
    if os.path.exists(dst_path):
        os.remove(dst_path)
    conn = _open(src_path, src_key)
    try:
        version = conn.execute('PRAGMA user_version').fetchone()[0]
        conn.execute(f"ATTACH DATABASE {_quote_key(dst_path)} AS dst KEY {_quote_key(dst_key or '')}")
        conn.execute("SELECT sqlcipher_export('dst')")
        conn.execute(f'PRAGMA dst.user_version = {int(version)}')
        before, after = _counts(conn), _counts(conn, 'dst')
        conn.execute('DETACH DATABASE dst')
    finally:
        conn.close()
    if before != after:
        os.remove(dst_path)
        raise SystemExit('The copy does not match the original (row counts differ); nothing was changed.')
    os.chmod(dst_path, 0o600)
    return sum(before.values()), len(before)


def _swap(path, new_path, keep_old_as=None):
    for suffix in ('-wal', '-shm'):
        if os.path.exists(path + suffix):
            os.remove(path + suffix)
    if keep_old_as:
        shutil.move(path, keep_old_as)
        os.chmod(keep_old_as, 0o600)
    else:
        os.remove(path)
    shutil.move(new_path, path)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    command = argv[0] if argv else 'status'
    uri = os.environ.get('DATABASE_URL') or DEFAULT_URI
    path = sqlite_path(uri)
    if command == 'status':
        for k, v in status(uri).items():
            print(f'{k}: {v}')
        return 0
    if path is None or not os.path.exists(path):
        raise SystemExit(f'No SQLite database file at {path or uri}.')
    try:
        key = database_key()
    except DatabaseKeyError as e:
        raise SystemExit(str(e)) from None
    if command == 'encrypt':
        if not key:
            raise SystemExit('Set DATABASE_KEY (or DATABASE_KEY_FILE) to the new database key first.')
        if is_plain(path) is not True:
            raise SystemExit('The database is already encrypted.')
        _require_unlocked(path)
        rows, tables = _export(path, '', path + '.encrypting', key)
        backup = None if '--delete-plain' in argv else path + '.plain-backup'
        _swap(path, path + '.encrypting', backup)
        print(f'Encrypted {tables} tables ({rows} rows): {path}')
        if backup:
            print(f'The unencrypted original is kept as {backup}. Check that the app starts with DATABASE_KEY, '
                  f'then delete it securely (it holds everything in clear).')
        return 0
    if command == 'decrypt':
        if is_plain(path) is not False:
            raise SystemExit('The database is not encrypted.')
        if not key:
            raise SystemExit('Set DATABASE_KEY to the current key.')
        check_key(path, key)
        _require_unlocked(path, key)
        rows, tables = _export(path, key, path + '.decrypting', '')
        _swap(path, path + '.decrypting')
        print(f'Decrypted {tables} tables ({rows} rows): {path}. Unset DATABASE_KEY before starting the app.')
        return 0
    if command == 'rekey':
        new_key, _ = read_secret('NEW_DATABASE_KEY')
        if not key or not new_key:
            raise SystemExit('Set DATABASE_KEY to the current key and NEW_DATABASE_KEY to the new one.')
        if len(new_key) < MIN_KEY_LENGTH:
            raise SystemExit(f'NEW_DATABASE_KEY must have at least {MIN_KEY_LENGTH} characters.')
        check_key(path, key)
        _require_unlocked(path, key)
        conn = _open(path, key)
        try:
            conn.execute('PRAGMA journal_mode = DELETE')  # rekey rewrites every page; no WAL meanwhile
            conn.execute(f'PRAGMA rekey = {_quote_key(new_key)}')
        finally:
            conn.close()
        check_key(path, new_key)
        print('Key changed. Put the new key in DATABASE_KEY (or its file) before starting the app.')
        return 0
    raise SystemExit(f'Unknown command {command}: use status, encrypt, decrypt or rekey.')


if __name__ == '__main__':
    sys.exit(main())
