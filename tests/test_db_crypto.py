"""Whole-database encryption (SQLCipher): keys, start-up checks, encrypt / decrypt / rekey."""
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import db_crypto  # noqa: E402

KEY = 'Db-Test-Key-0123456789'
OTHER = 'Another-Test-Key-98765'


def make_plain_db(path):
    conn = sqlite3.connect(path)
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('CREATE TABLE hosts (id INTEGER PRIMARY KEY, name TEXT, address TEXT)')
    conn.executemany('INSERT INTO hosts (name, address) VALUES (?, ?)',
                     [('db-01', '10.20.0.5'), ('web-01', '10.20.0.6')])
    conn.execute('PRAGMA user_version = 7')
    conn.commit()
    conn.close()


class DatabaseCryptoTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, 'inventory.db')
        self.uri = 'sqlite:///' + self.path
        make_plain_db(self.path)
        self.env = mock.patch.dict(os.environ, {'DATABASE_URL': self.uri}, clear=False)
        self.env.start()
        for name in ('DATABASE_KEY', 'DATABASE_KEY_FILE', 'ENCRYPTION_KEY', 'ENCRYPTION_KEY_FILE', 'NEW_DATABASE_KEY'):
            os.environ.pop(name, None)
        self.addCleanup(self.env.stop)

    def run_cli(self, *args):
        with mock.patch.object(sys, 'stdout'):
            return db_crypto.main(list(args))

    def test_keys(self):
        self.assertIsNone(db_crypto.database_key())
        os.environ['DATABASE_KEY'] = 'short'
        with self.assertRaises(db_crypto.DatabaseKeyError):
            db_crypto.database_key()
        os.environ['DATABASE_KEY'] = KEY
        os.environ['ENCRYPTION_KEY'] = KEY
        with self.assertRaisesRegex(db_crypto.DatabaseKeyError, 'must differ'):
            db_crypto.database_key()
        del os.environ['DATABASE_KEY'], os.environ['ENCRYPTION_KEY']
        key_file = os.path.join(self.dir, 'db.key')
        with open(key_file, 'w') as f:
            f.write(KEY + '\n')
        os.environ['DATABASE_KEY_FILE'] = key_file
        self.assertEqual(db_crypto.read_secret('DATABASE_KEY'), (KEY, 'DATABASE_KEY_FILE'))

    def test_start_up_checks_and_round_trip(self):
        # no key, plain file: unchanged
        self.assertEqual(db_crypto.configure(self.uri), self.uri)
        # key set but the file is still plain: refuse, with the command to run
        os.environ['DATABASE_KEY'] = KEY
        with self.assertRaisesRegex(db_crypto.DatabaseKeyError, 'db_crypto.py encrypt'):
            db_crypto.configure(self.uri)

        self.run_cli('encrypt')
        self.assertFalse(db_crypto.is_plain(self.path))
        with open(self.path, 'rb') as f:
            self.assertNotIn(b'10.20.0.5', f.read())  # the inventory is no longer readable in the file
        backup = self.path + '.plain-backup'
        self.assertTrue(db_crypto.is_plain(backup))
        self.assertEqual(oct(os.stat(self.path).st_mode & 0o777), '0o600')

        uri = db_crypto.configure(self.uri)
        self.assertTrue(uri.startswith('sqlite+pysqlcipher://:'))
        from sqlalchemy import create_engine, text
        engine = create_engine(uri)
        with engine.connect() as conn:
            self.assertEqual(conn.execute(text('SELECT address FROM hosts ORDER BY id')).scalars().all(),
                             ['10.20.0.5', '10.20.0.6'])
            self.assertEqual(conn.execute(text('PRAGMA user_version')).scalar(), 7)
        engine.dispose()

        # wrong key, or no key: refuse to start
        os.environ['DATABASE_KEY'] = OTHER
        with self.assertRaisesRegex(db_crypto.DatabaseKeyError, 'does not open'):
            db_crypto.configure(self.uri)
        del os.environ['DATABASE_KEY']
        with self.assertRaisesRegex(db_crypto.DatabaseKeyError, 'is encrypted'):
            db_crypto.configure(self.uri)

        # change the key
        os.environ['DATABASE_KEY'], os.environ['NEW_DATABASE_KEY'] = KEY, OTHER
        self.run_cli('rekey')
        os.environ['DATABASE_KEY'] = OTHER
        del os.environ['NEW_DATABASE_KEY']
        db_crypto.configure(self.uri)

        # back to plain
        self.run_cli('decrypt')
        self.assertTrue(db_crypto.is_plain(self.path))
        conn = sqlite3.connect(self.path)
        self.assertEqual(conn.execute('SELECT count(*) FROM hosts').fetchone()[0], 2)
        conn.close()

    def test_encrypt_can_drop_the_plain_copy_and_refuses_twice(self):
        os.environ['DATABASE_KEY'] = KEY
        self.run_cli('encrypt', '--delete-plain')
        self.assertFalse(os.path.exists(self.path + '.plain-backup'))
        with self.assertRaisesRegex(SystemExit, 'already encrypted'):
            self.run_cli('encrypt')

    def test_encrypt_refuses_while_the_database_is_in_use(self):
        os.environ['DATABASE_KEY'] = KEY
        # Another process (as the running app would be) holds a write lock
        holder = subprocess.Popen([sys.executable, '-c',
                                   'import sqlite3, sys, time\n'
                                   f'c = sqlite3.connect({self.path!r})\n'
                                   'c.execute("BEGIN IMMEDIATE")\n'
                                   'print("locked", flush=True)\n'
                                   'time.sleep(30)\n'], stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(holder.stdout.readline().strip(), 'locked')
            with self.assertRaisesRegex(SystemExit, 'in use'):
                self.run_cli('encrypt')
        finally:
            holder.kill()
            holder.wait()
        self.assertTrue(db_crypto.is_plain(self.path))

    def test_status_warnings(self):
        status = db_crypto.status(self.uri)
        self.assertFalse(status['encrypted'])
        self.assertTrue(any('not encrypted' in w for w in status['warnings']))
        os.environ['ENCRYPTION_KEY'] = 'k'
        self.assertTrue(any('environment variable' in w for w in db_crypto.status(self.uri)['warnings']))
        pg = db_crypto.status('postgresql://u@db/x')
        self.assertTrue(any('PostgreSQL' in w for w in pg['warnings']))

    def test_app_runs_on_an_encrypted_database(self):
        """The whole app (schema, login page) on an encrypted file, in a fresh interpreter."""
        os.environ['DATABASE_KEY'] = KEY
        self.run_cli('encrypt', '--delete-plain')
        # Many threads at once, as scan workers and parallel agent runs do (more than a
        # per-thread pool would keep: its extra connections used to be closed under them)
        script = ("import app, threading\n"
                  "from app import app as flask_app, db\n"
                  "from sqlalchemy import text\n"
                  "errors = []\n"
                  "def work():\n"
                  "    try:\n"
                  "        with flask_app.app_context():\n"
                  "            for _ in range(20):\n"
                  "                db.session.execute(text('SELECT count(*) FROM hosts')).scalar()\n"
                  "                db.session.remove()\n"
                  "    except Exception as e:\n"
                  "        errors.append(repr(e))\n"
                  "with flask_app.app_context():\n"
                  "    db.create_all()\n"
                  "threads = [threading.Thread(target=work) for _ in range(24)]\n"
                  "[t.start() for t in threads]; [t.join() for t in threads]\n"
                  "print(errors[:1])\n"
                  "with flask_app.app_context():\n"
                  "    print(db.engine.dialect.driver)\n"
                  "    print(flask_app.test_client().get('/login').status_code)\n")
        from cryptography.fernet import Fernet
        # Test-only keys and admin password, so nothing is written to the real instance/ folder
        env = {**os.environ, 'DATABASE_URL': self.uri, 'DATABASE_KEY': KEY, 'START_SCHEDULER': 'false',
               'FLASK_SECRET_KEY': 'test-secret-key-for-crypto', 'ENCRYPTION_KEY': Fernet.generate_key().decode(),
               'ADMIN_PASSWORD': 'initial-admin-pass'}
        out = subprocess.run([sys.executable, '-c', script], cwd=ROOT, env=env, capture_output=True, text=True,
                             timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        self.assertEqual(out.stdout.split()[-3:], ['[]', 'pysqlcipher', '200'], out.stdout[-500:])
        with open(self.path, 'rb') as f:
            self.assertFalse(f.read(16) == db_crypto.PLAIN_HEADER)


if __name__ == '__main__':
    unittest.main()
