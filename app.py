import json
import os
import sys
import time
import logging
import secrets
import sqlite3
import threading
from collections import deque
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, session, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase
from werkzeug.middleware.proxy_fix import ProxyFix

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, 'instance')
MIN_PASSWORD_LENGTH = 8
# bcrypt only uses 72 bytes (must match models.BCRYPT_MAX_PASSWORD_BYTES)
MAX_PASSWORD_BYTES = 72


def _env_flag(name, default=False):
    """Read a boolean environment variable."""
    value = os.environ.get(name)
    if value is None or value == '':
        return default
    return value.strip().lower() in ('1', 'true', 'yes', 'on')


def _env_positive_int(name, default):
    try:
        value = int(os.environ.get(name) or default)
    except ValueError:
        return default
    return value if value > 0 else default


def _env_int_or_zero(name, default):
    """A whole number from the environment where 0 is a valid choice (turns the setting off)."""
    try:
        return int(os.environ.get(name) or default)
    except ValueError:
        return default


LOG_FORMAT = '%(asctime)s %(levelname)s %(name)s: %(message)s'
LOG_FILE = None


def _configure_logging():
    """Log to the console and, unless LOG_TO_FILE=false, to a rotating file.

    The 'scan' logger writes one line per scanned host and the 'audit' logger
    one line per audited action; both go to the same destinations.
    """
    global LOG_FILE
    from logging.handlers import RotatingFileHandler
    logging.basicConfig(level=logging.DEBUG if _env_flag('FLASK_DEBUG') else logging.INFO,
                        format=LOG_FORMAT)
    if not _env_flag('LOG_TO_FILE', default=True):
        return
    path = os.environ.get('LOG_FILE') or os.path.join(BASE_DIR, 'logs', 'subnet_whisperer.log')
    if not os.path.isabs(path):
        path = os.path.join(BASE_DIR, path)
    root = logging.getLogger()
    if any(getattr(h, 'baseFilename', None) == path for h in root.handlers):
        return  # already configured (module re-imported)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        handler = RotatingFileHandler(
            path, maxBytes=_env_positive_int('LOG_MAX_BYTES', 10 * 1024 * 1024),
            backupCount=_env_positive_int('LOG_BACKUP_COUNT', 5), encoding='utf-8')
    except OSError as e:
        logging.getLogger(__name__).warning("Not logging to file %s: %s", path, e)
        return
    handler.setFormatter(logging.Formatter(LOG_FORMAT))
    root.addHandler(handler)
    LOG_FILE = path


_configure_logging()
logger = logging.getLogger(__name__)

# Setup base class for SQLAlchemy models
class Base(DeclarativeBase):
    pass

# Initialize SQLAlchemy
db = SQLAlchemy(model_class=Base)

# Create Flask app
app = Flask(__name__)


def _write_private_file(path, content):
    """Create a file readable only by the owner (fails if it already exists)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(content)


def _get_or_create_secret():
    """Get session secret from env, or generate and persist one to a file."""
    secret = os.environ.get("SESSION_SECRET")
    if secret:
        return secret
    secret_file = os.path.join(INSTANCE_DIR, '.secret_key')
    try:
        with open(secret_file, 'r') as f:
            secret = f.read().strip()
            if secret:
                return secret
    except FileNotFoundError:
        pass
    # File missing or empty — generate and persist a new secret
    secret = secrets.token_hex(32)
    if os.path.exists(secret_file):
        os.remove(secret_file)
    _write_private_file(secret_file, secret)
    return secret


def _database_uri():
    """Return the database URI, resolving relative SQLite paths against the project root."""
    uri = os.environ.get("DATABASE_URL") or "sqlite:///instance/subnet_whisperer.db"
    prefix = "sqlite:///"
    if uri.startswith(prefix) and not uri.startswith(prefix + "/") and ":memory:" not in uri:
        uri = prefix + os.path.join(BASE_DIR, uri[len(prefix):])
    return uri


app.secret_key = _get_or_create_secret()

# Configure database
import db_crypto  # noqa: E402  (whole-database encryption with SQLCipher when DATABASE_KEY is set)
app.config["SQLALCHEMY_DATABASE_URI"] = db_crypto.configure(_database_uri())
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
    "pool_recycle": 300,
    "pool_pre_ping": True,
}
if app.config["SQLALCHEMY_DATABASE_URI"].startswith("sqlite"):
    # Scan workers write from many threads; wait for locks instead of failing
    app.config["SQLALCHEMY_ENGINE_OPTIONS"]["connect_args"] = {"timeout": 30}
if app.config["SQLALCHEMY_DATABASE_URI"].startswith("sqlite+pysqlcipher"):
    # The SQLCipher dialect defaults to SingletonThreadPool, which closes connections that other
    # threads are still using once there are more threads than its size (scan workers, parallel
    # agent runs). Use the same pool as plain SQLite files, shared between threads.
    from sqlalchemy.pool import QueuePool
    app.config["SQLALCHEMY_ENGINE_OPTIONS"]["poolclass"] = QueuePool
    app.config["SQLALCHEMY_ENGINE_OPTIONS"]["connect_args"]["check_same_thread"] = False


try:
    import sqlcipher3.dbapi2 as _sqlcipher
    _SQLITE_CONNECTIONS = (sqlite3.Connection, _sqlcipher.Connection)
except ImportError:  # pragma: no cover - sqlcipher3 is a dependency; plain SQLite still works
    _SQLITE_CONNECTIONS = (sqlite3.Connection,)


@event.listens_for(Engine, "connect")
def _configure_sqlite(dbapi_connection, connection_record):
    """WAL lets readers work while a scan writes; busy_timeout waits for locks."""
    if not isinstance(dbapi_connection, _SQLITE_CONNECTIONS):
        return
    cursor = dbapi_connection.cursor()
    try:
        if not isinstance(dbapi_connection, sqlite3.Connection):
            # SQLCipher: the key must come before any other statement. This hook runs before
            # the dialect's own (which sends it again, harmlessly).
            cursor.execute(f"PRAGMA key = {db_crypto._quote_key(db_crypto.database_key())}")
        cursor.execute("PRAGMA busy_timeout=30000")
        if _env_flag("SQLITE_WAL", default=True):
            cursor.execute("PRAGMA journal_mode=WAL")
    finally:
        cursor.close()


# Behind a reverse proxy, trust this many X-Forwarded-* hops so request.remote_addr
# (login throttling, logs) and the request scheme are correct. Default: 0 (no proxy).
try:
    _proxy_hops = int(os.environ.get("TRUSTED_PROXY_COUNT") or 0)
except ValueError:
    _proxy_hops = 0
if _proxy_hops > 0:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=_proxy_hops, x_proto=_proxy_hops,
                            x_host=_proxy_hops, x_port=_proxy_hops)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

# Session cookie hardening
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = _env_flag("SESSION_COOKIE_SECURE")
app.config["REMEMBER_COOKIE_SAMESITE"] = "Lax"
app.config["REMEMBER_COOKIE_SECURE"] = _env_flag("SESSION_COOKIE_SECURE")

# Sessions end after this long without a request (each request renews it). 0: until the
# browser is closed, as before.
SESSION_IDLE_MINUTES = max(_env_int_or_zero("SESSION_IDLE_MINUTES", 720), 0)
if SESSION_IDLE_MINUTES:
    from datetime import timedelta as _timedelta
    app.config["PERMANENT_SESSION_LIFETIME"] = _timedelta(minutes=SESSION_IDLE_MINUTES)

# Largest request body accepted (CSV imports, backup restores); larger ones get a 413
app.config["MAX_CONTENT_LENGTH"] = _env_positive_int("MAX_UPLOAD_MB", 256) * 1024 * 1024

# CSRF tokens stay valid for the lifetime of the session
app.config["WTF_CSRF_TIME_LIMIT"] = None

# Initialize CSRF protection
csrf = CSRFProtect(app)

# Initialize the database with the app
db.init_app(app)

# Initialize Flask-Login
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'warning'


def _validate_new_password(password):
    """Return an error message if the password does not meet the policy, else None."""
    if not password or len(password) < MIN_PASSWORD_LENGTH:
        return f'Password must be at least {MIN_PASSWORD_LENGTH} characters.'
    if len(password.encode('utf-8')) > MAX_PASSWORD_BYTES:
        return f'Password must be at most {MAX_PASSWORD_BYTES} bytes (about {MAX_PASSWORD_BYTES} plain characters).'
    return None


def _create_initial_admin():
    """Create the first admin account with a random (or ADMIN_PASSWORD) password."""
    from models import User
    password = os.environ.get('ADMIN_PASSWORD')
    generated = not password
    if generated:
        password = secrets.token_urlsafe(12)
    else:
        error = _validate_new_password(password)
        if error:
            raise RuntimeError(f"ADMIN_PASSWORD is not acceptable: {error}")
    admin = User(username='admin', is_admin=True, must_change_password=True)
    admin.set_password(password)
    db.session.add(admin)
    db.session.commit()
    if generated:
        password_file = os.path.join(INSTANCE_DIR, 'initial_admin_password')
        try:
            if os.path.exists(password_file):
                os.remove(password_file)
            _write_private_file(password_file, password + '\n')
        except OSError as e:
            # The only place left to hand it over: the console (never the log file, which stays)
            logger.error(f"Could not write {password_file}: {e}")
            print(f"Initial admin account 'admin' created with generated password: {password}\n"
                  "You will be asked to change it at first login.", file=sys.stderr, flush=True)
        else:
            logger.warning(
                "Created initial admin account 'admin' with a generated password, saved to "
                "instance/initial_admin_password (readable by the app's user only). "
                "You will be asked to change it at first login.")
    else:
        logger.info("Created initial admin account 'admin' from ADMIN_PASSWORD; "
                    "a password change is required at first login.")


# Import routes and models after initializing app and db
with app.app_context():
    from models import User, ScanResult, CommandTemplate, ScanSession, ScheduledScan, CredentialSet, AuditEvent
    import ssh_utils
    import subnet_utils
    import audit
    import retention
    from forms import ScanForm, CommandTemplateForm, ScheduledScanForm
    from migrations.schema import sync_schema

    # Create missing tables and add columns introduced by newer versions
    sync_schema(db)

    # Create the initial admin account if no users exist
    if User.query.count() == 0:
        try:
            _create_initial_admin()
        except IntegrityError:
            db.session.rollback()
            logger.info("Initial admin account already exists (created by another process)")

    # Starter actions (created disabled) and the default deny policy for agent access
    import agent_service
    try:
        agent_service.seed_starter_actions()
        agent_service.seed_default_policy()
    except IntegrityError:
        db.session.rollback()

    # Scans that were running when the app stopped can never finish
    from models import fail_stale_scan_sessions
    fail_stale_scan_sessions()
    retention.run_retention()

if not app.config["SESSION_COOKIE_SECURE"]:
    logger.warning(
        "SESSION_COOKIE_SECURE is off. SSH passwords and keys entered in the web UI travel "
        "unencrypted unless the app is behind an HTTPS reverse proxy; set "
        "SESSION_COOKIE_SECURE=true once it is.")


def _wants_json():
    """True for fetch/XHR API calls, which should get JSON errors instead of redirects."""
    if request.is_json or request.path.startswith('/api/') or request.method in ('PUT', 'DELETE'):
        return True
    if request.headers.get('X-CSRFToken') or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return True
    best = request.accept_mimetypes.best_match(['application/json', 'text/html'])
    return best == 'application/json' and request.accept_mimetypes[best] > request.accept_mimetypes['text/html']


def admin_required(view):
    """Allow only admins; JSON callers get 403, page callers are redirected."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated:
            return login_manager.unauthorized()
        if not current_user.is_admin:
            if _wants_json():
                return jsonify({"error": "Admin privileges required"}), 403
            flash('Access denied. Admin privileges required.', 'danger')
            return redirect(url_for('index'))
        return view(*args, **kwargs)
    return wrapper


@app.before_request
def enforce_password_change():
    """Force users flagged with must_change_password to change it before anything else."""
    if (current_user.is_authenticated and getattr(current_user, 'must_change_password', False)
            and request.endpoint not in ('change_password', 'logout', 'static')):
        if _wants_json():
            return jsonify({"error": "Password change required"}), 403
        flash('Please change your password before continuing.', 'warning')
        return redirect(url_for('change_password'))


# Scripts and styles come from this app and the pinned CDN files in base.html (each with an
# integrity hash). 'unsafe-inline' is needed by the inline scripts and styles of the templates;
# data from scanned hosts is always escaped before it reaches a page.
CONTENT_SECURITY_POLICY = "; ".join([
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://code.jquery.com https://cdn.datatables.net",
    "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://cdn.datatables.net "
    "https://fonts.googleapis.com",
    "font-src 'self' data: https://cdnjs.cloudflare.com https://fonts.gstatic.com",
    "img-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])


@app.after_request
def add_security_headers(response):
    """Headers that stop other sites from framing the admin pages or loading scripts into them."""
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('Referrer-Policy', 'same-origin')
    response.headers.setdefault('Content-Security-Policy', CONTENT_SECURITY_POLICY)
    if request.is_secure:
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000')
    return response


def _is_safe_redirect(target):
    """Allow only same-site relative paths (no scheme, host, or backslashes)."""
    from urllib.parse import urlparse
    if not target or '\\' in target or not target.startswith('/') or target.startswith('//'):
        return False
    parsed = urlparse(target)
    return not parsed.scheme and not parsed.netloc


INITIAL_ADMIN_PASSWORD_FILE = os.path.join(INSTANCE_DIR, 'initial_admin_password')


def _remove_initial_admin_password_file():
    """Delete the generated first-run admin password once an admin has set a new password."""
    if current_user.is_admin and os.path.exists(INITIAL_ADMIN_PASSWORD_FILE):
        try:
            os.remove(INITIAL_ADMIN_PASSWORD_FILE)
            logger.info("Removed %s after the admin password was changed", INITIAL_ADMIN_PASSWORD_FILE)
        except OSError as e:
            logger.error("Could not remove %s: %s", INITIAL_ADMIN_PASSWORD_FILE, e)


class LoginThrottle:
    """In-memory limit on failed logins per username and per client address.

    State is per process; the supported deployment runs a single process.
    """

    def __init__(self, window_seconds=900, per_user=5, per_ip=20):
        self.window = window_seconds
        self.limits = {'user': per_user, 'ip': per_ip}
        self._failures = {}
        self._lock = threading.Lock()

    def _recent(self, key, now):
        q = self._failures.get(key)
        if q is None:
            return 0
        while q and q[0] <= now - self.window:
            q.popleft()
        if not q:
            del self._failures[key]
            return 0
        return len(q)

    def _keys(self, username, ip):
        return [(('user', username.lower()), 'user'), (('ip', ip or ''), 'ip')]

    def is_blocked(self, username, ip):
        now = time.monotonic()
        with self._lock:
            return any(self._recent(key, now) >= self.limits[kind]
                       for key, kind in self._keys(username, ip))

    def record_failure(self, username, ip):
        now = time.monotonic()
        with self._lock:
            if len(self._failures) > 10000:  # bound memory under a spray of usernames
                for key in list(self._failures):
                    self._recent(key, now)
            for key, _ in self._keys(username, ip):
                self._failures.setdefault(key, deque()).append(now)

    def reset_user(self, username):
        with self._lock:
            self._failures.pop(('user', username.lower()), None)


login_throttle = LoginThrottle(
    window_seconds=_env_positive_int('LOGIN_LOCKOUT_MINUTES', 15) * 60,
    per_user=_env_positive_int('LOGIN_MAX_FAILURES_PER_USER', 5),
    per_ip=_env_positive_int('LOGIN_MAX_FAILURES_PER_IP', 20),
)

# Checked when the username does not exist, so a response takes as long as for
# a real user and does not reveal which usernames exist.
_DUMMY_PASSWORD_HASH = None


def _dummy_password_check(password):
    global _DUMMY_PASSWORD_HASH
    import bcrypt
    if _DUMMY_PASSWORD_HASH is None:
        _DUMMY_PASSWORD_HASH = bcrypt.hashpw(secrets.token_bytes(16), bcrypt.gensalt())
    bcrypt.checkpw((password or '').encode('utf-8')[:MAX_PASSWORD_BYTES], _DUMMY_PASSWORD_HASH)


def _json_error(message, status=400):
    return jsonify({"error": message}), status


@login_manager.user_loader
def load_user(user_id):
    from models import User
    user_pk, _, token = str(user_id).partition(':')
    try:
        user = db.session.get(User, int(user_pk))
    except ValueError:
        return None
    if user is None or not secrets.compare_digest(token, user.session_token()):
        return None
    return user

# Auth Routes
@app.route('/login', methods=['GET', 'POST'])
def login():
    from models import User
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        client_ip = request.remote_addr
        if login_throttle.is_blocked(username, client_ip):
            logger.warning("Login throttled for username %r from %s", username, client_ip)
            # Log line only: a flood of throttled attempts must not fill the database
            audit.record('auth.login_throttled', actor=username[:120], persist=False)
            flash('Too many failed login attempts. Try again later.', 'danger')
            return render_template('login.html'), 429
        user = User.query.filter_by(username=username).first()
        if user is None:
            _dummy_password_check(password)
        if user and user.check_password(password):
            login_throttle.reset_user(username)
            login_user(user)
            session.permanent = bool(SESSION_IDLE_MINUTES)
            audit.record('auth.login', 'user', user.id, actor=user.username, actor_id=user.id)
            if user.must_change_password:
                return redirect(url_for('change_password'))
            next_page = request.args.get('next')
            # Only allow relative redirects to prevent open redirect attacks
            if not _is_safe_redirect(next_page):
                next_page = None
            return redirect(next_page or url_for('index'))
        login_throttle.record_failure(username, client_ip)
        audit.record('auth.login_failed', actor=username[:120],
                     reason='unknown user' if user is None else 'wrong password')
        logger.warning("Failed login attempt for username %r from %s", username, client_ip)
        flash('Invalid username or password.', 'danger')
    return render_template('login.html')

@app.route('/logout', methods=['POST'])
@login_required
def logout():
    audit.record('auth.logout', 'user', current_user.id)
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))

@app.route('/users')
@admin_required
def user_management():
    from models import User
    users = User.query.order_by(User.created_at.desc()).all()
    return render_template('users.html', users=users)

@app.route('/users/create', methods=['POST'])
@admin_required
def create_user():
    from models import User
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    is_admin = request.form.get('is_admin') == 'on'
    if not username or not password:
        flash('Username and password are required.', 'danger')
        return redirect(url_for('user_management'))
    if len(username) > 80 or not all(c.isalnum() or c in '._-' for c in username):
        flash('Username may contain only letters, digits, ".", "_" and "-" (max 80).', 'danger')
        return redirect(url_for('user_management'))
    password_error = _validate_new_password(password)
    if password_error:
        flash(password_error, 'danger')
        return redirect(url_for('user_management'))
    if User.query.filter_by(username=username).first():
        flash('Username already exists.', 'danger')
        return redirect(url_for('user_management'))
    user = User(username=username, is_admin=is_admin, must_change_password=True)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    audit.record('user.create', 'user', user.id, username=username, is_admin=is_admin)
    flash(f'User "{username}" created successfully. They must change the password at first login.', 'success')
    return redirect(url_for('user_management'))

@app.route('/users/<int:user_id>/delete', methods=['POST'])
@admin_required
def delete_user(user_id):
    from models import User, ScanSession
    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        flash('You cannot delete your own account.', 'danger')
        return redirect(url_for('user_management'))
    if user.is_admin and User.query.filter_by(is_admin=True).count() <= 1:
        flash('You cannot delete the last admin account.', 'danger')
        return redirect(url_for('user_management'))
    username = user.username
    # Keep the user's scans (visible to admins) but drop the reference
    ScanSession.query.filter_by(created_by_id=user.id).update(
        {ScanSession.created_by_id: None}, synchronize_session=False)
    from models import SyncRun
    SyncRun.query.filter_by(created_by_id=user.id).update(
        {SyncRun.created_by_id: None}, synchronize_session=False)
    SyncRun.query.filter_by(reviewed_by_id=user.id).update(
        {SyncRun.reviewed_by_id: None}, synchronize_session=False)
    deleted_id = user.id
    db.session.delete(user)
    db.session.commit()
    audit.record('user.delete', 'user', deleted_id, username=username)
    flash(f'User "{username}" deleted.', 'success')
    return redirect(url_for('user_management'))

@app.route('/change_password', methods=['GET', 'POST'])
@login_required
def change_password():
    if request.method == 'POST':
        current_password = request.form.get('current_password', '')
        new_password = request.form.get('new_password', '')
        confirm_password = request.form.get('confirm_password', '')
        password_error = _validate_new_password(new_password)
        if not current_user.check_password(current_password):
            flash('Current password is incorrect.', 'danger')
        elif password_error:
            flash(password_error, 'danger')
        elif new_password == current_password:
            flash('New password must be different from the current password.', 'danger')
        elif new_password != confirm_password:
            flash('New passwords do not match.', 'danger')
        else:
            current_user.set_password(new_password)
            current_user.must_change_password = False
            db.session.commit()
            audit.record('user.change_password', 'user', current_user.id)
            _remove_initial_admin_password_file()
            # The session token changed with the password; refresh this session
            login_user(current_user)
            flash('Password changed successfully.', 'success')
            return redirect(url_for('index'))
    return render_template('change_password.html',
                           forced=bool(getattr(current_user, 'must_change_password', False)),
                           min_length=MIN_PASSWORD_LENGTH)

@app.route('/users/<int:user_id>/reset_password', methods=['POST'])
@admin_required
def reset_user_password(user_id):
    from models import User
    user = User.query.get_or_404(user_id)
    new_password = request.form.get('new_password', '')
    password_error = _validate_new_password(new_password)
    if password_error:
        flash(password_error, 'danger')
        return redirect(url_for('user_management'))
    user.set_password(new_password)
    # Existing sessions of that user are invalidated by the new password hash
    user.must_change_password = user.id != current_user.id
    db.session.commit()
    audit.record('user.reset_password', 'user', user.id, username=user.username)
    if user.id == current_user.id:
        login_user(user)
    flash(f'Password reset for user "{user.username}".', 'success')
    return redirect(url_for('user_management'))

# Routes
@app.route('/')
@login_required
def index():
    return render_template('index.html')

@app.route('/scan', methods=['GET'])
@login_required
def scan():
    from forms import ScanForm
    from models import CommandTemplate, CredentialSet

    form = ScanForm()
    templates = CommandTemplate.query.all()
    # Only admins may use saved credential sets
    credential_sets = (CredentialSet.query.order_by(CredentialSet.priority.desc()).all()
                       if current_user.is_admin else [])

    # Populate form choices
    form.command_template.choices = [(t.id, t.name) for t in templates]

    from models import Host, HostGroup
    return render_template('scan.html', form=form, templates=templates, credential_sets=credential_sets,
                           host_tags=HostGroup.query.order_by(HostGroup.kind, HostGroup.name).all(),
                           repository_hosts=Host.query.count())


def _as_bool(value):
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in ('1', 'true', 'yes', 'on')


def _as_int(value, default, minimum, maximum, name):
    """Parse an int from user input and check its range; raises ValueError with a readable message."""
    if value is None or value == '':
        return default
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a whole number")
    if number < minimum or number > maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return number


def _split_commands(text):
    """Split a multi-line command string into non-empty, stripped commands."""
    if not text or not isinstance(text, str):
        return []
    return [line.strip() for line in text.splitlines() if line.strip()]


def _visible_scans_query():
    """ScanSession query limited to what the current user may see.

    Admins see every scan. Other users only see scans they started themselves:
    admin and scheduled scans can contain output gathered with saved credentials.
    """
    from models import ScanSession
    query = ScanSession.query
    if not current_user.is_admin:
        query = query.filter(ScanSession.created_by_id == current_user.id)
    return query


def _get_visible_scan_or_404(scan_id):
    from models import ScanSession
    scan_session = _visible_scans_query().filter(ScanSession.id == scan_id).first()
    if scan_session is None:
        abort(404)
    return scan_session


def _target_restriction_error(ip_addresses, block_special):
    """Return an error message if any address may not be scanned, else None."""
    from subnet_utils import disallowed_targets
    try:
        rejected = disallowed_targets(ip_addresses, block_special=block_special)
    except ValueError as e:
        logger.error(str(e))
        return "Scan target restrictions are misconfigured; ask an administrator"
    if not rejected:
        return None
    sample = ', '.join(rejected[:5]) + (f" and {len(rejected) - 5} more" if len(rejected) > 5 else "")
    return (f"{len(rejected)} address(es) are not allowed to be scanned: {sample}. "
            "Scans are limited to ALLOWED_SCAN_NETWORKS (when set); non-admin users "
            "also cannot scan loopback, link-local, multicast or reserved addresses.")


@app.route('/start_scan', methods=['POST'])
@login_required
def start_scan():
    from subnet_utils import parse_subnet_input
    from ssh_utils import start_scan_session, MAX_CONCURRENCY
    from models import ScanSession, CommandTemplate, CredentialSet

    if request.is_json:
        data = request.get_json(silent=True)
        if not data:
            return _json_error("No data provided")
        get = data.get
        username_key, auth_key, password_key, key_key = 'username', 'auth_type', 'password', 'private_key'
        passphrase_key = 'private_key_passphrase'
        template_key, commands_key, sudo_key = 'template_id', 'custom_commands', 'sudo_password'
        info_key, detailed_key, credset_key = 'collect_server_info', 'collect_detailed_info', 'credential_set_id'
    else:
        get = request.form.get
        username_key, auth_key, password_key, key_key = 'username', 'authType', 'password', 'privateKey'
        passphrase_key = 'privateKeyPassphrase'
        template_key, commands_key, sudo_key = 'commandTemplate', 'customCommands', 'sudoPassword'
        info_key, detailed_key, credset_key = 'collectServerInfo', 'collectDetailedInfo', 'credentialSet'

    subnets = get('subnets', '') or ''
    template_id = get(template_key)
    custom_commands = get(commands_key, '') or ''
    collect_server_info = _as_bool(get(info_key))
    collect_detailed_info = _as_bool(get(detailed_key))
    sudo_password = get(sudo_key) or None
    use_credential_sets = _as_bool(get('use_credential_sets'))
    multiple_credentials = _as_bool(get('multiple_credentials'))
    credential_set_id = get(credset_key)
    # Targets: typed addresses, or hosts from the Host Repository (each on its own port)
    from_repository = (get('target_source') or 'addresses') == 'hosts'
    use_host_credentials = from_repository and _as_bool(get('use_host_credentials'))
    try_other_credentials = use_host_credentials and _as_bool(get('try_other_credentials'))
    if use_host_credentials and not current_user.is_admin:
        return _json_error("Only admins can scan with the hosts' saved credential sets", 403)

    try:
        concurrency = _as_int(get('concurrency'), 10, 1, MAX_CONCURRENCY, 'Concurrency')
        port = _as_int(get('port'), 22, 1, 65535, 'Port')
    except ValueError as e:
        return _json_error(str(e))

    # Validate subnets early
    if not from_repository and (not subnets or not isinstance(subnets, str)):
        return _json_error("No subnets provided")

    # Authentication info initialization
    username = None
    auth_type = None
    password = None
    private_key = None
    private_key_passphrase = None
    credential_set_ids = None

    # Handle credential sets logic
    if use_host_credentials:
        username, auth_type = "(each host's credential sets)", 'password'
        if try_other_credentials:
            credential_set_ids = [c.id for c in CredentialSet.query.order_by(CredentialSet.priority.desc()).all()]
    elif use_credential_sets:
        if not current_user.is_admin:
            return _json_error("Only admins can scan with saved credential sets", 403)
        if not credential_set_id and not multiple_credentials:
            return _json_error("No credential set selected")

        if multiple_credentials:
            # Get all credential sets in priority order
            credential_sets = CredentialSet.query.order_by(CredentialSet.priority.desc()).all()
            if not credential_sets:
                return _json_error("No credential sets found")
        else:
            try:
                credential_set = db.session.get(CredentialSet, int(credential_set_id))
            except (TypeError, ValueError):
                credential_set = None
            if not credential_set:
                return _json_error("Invalid credential set selected")
            credential_sets = [credential_set]

        # Use first credential set for scan session record; workers re-load by id
        username = credential_sets[0].username
        auth_type = credential_sets[0].auth_type
        credential_set_ids = [c.id for c in credential_sets]
    else:
        username = (get(username_key, '') or '').strip()
        auth_type = get(auth_key, 'password') or 'password'
        if auth_type not in ('password', 'key'):
            return _json_error("auth_type must be 'password' or 'key'")
        password = (get(password_key, '') or None) if auth_type == 'password' else None
        private_key = (get(key_key, '') or None) if auth_type == 'key' else None
        private_key_passphrase = (get(passphrase_key, '') or None) if auth_type == 'key' else None

        # Validate manual credentials
        if not username:
            return _json_error("Username is required")
        if auth_type == 'password' and not password:
            return _json_error("Password is required")
        if auth_type == 'key' and not private_key:
            return _json_error("Private key is required")

    errors = []
    selection = None
    targets = None
    if from_repository:
        import host_repository
        raw = data.get('targets') if request.is_json else None
        selection, problem = (host_repository.normalize_selection(raw) if request.is_json
                              else host_repository.selection_from_form(request.form))
        if problem:
            return _json_error(problem)
        hosts, info = host_repository.resolve_selection(selection)
        if info['unknown']:
            return _json_error("These hosts are not in the Host Repository: " + ', '.join(info['unknown'][:10]))
        if not hosts:
            return _json_error("No enabled host matches the selection")
        targets = host_repository.scan_targets(hosts, use_host_credentials,
                                               credential_set_ids if try_other_credentials else ())
        ip_addresses = [t['address'] for t in targets]
        if use_host_credentials and not try_other_credentials:
            credential_set_ids = sorted({i for t in targets for i in t['credential_set_ids']})
        subnets = host_repository.describe_selection(selection)
    else:
        # Parse subnets
        try:
            ip_addresses = parse_subnet_input(subnets, errors=errors)
        except ValueError as e:
            return _json_error(str(e))
        except Exception:
            logger.exception("Error parsing subnets")
            return _json_error("Could not parse the subnet input")
        if not ip_addresses:
            detail = f": {'; '.join(errors[:5])}" if errors else ""
            return _json_error(f"No valid IP addresses found{detail}")

    restriction = _target_restriction_error(ip_addresses, block_special=not current_user.is_admin)
    if restriction:
        return _json_error(restriction, 403)

    # Get commands
    commands = []
    if template_id not in (None, ''):
        try:
            template = db.session.get(CommandTemplate, int(template_id))
        except (TypeError, ValueError):
            template = None
        if template is None:
            return _json_error("Selected command template does not exist")
        commands = _split_commands(template.commands)
    commands.extend(_split_commands(custom_commands))

    # Create a new scan session
    scan_session = ScanSession(
        username=username,
        auth_type=auth_type,
        collect_server_info=collect_server_info,
        collect_detailed_info=collect_detailed_info,
        total_ips=len(ip_addresses),
        created_by_id=current_user.id,
        target_selection=json.dumps(selection) if selection else None,
    )
    db.session.add(scan_session)
    db.session.commit()
    scan_id = scan_session.id

    # Store session ID in session
    session['current_scan_id'] = scan_id

    # Start scan in background
    try:
        start_scan_session(
            scan_session_id=scan_id,
            ip_addresses=targets if targets is not None else ip_addresses,
            username=None if use_host_credentials else username,
            password=password,
            private_key=private_key,
            commands=commands,
            collect_server_info=collect_server_info,
            collect_detailed_info=collect_detailed_info,
            sudo_password=sudo_password,
            credential_set_ids=credential_set_ids,
            concurrency=concurrency,
            port=port,
            private_key_passphrase=private_key_passphrase,
            initiated_by=current_user.username
        )
    except Exception:
        logger.exception("Failed to start scan %s", scan_id)
        scan_session.status = 'failed'
        db.session.commit()
        return _json_error("Failed to start the scan", 500)

    audit.record('scan.start', 'scan', scan_id, targets=subnets[:500], ip_count=len(ip_addresses),
                 port=port, ssh_username=username, auth_type=auth_type,
                 credential_set_ids=credential_set_ids, template_id=template_id or None,
                 commands=[c[:200] for c in commands[:50]], command_count=len(commands),
                 collect_server_info=collect_server_info, collect_detailed_info=collect_detailed_info,
                 concurrency=concurrency, target_selection=selection,
                 host_credentials=use_host_credentials or None,
                 try_other_credentials=try_other_credentials or None)

    message = (f"Scan started on {len(ip_addresses)} hosts" if from_repository
               else f"Scan started with {len(ip_addresses)} IP addresses")
    if errors:
        message += f" ({len(errors)} invalid entries skipped)"
    return jsonify({
        "success": True,
        "scan_id": scan_id,
        "message": message,
        "warnings": errors[:20],
    })

@app.route('/validate_subnets', methods=['POST'])
@login_required
def validate_subnets():
    from subnet_utils import parse_subnet_input, MAX_SCAN_IPS

    data = request.get_json(silent=True) or {}
    subnets = data.get('subnets') or ''
    errors = []
    try:
        ip_addresses = parse_subnet_input(subnets, errors=errors) if isinstance(subnets, str) else []
    except ValueError as e:
        return jsonify({"valid": False, "count": 0, "sample": [], "errors": [str(e)], "limit": MAX_SCAN_IPS})
    restriction = _target_restriction_error(ip_addresses, block_special=not current_user.is_admin) \
        if ip_addresses else None
    if restriction:
        errors.insert(0, restriction)
    return jsonify({
        "valid": bool(ip_addresses) and not errors,
        "count": len(ip_addresses),
        "sample": ip_addresses[:10],
        "errors": errors[:50],
        "limit": MAX_SCAN_IPS,
    })

@app.route('/parse_csv', methods=['POST'])
@login_required
def parse_csv():
    from subnet_utils import parse_csv_file

    data = request.get_json(silent=True) or {}
    csv_content = data.get('csv_content')
    if not csv_content or not isinstance(csv_content, str):
        return _json_error("No CSV content provided")
    if len(csv_content) > 5 * 1024 * 1024:
        return _json_error("CSV file is too large (max 5 MB)")
    errors = []
    try:
        ip_addresses = parse_csv_file(csv_content, errors=errors)
    except ValueError as e:
        return _json_error(str(e))
    if not ip_addresses:
        return _json_error("No valid IP addresses found in the CSV file")
    return jsonify({
        "success": True,
        "count": len(ip_addresses),
        "subnets": "\n".join(ip_addresses),
        "errors": errors[:50],
    })

@app.route('/scan_status/<int:scan_id>')
@login_required
def scan_status(scan_id):
    from models import ScanResult
    from models import is_scan_stale, fail_stale_scan_sessions

    scan_session = _get_visible_scan_or_404(scan_id)
    if is_scan_stale(scan_session):
        fail_stale_scan_sessions()
        db.session.refresh(scan_session)
    total_ips = scan_session.total_ips or 0
    completed_ips = ScanResult.query.filter(
        ScanResult.scan_session_id == scan_id,
        ScanResult.status_code.in_(['success', 'failed'])
    ).count()

    return jsonify({
        "scan_id": scan_id,
        "status": scan_session.status,
        "total": total_ips,
        "completed": completed_ips,
        "percent_complete": min(completed_ips / total_ips * 100, 100) if total_ips > 0 else 0
    })

@app.route('/results')
@login_required
def results():
    from sqlalchemy import func
    from models import ScanSession, ScanResult
    from models import fail_stale_scan_sessions

    fail_stale_scan_sessions()
    scan_sessions = _visible_scans_query().order_by(ScanSession.created_at.desc()).all()
    current_scan_id = session.get('current_scan_id')

    # Count results per session and status in one query instead of loading
    # every result row (with its output) for every session.
    counts = {s.id: {'success': 0, 'failed': 0, 'total': 0} for s in scan_sessions}
    if counts:
        rows = (db.session.query(ScanResult.scan_session_id, ScanResult.status_code, func.count())
                .filter(ScanResult.scan_session_id.in_(list(counts)))
                .group_by(ScanResult.scan_session_id, ScanResult.status_code).all())
        for session_id, status_code, n in rows:
            entry = counts[session_id]
            entry['total'] += n
            if status_code in ('success', 'failed'):
                entry[status_code] += n

    return render_template('results.html', scan_sessions=scan_sessions, current_scan_id=current_scan_id,
                           counts=counts)

@app.route('/scan_results/<int:scan_id>')
@login_required
def scan_results(scan_id):
    from models import ScanResult

    scan_session = _get_visible_scan_or_404(scan_id)
    results = ScanResult.query.filter_by(scan_session_id=scan_id).all()

    # Calculate summary statistics
    total = len(results)
    success_count = sum(1 for r in results if r.status_code == 'success')
    failed_count = sum(1 for r in results if r.status_code == 'failed')

    return jsonify({
        "scan_id": scan_id,
        "session": scan_session.to_dict(),
        "results": [r.to_dict() for r in results],
        "summary": {
            "total": total,
            "success": success_count,
            "failed": failed_count,
            "success_rate": (success_count / total * 100) if total > 0 else 0
        }
    })

@app.route('/api/delete_scan/<int:scan_id>', methods=['DELETE'])
@admin_required
def delete_scan(scan_id):
    from models import ScanSession, scheduled_scan_sessions, scan_session_credentials
    from models import is_scan_stale

    scan_session = db.session.get(ScanSession, scan_id)
    if scan_session is None:
        return _json_error("Scan not found", 404)
    if scan_session.status == 'running' and not is_scan_stale(scan_session):
        return _json_error("Cannot delete a scan that is still running", 409)
    db.session.execute(scheduled_scan_sessions.delete().where(
        scheduled_scan_sessions.c.scan_session_id == scan_id))
    db.session.execute(scan_session_credentials.delete().where(
        scan_session_credentials.c.scan_session_id == scan_id))
    db.session.delete(scan_session)
    db.session.commit()
    audit.record('scan.delete', 'scan', scan_id)
    if session.get('current_scan_id') == scan_id:
        session.pop('current_scan_id', None)
    return jsonify({"success": True})


_FORMULA_PREFIXES = ('=', '+', '-', '@', '\t', '\r')


def _csv_safe(value):
    """Neutralize spreadsheet formulas in exported cells (CSV injection)."""
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


def _fmt_dt(dt):
    return dt.strftime('%Y-%m-%d %H:%M:%S UTC') if dt else None


def _build_pdf_report(scan_id, scan_session, results, success_count, failed_count):
    """Render a one-page PDF summary using matplotlib's object API (thread-safe, no pyplot)."""
    from io import BytesIO
    from datetime import datetime
    from matplotlib.figure import Figure

    fig = Figure(figsize=(11, 8))
    fig.suptitle(f'Subnet Whisperer Scan Results (ID: {scan_id})', fontsize=16)
    fig.text(0.1, 0.92, f'Generated: {_fmt_dt(datetime.utcnow())}')
    fig.text(0.1, 0.90, f'Username: {scan_session.username}')
    fig.text(0.1, 0.88, f'Authentication: {scan_session.auth_type}')
    fig.text(0.1, 0.86, f'Started: {_fmt_dt(scan_session.started_at) or "N/A"}')
    fig.text(0.1, 0.84, f'Completed: {_fmt_dt(scan_session.completed_at) or "N/A"}')

    ax_pie = fig.add_subplot(2, 2, 1)
    if success_count + failed_count > 0:
        ax_pie.pie([success_count, failed_count], labels=['Success', 'Failed'],
                   autopct='%1.1f%%', colors=['#28a745', '#dc3545'])
    else:
        ax_pie.text(0.5, 0.5, 'No results', ha='center', va='center')
        ax_pie.axis('off')
    ax_pie.set_title('Scan Results')

    status_categories = {}
    for r in results:
        status_categories[r.status_code] = status_categories.get(r.status_code, 0) + 1
    ax_bar = fig.add_subplot(2, 2, 2)
    if status_categories:
        ax_bar.bar(list(status_categories.keys()), list(status_categories.values()))
        ax_bar.set_title('Status Breakdown')
        ax_bar.tick_params(axis='x', labelrotation=45)
    else:
        ax_bar.axis('off')

    ax_table = fig.add_subplot(2, 1, 2)
    ax_table.axis('off')
    if results:
        rows = [[r.ip_address, r.status_code, 'Yes' if r.ssh_status else 'No',
                 'Yes' if r.command_status else 'No',
                 f"{r.execution_time:.2f}" if r.execution_time is not None else '']
                for r in results[:20]]
        table = ax_table.table(
            cellText=rows,
            colLabels=['IP Address', 'Status', 'SSH Status', 'Command Status', 'Execution Time (s)'],
            loc='center', cellLoc='center')
        table.auto_set_font_size(False)
        table.set_fontsize(8)
        table.scale(1, 1.5)
        ax_table.set_title('Scan Results (First 20 rows)')
        if len(results) > 20:
            fig.text(0.5, 0.05, f'... and {len(results) - 20} more results',
                     ha='center', fontsize=8, style='italic')

    fig.tight_layout(rect=[0, 0, 1, 0.8])
    buffer = BytesIO()
    fig.savefig(buffer, format='pdf')
    return buffer.getvalue()


@app.route('/scan_results/<int:scan_id>/export/<format>')
@login_required
def export_results(scan_id, format):
    """Export scan results in various formats (CSV, JSON, PDF)"""
    from datetime import datetime
    import csv
    import json
    from io import StringIO
    from flask import make_response
    from models import ScanResult

    format = format.lower()
    if format not in ('csv', 'json', 'pdf'):
        return _json_error('Unsupported export format')

    scan_session = _get_visible_scan_or_404(scan_id)
    results = ScanResult.query.filter_by(scan_session_id=scan_id).all()
    audit.record('scan.export', 'scan', scan_id, format=format)

    try:
        # Generate timestamp for filename
        timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
        filename = f"subnet_whisperer_results_{scan_id}_{timestamp}"

        # Calculate summary statistics
        total = len(results)
        success_count = sum(1 for r in results if r.status_code == 'success')
        failed_count = sum(1 for r in results if r.status_code == 'failed')
        success_rate = (success_count / total * 100) if total > 0 else 0

        if format == 'csv':
            output = StringIO()
            csv_writer = csv.writer(output)
            csv_writer.writerow(['IP Address', 'Status', 'SSH Status', 'Sudo Status', 'Command Status',
                                 'Execution Time (s)', 'Error Message', 'Created At (UTC)'])
            for result in results:
                csv_writer.writerow([_csv_safe(v) for v in [
                    result.ip_address,
                    result.status_code,
                    'Yes' if result.ssh_status else 'No',
                    'Yes' if result.sudo_status else 'No',
                    'Yes' if result.command_status else 'No',
                    result.execution_time,
                    result.error_message,
                    result.created_at.strftime('%Y-%m-%d %H:%M:%S') if result.created_at else ''
                ]])
            response = make_response(output.getvalue())
            response.headers["Content-Disposition"] = f"attachment; filename={filename}.csv"
            response.headers["Content-Type"] = "text/csv; charset=utf-8"
            return response

        if format == 'json':
            export_data = {
                'scan_id': scan_id,
                'username': scan_session.username,
                'auth_type': scan_session.auth_type,
                'status': scan_session.status,
                'started_at': _fmt_dt(scan_session.started_at),
                'completed_at': _fmt_dt(scan_session.completed_at),
                'summary': {
                    'total': total,
                    'success': success_count,
                    'failed': failed_count,
                    'success_rate': success_rate
                },
                'results': [r.to_dict() for r in results]
            }
            response = make_response(json.dumps(export_data, indent=2))
            response.headers["Content-Disposition"] = f"attachment; filename={filename}.json"
            response.headers["Content-Type"] = "application/json"
            return response

        pdf_bytes = _build_pdf_report(scan_id, scan_session, results, success_count, failed_count)
        response = make_response(pdf_bytes)
        response.headers["Content-Disposition"] = f"attachment; filename={filename}.pdf"
        response.headers["Content-Type"] = "application/pdf"
        return response

    except Exception:
        logger.exception("Export of scan %s as %s failed", scan_id, format)
        return _json_error('Export failed; see server logs for details', 500)

@app.route('/templates', methods=['GET', 'POST'])
@login_required
def templates():
    from forms import CommandTemplateForm
    from models import CommandTemplate

    form = CommandTemplateForm()

    if request.method == 'POST':
        if not current_user.is_admin:
            flash('Access denied. Admin privileges required.', 'danger')
            return redirect(url_for('templates'))
        if form.validate_on_submit():
            name = form.name.data.strip()
            if CommandTemplate.query.filter_by(name=name).first():
                flash(f'A template named "{name}" already exists.', 'danger')
            else:
                template = CommandTemplate(
                    name=name,
                    description=form.description.data,
                    commands=form.commands.data
                )
                db.session.add(template)
                db.session.commit()
                audit.record('template.create', 'template', template.id, name=name,
                             commands=template.commands[:2000])
                flash('Template created successfully!', 'success')
                return redirect(url_for('templates'))

    templates = CommandTemplate.query.order_by(CommandTemplate.name).all()
    return render_template('templates.html', form=form, templates=templates)

@app.route('/template/<int:template_id>', methods=['GET'])
@login_required
def get_template(template_id):
    from models import CommandTemplate

    template = CommandTemplate.query.get_or_404(template_id)
    return jsonify(template.to_dict())

@app.route('/template/<int:template_id>', methods=['PUT'])
@admin_required
def update_template(template_id):
    from models import CommandTemplate

    template = db.session.get(CommandTemplate, template_id)
    if template is None:
        return _json_error("Template not found", 404)
    data = request.get_json(silent=True) or {}
    name = (data.get('name') or '').strip()
    commands = data.get('commands') or ''
    if not name or not isinstance(commands, str) or not commands.strip():
        return _json_error("Name and commands are required")
    if len(name) > 100:
        return _json_error("Name must be at most 100 characters")
    duplicate = CommandTemplate.query.filter(CommandTemplate.name == name,
                                             CommandTemplate.id != template_id).first()
    if duplicate:
        return _json_error(f'A template named "{name}" already exists', 409)
    template.name = name
    template.description = data.get('description') or ''
    template.commands = commands
    db.session.commit()
    audit.record('template.update', 'template', template_id, name=name, commands=commands[:2000])
    return jsonify({"success": True, "template": template.to_dict()})

@app.route('/template/<int:template_id>', methods=['DELETE'])
@admin_required
def delete_template(template_id):
    from models import CommandTemplate, ScheduledScan

    template = db.session.get(CommandTemplate, template_id)
    if template is None:
        return _json_error("Template not found", 404)
    # Detach schedules that referenced this template
    ScheduledScan.query.filter_by(command_template_id=template_id).update(
        {ScheduledScan.command_template_id: None})
    template_name = template.name
    db.session.delete(template)
    db.session.commit()
    audit.record('template.delete', 'template', template_id, name=template_name)
    return jsonify({"success": True})

@app.route('/schedules')
@admin_required
def schedules():
    from models import ScheduledScan, ScanSession, scheduled_scan_sessions, _iso

    scheduled_scans = ScheduledScan.query.order_by(ScheduledScan.created_at.desc()).all()

    # Recent scan sessions, labelled with their schedule name when they came from one
    recent_sessions = []
    try:
        rows = (db.session.query(ScanSession, ScheduledScan.name)
                .outerjoin(scheduled_scan_sessions,
                           scheduled_scan_sessions.c.scan_session_id == ScanSession.id)
                .outerjoin(ScheduledScan,
                           ScheduledScan.id == scheduled_scan_sessions.c.scheduled_scan_id)
                .order_by(ScanSession.started_at.desc())
                .limit(10).all())
        recent_sessions = [{
            'id': s.id,
            'username': s.username,
            'started_at': _iso(s.started_at),
            'status': s.status,
            'schedule_name': name or 'Manual Scan',
        } for s, name in rows]
    except Exception as e:
        logger.error(f"Error fetching recent scan sessions: {str(e)}")

    return render_template('schedules.html', scheduled_scans=scheduled_scans, recent_sessions=recent_sessions)


def _populate_schedule_choices(form):
    from models import CommandTemplate, CredentialSet
    templates = CommandTemplate.query.order_by(CommandTemplate.name).all()
    form.command_template.choices = [(0, 'None')] + [(t.id, t.name) for t in templates]
    credential_sets = CredentialSet.query.order_by(CredentialSet.priority.desc()).all()
    form.credential_set_id.choices = [(0, 'None (use the credentials above)')] + [
        (c.id, f"{c.username} ({c.auth_type})" + (f" - {c.description}" if c.description else ''))
        for c in credential_sets]


def _apply_schedule_form(scheduled_scan, form, is_new):
    """Copy form data onto a ScheduledScan, encrypting secrets. Returns an error message or None."""
    from datetime import datetime
    from encryption_utils import encrypt_data
    from models import CredentialSet

    import host_repository
    from_repository = request.form.get('target_source') == 'hosts'
    use_host_credentials = from_repository and request.form.get('use_host_credentials') == 'on'
    scheduled_scan.target_source = 'hosts' if from_repository else 'addresses'
    scheduled_scan.use_host_credentials = use_host_credentials
    scheduled_scan.try_other_credentials = use_host_credentials and request.form.get('try_other_credentials') == 'on'
    if from_repository:
        selection, problem = host_repository.selection_from_form(request.form)
        if problem:
            return problem
        _, info = host_repository.resolve_selection(selection)
        if info['unknown']:
            return 'These hosts are not in the Host Repository: ' + ', '.join(info['unknown'][:10])
        scheduled_scan.target_selection = json.dumps(selection)
    else:
        scheduled_scan.target_selection = None

    credential_set = None
    if form.credential_set_id.data and not use_host_credentials:
        credential_set = db.session.get(CredentialSet, form.credential_set_id.data)
        if credential_set is None:
            return 'Selected credential set does not exist.'

    scheduled_scan.name = form.name.data
    scheduled_scan.description = form.description.data
    scheduled_scan.subnets = '' if from_repository else (form.subnets.data or '')
    scheduled_scan.credential_set_id = credential_set.id if credential_set else None
    if use_host_credentials:
        scheduled_scan.username, scheduled_scan.auth_type = "(each host's credential sets)", 'password'
    else:
        scheduled_scan.username = credential_set.username if credential_set else (form.username.data or '')
        scheduled_scan.auth_type = credential_set.auth_type if credential_set else form.auth_type.data
        if not scheduled_scan.username:
            return 'Enter an SSH username or choose a credential set.'
    scheduled_scan.port = form.port.data or 22
    scheduled_scan.command_template_id = form.command_template.data or None
    scheduled_scan.custom_commands = form.custom_commands.data
    scheduled_scan.collect_server_info = form.collect_server_info.data
    scheduled_scan.collect_detailed_info = form.collect_detailed_info.data
    scheduled_scan.concurrency = form.concurrency.data
    scheduled_scan.schedule_frequency = form.schedule_frequency.data
    scheduled_scan.custom_interval_minutes = form.custom_interval_minutes.data
    scheduled_scan.start_date = form.start_date.data
    scheduled_scan.end_date = form.end_date.data
    scheduled_scan.is_active = form.is_active.data

    keep_password = not is_new and request.form.get('keep_existing_password') == 'on'
    keep_key = not is_new and request.form.get('keep_existing_key') == 'on'
    keep_sudo = not is_new and request.form.get('keep_existing_sudo_password') == 'on'

    if use_host_credentials:
        scheduled_scan.password_encrypted = None
        scheduled_scan.private_key_encrypted = None
        scheduled_scan.private_key_passphrase_encrypted = None
    elif not credential_set:
        if form.auth_type.data == 'password':
            if form.password.data and not keep_password:
                scheduled_scan.password_encrypted = encrypt_data(form.password.data)
            if not scheduled_scan.password_encrypted:
                return 'Password is required when using password authentication.'
            scheduled_scan.private_key_encrypted = None
            scheduled_scan.private_key_passphrase_encrypted = None
        else:
            if form.private_key.data and not keep_key:
                scheduled_scan.private_key_encrypted = encrypt_data(form.private_key.data)
                # A new key replaces the old passphrase (blank = key has no passphrase)
                scheduled_scan.private_key_passphrase_encrypted = (
                    encrypt_data(form.private_key_passphrase.data) if form.private_key_passphrase.data else None)
            elif form.private_key_passphrase.data:
                scheduled_scan.private_key_passphrase_encrypted = encrypt_data(form.private_key_passphrase.data)
            if not scheduled_scan.private_key_encrypted:
                return 'Private key is required when using key authentication.'
            scheduled_scan.password_encrypted = None
    else:
        # The credential set supplies the secrets
        scheduled_scan.password_encrypted = None
        scheduled_scan.private_key_encrypted = None
        scheduled_scan.private_key_passphrase_encrypted = None

    if use_host_credentials:
        scheduled_scan.sudo_password_encrypted = None  # each host's credential set has its own
    elif not keep_sudo:
        # Unticking "keep" with an empty field removes the stored password
        scheduled_scan.sudo_password_encrypted = (
            encrypt_data(form.sudo_password.data) if form.sudo_password.data else None)

    # Validate the subnet list now rather than failing at run time
    if not from_repository:
        from subnet_utils import parse_subnet_input
        try:
            schedule_ips = parse_subnet_input(form.subnets.data or '')
            if not schedule_ips:
                return 'No valid IP addresses found in the subnets field.'
        except ValueError as e:
            return str(e)
        restriction = _target_restriction_error(schedule_ips, block_special=False)
        if restriction:
            return restriction

    if form.end_date.data and form.end_date.data <= datetime.utcnow() and form.is_active.data:
        return 'End date is in the past; the schedule would never run.'

    scheduled_scan.last_run = None if is_new else scheduled_scan.last_run
    scheduled_scan.calculate_next_run()
    return None


def _schedule_audit_details(scheduled_scan, form):
    """Non-secret description of a schedule for the audit log."""
    return dict(
        name=scheduled_scan.name, subnets=(scheduled_scan.subnets or '')[:500],
        target_source=scheduled_scan.target_source,
        target_selection=json.loads(scheduled_scan.target_selection) if scheduled_scan.target_selection else None,
        host_credentials=scheduled_scan.use_host_credentials or None,
        try_other_credentials=scheduled_scan.try_other_credentials or None,
        ssh_username=scheduled_scan.username, auth_type=scheduled_scan.auth_type,
        credential_set_id=scheduled_scan.credential_set_id,
        template_id=scheduled_scan.command_template_id,
        custom_commands=(scheduled_scan.custom_commands or '')[:2000] or None,
        frequency=scheduled_scan.schedule_frequency, is_active=scheduled_scan.is_active,
        password_changed=bool(form.password.data) or None,
        private_key_changed=bool(form.private_key.data) or None,
        sudo_password_changed=bool(form.sudo_password.data) or None,
    )


def _schedule_target_context(scheduled_scan):
    """Template values for the schedule's target choice (posted values win after an error)."""
    import host_repository
    from models import Host, HostGroup
    if request.method == 'POST':
        source = request.form.get('target_source') or 'addresses'
        selection, _ = host_repository.selection_from_form(request.form)
        own = request.form.get('use_host_credentials') == 'on'
        other = request.form.get('try_other_credentials') == 'on'
    elif scheduled_scan is not None:
        source = scheduled_scan.target_source or 'addresses'
        selection = json.loads(scheduled_scan.target_selection) if scheduled_scan.target_selection else None
        own, other = bool(scheduled_scan.use_host_credentials), bool(scheduled_scan.try_other_credentials)
    else:
        source = 'hosts' if Host.query.first() else 'addresses'
        selection, own, other = None, True, False
    return {'target_source': source, 'target_selection': selection, 'use_host_credentials': own,
            'try_other_credentials': other, 'repository_hosts': Host.query.count(),
            'host_tags': HostGroup.query.order_by(HostGroup.kind, HostGroup.name).all()}


@app.route('/schedules/create', methods=['GET', 'POST'])
@admin_required
def create_schedule():
    from forms import ScheduledScanForm
    from models import ScheduledScan
    from datetime import datetime

    form = ScheduledScanForm()
    _populate_schedule_choices(form)

    if form.validate_on_submit():
        scheduled_scan = ScheduledScan()
        error = _apply_schedule_form(scheduled_scan, form, is_new=True)
        if error:
            flash(error, 'danger')
        else:
            db.session.add(scheduled_scan)
            db.session.commit()
            audit.record('schedule.create', 'schedule', scheduled_scan.id,
                         **_schedule_audit_details(scheduled_scan, form))
            flash('Scheduled scan created successfully!', 'success')
            return redirect(url_for('schedules'))

    # Set default values
    if not form.start_date.data:
        form.start_date.data = datetime.utcnow()

    return render_template('schedule_form.html', form=form, schedule=None, **_schedule_target_context(None))

@app.route('/schedules/<int:schedule_id>', methods=['GET'])
@admin_required
def view_schedule(schedule_id):
    from models import ScheduledScan

    scheduled_scan = ScheduledScan.query.get_or_404(schedule_id)
    return render_template('schedule_detail.html', schedule=scheduled_scan)

@app.route('/schedules/<int:schedule_id>/edit', methods=['GET', 'POST'])
@admin_required
def edit_schedule(schedule_id):
    from forms import ScheduledScanForm
    from models import ScheduledScan

    scheduled_scan = ScheduledScan.query.get_or_404(schedule_id)
    if request.method == 'GET':
        form = ScheduledScanForm(obj=scheduled_scan)
        # obj= maps the relationship object, not the id; set the select values explicitly
        form.command_template.data = scheduled_scan.command_template_id or 0
        form.credential_set_id.data = scheduled_scan.credential_set_id or 0
        form.port.data = scheduled_scan.port or 22
    else:
        form = ScheduledScanForm()
    form.is_edit = True
    _populate_schedule_choices(form)

    if form.validate_on_submit():
        error = _apply_schedule_form(scheduled_scan, form, is_new=False)
        if error:
            db.session.rollback()
            flash(error, 'danger')
        else:
            db.session.commit()
            audit.record('schedule.update', 'schedule', schedule_id,
                         **_schedule_audit_details(scheduled_scan, form))
            flash('Scheduled scan updated successfully!', 'success')
            return redirect(url_for('schedules'))

    # Add property to check if private key exists
    scheduled_scan.has_private_key = bool(scheduled_scan.private_key_encrypted)

    return render_template('schedule_form.html', form=form, schedule=scheduled_scan,
                           **_schedule_target_context(scheduled_scan))

@app.route('/schedules/<int:schedule_id>/activate', methods=['POST'])
@admin_required
def activate_schedule(schedule_id):
    from models import ScheduledScan

    scheduled_scan = ScheduledScan.query.get_or_404(schedule_id)
    scheduled_scan.is_active = True
    scheduled_scan.calculate_next_run()
    if not scheduled_scan.is_active:
        db.session.rollback()
        return jsonify({
            "success": False,
            "message": f"Schedule '{scheduled_scan.name}' has passed its end date; edit the end date to reactivate it"
        }), 400
    db.session.commit()
    audit.record('schedule.activate', 'schedule', schedule_id, name=scheduled_scan.name)

    return jsonify({
        "success": True,
        "message": f"Schedule '{scheduled_scan.name}' activated successfully"
    })

@app.route('/schedules/<int:schedule_id>/deactivate', methods=['POST'])
@admin_required
def deactivate_schedule(schedule_id):
    from models import ScheduledScan

    scheduled_scan = ScheduledScan.query.get_or_404(schedule_id)
    scheduled_scan.is_active = False
    scheduled_scan.next_run = None
    db.session.commit()
    audit.record('schedule.deactivate', 'schedule', schedule_id, name=scheduled_scan.name)

    return jsonify({
        "success": True,
        "message": f"Schedule '{scheduled_scan.name}' deactivated successfully"
    })

@app.route('/schedules/<int:schedule_id>/delete', methods=['POST'])
@admin_required
def delete_schedule(schedule_id):
    from models import ScheduledScan, scheduled_scan_sessions

    scheduled_scan = ScheduledScan.query.get_or_404(schedule_id)
    schedule_name = scheduled_scan.name
    db.session.execute(scheduled_scan_sessions.delete().where(
        scheduled_scan_sessions.c.scheduled_scan_id == schedule_id))
    db.session.delete(scheduled_scan)
    db.session.commit()
    audit.record('schedule.delete', 'schedule', schedule_id, name=schedule_name)

    return jsonify({
        "success": True,
        "message": f"Schedule '{schedule_name}' deleted successfully"
    })


def _save_credential_set(credential_set, form, is_new):
    """Apply CredentialSetForm data to a credential set. Returns an error message or None."""
    from encryption_utils import encrypt_data

    auth_type = form.auth_type.data
    if auth_type not in ('password', 'key'):
        return 'Invalid authentication type.'
    auth_changed = not is_new and credential_set.auth_type != auth_type

    credential_set.username = form.username.data
    credential_set.auth_type = auth_type
    credential_set.description = form.description.data
    credential_set.priority = form.priority.data

    from subnet_utils import parse_network_list
    network_errors = []
    allowed_networks = (form.allowed_networks.data or '').strip()
    if allowed_networks:
        parse_network_list(allowed_networks, errors=network_errors)
        if network_errors:
            return 'Allowed networks: ' + '; '.join(network_errors[:5])
    credential_set.allowed_networks = allowed_networks or None

    if auth_type == 'password':
        if form.password.data:
            credential_set.password_encrypted = encrypt_data(form.password.data)
        elif is_new or auth_changed or not credential_set.password_encrypted:
            return 'A password is required for password authentication.'
        credential_set.private_key_encrypted = None
        credential_set.private_key_passphrase_encrypted = None
    else:
        if form.private_key.data:
            credential_set.private_key_encrypted = encrypt_data(form.private_key.data)
            # A new key replaces the old passphrase (blank = key has no passphrase)
            credential_set.private_key_passphrase_encrypted = (
                encrypt_data(form.private_key_passphrase.data) if form.private_key_passphrase.data else None)
        elif is_new or auth_changed or not credential_set.private_key_encrypted:
            return 'A private key is required for key authentication.'
        elif form.private_key_passphrase.data:
            credential_set.private_key_passphrase_encrypted = encrypt_data(form.private_key_passphrase.data)
        credential_set.password_encrypted = None

    # Root access: the stored "sudo password" is the method's password (root password for su)
    import privilege
    method = request.form.get('privilege_method') or 'sudo'
    if method not in privilege.METHODS:
        return 'Unknown root access method.'
    previous = credential_set.privilege_method or 'sudo'
    if form.sudo_password.data and method in privilege.PASSWORD_LABELS:
        credential_set.sudo_password_encrypted = encrypt_data(form.sudo_password.data)
    elif method not in privilege.PASSWORD_LABELS:
        credential_set.sudo_password_encrypted = None  # doas and none use no password: keep none stored
    elif method == 'su' and (is_new or previous != 'su' or not credential_set.sudo_password_encrypted):
        return 'su needs the root password: enter it in the Root password field.'
    elif not is_new and previous == 'su' and method != 'su':
        credential_set.sudo_password_encrypted = None  # never reuse a root password as a sudo password
    credential_set.privilege_method = method

    # Usable on: all hosts, or only Host Repository hosts with one of these tags
    import host_repository
    names = request.form.getlist('usable_tags') if request.form.get('usable_on') == 'tags' else []
    if request.form.get('usable_on') == 'tags' and not names:
        return 'Choose the tags this credential set may be used on, or "all hosts".'
    if credential_set.id is None:
        db.session.add(credential_set)
        db.session.flush()
    unknown = host_repository.set_credential_tags(credential_set, names)
    if unknown:
        return 'Unknown tags: ' + ', '.join(unknown)
    return None


def _credential_hosts_not_allowed(credential_set):
    """Names of hosts that list this credential set but are not allowed to receive it."""
    import host_repository
    from models import Host, host_credential_sets
    hosts = Host.query.filter((Host.credential_set_id == credential_set.id) | Host.id.in_(
        db.session.query(host_credential_sets.c.host_id)
        .filter(host_credential_sets.c.credential_set_id == credential_set.id))).order_by(Host.name).all()
    return [h.name for h in hosts if host_repository.disallowed_credentials(h.id, [credential_set.id])]


def _credential_audit_details(credential_set, form):
    """Non-secret description of a credential set change for the audit log."""
    return dict(
        ssh_username=credential_set.username, auth_type=credential_set.auth_type,
        priority=credential_set.priority, description=credential_set.description,
        allowed_networks=credential_set.allowed_networks,
        usable_on_tags=sorted(__import__('host_repository').credential_tags([credential_set.id])
                              .get(credential_set.id, {}).values()) or 'all hosts',
        root_access=credential_set.privilege_method or 'sudo',
        password_changed=bool(form.password.data) or None,
        private_key_changed=bool(form.private_key.data) or None,
        key_passphrase_changed=bool(form.private_key_passphrase.data) or None,
        sudo_password_changed=bool(form.sudo_password.data) or None,
    )


@app.route('/credentials', methods=['GET', 'POST'])
@admin_required
def credentials():
    from forms import CredentialSetForm
    from models import CredentialSet

    form = CredentialSetForm()

    if form.validate_on_submit():
        credential_set = CredentialSet()
        error = _save_credential_set(credential_set, form, is_new=True)
        if error:
            db.session.rollback()
            flash(error, 'danger')
        else:
            db.session.add(credential_set)
            db.session.commit()
            audit.record('credential.create', 'credential_set', credential_set.id,
                         **_credential_audit_details(credential_set, form))
            flash('Credential set created successfully!', 'success')
            return redirect(url_for('credentials'))

    credential_sets = CredentialSet.query.order_by(CredentialSet.priority.desc()).all()
    import host_repository
    from models import HostGroup
    return render_template('credentials.html', form=form, credential_sets=credential_sets,
                           usable_tags=host_repository.credential_tags([c.id for c in credential_sets]),
                           host_tags=HostGroup.query.order_by(HostGroup.kind, HostGroup.name).all())


def _form_error_text(form):
    return '; '.join(f"{getattr(form, name).label.text}: {', '.join(errs)}"
                     for name, errs in form.errors.items() if hasattr(form, name))


@app.route('/add_credential', methods=['POST'])
@admin_required
def add_credential():
    from forms import CredentialSetForm
    from models import CredentialSet

    form = CredentialSetForm()

    if form.validate_on_submit():
        credential_set = CredentialSet()
        error = _save_credential_set(credential_set, form, is_new=True)
        if error:
            db.session.rollback()
            flash(error, 'danger')
        else:
            db.session.add(credential_set)
            db.session.commit()
            audit.record('credential.create', 'credential_set', credential_set.id,
                         **_credential_audit_details(credential_set, form))
            flash('Credential set created successfully!', 'success')
    else:
        flash('Error creating credential set: ' + _form_error_text(form), 'danger')

    return redirect(url_for('credentials'))

@app.route('/edit_credential', methods=['POST'])
@admin_required
def edit_credential():
    from forms import CredentialSetForm
    from models import CredentialSet

    form = CredentialSetForm()

    if form.validate_on_submit():
        try:
            credential_set = db.session.get(CredentialSet, int(form.id.data))
        except (TypeError, ValueError):
            credential_set = None
        if credential_set is None:
            abort(404)
        error = _save_credential_set(credential_set, form, is_new=False)
        if error:
            db.session.rollback()
            flash(error, 'danger')
        else:
            db.session.commit()
            audit.record('credential.update', 'credential_set', credential_set.id,
                         **_credential_audit_details(credential_set, form))
            flash('Credential set updated successfully!', 'success')
            blocked = _credential_hosts_not_allowed(credential_set)
            if blocked:
                flash(f'{len(blocked)} host(s) list this credential set but do not have its tags, so it will '
                      f'not be used on them: ' + ', '.join(blocked[:20]) + (' …' if len(blocked) > 20 else ''),
                      'warning')
    else:
        flash('Error updating credential set: ' + _form_error_text(form), 'danger')

    return redirect(url_for('credentials'))

@app.route('/delete_credential', methods=['POST'])
@admin_required
def delete_credential():
    from models import CredentialSet, ScheduledScan, scan_session_credentials

    try:
        credential_id = int(request.form.get('credential_id', ''))
    except ValueError:
        abort(400)
    credential_set = db.session.get(CredentialSet, credential_id)
    if credential_set is None:
        abort(404)

    in_use = ScheduledScan.query.filter_by(credential_set_id=credential_id).count()
    if in_use:
        flash(f'Credential set is used by {in_use} scheduled scan(s); change those schedules first.', 'danger')
        return redirect(url_for('credentials'))
    import host_repository
    stranded = host_repository.remove_credential_everywhere(credential_id)
    if stranded:
        db.session.rollback()
        flash('Credential set is the only one of host(s) ' + ', '.join(stranded[:20])
              + (' …' if len(stranded) > 20 else '') + '; give them another credential set first.', 'danger')
        return redirect(url_for('credentials'))

    db.session.execute(scan_session_credentials.delete().where(
        scan_session_credentials.c.credential_set_id == credential_id))
    from models import credential_set_tags
    db.session.execute(credential_set_tags.delete().where(credential_set_tags.c.credential_set_id == credential_id))
    cred_username = credential_set.username
    db.session.delete(credential_set)
    db.session.commit()
    audit.record('credential.delete', 'credential_set', credential_id, ssh_username=cred_username)

    flash('Credential set deleted successfully!', 'success')
    return redirect(url_for('credentials'))

@app.route('/credential/<int:credential_id>')
@admin_required
def get_credential(credential_id):
    from models import CredentialSet

    credential_set = CredentialSet.query.get_or_404(credential_id)
    import host_repository
    data = credential_set.to_dict()
    data['usable_tags'] = sorted(host_repository.credential_tags([credential_set.id]).get(credential_set.id, {}).values())
    return jsonify(data)

AUDIT_PAGE_SIZE = 100


@app.route('/audit')
@admin_required
def audit_log():
    """Admin view of the audit trail, newest first, with simple filters."""
    from models import AuditEvent

    action = (request.args.get('action') or '').strip()
    actor = (request.args.get('actor') or '').strip()
    try:
        page = max(int(request.args.get('page', 1)), 1)
    except ValueError:
        page = 1

    query = AuditEvent.query
    if action:
        # 'scan' matches scan.start, scan.export, ...; 'scan.start' matches exactly
        query = query.filter(AuditEvent.action == action if '.' in action
                             else AuditEvent.action.like(f"{action}.%"))
    if actor:
        query = query.filter(AuditEvent.actor == actor)
    total = query.count()
    events = (query.order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
              .offset((page - 1) * AUDIT_PAGE_SIZE).limit(AUDIT_PAGE_SIZE).all())
    categories = ['auth', 'user', 'scan', 'credential', 'schedule', 'template', 'retention',
                  'agent', 'run', 'host', 'host_group', 'action', 'policy', 'backup']
    return render_template('audit.html', events=events, total=total, page=page,
                           pages=max((total + AUDIT_PAGE_SIZE - 1) // AUDIT_PAGE_SIZE, 1),
                           action=action, actor=actor, categories=categories)


@app.route('/backup')
@admin_required
def backup_page():
    """Backup and restore of the whole configuration (disaster recovery)."""
    import backup
    from sqlalchemy import func, select
    counts = {name: db.session.execute(select(func.count()).select_from(db.metadata.tables[name])).scalar()
              for name in ('hosts', 'host_groups', 'credential_sets', 'policy_rules', 'actions', 'agent_tokens',
                           'scheduled_scans', 'command_templates')}
    return render_template('backup.html', counts=counts, key_fingerprint=backup.key_fingerprint(),
                           can_restore=_database_is_new())


def _database_is_new():
    import backup
    from sqlalchemy import func, select
    for table in db.metadata.sorted_tables:
        if table.name in backup.SEEDED_TABLES:
            continue
        if db.session.execute(select(func.count()).select_from(table)).scalar():
            return False
    from models import User
    return User.query.count() <= 1


@app.route('/backup/export', methods=['POST'])
@admin_required
def backup_export():
    import backup
    passphrase = request.form.get('passphrase') or ''
    if passphrase and len(passphrase) < 12:
        flash('Use a passphrase of at least 12 characters, or none.', 'danger')
        return redirect(url_for('backup_page'))
    if passphrase != (request.form.get('passphrase_again') or ''):
        flash('The two passphrases differ.', 'danger')
        return redirect(url_for('backup_page'))
    from flask import Response
    import audit
    from datetime import datetime
    include_history = request.form.get('include_history') == '1'
    data, manifest = backup.export_archive(include_history, passphrase or None)
    audit.record('backup.export', 'backup', None, via='web', encrypted=bool(passphrase),
                 include_history=include_history, rows=sum(manifest['tables'].values()))
    stamp = datetime.utcnow().strftime('%Y%m%d-%H%M%S')
    name = f"subnet-whisperer-backup-{stamp}.{'swbackup' if passphrase else 'zip'}"
    return Response(data, mimetype='application/octet-stream',
                    headers={'Content-Disposition': f'attachment; filename="{name}"', 'Cache-Control': 'no-store'})


@app.route('/backup/restore', methods=['POST'])
@admin_required
def backup_restore():
    """Restore into a new install only; overwriting a used database is a command-line step."""
    import backup
    if not _database_is_new():
        flash('This database already holds a configuration. Restore into a new install, or use '
              '"python backup.py restore FILE --replace" on the server.', 'danger')
        return redirect(url_for('backup_page'))
    upload = request.files.get('backup_file')
    if not upload or not upload.filename:
        flash('Choose a backup file.', 'danger')
        return redirect(url_for('backup_page'))
    try:
        restored = backup.restore(upload.read(), request.form.get('passphrase') or None,
                                  ignore_key_mismatch=request.form.get('ignore_key_mismatch') == '1')
    except ValueError as e:
        flash(f'Restore refused: {e}', 'danger')
        return redirect(url_for('backup_page'))
    # The user accounts were replaced by the backup's: sign in again with one of those
    logout_user()
    session.clear()
    flash(f"Restored {sum(restored.values())} rows. Sign in with an account from the backup, then restart the "
          "MCP server so it reads the restored configuration.", 'success')
    return redirect(url_for('login'))


@app.route('/settings')
@login_required
def settings():
    """Read-only view of the effective configuration (set through environment variables)."""
    import ssh_utils
    import subnet_utils
    import encryption_utils
    from security_utils import _is_sanitization_enabled
    from scheduler import scheduler_service

    if os.environ.get('ENCRYPTION_KEY'):
        key_source = 'ENCRYPTION_KEY environment variable'
    elif os.environ.get('ENCRYPTION_KEY_FILE'):
        key_source = 'ENCRYPTION_KEY_FILE (secrets file)'
    elif os.path.exists(encryption_utils.KEY_FILE_PATH):
        key_source = 'instance/.encryption_key file'
    else:
        key_source = 'Derived from FLASK_SECRET_KEY / SECRET_KEY (legacy)'

    policy = ssh_utils._host_key_policy_name()
    policy_labels = {
        'tofu': 'Trust on first use (unknown keys are recorded; changed keys are rejected)',
        'reject': 'Reject hosts that are not already in known_hosts',
        'warn': 'Accept any host key (no verification)',
    }
    config = [
        ('Command filter (COMMAND_SANITIZATION)',
         'Enabled: shell operators and restricted commands are blocked' if _is_sanitization_enabled()
         else 'Disabled: only destructive commands are blocked'),
        ('SSH host keys (SSH_HOST_KEY_POLICY)', policy_labels[policy]),
        ('Command timeout (SSH_COMMAND_TIMEOUT)', f'{ssh_utils.SSH_COMMAND_TIMEOUT} seconds'),
        ('Connection timeout (SSH_CONNECT_TIMEOUT)', f'{ssh_utils.SSH_CONNECT_TIMEOUT} seconds'),
        ('Output kept per command stream (SSH_MAX_OUTPUT_BYTES)', f'{ssh_utils.MAX_OUTPUT_BYTES:,} bytes'),
        ('Maximum IPs per scan (MAX_SCAN_IPS)', f'{subnet_utils.MAX_SCAN_IPS:,}'),
        ('Maximum concurrency (MAX_CONCURRENCY)', str(ssh_utils.MAX_CONCURRENCY)),
        ('Allowed scan networks (ALLOWED_SCAN_NETWORKS)',
         os.environ.get('ALLOWED_SCAN_NETWORKS', '').strip() or 'Any (no restriction)'),
        ('Login lockout', f"{login_throttle.limits['user']} failures per user / "
                          f"{login_throttle.limits['ip']} per address in "
                          f"{login_throttle.window // 60} minutes"),
        ('Trusted reverse proxies (TRUSTED_PROXY_COUNT)', str(_proxy_hops)),
        ('Log file (LOG_TO_FILE / LOG_FILE)', LOG_FILE or 'Off (console only)'),
        ('Scan retention (SCAN_RETENTION_DAYS)',
         f'{retention.scan_retention_days()} days' if retention.scan_retention_days() else 'Keep forever'),
        ('Audit log retention (AUDIT_RETENTION_DAYS)',
         f'{retention.audit_retention_days()} days' if retention.audit_retention_days() else 'Keep forever'),
        ('Agent run retention (ACTION_RUN_RETENTION_DAYS)',
         f'{retention.action_run_retention_days()} days' if retention.action_run_retention_days() else 'Keep forever'),
        ('Agent output limit per stream (AGENT_MAX_OUTPUT_BYTES)', f'{agent_service.AGENT_MAX_OUTPUT_BYTES} bytes'),
        ('Agent access kill switch', 'ON (all agent calls refused)' if agent_service.kill_switch_on() else 'Off'),
        ('Scheduler (START_SCHEDULER)', 'Running' if scheduler_service.running else 'Stopped'),
        ('Database', db.engine.dialect.name + (' (encrypted with SQLCipher)'
                                               if db.engine.dialect.driver == 'pysqlcipher' else '')),
        ('Encryption key source', key_source),
        ('Secure session cookie (SESSION_COOKIE_SECURE)', 'On' if app.config['SESSION_COOKIE_SECURE'] else 'Off'),
    ]
    protection = db_crypto.status(_database_uri())
    protection['encrypted'] = db.engine.dialect.driver == 'pysqlcipher'
    if protection['encrypted']:
        protection['warnings'] = [w for w in protection['warnings'] if not w.startswith('The database file is not')]
    return render_template('settings.html', config=config, protection=protection)

@app.errorhandler(404)
def page_not_found(e):
    return render_template('404.html'), 404

@app.errorhandler(500)
def server_error(e):
    return render_template('500.html'), 500


# Admin pages for agent access through MCP (tokens, hosts, actions, activity)
import agent_admin  # noqa: E402,F401

# Host Repository: shared hosts, tags, networks, CSV import and discovery
import host_admin  # noqa: E402,F401

# Start the background scheduler for recurring scans (disable with START_SCHEDULER=false)
if _env_flag('START_SCHEDULER', default=True):
    from scheduler import start_scheduler
    start_scheduler()
