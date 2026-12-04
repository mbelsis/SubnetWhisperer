from app import db
from datetime import datetime, timedelta
import logging
from sqlalchemy import update, func
import json
from enum import Enum
from flask_login import UserMixin
import bcrypt
import calendar

# bcrypt only uses the first 72 bytes of a password; bcrypt >= 5 raises
# ValueError for longer input instead of truncating it.
BCRYPT_MAX_PASSWORD_BYTES = 72

# A running scan refreshes ScanSession.heartbeat_at every 30 seconds; one whose
# heartbeat is older than this was interrupted (app restart or crash).
SCAN_STALE_AFTER = timedelta(minutes=5)

logger = logging.getLogger(__name__)


def _iso(dt):
    """Serialize a naive UTC datetime as an ISO 8601 string with a Z suffix."""
    return dt.isoformat() + 'Z' if dt else None


def _add_months(dt, months):
    """Add calendar months to a datetime, clamping the day to the month's length."""
    month_index = dt.month - 1 + months
    year = dt.year + month_index // 12
    month = month_index % 12 + 1
    day = min(dt.day, calendar.monthrange(year, month)[1])
    return dt.replace(year=year, month=month, day=day)


class User(UserMixin, db.Model):
    """Model for application user accounts"""
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    must_change_password = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password):
        encoded = password.encode('utf-8')
        if len(encoded) > BCRYPT_MAX_PASSWORD_BYTES:
            raise ValueError(f"Password must be at most {BCRYPT_MAX_PASSWORD_BYTES} bytes")
        self.password_hash = bcrypt.hashpw(encoded, bcrypt.gensalt()).decode('utf-8')

    def check_password(self, password):
        # Truncate like bcrypt < 5 did, so hashes created by older versions
        # keep verifying and bcrypt >= 5 never raises on long input.
        encoded = (password or '').encode('utf-8')[:BCRYPT_MAX_PASSWORD_BYTES]
        try:
            return bcrypt.checkpw(encoded, self.password_hash.encode('utf-8'))
        except ValueError:
            return False

    def session_token(self):
        """Short fingerprint of the password hash; changes whenever the password changes."""
        return self.password_hash[-16:]

    def get_id(self):
        # Binding the login session to the password hash invalidates existing
        # sessions when the password is changed or reset.
        return f"{self.id}:{self.session_token()}"

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'is_admin': self.is_admin,
            'created_at': _iso(self.created_at),
        }

class AuditEvent(db.Model):
    """Who did what, and when. Kept in the database and written to the 'audit' log.

    actor is stored as text (not only as an id) so events stay readable after
    the user is deleted. Details never contain secrets.
    """
    __tablename__ = 'audit_events'

    id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    actor_id = db.Column(db.Integer)  # users.id, NULL for system actions and failed logins
    actor = db.Column(db.String(120))  # username, 'scheduler' or 'system'
    source_ip = db.Column(db.String(64))
    action = db.Column(db.String(64), nullable=False, index=True)
    target_type = db.Column(db.String(40))
    target_id = db.Column(db.String(64))
    details = db.Column(db.Text)  # JSON

    def to_dict(self):
        return {
            'id': self.id,
            'created_at': _iso(self.created_at),
            'actor_id': self.actor_id,
            'actor': self.actor,
            'source_ip': self.source_ip,
            'action': self.action,
            'target_type': self.target_type,
            'target_id': self.target_id,
            'details': _load_json(self.details),
        }


# Association table for scheduled_scans and scan_sessions
scheduled_scan_sessions = db.Table(
    'scheduled_scan_sessions',
    db.Column('scheduled_scan_id', db.Integer, db.ForeignKey('scheduled_scans.id'), primary_key=True),
    db.Column('scan_session_id', db.Integer, db.ForeignKey('scan_sessions.id'), primary_key=True)
)

# Association table for scan_sessions and credential_sets
scan_session_credentials = db.Table(
    'scan_session_credentials',
    db.Column('scan_session_id', db.Integer, db.ForeignKey('scan_sessions.id'), primary_key=True),
    db.Column('credential_set_id', db.Integer, db.ForeignKey('credential_sets.id'), primary_key=True)
)

class CredentialSet(db.Model):
    """Model for storing multiple credential sets for SSH authentication"""
    __tablename__ = 'credential_sets'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), nullable=False)
    auth_type = db.Column(db.String(20), nullable=False, default='password')  # 'password' or 'key'
    password_encrypted = db.Column(db.Text)
    private_key_encrypted = db.Column(db.Text)
    private_key_passphrase_encrypted = db.Column(db.Text)  # Optional passphrase of the private key
    sudo_password_encrypted = db.Column(db.Text)  # For sudo commands
    description = db.Column(db.String(255))  # Optional description
    priority = db.Column(db.Integer, default=0)  # Priority order for trying credentials
    # Optional networks (CIDR/ranges, like the scan input) this credential set may be
    # sent to. Empty means any host. Limits which hosts ever receive these secrets.
    allowed_networks = db.Column(db.Text)
    # How root is obtained: sudo | dzdo | doas | su | none (see privilege.py). The stored
    # sudo password is the method's password (the root password for su).
    privilege_method = db.Column(db.String(10), default='sudo')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    scan_sessions = db.relationship('ScanSession', secondary='scan_session_credentials',
                                  backref=db.backref('credential_sets', lazy='dynamic'))
    
    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'auth_type': self.auth_type,
            'has_password': bool(self.password_encrypted),
            'has_private_key': bool(self.private_key_encrypted),
            'has_private_key_passphrase': bool(self.private_key_passphrase_encrypted),
            'has_sudo_password': bool(self.sudo_password_encrypted),
            'privilege_method': self.privilege_method or 'sudo',
            'description': self.description,
            'priority': self.priority,
            'allowed_networks': self.allowed_networks or '',
            'created_at': _iso(self.created_at),
            'updated_at': _iso(self.updated_at)
        }
    
def _load_json(value):
    """Parse a stored JSON column, returning the raw text if it is not valid JSON."""
    if not value:
        return None
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return value

class ScheduleFrequency(str, Enum):
    HOURLY = 'hourly'
    DAILY = 'daily'
    WEEKLY = 'weekly'
    MONTHLY = 'monthly'
    CUSTOM = 'custom'  # For custom interval in minutes

class ScanSession(db.Model):
    __tablename__ = 'scan_sessions'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), nullable=False)
    auth_type = db.Column(db.String(20), nullable=False, default='password')  # 'password' or 'key'
    collect_server_info = db.Column(db.Boolean, default=False)
    collect_detailed_info = db.Column(db.Boolean, default=False)  # For detailed server profiling
    total_ips = db.Column(db.Integer, default=0)  # Expected number of IPs to scan
    target_selection = db.Column(db.Text)  # JSON, when the scan targeted Host Repository hosts
    status = db.Column(db.String(20), default='running')  # running, completed, failed
    started_at = db.Column(db.DateTime, default=datetime.utcnow)
    completed_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    # User who started the scan; NULL for scheduled scans (admin-only) and old rows
    created_by_id = db.Column(db.Integer, db.ForeignKey('users.id'))
    # Updated periodically by the scan worker; a running scan without recent
    # heartbeats was interrupted (restart/crash) and is marked failed.
    heartbeat_at = db.Column(db.DateTime)
    
    # Relationships
    results = db.relationship('ScanResult', backref='session', lazy=True, cascade='all, delete-orphan')
    
    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'auth_type': self.auth_type,
            'collect_server_info': self.collect_server_info,
            'collect_detailed_info': self.collect_detailed_info,
            'status': self.status,
            'started_at': _iso(self.started_at),
            'completed_at': _iso(self.completed_at),
            'created_at': _iso(self.created_at),
            'success_count': sum(1 for r in self.results if r.status_code == 'success'),
            'failed_count': sum(1 for r in self.results if r.status_code == 'failed'),
            'total_count': len(self.results)
        }

class ScanResult(db.Model):
    __tablename__ = 'scan_results'
    
    id = db.Column(db.Integer, primary_key=True)
    scan_session_id = db.Column(db.Integer, db.ForeignKey('scan_sessions.id'), nullable=False)
    ip_address = db.Column(db.String(50), nullable=False)
    status_code = db.Column(db.String(20), nullable=False)  # success, failed, pending
    ssh_status = db.Column(db.Boolean, default=False)
    sudo_status = db.Column(db.Boolean, default=False)
    command_status = db.Column(db.Boolean, default=False)
    command_output = db.Column(db.Text)
    server_info = db.Column(db.Text)
    error_message = db.Column(db.Text)
    execution_time = db.Column(db.Float)  # in seconds
    port = db.Column(db.Integer)  # SSH port used
    credential_set_id = db.Column(db.Integer)  # saved credential set that logged in (None: typed in)
    host_id = db.Column(db.Integer, index=True)  # Host Repository host, when the scan targeted hosts
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    def to_dict(self):
        return {
            'id': self.id,
            'scan_session_id': self.scan_session_id,
            'ip_address': self.ip_address,
            'status_code': self.status_code,
            'ssh_status': self.ssh_status,
            'sudo_status': self.sudo_status,
            'command_status': self.command_status,
            'command_output': _load_json(self.command_output),
            'server_info': _load_json(self.server_info),
            'error_message': self.error_message,
            'execution_time': self.execution_time,
            'created_at': _iso(self.created_at)
        }

class CommandTemplate(db.Model):
    __tablename__ = 'command_templates'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False, unique=True)
    description = db.Column(db.Text)
    commands = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'description': self.description,
            'commands': self.commands,
            'created_at': _iso(self.created_at)
        }
        
class ScheduledScan(db.Model):
    __tablename__ = 'scheduled_scans'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text)
    
    # Scan configuration
    subnets = db.Column(db.Text, nullable=False)
    username = db.Column(db.String(100), nullable=False)
    auth_type = db.Column(db.String(20), nullable=False, default='password')
    # Note: Password/key are stored encrypted or are entered at runtime
    password_encrypted = db.Column(db.Text)
    private_key_encrypted = db.Column(db.Text)
    private_key_passphrase_encrypted = db.Column(db.Text)
    sudo_password_encrypted = db.Column(db.Text)
    port = db.Column(db.Integer, default=22)
    # Optional saved credential set; when set it overrides username/password/key above
    credential_set_id = db.Column(db.Integer, db.ForeignKey('credential_sets.id'))
    # Targets: 'addresses' (the subnets field) or 'hosts' (a Host Repository selection, resolved
    # at every run, so hosts tagged later are included)
    target_source = db.Column(db.String(10), default='addresses')
    target_selection = db.Column(db.Text)  # JSON
    use_host_credentials = db.Column(db.Boolean, default=False)  # each host's own credential sets
    try_other_credentials = db.Column(db.Boolean, default=False)  # then the other saved sets
    
    # Command options
    command_template_id = db.Column(db.Integer, db.ForeignKey('command_templates.id'))
    custom_commands = db.Column(db.Text)
    collect_server_info = db.Column(db.Boolean, default=False)
    collect_detailed_info = db.Column(db.Boolean, default=False)
    concurrency = db.Column(db.Integer, default=10)
    
    # Schedule configuration
    schedule_frequency = db.Column(db.String(20), nullable=False)
    custom_interval_minutes = db.Column(db.Integer)  # For custom frequency
    start_date = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    end_date = db.Column(db.DateTime)  # Optional end date
    next_run = db.Column(db.DateTime)
    last_run = db.Column(db.DateTime)
    
    # Status
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    command_template = db.relationship('CommandTemplate', backref='scheduled_scans')
    credential_set = db.relationship('CredentialSet', backref='scheduled_scans')
    scan_sessions = db.relationship('ScanSession', secondary='scheduled_scan_sessions', 
                                   backref='scheduled_scan')
    
    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'description': self.description,
            'subnets': self.subnets,
            'username': self.username,
            'auth_type': self.auth_type,
            'has_password': bool(self.password_encrypted),
            'has_private_key': bool(self.private_key_encrypted),
            'has_sudo_password': bool(self.sudo_password_encrypted),
            'port': self.port,
            'credential_set_id': self.credential_set_id,
            'command_template_id': self.command_template_id,
            'custom_commands': self.custom_commands,
            'collect_server_info': self.collect_server_info,
            'collect_detailed_info': self.collect_detailed_info,
            'concurrency': self.concurrency,
            'schedule_frequency': self.schedule_frequency,
            'custom_interval_minutes': self.custom_interval_minutes,
            'start_date': _iso(self.start_date),
            'end_date': _iso(self.end_date),
            'next_run': _iso(self.next_run),
            'last_run': _iso(self.last_run),
            'is_active': self.is_active,
            'created_at': _iso(self.created_at),
            'updated_at': _iso(self.updated_at),
        }
    
    def _advance(self, base_time):
        """Return base_time moved forward by one schedule interval."""
        if self.schedule_frequency == ScheduleFrequency.HOURLY:
            return base_time + timedelta(hours=1)
        if self.schedule_frequency == ScheduleFrequency.DAILY:
            return base_time + timedelta(days=1)
        if self.schedule_frequency == ScheduleFrequency.WEEKLY:
            return base_time + timedelta(weeks=1)
        if self.schedule_frequency == ScheduleFrequency.MONTHLY:
            return _add_months(base_time, 1)
        minutes = max(self.custom_interval_minutes or 60, 1)  # CUSTOM, default 60 minutes
        return base_time + timedelta(minutes=minutes)

    def calculate_next_run(self, now=None):
        """Calculate the next run time (UTC) based on schedule frequency.

        The first run happens at start_date. Later runs are one interval after
        the previous run; runs missed while the app was down are skipped rather
        than replayed back-to-back.
        """
        if not self.is_active:
            self.next_run = None
            return None

        now = now or datetime.utcnow()
        start = self.start_date or now

        # A schedule whose end date has passed can never run again
        if self.end_date and self.end_date <= now:
            self.next_run = None
            self.is_active = False
            return None

        if self.last_run is None:
            next_run = start
        else:
            next_run = self._advance(max(self.last_run, start))
            while next_run <= now:
                next_run = self._advance(next_run)

        # Deactivate once the schedule has run past its end date
        if self.end_date and next_run > self.end_date:
            self.next_run = None
            self.is_active = False
            return None

        self.next_run = next_run
        return next_run



# ---------------------------------------------------------------------------
# Agent access (MCP). See docs/design/mcp-agent-access.md
# ---------------------------------------------------------------------------

host_group_members = db.Table(
    'host_group_members',
    db.Column('host_id', db.Integer, db.ForeignKey('hosts.id'), primary_key=True),
    db.Column('host_group_id', db.Integer, db.ForeignKey('host_groups.id'), primary_key=True),
    # manual: put there by a person; network / os: set automatically (Host Repository)
    db.Column('source', db.String(10), default='manual', server_default='manual', nullable=False)
)

TAG_KINDS = ('custom', 'network', 'os')

# Tags a credential set is limited to. No rows: usable on all hosts. With rows: only sent to
# Host Repository hosts that have at least one of these tags.
credential_set_tags = db.Table(
    'credential_set_tags',
    db.Column('credential_set_id', db.Integer, db.ForeignKey('credential_sets.id'), primary_key=True),
    db.Column('host_group_id', db.Integer, db.ForeignKey('host_groups.id'), primary_key=True)
)

# A host's credential sets, tried in `position` order (the first is also hosts.credential_set_id)
host_credential_sets = db.Table(
    'host_credential_sets',
    db.Column('host_id', db.Integer, db.ForeignKey('hosts.id'), primary_key=True),
    db.Column('credential_set_id', db.Integer, db.ForeignKey('credential_sets.id'), primary_key=True),
    db.Column('position', db.Integer, default=0, server_default='0', nullable=False)
)


class HostGroup(db.Model):
    """A tag on hosts (called a host group before the Host Repository). Agent grants and
    policy rules are given on tags."""
    __tablename__ = 'host_groups'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), unique=True, nullable=False)
    description = db.Column(db.String(255))
    kind = db.Column(db.String(10), default='custom', nullable=False)  # custom | network | os
    colour = db.Column(db.String(7))  # optional #rrggbb for the UI
    # Protected: hosts with this tag are out of reach of scans, schedules and agents entirely
    protected = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    hosts = db.relationship('Host', secondary=host_group_members, back_populates='groups',
                            order_by='Host.name')


Tag = HostGroup


class Network(db.Model):
    """A named set of address ranges. Hosts inside it get its tag automatically."""
    __tablename__ = 'networks'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), unique=True, nullable=False)
    ranges = db.Column(db.Text, nullable=False)  # CIDR / ranges, one per line or comma separated
    description = db.Column(db.String(255))
    tag_id = db.Column(db.Integer, db.ForeignKey('host_groups.id'), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    tag = db.relationship('HostGroup')


class Host(db.Model):
    """A server in the Host Repository, used by agents (and by scans in a later phase)."""
    __tablename__ = 'hosts'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), unique=True, nullable=False)
    address = db.Column(db.String(64), nullable=False)
    port = db.Column(db.Integer, default=22, nullable=False)
    credential_set_id = db.Column(db.Integer, db.ForeignKey('credential_sets.id'), nullable=False)
    description = db.Column(db.String(255))
    enabled = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    # Filled in by discovery / import
    os_name = db.Column(db.String(120))  # e.g. "Ubuntu 24.04.1 LTS"
    os_id = db.Column(db.String(40))  # os-release ID, e.g. ubuntu, rocky
    os_version = db.Column(db.String(40))  # os-release VERSION_ID
    discovered_hostname = db.Column(db.String(255))
    last_seen_at = db.Column(db.DateTime)
    last_credential_set_id = db.Column(db.Integer)  # the set that logged in last time; tried first

    credential_set = db.relationship('CredentialSet')
    groups = db.relationship('HostGroup', secondary=host_group_members, back_populates='hosts',
                             order_by='HostGroup.name')


class Action(db.Model):
    """An admin-defined command template with typed parameters that agents may run."""
    __tablename__ = 'actions'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), unique=True, nullable=False)  # slug used by agents
    title = db.Column(db.String(120), nullable=False)
    description = db.Column(db.Text)  # shown to the agent
    command_template = db.Column(db.Text, nullable=False)
    parameters = db.Column(db.Text, default='[]', nullable=False)  # JSON list of definitions
    use_sudo = db.Column(db.Boolean, default=False, nullable=False)
    risk = db.Column(db.String(10), default='read', nullable=False)  # read | write | critical
    category = db.Column(db.String(64))  # groups actions in the UI and for agents
    timeout_seconds = db.Column(db.Integer, default=30, nullable=False)
    max_output_bytes = db.Column(db.Integer)  # optional, below AGENT_MAX_OUTPUT_BYTES
    enabled = db.Column(db.Boolean, default=False, nullable=False)
    # JSON list of deny-policy path rules this (read) action may still use, e.g. /root/.ssh/
    policy_exempt_paths = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def parameter_definitions(self):
        loaded = _load_json(self.parameters)
        return loaded if isinstance(loaded, list) else []

    def exempt_paths(self):
        """Policy exemptions; they only ever apply to read actions."""
        loaded = _load_json(self.policy_exempt_paths)
        if self.risk != 'read' or not isinstance(loaded, list):
            return []
        return [p for p in loaded if isinstance(p, str)]


class AgentToken(db.Model):
    """An AI agent's credential for the MCP server. Only the SHA-256 hash is stored."""
    __tablename__ = 'agent_tokens'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), unique=True, nullable=False)
    token_hash = db.Column(db.String(64), unique=True, nullable=False)
    token_prefix = db.Column(db.String(16), nullable=False)  # shown to recognise the token
    created_by_id = db.Column(db.Integer)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime)
    last_used_at = db.Column(db.DateTime)
    revoked_at = db.Column(db.DateTime)
    allowed_source_networks = db.Column(db.Text)  # optional CIDR list
    rate_limit_per_minute = db.Column(db.Integer, default=30, nullable=False)
    max_concurrent_runs = db.Column(db.Integer, default=2, nullable=False)

    grants = db.relationship('AgentGrant', cascade='all, delete-orphan', backref='agent_token')

    @property
    def actor(self):
        return f"agent:{self.name}"

    def status(self, now=None):
        now = now or datetime.utcnow()
        if self.revoked_at:
            return 'revoked'
        if self.expires_at and self.expires_at <= now:
            return 'expired'
        return 'active'


class AgentGrant(db.Model):
    """Agent may run action on every host of host group."""
    __tablename__ = 'agent_grants'

    agent_token_id = db.Column(db.Integer, db.ForeignKey('agent_tokens.id'), primary_key=True)
    host_group_id = db.Column(db.Integer, db.ForeignKey('host_groups.id'), primary_key=True)
    action_id = db.Column(db.Integer, db.ForeignKey('actions.id'), primary_key=True)


class ActionRun(db.Model):
    """One action run by an agent on one host: the full record of who, what, where and the outcome."""
    __tablename__ = 'action_runs'

    id = db.Column(db.Integer, primary_key=True)
    agent_token_id = db.Column(db.Integer, index=True)
    agent_name = db.Column(db.String(64), nullable=False)  # kept if the token is deleted
    source_ip = db.Column(db.String(64))
    action_id = db.Column(db.Integer)
    action_name = db.Column(db.String(64), nullable=False)
    host_id = db.Column(db.Integer)
    host_name = db.Column(db.String(64), nullable=False)
    host_address = db.Column(db.String(64))
    parameters = db.Column(db.Text)  # JSON of validated values
    rendered_command = db.Column(db.Text)  # exactly what was sent (masked)
    # running, succeeded, failed, timed_out, refused (stopped by policy after it was requested)
    status = db.Column(db.String(20), nullable=False, index=True)
    batch_id = db.Column(db.String(32), index=True)  # set for runs started together by run_action_on_hosts
    exit_status = db.Column(db.Integer)
    stdout = db.Column(db.Text)
    stderr = db.Column(db.Text)
    truncated = db.Column(db.Boolean, default=False)
    error_message = db.Column(db.Text)
    requested_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    started_at = db.Column(db.DateTime)
    finished_at = db.Column(db.DateTime)

    def duration(self):
        if self.started_at and self.finished_at:
            return (self.finished_at - self.started_at).total_seconds()
        return None

    def to_dict(self, include_output=True):
        data = {
            'run_id': self.id,
            'batch_id': self.batch_id,
            'agent': self.agent_name,
            'source_ip': self.source_ip,
            'host': self.host_name,
            'host_address': self.host_address,
            'action': self.action_name,
            'parameters': _load_json(self.parameters) or {},
            'command': self.rendered_command,
            'status': self.status,
            'exit_status': self.exit_status,
            'error': self.error_message,
            'truncated': bool(self.truncated),
            'requested_at': _iso(self.requested_at),
            'started_at': _iso(self.started_at),
            'finished_at': _iso(self.finished_at),
            'duration_seconds': self.duration(),
        }
        if include_output:
            data['stdout'] = self.stdout or ''
            data['stderr'] = self.stderr or ''
        return data


policy_rule_hosts = db.Table(
    'policy_rule_hosts',
    db.Column('policy_rule_id', db.Integer, db.ForeignKey('policy_rules.id'), primary_key=True),
    db.Column('host_id', db.Integer, db.ForeignKey('hosts.id'), primary_key=True)
)

POLICY_AUDIENCES = ('agents', 'scans', 'both')


class PolicyRule(db.Model):
    """Deny policy: a command or path that may never be used, on all hosts, hosts with a tag,
    one host or a list of hosts; by agents, by scans, or both."""
    __tablename__ = 'policy_rules'

    id = db.Column(db.Integer, primary_key=True)
    kind = db.Column(db.String(10), nullable=False)  # command | path
    value = db.Column(db.String(255), nullable=False)
    scope = db.Column(db.String(10), default='global', nullable=False)  # global | group (tag) | host | hosts
    host_group_id = db.Column(db.Integer, db.ForeignKey('host_groups.id'))
    host_id = db.Column(db.Integer, db.ForeignKey('hosts.id'))
    applies_to = db.Column(db.String(10), default='agents')  # agents | scans | both
    description = db.Column(db.String(255))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    host_group = db.relationship('HostGroup')
    host = db.relationship('Host')
    hosts = db.relationship('Host', secondary=policy_rule_hosts, order_by='Host.name')

    def scope_label(self):
        if self.scope == 'group':
            return f"tag {self.host_group.name}" if self.host_group else 'tag ?'
        if self.scope == 'host':
            return f"host {self.host.name}" if self.host else 'host ?'
        if self.scope == 'hosts':
            names = [h.name for h in self.hosts]
            return f"{len(names)} hosts: " + ', '.join(names[:5]) + (', …' if len(names) > 5 else '')
        return 'all hosts'

    def audience_label(self):
        return {'scans': 'scans', 'both': 'agents and scans'}.get(self.applies_to or 'agents', 'agents')


class SyncRun(db.Model):
    """One Host Repository sync: a scan of the repository hosts (and the saved networks for new
    hosts) whose findings wait for an admin's review. A sync never changes hosts by itself."""
    __tablename__ = 'sync_runs'

    id = db.Column(db.Integer, primary_key=True)
    scan_session_id = db.Column(db.Integer, db.ForeignKey('scan_sessions.id'))
    trigger = db.Column(db.String(10), nullable=False, default='button')  # button | schedule
    # running -> review (findings to look at) | done (nothing found or applied) | dismissed |
    # superseded (a newer sync replaced the review) | failed
    status = db.Column(db.String(12), nullable=False, default='running', index=True)
    created_by_id = db.Column(db.Integer, db.ForeignKey('users.id'))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    finished_at = db.Column(db.DateTime)
    reviewed_by_id = db.Column(db.Integer, db.ForeignKey('users.id'))
    reviewed_at = db.Column(db.DateTime)
    host_count = db.Column(db.Integer, default=0)      # repository hosts checked
    address_count = db.Column(db.Integer, default=0)   # network addresses tried for new hosts
    findings = db.Column(db.Text)  # JSON {'new': [...], 'os': [...], 'unreachable': [...]}
    note = db.Column(db.Text)

    scan_session = db.relationship('ScanSession')
    created_by = db.relationship('User', foreign_keys=[created_by_id])
    reviewed_by = db.relationship('User', foreign_keys=[reviewed_by_id])

    def finding_counts(self):
        import json
        try:
            data = json.loads(self.findings) if self.findings else {}
        except ValueError:
            data = {}
        return {k: len(data.get(k) or []) for k in ('new', 'os', 'unreachable')}


class AppSetting(db.Model):
    """Small key/value store for settings changed at run time (e.g. the MCP kill switch)."""
    __tablename__ = 'app_settings'

    key = db.Column(db.String(64), primary_key=True)
    value = db.Column(db.Text)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


def get_setting(key, default=None):
    row = db.session.get(AppSetting, key)
    return row.value if row is not None else default


def set_setting(key, value):
    row = db.session.get(AppSetting, key)
    if row is None:
        row = AppSetting(key=key)
        db.session.add(row)
    row.value = value
    db.session.commit()


def purge_old_action_runs(days, now=None):
    """Delete finished agent runs older than `days` days. Returns the number removed."""
    if not days or days <= 0:
        return 0
    cutoff = (now or datetime.utcnow()) - timedelta(days=days)
    result = db.session.execute(ActionRun.__table__.delete().where(
        ActionRun.requested_at < cutoff, ActionRun.status.notin_(('running', 'pending_approval'))))
    db.session.commit()
    return result.rowcount or 0

def fail_stale_scan_sessions(now=None):
    """Mark scans that stopped sending heartbeats (app restart or crash) as failed.

    A scan only runs inside the process that started it, so a 'running' scan
    without a recent heartbeat can never finish. Must be called inside an app
    context. Returns the number of sessions updated.
    """
    now = now or datetime.utcnow()
    cutoff = now - SCAN_STALE_AFTER
    last_seen = func.coalesce(ScanSession.heartbeat_at, ScanSession.started_at,
                                 ScanSession.created_at)
    result = db.session.execute(
        update(ScanSession)
        .where(ScanSession.status == 'running', last_seen < cutoff)
        .values(status='failed', completed_at=now)
        .execution_options(synchronize_session=False))
    db.session.commit()
    if result.rowcount:
        logger.warning("Marked %s interrupted scan(s) as failed", result.rowcount)
    return result.rowcount


def is_scan_stale(scan_session, now=None):
    """True if a 'running' scan has not sent a heartbeat recently."""
    if scan_session.status != 'running':
        return False
    last_seen = scan_session.heartbeat_at or scan_session.started_at or scan_session.created_at
    return last_seen is None or last_seen < (now or datetime.utcnow()) - SCAN_STALE_AFTER


def purge_old_scans(days, now=None, batch_size=500):
    """Delete finished scans (and their results) created more than `days` days ago.

    Running scans are never deleted. Returns the number of scan sessions removed.
    """
    if not days or days <= 0:
        return 0
    cutoff = (now or datetime.utcnow()) - timedelta(days=days)
    ids = [row[0] for row in db.session.query(ScanSession.id).filter(
        ScanSession.created_at < cutoff, ScanSession.status != 'running').all()]
    for start in range(0, len(ids), batch_size):
        chunk = ids[start:start + batch_size]
        db.session.execute(ScanResult.__table__.delete().where(ScanResult.scan_session_id.in_(chunk)))
        db.session.execute(scheduled_scan_sessions.delete().where(
            scheduled_scan_sessions.c.scan_session_id.in_(chunk)))
        db.session.execute(scan_session_credentials.delete().where(
            scan_session_credentials.c.scan_session_id.in_(chunk)))
        db.session.execute(ScanSession.__table__.delete().where(ScanSession.id.in_(chunk)))
        db.session.commit()
    return len(ids)


def purge_old_audit_events(days, now=None):
    """Delete audit events older than `days` days. Returns the number removed."""
    if not days or days <= 0:
        return 0
    cutoff = (now or datetime.utcnow()) - timedelta(days=days)
    result = db.session.execute(AuditEvent.__table__.delete().where(AuditEvent.created_at < cutoff))
    db.session.commit()
    return result.rowcount or 0
