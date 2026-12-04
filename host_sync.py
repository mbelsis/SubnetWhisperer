"""Host Repository sync: re-check the repository hosts and look for new ones in the saved
networks. A sync only proposes changes (new hosts, hosts not answering, OS changes); an admin
reviews them and applies the ones they tick. Runs from a button and on a schedule.
"""
import json
import logging
from datetime import datetime, timedelta

from sqlalchemy import update

import audit
import host_repository as repo
from models import (AppSetting, CredentialSet, Host, Network, ScanResult, ScanSession, SyncRun, db,
                    get_setting, set_setting)

logger = logging.getLogger(__name__)

SETTINGS_KEY = 'host_sync_settings'
NEXT_RUN_KEY = 'host_sync_next_run'
FREQUENCIES = ('off', 'daily', 'weekly')
WEEKDAYS = ('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday')
DEFAULTS = {'frequency': 'off', 'hour': 2, 'weekday': 0, 'networks': 'all', 'credential_set_ids': [],
            'port': 22, 'concurrency': 20}


# ---------------------------------------------------------------------------
# Settings and schedule
# ---------------------------------------------------------------------------

def load_settings():
    try:
        saved = json.loads(get_setting(SETTINGS_KEY) or '{}')
    except ValueError:
        saved = {}
    settings = {**DEFAULTS, **{k: v for k, v in saved.items() if k in DEFAULTS}}
    return settings


def next_run_after(settings, after):
    """The next scheduled time strictly after `after` (UTC), or None when the schedule is off."""
    if settings.get('frequency') not in ('daily', 'weekly'):
        return None
    candidate = after.replace(hour=int(settings.get('hour', 2)), minute=0, second=0, microsecond=0)
    while candidate <= after or (settings['frequency'] == 'weekly'
                                 and candidate.weekday() != int(settings.get('weekday', 0))):
        candidate += timedelta(days=1)
    return candidate


def save_settings(settings, now=None):
    set_setting(SETTINGS_KEY, json.dumps(settings))
    upcoming = next_run_after(settings, now or datetime.utcnow())
    set_setting(NEXT_RUN_KEY, upcoming.isoformat() if upcoming else '')
    return upcoming


def next_run():
    value = get_setting(NEXT_RUN_KEY) or ''
    try:
        return datetime.fromisoformat(value) if value else None
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Starting a sync
# ---------------------------------------------------------------------------

def _network_addresses(settings):
    """(addresses to try for new hosts, notes). Addresses of repository hosts are left out
    (those are checked as hosts), and so are addresses outside ALLOWED_SCAN_NETWORKS."""
    from subnet_utils import disallowed_targets, parse_subnet_input
    if not settings.get('credential_set_ids'):
        return [], ['no credential set is chosen for new hosts, so the networks were not searched']
    query = Network.query
    if settings.get('networks') != 'all':
        query = query.filter(Network.id.in_([int(i) for i in settings.get('networks') or []] or [0]))
    ranges = '\n'.join(n.ranges for n in query.all())
    if not ranges.strip():
        return [], []
    errors = []
    addresses = parse_subnet_input(ranges, errors=errors)
    known = {a for (a,) in db.session.query(Host.address)}
    addresses = [a for a in addresses if a not in known]
    notes = [f'some network ranges could not be read: {"; ".join(errors[:3])}'] if errors else []
    blocked = set(disallowed_targets(addresses)) if addresses else set()
    if blocked:
        notes.append(f'{len(blocked)} network address(es) are outside ALLOWED_SCAN_NETWORKS and were skipped')
        addresses = [a for a in addresses if a not in blocked]
    return addresses, notes


def start_sync(trigger='button', user=None, settings=None):
    """Start a sync scan. Returns the SyncRun; raises ValueError with a reason it cannot start."""
    from ssh_utils import MAX_CONCURRENCY, start_scan_session
    settings = settings or load_settings()
    if SyncRun.query.filter_by(status='running').first():
        raise ValueError('A sync is already running.')
    protected = repo.protected_hosts_subquery()
    hosts = (Host.query.filter(Host.enabled.is_(True), Host.id.notin_(protected)).order_by(Host.name).all())
    targets = repo.scan_targets(hosts, use_host_credentials=True)
    addresses, notes = _network_addresses(settings)
    cred_ids = [c.id for c in CredentialSet.query.filter(
        CredentialSet.id.in_([int(i) for i in settings.get('credential_set_ids') or []] or [0]))
        .order_by(CredentialSet.priority.desc(), CredentialSet.id)]
    if not targets and not addresses:
        raise ValueError('Nothing to sync: there are no enabled hosts, and no network addresses to search '
                         '(add networks and choose credential sets for new hosts).')
    first = db.session.get(CredentialSet, cred_ids[0]) if cred_ids else None
    session = ScanSession(username=first.username if first else 'sync', auth_type=first.auth_type if first else 'password',
                          collect_server_info=True, collect_detailed_info=False,
                          total_ips=len(targets) + len(addresses),
                          created_by_id=user.id if user is not None else None)
    db.session.add(session)
    db.session.flush()
    # A newer sync replaces reviews nobody has looked at yet
    SyncRun.query.filter_by(status='review').update({'status': 'superseded'})
    run = SyncRun(scan_session_id=session.id, trigger=trigger, status='running',
                  created_by_id=user.id if user is not None else None,
                  host_count=len(targets), address_count=len(addresses), note='; '.join(notes) or None)
    db.session.add(run)
    db.session.commit()
    concurrency = max(1, min(int(settings.get('concurrency') or 20), MAX_CONCURRENCY))
    start_scan_session(scan_session_id=session.id, ip_addresses=targets + addresses, username=None,
                       commands=[], collect_server_info=True, collect_detailed_info=False,
                       credential_set_ids=cred_ids, concurrency=concurrency,
                       port=int(settings.get('port') or 22),
                       initiated_by=user.username if user is not None else 'scheduled sync')
    audit.record('host.sync', 'sync_run', run.id, trigger=trigger, hosts=len(targets), addresses=len(addresses),
                 credential_set_ids=cred_ids or None, scan_id=session.id, notes=notes or None)
    return run


# ---------------------------------------------------------------------------
# Findings and review
# ---------------------------------------------------------------------------

def _plain(row):
    row = dict(row)
    if isinstance(row.get('seen_at'), datetime):
        row['seen_at'] = row['seen_at'].isoformat()
    return row


def finish(run):
    """When the scan is over, store the findings. Returns True when the run changed."""
    if run.status != 'running':
        return False
    session = db.session.get(ScanSession, run.scan_session_id) if run.scan_session_id else None
    if session is not None and session.status in ('pending', 'running'):
        return False
    run.finished_at = datetime.utcnow()
    if session is None or session.status == 'failed':
        run.status = 'failed'
        db.session.commit()
        return True
    preview = repo.scan_import_preview(session.id) or {'rows': []}
    new = [_plain(r) for r in preview['rows'] if r['action'] == 'create']
    os_changes = []
    for row in preview['rows']:
        host = db.session.get(Host, row['host_id']) if row['action'] == 'update' else None
        if host is not None and row.get('os_name') and row['os_name'] != host.os_name:
            os_changes.append({'host_id': host.id, 'name': host.name, 'address': host.address,
                               'old': host.os_name, 'new': row['os_name'], 'os': row.get('os'),
                               'os_tag': row.get('os_tag')})
    unreachable = []
    answered = {r.host_id for r in ScanResult.query.filter_by(scan_session_id=session.id, status_code='success')
                if r.host_id}
    for result in ScanResult.query.filter(ScanResult.scan_session_id == session.id, ScanResult.host_id.isnot(None),
                                          ScanResult.status_code != 'success').order_by(ScanResult.id):
        host = db.session.get(Host, result.host_id)
        if host is None or host.id in answered or any(u['host_id'] == host.id for u in unreachable):
            continue
        error = result.error_message or ''
        kind = ('login failed' if 'uthentication' in error or 'credential' in error
                else 'error' if result.ssh_status else 'no answer')
        unreachable.append({'host_id': host.id, 'name': host.name, 'address': host.address,
                            'kind': kind, 'error': error[:300],
                            'last_seen': host.last_seen_at.isoformat() if host.last_seen_at else None})
    run.findings = json.dumps({'new': new, 'os': os_changes, 'unreachable': unreachable})
    run.status = 'review' if (new or os_changes or unreachable) else 'done'
    db.session.commit()
    audit.record('host.sync_finished', 'sync_run', run.id, trigger=run.trigger, new=len(new), os=len(os_changes),
                 unreachable=len(unreachable))
    return True


def findings(run):
    try:
        data = json.loads(run.findings) if run.findings else {}
    except ValueError:
        data = {}
    return {k: data.get(k) or [] for k in ('new', 'os', 'unreachable')}


def apply_review(run, new_addresses, os_host_ids, disable_host_ids, extra_tags, user):
    """Apply the ticked findings. Returns a summary dict."""
    data = findings(run)
    rows = []
    for row in data['new']:
        if row['address'] in new_addresses and not repo.find_existing(row['address'], row.get('port') or 22):
            row = dict(row)
            row['seen_at'] = datetime.fromisoformat(row['seen_at']) if row.get('seen_at') else datetime.utcnow()
            rows.append(row)
    created, _, host_ids = repo.apply_rows(rows, extra_tags) if rows else (0, 0, [])
    os_done = []
    for item in data['os']:
        host = db.session.get(Host, item['host_id']) if item['host_id'] in os_host_ids else None
        if host is not None and item.get('os'):
            repo.set_os(host, item['os'])
            os_done.append(host.name)
    disabled = []
    for item in data['unreachable']:
        host = db.session.get(Host, item['host_id']) if item['host_id'] in disable_host_ids else None
        if host is not None and host.enabled:
            host.enabled = False
            disabled.append(host.name)
    run.status = 'done'
    run.reviewed_by_id = user.id
    run.reviewed_at = datetime.utcnow()
    db.session.commit()
    summary = {'created': created, 'os_updated': os_done, 'disabled': disabled}
    audit.record('host.sync_review', 'sync_run', run.id, created=created,
                 new_hosts=[r['name'] for r in rows][:200] or None, os_updated=os_done or None,
                 disabled=disabled or None, extra_tags=list(extra_tags) or None)
    return summary, host_ids


# ---------------------------------------------------------------------------
# Scheduler hook (called from the scheduler loop, inside an app context)
# ---------------------------------------------------------------------------

def scheduler_tick(now=None):
    """Store the findings of finished syncs, and start the scheduled sync when it is due.
    The due time is claimed with a conditional UPDATE so only one process starts it."""
    for run in SyncRun.query.filter_by(status='running').all():
        try:
            finish(run)
        except Exception:
            db.session.rollback()
            logger.exception("Could not store the findings of sync %s", run.id)
    now = now or datetime.utcnow()
    settings = load_settings()
    due = next_run()
    if due is None or due > now or settings['frequency'] == 'off':
        return None
    upcoming = next_run_after(settings, now)
    claimed = db.session.execute(update(AppSetting).where(AppSetting.key == NEXT_RUN_KEY,
                                                          AppSetting.value == due.isoformat())
                                 .values(value=upcoming.isoformat() if upcoming else '')).rowcount
    db.session.commit()
    if claimed != 1:
        return None
    try:
        return start_sync('schedule', None, settings)
    except ValueError as e:
        audit.record('host.sync_skipped', 'sync_run', None, trigger='schedule', reason=str(e))
        logger.info("Scheduled sync skipped: %s", e)
        return None
