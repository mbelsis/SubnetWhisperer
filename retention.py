"""
Optional automatic deletion of old data.

SCAN_RETENTION_DAYS  - delete finished scans (and their results) older than this
AUDIT_RETENTION_DAYS - delete audit events older than this
ACTION_RUN_RETENTION_DAYS - delete finished agent action runs older than this
0 or unset keeps everything. Runs at startup and hourly from the scheduler.
"""
import logging
import os

import audit
from models import purge_old_action_runs, purge_old_audit_events, purge_old_scans

logger = logging.getLogger(__name__)


def _days(name):
    try:
        value = int(os.environ.get(name) or 0)
    except ValueError:
        logger.warning("%s must be a whole number of days; ignoring it", name)
        return 0
    return max(value, 0)


def scan_retention_days():
    return _days('SCAN_RETENTION_DAYS')


def audit_retention_days():
    return _days('AUDIT_RETENTION_DAYS')


def action_run_retention_days():
    return _days('ACTION_RUN_RETENTION_DAYS')


def run_retention():
    """Apply the retention settings. Must run inside an app context.

    Returns (scans deleted, audit events deleted); agent runs deleted are logged.
    """
    scan_days, audit_days = scan_retention_days(), audit_retention_days()
    run_days = action_run_retention_days()
    if not scan_days and not audit_days and not run_days:
        return 0, 0
    scans = purge_old_scans(scan_days)
    events = purge_old_audit_events(audit_days)
    runs = purge_old_action_runs(run_days)
    if scans or events or runs:
        logger.info("Retention: deleted %s scan(s) older than %s days, %s audit event(s) "
                    "older than %s days and %s agent run(s) older than %s days",
                    scans, scan_days, events, audit_days, runs, run_days)
        audit.record('retention.purge', actor='system', scans_deleted=scans,
                     scan_retention_days=scan_days or None, audit_events_deleted=events,
                     audit_retention_days=audit_days or None, agent_runs_deleted=runs,
                     action_run_retention_days=run_days or None)
    return scans, events
