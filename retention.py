"""
Optional automatic deletion of old data.

SCAN_RETENTION_DAYS  - delete finished scans (and their results) older than this
AUDIT_RETENTION_DAYS - delete audit events older than this
0 or unset keeps everything. Runs at startup and hourly from the scheduler.
"""
import logging
import os

import audit
from models import purge_old_scans, purge_old_audit_events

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


def run_retention():
    """Apply both retention settings. Must run inside an app context."""
    scan_days, audit_days = scan_retention_days(), audit_retention_days()
    if not scan_days and not audit_days:
        return 0, 0
    scans = purge_old_scans(scan_days)
    events = purge_old_audit_events(audit_days)
    if scans or events:
        logger.info("Retention: deleted %s scan(s) older than %s days and %s audit event(s) "
                    "older than %s days", scans, scan_days, events, audit_days)
        audit.record('retention.purge', actor='system', scans_deleted=scans,
                     scan_retention_days=scan_days or None, audit_events_deleted=events,
                     audit_retention_days=audit_days or None)
    return scans, events
