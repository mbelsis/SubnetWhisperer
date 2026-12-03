"""
Audit trail: who did what, and when.

Each event is stored in the audit_events table (shown on the admin Audit Log
page) and written as one line to the 'audit' logger, so it also reaches the
console and the log file. Never pass secrets in details: values are masked
with mask_sensitive_data as a safety net, but callers should only pass flags
such as password_changed=True.
"""
import json
import logging

from flask import has_request_context, request
from flask_login import current_user

from app import db
from models import AuditEvent
from security_utils import mask_sensitive_data

logger = logging.getLogger('audit')

_MAX_DETAIL_CHARS = 4000


def _clean(value):
    if isinstance(value, str):
        return mask_sensitive_data(value)
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items() if v is not None}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    return value


def record(action, target_type=None, target_id=None, actor=None, actor_id=None,
           persist=True, source_ip=None, **details):
    """Record an audit event.

    actor defaults to the logged-in user (or 'system' outside a request).
    source_ip defaults to the Flask request's address (pass it explicitly
    outside a Flask request, e.g. from the MCP server).
    persist=False only writes the log line (used for events that an attacker
    could trigger in bulk, such as throttled logins).
    Must be called inside an app context, after the caller's own commit: it
    commits the session.
    """
    if actor is None:
        if has_request_context() and current_user and current_user.is_authenticated:
            actor, actor_id = current_user.username, current_user.id
        else:
            actor = 'system'
    if source_ip is None and has_request_context():
        source_ip = request.remote_addr
    details = _clean({k: v for k, v in details.items() if v is not None})
    details_json = json.dumps(details, default=str, sort_keys=True) if details else None
    if details_json and len(details_json) > _MAX_DETAIL_CHARS:
        details_json = json.dumps({'truncated': details_json[:_MAX_DETAIL_CHARS]})

    # json.dumps escapes newlines, so remote or user text cannot forge log lines
    logger.info("action=%s actor=%s ip=%s target=%s details=%s",
                action, json.dumps(actor), source_ip or '-',
                f"{target_type}:{target_id}" if target_type else '-', details_json or '{}')

    if not persist:
        return None
    event = AuditEvent(action=action, actor=actor, actor_id=actor_id, source_ip=source_ip,
                       target_type=target_type,
                       target_id=str(target_id) if target_id is not None else None,
                       details=details_json)
    try:
        db.session.add(event)
        db.session.commit()
    except Exception:
        db.session.rollback()
        logger.exception("Could not store audit event %s", action)
        return None
    return event
