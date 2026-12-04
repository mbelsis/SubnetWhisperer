"""
Admin pages for agent access (MCP): tokens, grants, hosts, host groups, actions,
the kill switch and the Agent Activity log. Admin-only; every change is audited.
"""
import io
import ipaddress
import json
import os
import re
import zipfile
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from flask import abort, flash, redirect, render_template, request, send_file, url_for
from flask_login import current_user
from sqlalchemy.exc import IntegrityError

import agent_service
import audit
import host_repository
from agent_actions import (ACTION_NAME_RE, MAX_TEMPLATE_LENGTH, RISKS, validate_exemptions, check_command_policy, parse_parameters_json,
                           validate_action, validate_policy_value)
from app import admin_required, app, db
from models import (POLICY_AUDIENCES, Action, ActionRun, AgentGrant, AgentToken, CredentialSet, Host, HostGroup,
                    PolicyRule)
from subnet_utils import disallowed_targets, parse_network_list

RUN_PAGE_SIZE = 50
RUN_STATUSES = ('running', 'succeeded', 'failed', 'timed_out', 'refused')
SKILL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'agent_skill', 'subnet-whisperer')
_NAME_HELP = 'lowercase letters, digits, - and _ (max 64), starting with a letter or digit'


def _form_text(name, max_len=255):
    return (request.form.get(name) or '').strip()[:max_len]


def _form_int(name, default, minimum, maximum):
    try:
        value = int(request.form.get(name) or default)
    except ValueError:
        return None
    return value if minimum <= value <= maximum else None


def _valid_name(name):
    return bool(re.fullmatch(r'[a-z0-9][a-z0-9_.-]{0,63}', name or ''))


def _networks_error(text):
    if not text:
        return None
    errors = []
    networks = parse_network_list(text, errors=errors)
    if errors or not networks:
        return 'Allowed source networks: ' + ('; '.join(errors) or 'no valid network') + '.'
    return None


# ---------------------------------------------------------------------------
# Agents (tokens) and kill switch
# ---------------------------------------------------------------------------

@app.route('/agents')
@admin_required
def agents():
    since = datetime.utcnow() - timedelta(hours=24)
    tokens = AgentToken.query.order_by(AgentToken.name).all()
    stats = {t.id: (agent_service.runs_since(t, since), agent_service.refusals_since(t, since))
             for t in tokens}
    return render_template('agents.html', tokens=tokens, stats=stats,
                           kill_switch=agent_service.kill_switch_on(), now=datetime.utcnow())


@app.route('/agents/kill-switch', methods=['POST'])
@admin_required
def agents_kill_switch():
    on = request.form.get('state') == 'on'
    agent_service.set_kill_switch(on)
    audit.record('agent.kill_switch', state='on' if on else 'off')
    flash('Agent access is now switched OFF for all agents.' if on
          else 'Agent access is switched back on.', 'warning' if on else 'success')
    return redirect(url_for('agents'))


@app.route('/agents/new', methods=['POST'])
@admin_required
def agent_create():
    name = _form_text('name', 64).lower()
    expires_days = _form_int('expires_days', 90, 0, 3650)
    rate = _form_int('rate_limit_per_minute', 30, 1, 1000)
    concurrent = _form_int('max_concurrent_runs', 2, 1, 20)
    networks = _form_text('allowed_source_networks', 1000)
    error = None
    if not _valid_name(name):
        error = f'Agent name must be {_NAME_HELP}.'
    elif None in (expires_days, rate, concurrent):
        error = 'Expiry must be 0-3650 days, rate limit 1-1000 per minute, concurrency 1-20.'
    elif AgentToken.query.filter_by(name=name).first():
        error = 'An agent with this name already exists.'
    else:
        error = _networks_error(networks)
    if error:
        flash(error, 'danger')
        return redirect(url_for('agents'))
    row, token = agent_service.create_agent_token(
        name, current_user.id, expires_days=expires_days or None,
        allowed_source_networks=networks or None, rate_limit_per_minute=rate,
        max_concurrent_runs=concurrent)
    audit.record('agent.create', 'agent', row.id, agent=name, token_prefix=row.token_prefix,
                 expires_at=row.expires_at.isoformat() if row.expires_at else None,
                 allowed_source_networks=networks or None, rate_limit_per_minute=rate,
                 max_concurrent_runs=concurrent)
    # Shown exactly once; only its hash is stored.
    return render_template('agent_token_created.html', agent=row, token=token)


def _get_agent_or_404(agent_id):
    agent = db.session.get(AgentToken, agent_id)
    if agent is None:
        abort(404)
    return agent


@app.route('/agents/<int:agent_id>')
@admin_required
def agent_detail(agent_id):
    agent = _get_agent_or_404(agent_id)
    groups = HostGroup.query.order_by(HostGroup.name).all()
    actions = Action.query.order_by(Action.name).all()
    granted = {(g.host_group_id, g.action_id) for g in agent.grants}
    runs = (ActionRun.query.filter_by(agent_token_id=agent.id)
            .order_by(ActionRun.id.desc()).limit(20).all())
    return render_template('agent_detail.html', agent=agent, groups=groups, actions=actions,
                           granted=granted, runs=runs, now=datetime.utcnow(),
                           paused=agent_service.paused_write_actions(agent.id),
                           failure_limit=agent_service.AGENT_WRITE_FAILURE_LIMIT,
                           failure_window=agent_service.AGENT_WRITE_FAILURE_WINDOW_MINUTES)


@app.route('/agents/<int:agent_id>/resume-writes', methods=['POST'])
@admin_required
def agent_resume_writes(agent_id):
    agent = _get_agent_or_404(agent_id)
    paused = agent_service.paused_write_actions(agent.id)
    agent_service.resume_write_actions(agent.id)
    audit.record('agent.resume_writes', 'agent', agent.id, agent=agent.name, actions=sorted(paused) or None)
    flash('Earlier failures are forgotten: the paused write actions can run again.', 'success')
    return redirect(url_for('agent_detail', agent_id=agent.id))


@app.route('/agents/<int:agent_id>/grants', methods=['POST'])
@admin_required
def agent_grants(agent_id):
    agent = _get_agent_or_404(agent_id)
    valid_groups = {g.id for g in HostGroup.query.all()}
    valid_actions = {a.id for a in Action.query.all()}
    wanted = set()
    for value in request.form.getlist('grant'):
        try:
            group_id, action_id = (int(x) for x in value.split(':'))
        except ValueError:
            continue
        if group_id in valid_groups and action_id in valid_actions:
            wanted.add((group_id, action_id))
    current = {(g.host_group_id, g.action_id): g for g in agent.grants}
    added = sorted(wanted - set(current))
    removed = sorted(set(current) - wanted)
    for key in removed:
        db.session.delete(current[key])
    for group_id, action_id in added:
        db.session.add(AgentGrant(agent_token_id=agent.id, host_group_id=group_id, action_id=action_id))
    db.session.commit()
    if added or removed:
        names_g = {g.id: g.name for g in HostGroup.query.all()}
        names_a = {a.id: a.name for a in Action.query.all()}
        fmt = lambda pairs: [f"{names_g.get(g)}/{names_a.get(a)}" for g, a in pairs] or None  # noqa: E731
        audit.record('agent.grants', 'agent', agent.id, agent=agent.name,
                     granted=fmt(added), revoked=fmt(removed))
    flash(f'Grants saved ({len(added)} added, {len(removed)} removed).', 'success')
    return redirect(url_for('agent_detail', agent_id=agent.id))


@app.route('/agents/<int:agent_id>/settings', methods=['POST'])
@admin_required
def agent_settings(agent_id):
    agent = _get_agent_or_404(agent_id)
    rate = _form_int('rate_limit_per_minute', 30, 1, 1000)
    concurrent = _form_int('max_concurrent_runs', 2, 1, 20)
    networks = _form_text('allowed_source_networks', 1000)
    error = _networks_error(networks)
    if None in (rate, concurrent):
        error = 'Rate limit must be 1-1000 per minute and concurrency 1-20.'
    if error:
        flash(error, 'danger')
        return redirect(url_for('agent_detail', agent_id=agent.id))
    agent.rate_limit_per_minute = rate
    agent.max_concurrent_runs = concurrent
    agent.allowed_source_networks = networks or None
    db.session.commit()
    audit.record('agent.update', 'agent', agent.id, agent=agent.name, rate_limit_per_minute=rate,
                 max_concurrent_runs=concurrent, allowed_source_networks=networks or None)
    flash('Agent settings saved.', 'success')
    return redirect(url_for('agent_detail', agent_id=agent.id))


@app.route('/agents/<int:agent_id>/revoke', methods=['POST'])
@admin_required
def agent_revoke(agent_id):
    agent = _get_agent_or_404(agent_id)
    if not agent.revoked_at:
        agent.revoked_at = datetime.utcnow()
        db.session.commit()
        audit.record('agent.revoke', 'agent', agent.id, agent=agent.name, token_prefix=agent.token_prefix)
    flash(f'Token of agent {agent.name} revoked. It stops working immediately.', 'warning')
    return redirect(url_for('agent_detail', agent_id=agent.id))


@app.route('/agents/<int:agent_id>/delete', methods=['POST'])
@admin_required
def agent_delete(agent_id):
    agent = _get_agent_or_404(agent_id)
    name, prefix = agent.name, agent.token_prefix
    db.session.delete(agent)  # its runs stay in the activity log (agent name is kept on each run)
    db.session.commit()
    audit.record('agent.delete', 'agent', agent_id, agent=name, token_prefix=prefix)
    flash(f'Agent {name} deleted. Its past runs remain in Agent Activity.', 'success')
    return redirect(url_for('agents'))


# ---------------------------------------------------------------------------
# Hosts and host groups
# ---------------------------------------------------------------------------

def _host_from_form(host):
    """Apply the host form to `host`. Returns an error message or None."""
    name = _form_text('name', 64).lower()
    address = _form_text('address', 64)
    port = _form_int('port', 22, 1, 65535)
    # Ordered credential sets (credential_set_ids, blanks ignored); older forms send one credential_set_id
    cred_ids = [int(v) for v in request.form.getlist('credential_set_ids') if v.isdigit()] or \
        [v for v in [_form_int('credential_set_id', 0, 1, 2 ** 31)] if v]
    cred_ids = list(dict.fromkeys(cred_ids))
    if not _valid_name(name):
        return f'Host name must be {_NAME_HELP}.'
    other = Host.query.filter_by(name=name).first()
    if other and other.id != host.id:
        return 'A host with this name already exists.'
    try:
        address = str(ipaddress.ip_address(address))
    except ValueError:
        return 'Address must be a single IP address.'
    if disallowed_targets([address]):
        return 'This address is outside ALLOWED_SCAN_NETWORKS.'
    if port is None:
        return 'Port must be between 1 and 65535.'
    creds = CredentialSet.query.filter(CredentialSet.id.in_(cred_ids)).all() if cred_ids else []
    if not cred_ids or len(creds) != len(cred_ids):
        return 'Choose a credential set.'
    host.name, host.address, host.port, host.credential_set_id = name, address, port, cred_ids[0]
    host.description = _form_text('description', 255) or None
    host.enabled = request.form.get('enabled') == 'on'
    if host.id is None:
        db.session.add(host)
    db.session.flush()
    host_repository.set_credentials(host, cred_ids)
    if request.form.get('keep_tags') != '1':  # the host page edits tags separately
        group_ids = {int(g) for g in request.form.getlist('groups') if g.isdigit()}
        host_repository.set_manual_tags(host, group_ids)
    host_repository.apply_network_tags([host.id])
    blocked = host_repository.disallowed_credentials(host.id, cred_ids)
    if blocked:
        names = [c.username + (f' ({c.description})' if c.description else '') for c in creds if c.id in blocked]
        return (f'Credential set {", ".join(names)} is limited to tags this host does not have. Add one of its '
                f'tags to the host first, or choose another credential set.')
    return None


def _host_audit(host):
    return dict(host=host.name, address=host.address, port=host.port,
                credential_set_id=host.credential_set_id,
                credential_set_ids=host_repository.listed_credential_ids(host), enabled=host.enabled,
                groups=[g.name for g in host.groups] or None)


@app.route('/agents/hosts', methods=['GET', 'POST'])
@admin_required
def agent_hosts():
    """Kept for old links and scripts: the hosts list is now the Host Repository (/hosts)."""
    if request.method == 'POST':
        host = Host()
        error = _host_from_form(host)
        if error:
            db.session.rollback()
            flash(error, 'danger')
        else:
            db.session.commit()
            audit.record('host.create', 'host', host.id, **_host_audit(host))
            flash(f'Host {host.name} added.', 'success')
        return redirect(url_for('hosts_list'))
    return redirect(url_for('hosts_list'))


@app.route('/agents/hosts/<int:host_id>/edit', methods=['GET', 'POST'])
@admin_required
def agent_host_edit(host_id):
    host = db.session.get(Host, host_id) or abort(404)
    if request.method == 'POST':
        error = _host_from_form(host)
        if error:
            db.session.rollback()
            flash(error, 'danger')
            return redirect(url_for('host_detail', host_id=host_id))
        db.session.commit()
        audit.record('host.update', 'host', host.id, **_host_audit(host))
        flash(f'Host {host.name} saved.', 'success')
        return redirect(url_for('host_detail', host_id=host_id))
    return redirect(url_for('host_detail', host_id=host_id))


@app.route('/agents/hosts/<int:host_id>/delete', methods=['POST'])
@admin_required
def agent_host_delete(host_id):
    host = db.session.get(Host, host_id) or abort(404)
    name = host.name
    host_repository.delete_host_links([host.id])
    db.session.delete(host)
    db.session.commit()
    audit.record('host.delete', 'host', host_id, host=name)
    flash(f'Host {name} deleted.', 'success')
    return redirect(url_for('hosts_list'))


# Creating and deleting tags (formerly host groups): see host_admin.py


# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------

@app.route('/agents/actions')
@admin_required
def agent_actions():
    actions = Action.query.order_by(Action.category, Action.name).all()
    categories = {}
    for action in actions:
        categories.setdefault(action.category or 'Other', []).append(action)
    changed = {a.name for a in actions if agent_service.builtin_differences(a)}
    return render_template('agent_actions.html', categories=categories, total=len(actions), changed=changed)


def _reset_one(action):
    """Reset one action to its built-in version; returns an error text, or None when done."""
    spec = agent_service.builtin_spec(action.name)
    if spec is None:
        return f'{action.name} is not a built-in action.'
    definitions = spec.get('parameters', [])
    errors, _warnings, preview = validate_action(action.name, spec['command_template'], definitions)
    reason = None if errors else _global_policy_conflict(preview, spec.get('policy_exempt_paths') or [])
    if errors or reason:
        return (f'{action.name}: the built-in version conflicts with your deny policy for all hosts '
                f'({reason or "; ".join(errors)}). Change the policy first, or edit the action.')
    changed = agent_service.builtin_differences(action)
    agent_service.reset_to_builtin(action)
    db.session.commit()
    audit.record('action.reset_builtin', 'action', action.id, changed_fields=changed, **_action_audit(action))
    return None


@app.route('/agents/actions/<int:action_id>/reset', methods=['POST'])
@admin_required
def agent_action_reset(action_id):
    action = db.session.get(Action, action_id) or abort(404)
    error = _reset_one(action)
    if error:
        flash(error, 'danger')
        return redirect(url_for('agent_action_edit', action_id=action.id))
    flash(f'Action {action.name} now has the built-in version of this release. Enabled state and grants are '
          'unchanged.', 'success')
    return redirect(url_for('agent_actions'))


@app.route('/agents/actions/reset-builtin', methods=['POST'])
@admin_required
def agent_actions_reset_all():
    done, failed = [], []
    for action in Action.query.order_by(Action.name).all():
        if agent_service.builtin_differences(action):
            error = _reset_one(action)
            (failed if error else done).append(error or action.name)
    if done:
        flash(f'{len(done)} built-in actions updated: {", ".join(done)}.', 'success')
    for error in failed:
        flash(error, 'danger')
    if not done and not failed:
        flash('All built-in actions already match this version.', 'info')
    return redirect(url_for('agent_actions'))


def _action_audit(action):
    return dict(action_name=action.name, command_template=action.command_template,
                parameters=action.parameter_definitions() or None, use_sudo=action.use_sudo,
                risk=action.risk, category=action.category, enabled=action.enabled,
                policy_exemptions=action.exempt_paths() or None,
                timeout_seconds=action.timeout_seconds)


@app.route('/agents/actions/new', methods=['GET', 'POST'])
@app.route('/agents/actions/<int:action_id>/edit', methods=['GET', 'POST'])
@admin_required
def agent_action_edit(action_id=None):
    action = (db.session.get(Action, action_id) or abort(404)) if action_id else None
    form = {
        'name': action.name if action else '',
        'title': action.title if action else '',
        'description': (action.description or '') if action else '',
        'command_template': action.command_template if action else '',
        'parameters': action.parameters if action else '[]',
        'use_sudo': action.use_sudo if action else False,
        'risk': action.risk if action else 'read',
        'category': (action.category or '') if action else '',
        'enabled': action.enabled if action else False,
        'timeout_seconds': action.timeout_seconds if action else 30,
        'max_output_bytes': (action.max_output_bytes or '') if action else '',
        'exempt_paths': '\n'.join(json.loads(action.policy_exempt_paths or '[]')) if action else '',
    }
    errors, warnings, preview = [], [], None
    if request.method == 'POST':
        form.update(
            name=_form_text('name', 64), title=_form_text('title', 120),
            description=_form_text('description', 2000),
            command_template=(request.form.get('command_template') or '').strip()[:MAX_TEMPLATE_LENGTH + 1],
            parameters=(request.form.get('parameters') or '').strip()[:20000] or '[]',
            use_sudo=request.form.get('use_sudo') == 'on', enabled=request.form.get('enabled') == 'on',
            risk=request.form.get('risk') if request.form.get('risk') in RISKS else 'read',
            category=_form_text('category', 64),
            timeout_seconds=request.form.get('timeout_seconds') or 30,
            max_output_bytes=request.form.get('max_output_bytes') or '',
            exempt_paths=(request.form.get('exempt_paths') or '')[:8000])
        exempt = [line.strip() for line in form['exempt_paths'].splitlines() if line.strip()]
        errors.extend(validate_exemptions(exempt, form['risk']))
        definitions, param_errors = parse_parameters_json(form['parameters'])
        errors.extend(param_errors)
        if not form['title']:
            errors.append('Title is required.')
        timeout = _form_int('timeout_seconds', 30, 1, 3600)
        max_output = _form_int('max_output_bytes', 0, 0, agent_service.AGENT_MAX_OUTPUT_BYTES)
        if timeout is None:
            errors.append('Timeout must be between 1 and 3600 seconds.')
        if max_output is None:
            errors.append(f'Max output must be between 0 (default) and {agent_service.AGENT_MAX_OUTPUT_BYTES} bytes.')
        other = Action.query.filter_by(name=form['name']).first()
        if other and (action is None or other.id != action.id):
            errors.append('An action with this name already exists.')
        if not param_errors:
            more_errors, warnings, preview = validate_action(form['name'], form['command_template'], definitions)
            errors.extend(more_errors)
            if preview and not more_errors:
                reason = _global_policy_conflict(preview, exempt)
                if reason:
                    errors.append(f"The command conflicts with the deny policy for all hosts: {reason}. "
                                  "Change the command or the policy.")
        if not errors and warnings and request.form.get('acknowledge') != 'on':
            errors.append('Read the warnings below and tick "I understand" to save this action.')
        if not errors:
            is_new = action is None
            action = action or Action()
            action.name, action.title = form['name'], form['title']
            action.description = form['description'] or None
            action.command_template = form['command_template']
            action.parameters = json.dumps(definitions, indent=2)
            action.use_sudo, action.enabled = form['use_sudo'], form['enabled']
            action.timeout_seconds, action.max_output_bytes = timeout, max_output or None
            action.risk, action.category = form['risk'], form['category'] or None
            action.policy_exempt_paths = json.dumps(exempt) if exempt else None
            if is_new:
                db.session.add(action)
            try:
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                errors.append('An action with this name already exists.')
            else:
                audit.record('action.create' if is_new else 'action.update', 'action', action.id,
                             **_action_audit(action))
                flash(f'Action {action.name} saved.', 'success')
                return redirect(url_for('agent_actions'))
    elif action is not None:
        definitions, _ = parse_parameters_json(action.parameters)
        _, warnings, preview = validate_action(action.name, action.command_template, definitions)
    categories = sorted({c for (c,) in db.session.query(Action.category).distinct() if c})
    return render_template('agent_action_form.html', action=action, form=form, errors=errors,
                           warnings=warnings, preview=preview, name_pattern=ACTION_NAME_RE.pattern,
                           categories=categories, risks=RISKS,
                           builtin_changed=agent_service.builtin_differences(action) if action else None)


@app.route('/agents/actions/<int:action_id>/delete', methods=['POST'])
@admin_required
def agent_action_delete(action_id):
    action = db.session.get(Action, action_id) or abort(404)
    name = action.name
    AgentGrant.query.filter_by(action_id=action.id).delete()
    db.session.delete(action)
    db.session.commit()
    audit.record('action.delete', 'action', action_id, action_name=name)
    flash(f'Action {name} deleted (and the grants that used it).', 'success')
    return redirect(url_for('agent_actions'))


# ---------------------------------------------------------------------------
# Agent Activity
# ---------------------------------------------------------------------------

@app.route('/agents/activity')
@admin_required
def agent_activity():
    agent = (request.args.get('agent') or '').strip()
    host = (request.args.get('host') or '').strip()
    action = (request.args.get('action') or '').strip()
    status = (request.args.get('status') or '').strip()
    batch = (request.args.get('batch') or '').strip()
    try:
        page = max(int(request.args.get('page', 1)), 1)
    except ValueError:
        page = 1
    query = ActionRun.query
    if batch:
        query = query.filter(ActionRun.batch_id == batch)
    if agent:
        query = query.filter(ActionRun.agent_name == agent)
    if host:
        query = query.filter(ActionRun.host_name == host)
    if action:
        query = query.filter(ActionRun.action_name == action)
    if status in RUN_STATUSES:
        query = query.filter(ActionRun.status == status)
    total = query.count()
    runs = (query.order_by(ActionRun.id.desc())
            .offset((page - 1) * RUN_PAGE_SIZE).limit(RUN_PAGE_SIZE).all())
    return render_template('agent_activity.html', runs=runs, total=total, page=page,
                           pages=max((total + RUN_PAGE_SIZE - 1) // RUN_PAGE_SIZE, 1),
                           agent=agent, host=host, action=action, status=status, batch=batch,
                           statuses=RUN_STATUSES)


@app.route('/agents/runs/<int:run_id>')
@admin_required
def agent_run_detail(run_id):
    run = db.session.get(ActionRun, run_id) or abort(404)
    return render_template('agent_run.html', run=run)


# ---------------------------------------------------------------------------
# Deny policy
# ---------------------------------------------------------------------------

def _global_policy_conflict(command, exempt=()):
    rules = PolicyRule.query.filter(PolicyRule.scope == 'global',
                                    (PolicyRule.applies_to != 'scans') | PolicyRule.applies_to.is_(None)).all()
    return check_command_policy(command, [r.value for r in rules if r.kind == 'command'],
                                [r.value for r in rules if r.kind == 'path'], exempt)


@app.route('/agents/policy', methods=['GET', 'POST'])
@admin_required
def agent_policy():
    if request.method == 'POST':
        kind = request.form.get('kind')
        value = ' '.join(_form_text('value', 255).split())
        scope = request.form.get('scope', 'global')
        applies_to = request.form.get('applies_to', 'agents')
        rule = PolicyRule(kind=kind, value=value, scope=scope, applies_to=applies_to,
                          description=_form_text('description', 255) or None)
        error = validate_policy_value(kind, value)
        if applies_to not in POLICY_AUDIENCES:
            error = error or 'Choose who the rule applies to.'
        host_list = []
        if scope == 'group':
            tag = (HostGroup.query.filter_by(name=_form_text('tag_name', 64).lower()).first()
                   or db.session.get(HostGroup, _form_int('host_group_id', 0, 1, 2 ** 31) or 0))
            rule.host_group_id = tag.id if tag else None
            error = error or (None if tag else 'Choose a tag.')
        elif scope == 'host':
            host = db.session.get(Host, _form_int('host_id', 0, 1, 2 ** 31) or 0)
            rule.host_id = host.id if host else None
            error = error or (None if host else 'Choose a host.')
        elif scope == 'hosts':
            names = list(dict.fromkeys(n.lower() for n in re.split(r'[\s,;]+', request.form.get('host_names') or '')
                                       if n))[:5000]
            host_list = Host.query.filter(Host.name.in_(names)).all() if names else []
            unknown = sorted(set(names) - {h.name for h in host_list})
            if not names:
                error = error or 'Enter the names of the hosts.'
            elif unknown:
                error = error or ('These hosts are not in the Host Repository: ' + ', '.join(unknown[:10]))
        elif scope != 'global':
            error = 'Unknown scope.'
        if not error and scope != 'hosts' and PolicyRule.query.filter_by(
                kind=kind, value=value, scope=scope, host_group_id=rule.host_group_id, host_id=rule.host_id,
                applies_to=applies_to).first():
            error = 'This rule already exists.'
        if error:
            flash(error, 'danger')
        else:
            db.session.add(rule)
            rule.hosts = host_list
            db.session.commit()
            audit.record('policy.create', 'policy_rule', rule.id, kind=kind, value=value,
                         scope=rule.scope_label(), applies_to=applies_to,
                         hosts=[h.name for h in host_list][:200] or None)
            flash(f'Rule added: {rule.audience_label()} may not use {value} on {rule.scope_label()}.', 'success')
        return redirect(url_for('agent_policy'))
    rules = PolicyRule.query.order_by(PolicyRule.scope, PolicyRule.kind, PolicyRule.value).all()
    return render_template('agent_policy.html', rules=rules,
                           tags=HostGroup.query.order_by(HostGroup.kind, HostGroup.name).all(),
                           hosts=Host.query.order_by(Host.name).limit(2000).all(),
                           protected=HostGroup.query.filter_by(protected=True).order_by(HostGroup.name).all())


@app.route('/agents/policy/<int:rule_id>/delete', methods=['POST'])
@admin_required
def agent_policy_delete(rule_id):
    rule = db.session.get(PolicyRule, rule_id) or abort(404)
    label, kind, value = rule.scope_label(), rule.kind, rule.value
    rule_hosts = [h.name for h in rule.hosts]
    rule.hosts = []
    db.session.delete(rule)
    db.session.commit()
    audit.record('policy.delete', 'policy_rule', rule_id, kind=kind, value=value, scope=label,
                 hosts=rule_hosts[:200] or None)
    flash(f'Rule removed: {value} ({label}).', 'warning')
    return redirect(url_for('agent_policy'))


# ---------------------------------------------------------------------------
# Agent setup: how to connect, and the Agent Skill
# ---------------------------------------------------------------------------

def _skill_text():
    with open(os.path.join(SKILL_DIR, 'SKILL.md'), encoding='utf-8') as f:
        return f.read()


@app.route('/agents/setup')
@admin_required
def agent_setup():
    # A guess for the instructions: same host as the web UI, default MCP port
    parts = urlsplit(request.host_url)
    hostname = parts.hostname or '127.0.0.1'
    if ':' in hostname:
        hostname = f'[{hostname}]'
    port = os.environ.get('MCP_HOST_PORT') or os.environ.get('MCP_PORT') or '8765'
    return render_template('agent_setup.html', skill=_skill_text(),
                           mcp_url=f"{parts.scheme or 'http'}://{hostname}:{port}/mcp")


@app.route('/agents/skill.zip')
@admin_required
def agent_skill_download():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
        for root, _, files in os.walk(SKILL_DIR):
            for name in sorted(files):
                path = os.path.join(root, name)
                archive.write(path, os.path.join('subnet-whisperer', os.path.relpath(path, SKILL_DIR)))
    buffer.seek(0)
    return send_file(buffer, mimetype='application/zip', as_attachment=True,
                     download_name='subnet-whisperer-skill.zip')
