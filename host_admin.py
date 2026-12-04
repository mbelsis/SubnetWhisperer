"""
Host Repository pages: the shared list of servers, tags, networks, CSV import and
discovery (a scan that only collects server info, then an import of its results).

Everyone who is logged in can view the repository (no credentials are shown to
non-admins); only admins change it. Every change is audited.
"""
import math
from datetime import datetime

from flask import abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy import func, select

import audit
import host_repository as repo
from app import _target_restriction_error, admin_required, app, db
from models import (ActionRun, AgentGrant, AgentToken, Action, CredentialSet, Host, HostGroup, Network, SyncRun,
                    PolicyRule, ScanResult, ScanSession, TAG_KINDS, host_group_members)

PAGE_SIZES = (50, 100, 200, 500)
TAG_COLOURS = ('#6f42c1', '#0d6efd', '#198754', '#dc3545', '#fd7e14', '#20c997', '#6c757d', '#d63384')


def _text(name, max_len=255):
    return (request.form.get(name) or '').strip()[:max_len]


def _int(value, default, minimum, maximum):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, value))


def _credential_sets():
    return CredentialSet.query.order_by(CredentialSet.priority.desc(), CredentialSet.id).all()


def _filters(source):
    """The list filter from query args or a form (the bulk form repeats it)."""
    tags = [t for t in source.getlist('tag') if t]
    enabled = source.get('enabled') or ''
    return {'q': (source.get('q') or '').strip()[:100], 'tags': tags,
            'except': [t for t in source.getlist('except') if t],
            'mode': 'all' if source.get('mode') == 'all' else 'any',
            'enabled': enabled if enabled in ('yes', 'no') else ''}


def _filtered_query(f):
    enabled = {'yes': True, 'no': False}.get(f['enabled'])
    return repo.host_query(q=f['q'], tags=f['tags'], tag_mode=f['mode'], enabled=enabled, exclude_tags=f['except'])


def _nav_counts():
    return {'hosts': Host.query.count(), 'tags': HostGroup.query.count(), 'networks': Network.query.count(),
            'sync_reviews': SyncRun.query.filter_by(status='review').count()}


# ---------------------------------------------------------------------------
# Host list and bulk changes
# ---------------------------------------------------------------------------

@app.route('/hosts')
@login_required
def hosts_list():
    f = _filters(request.args)
    per_page = _int(request.args.get('per_page'), 100, 1, 500)
    per_page = per_page if per_page in PAGE_SIZES else 100
    query = _filtered_query(f)
    total = query.count()
    pages = max(1, math.ceil(total / per_page))
    page = _int(request.args.get('page'), 1, 1, pages)
    hosts = query.order_by(Host.name).offset((page - 1) * per_page).limit(per_page).all()
    tags = HostGroup.query.order_by(HostGroup.kind, HostGroup.name).all()
    counts = dict(db.session.query(host_group_members.c.host_group_id, func.count())
                  .group_by(host_group_members.c.host_group_id).all())
    cred_counts = {h: len(ids) for h, ids in repo.credential_ids([h.id for h in hosts]).items()}
    return render_template('hosts.html', hosts=hosts, host_tags=repo.host_tags([h.id for h in hosts]),
                           cred_counts=cred_counts,
                           f=f, total=total, page=page, pages=pages, per_page=per_page, page_sizes=PAGE_SIZES,
                           tags=tags, tag_counts=counts, credential_sets=_credential_sets() if current_user.is_admin else [],
                           nav=_nav_counts(), all_count=Host.query.count(),
                           pending_sync=(SyncRun.query.filter_by(status='review').order_by(SyncRun.id.desc()).first()
                                         if current_user.is_admin else None))


@app.route('/hosts/bulk', methods=['POST'])
@admin_required
def hosts_bulk():
    f = _filters(request.form)
    if request.form.get('scope') == 'matching':
        host_ids = [h.id for h in _filtered_query(f).with_entities(Host.id).all()]
    else:
        host_ids = [int(i) for i in request.form.getlist('host') if i.isdigit()]
    back = redirect(url_for('hosts_list', q=f['q'] or None, tag=f['tags'] or None, **({'except': f['except']} if f['except'] else {}),
                            mode=f['mode'] if f['tags'] else None, enabled=f['enabled'] or None))
    op = request.form.get('op')
    if not host_ids:
        flash('Select hosts first.', 'warning')
        return back
    hosts = Host.query.filter(Host.id.in_(host_ids)).all()
    names = sorted(h.name for h in hosts)
    detail = {}
    if op in ('add_tag', 'remove_tag'):
        name = _text('tag_name', 64).lower()
        if not repo.valid_name(name):
            flash(f'Tag name must be {repo.NAME_HELP}.', 'danger')
            return back
        if op == 'add_tag':
            tag, created = repo.get_or_create_tag(name)
            changed = repo.add_tag(host_ids, tag)
            message = f'Tag {name} added to {changed} host(s)' + (' (new tag)' if created else '') + '.'
        else:
            tag = HostGroup.query.filter_by(name=name).first()
            if tag is None:
                flash(f'There is no tag {name}.', 'warning')
                return back
            changed = repo.remove_tag(host_ids, tag)
            message = f'Tag {name} removed from {changed} host(s).'
            if tag.kind == 'network':
                message += ' Network tags come back when the network is applied again.'
        detail = {'tag': name, 'changed': changed}
    elif op in ('set_credential', 'add_credential', 'remove_credential'):
        cred = db.session.get(CredentialSet, _int(request.form.get('credential_set_id'), 0, 0, 2 ** 31))
        if cred is None:
            flash('Choose a credential set.', 'danger')
            return back
        skipped = []
        not_allowed = []
        for host in hosts:
            if op != 'remove_credential' and repo.disallowed_credentials(host.id, [cred.id]):
                not_allowed.append(host.name)
                continue
            if op == 'set_credential':
                repo.set_credentials(host, [cred.id])
            elif op == 'add_credential':
                repo.add_credential(host, cred.id)
            else:
                remaining = [i for i in repo.listed_credential_ids(host) if i != cred.id]
                if remaining:
                    repo.set_credentials(host, remaining)
                else:
                    skipped.append(host.name)
        done = len(hosts) - len(not_allowed)
        message = {'set_credential': f'{done} host(s) now use only credential set {cred.username}.',
                   'add_credential': f'Credential set {cred.username} added (tried last) on {done} host(s).',
                   'remove_credential': f'Credential set {cred.username} removed from {len(hosts) - len(skipped)} '
                                        f'host(s).'}[op]
        if skipped:
            message += f' Kept on {len(skipped)} host(s) where it is the only one: {", ".join(skipped[:10])}.'
        if not_allowed:
            message += (f' Not given to {len(not_allowed)} host(s) without its tags: {", ".join(not_allowed[:10])}'
                        + (' …' if len(not_allowed) > 10 else '') + '.')
        detail = {'credential_set_id': cred.id}
    elif op in ('enable', 'disable'):
        for host in hosts:
            host.enabled = op == 'enable'
        message = f'{len(hosts)} host(s) {op}d.'
    elif op == 'delete':
        repo.delete_host_links([h.id for h in hosts])
        for host in hosts:
            db.session.delete(host)
        message = f'{len(hosts)} host(s) deleted. Their past runs stay in the activity log.'
    else:
        flash('Choose what to do with the selected hosts.', 'warning')
        return back
    db.session.commit()
    audit.record('host.bulk', 'host', None, operation=op, host_count=len(names), hosts=names[:200], **detail)
    flash(message, 'success')
    return back


# ---------------------------------------------------------------------------
# One host
# ---------------------------------------------------------------------------

def _host_form_context(host=None):
    return {'credential_sets': _credential_sets(),
            'tags': HostGroup.query.filter_by(kind='custom').order_by(HostGroup.name).all(),
            'nav': _nav_counts()}


@app.route('/hosts/new')
@admin_required
def host_new():
    return render_template('host_form.html', host=None, **_host_form_context())


@app.route('/hosts/<int:host_id>')
@login_required
def host_detail(host_id):
    host = db.session.get(Host, host_id) or abort(404)
    tags = repo.host_tags([host.id]).get(host.id, [])
    reach, runs, scans = [], [], []
    if current_user.is_admin:
        tag_ids = [t.id for t, _ in tags]
        if tag_ids:
            rows = (db.session.query(AgentToken.name, Action.name, HostGroup.name)
                    .join(AgentGrant, AgentGrant.agent_token_id == AgentToken.id)
                    .join(Action, Action.id == AgentGrant.action_id)
                    .join(HostGroup, HostGroup.id == AgentGrant.host_group_id)
                    .filter(AgentGrant.host_group_id.in_(tag_ids), AgentToken.revoked_at.is_(None))
                    .order_by(AgentToken.name, Action.name).all())
            by_agent = {}
            for agent, action, tag in rows:
                by_agent.setdefault(agent, []).append((action, tag))
            reach = sorted(by_agent.items())
        runs = (ActionRun.query.filter_by(host_id=host.id).order_by(ActionRun.id.desc()).limit(10).all())
        scans = (db.session.query(ScanResult, ScanSession).join(ScanSession)
                 .filter(ScanResult.ip_address == host.address).order_by(ScanResult.id.desc()).limit(10).all())
    host_creds = repo.listed_credential_ids(host)
    cred_by_id = {c.id: c for c in CredentialSet.query.filter(CredentialSet.id.in_(host_creds)).all()} if host_creds else {}
    last = cred_by_id.get(host.last_credential_set_id)
    blocked_creds = [cred_by_id[i].username for i in repo.disallowed_credentials(host.id, host_creds) if i in cred_by_id] \
        if current_user.is_admin else []
    return render_template('host_detail.html', host=host, host_tag_list=tags, reach=reach, runs=runs,
                           host_creds=host_creds, host_cred_objs=[cred_by_id[i] for i in host_creds if i in cred_by_id],
                           last_cred=last.username if last else None, blocked_creds=blocked_creds,
                           scans=scans, all_tags=HostGroup.query.order_by(HostGroup.name).all(),
                           **_host_form_context(host))


@app.route('/hosts/<int:host_id>/tags', methods=['POST'])
@admin_required
def host_tag_add(host_id):
    host = db.session.get(Host, host_id) or abort(404)
    name = _text('tag_name', 64).lower()
    if not repo.valid_name(name):
        flash(f'Tag name must be {repo.NAME_HELP}.', 'danger')
    else:
        tag, created = repo.get_or_create_tag(name)
        repo.add_tag([host.id], tag)
        db.session.commit()
        audit.record('host.tag', 'host', host.id, host=host.name, tag=name, added=True, new_tag=created)
        flash(f'Tag {name} added.', 'success')
    return redirect(url_for('host_detail', host_id=host.id))


@app.route('/hosts/<int:host_id>/tags/<int:tag_id>/remove', methods=['POST'])
@admin_required
def host_tag_remove(host_id, tag_id):
    host = db.session.get(Host, host_id) or abort(404)
    tag = db.session.get(HostGroup, tag_id) or abort(404)
    repo.remove_tag([host.id], tag)
    db.session.commit()
    audit.record('host.tag', 'host', host.id, host=host.name, tag=tag.name, added=False)
    flash(f'Tag {tag.name} removed.' + (' It is set by a network and comes back when the network is applied again.'
                                        if tag.kind == 'network' else ''), 'success')
    return redirect(url_for('host_detail', host_id=host.id))


# ---------------------------------------------------------------------------
# Tags
# ---------------------------------------------------------------------------

@app.route('/hosts/tags', methods=['GET', 'POST'])
@app.route('/agents/groups', methods=['POST'], endpoint='agent_group_create')
@login_required
def host_tags():
    if request.method == 'POST':
        if not current_user.is_admin:
            abort(403)
        name = _text('name', 64).lower()
        colour = _text('colour', 7)
        if not repo.valid_name(name):
            flash(f'Tag name must be {repo.NAME_HELP}.', 'danger')
        elif HostGroup.query.filter_by(name=name).first():
            flash('A tag with this name already exists.', 'danger')
        else:
            tag = HostGroup(name=name, description=_text('description') or None, kind='custom',
                            colour=colour if colour in TAG_COLOURS else None)
            db.session.add(tag)
            db.session.commit()
            audit.record('tag.create', 'tag', tag.id, tag=name)
            flash(f'Tag {name} added. Put it on hosts from the Hosts list or a host\'s page.', 'success')
        return redirect(request.referrer if request.referrer and '/hosts' in request.referrer
                        else url_for('host_tags'))
    tags = HostGroup.query.order_by(HostGroup.kind, HostGroup.name).all()
    counts = dict(db.session.query(host_group_members.c.host_group_id, func.count())
                  .group_by(host_group_members.c.host_group_id).all())
    usage = {t.id: repo.tag_usage(t) for t in tags} if current_user.is_admin else {}
    return render_template('host_tags.html', tags=tags, counts=counts, usage=usage, colours=TAG_COLOURS,
                           kinds=TAG_KINDS, nav=_nav_counts())


@app.route('/hosts/tags/<int:tag_id>', methods=['POST'])
@admin_required
def host_tag_edit(tag_id):
    tag = db.session.get(HostGroup, tag_id) or abort(404)
    colour = _text('colour', 7)
    tag.description = _text('description') or None
    tag.colour = colour if colour in TAG_COLOURS else None
    db.session.commit()
    audit.record('tag.update', 'tag', tag.id, tag=tag.name, description=tag.description, colour=tag.colour)
    flash(f'Tag {tag.name} saved.', 'success')
    return redirect(url_for('host_tags'))


@app.route('/hosts/tags/<int:tag_id>/protect', methods=['POST'])
@admin_required
def host_tag_protect(tag_id):
    tag = db.session.get(HostGroup, tag_id) or abort(404)
    tag.protected = request.form.get('protected') == 'on'
    hosts = db.session.query(func.count()).select_from(host_group_members).filter(
        host_group_members.c.host_group_id == tag.id).scalar()
    db.session.commit()
    audit.record('tag.protect' if tag.protected else 'tag.unprotect', 'tag', tag.id, tag=tag.name, hosts=hosts)
    if tag.protected:
        flash(f'Tag {tag.name} is protected: its {hosts} host(s) are out of reach of scans, schedules and agents.',
              'success')
    else:
        flash(f'Tag {tag.name} is no longer protected: its {hosts} host(s) can be scanned and reached by agents '
              f'with grants again.', 'warning')
    return redirect(url_for('host_tags'))


@app.route('/hosts/tags/<int:tag_id>/delete', methods=['POST'])
@app.route('/agents/groups/<int:tag_id>/delete', methods=['POST'], endpoint='agent_group_delete')
@admin_required
def host_tag_delete(tag_id):
    tag = db.session.get(HostGroup, tag_id) or abort(404)
    network = Network.query.filter_by(tag_id=tag.id).first()
    if network is not None:
        flash(f'Tag {tag.name} belongs to network {network.name}: delete the network instead.', 'warning')
        return redirect(url_for('host_tags'))
    used_by_creds = repo.tag_usage(tag)['credentials']
    if used_by_creds:
        flash(f'Credential set(s) {", ".join(used_by_creds)} are limited to tag {tag.name}. Deleting the tag '
              f'would let them be used on all hosts: change those credential sets first.', 'warning')
        return redirect(url_for('host_tags'))
    name = tag.name
    grants = AgentGrant.query.filter_by(host_group_id=tag.id).delete()
    rules = PolicyRule.query.filter_by(host_group_id=tag.id).delete()
    db.session.execute(host_group_members.delete().where(host_group_members.c.host_group_id == tag.id))
    db.session.delete(tag)
    db.session.commit()
    audit.record('tag.delete', 'tag', tag_id, tag=name, grants_removed=grants, policy_rules_removed=rules)
    flash(f'Tag {name} deleted' + (f', with {grants} agent grant(s)' if grants else '')
          + (f' and {rules} deny rule(s) scoped to it' if rules else '') + '.', 'success')
    return redirect(url_for('host_tags'))


# ---------------------------------------------------------------------------
# Networks
# ---------------------------------------------------------------------------

@app.route('/hosts/networks', methods=['GET', 'POST'])
@admin_required
def host_networks():
    if request.method == 'POST':
        name = _text('name', 64).lower()
        ranges_text = (request.form.get('ranges') or '').strip()[:4000]
        ranges, errors = repo.parse_ranges(ranges_text)
        if not repo.valid_name(name):
            errors.insert(0, f'Network name must be {repo.NAME_HELP}.')
        elif Network.query.filter_by(name=name).first():
            errors.insert(0, 'A network with this name already exists.')
        elif HostGroup.query.filter(HostGroup.name == name, HostGroup.kind != 'network').first():
            errors.insert(0, f'There is already a tag called {name}; choose another network name.')
        if not ranges and not errors:
            errors.append('Enter at least one range, e.g. 10.20.0.0/24.')
        if errors:
            for e in errors[:10]:
                flash(e, 'danger')
            return redirect(url_for('host_networks'))
        tag, _ = repo.get_or_create_tag(name, kind='network', description=_text('description') or None)
        tag.kind = 'network'
        network = Network(name=name, ranges='\n'.join(str(r) for r in ranges), tag_id=tag.id,
                          description=_text('description') or None)
        db.session.add(network)
        db.session.flush()
        added, _ = repo.apply_network_tags()
        db.session.commit()
        audit.record('network.create', 'network', network.id, network=name, ranges=network.ranges, hosts_tagged=added)
        flash(f'Network {name} added; {added} host(s) tagged {name}.', 'success')
        return redirect(url_for('host_networks'))
    networks = Network.query.order_by(Network.name).all()
    counts = dict(db.session.query(host_group_members.c.host_group_id, func.count())
                  .group_by(host_group_members.c.host_group_id).all())
    return render_template('host_networks.html', networks=networks, counts=counts, nav=_nav_counts())


@app.route('/hosts/networks/<int:network_id>', methods=['POST'])
@admin_required
def host_network_edit(network_id):
    network = db.session.get(Network, network_id) or abort(404)
    ranges, errors = repo.parse_ranges((request.form.get('ranges') or '').strip()[:4000])
    if errors or not ranges:
        for e in (errors or ['Enter at least one range.'])[:10]:
            flash(e, 'danger')
        return redirect(url_for('host_networks'))
    network.ranges = '\n'.join(str(r) for r in ranges)
    network.description = _text('description') or None
    db.session.flush()
    added, removed = repo.apply_network_tags()
    db.session.commit()
    audit.record('network.update', 'network', network.id, network=network.name, ranges=network.ranges,
                 hosts_tagged=added, hosts_untagged=removed)
    flash(f'Network {network.name} saved: {added} host(s) tagged, {removed} untagged.', 'success')
    return redirect(url_for('host_networks'))


@app.route('/hosts/networks/<int:network_id>/delete', methods=['POST'])
@admin_required
def host_network_delete(network_id):
    network = db.session.get(Network, network_id) or abort(404)
    name, tag = network.name, network.tag
    db.session.delete(network)
    db.session.flush()
    _, removed = repo.apply_network_tags()
    used = repo.tag_usage(tag)
    if not used['grants'] and not used['rules'] and not used['credentials']:
        db.session.execute(host_group_members.delete().where(host_group_members.c.host_group_id == tag.id))
        db.session.delete(tag)
        kept = False
    else:
        tag.kind = 'custom'
        kept = True
    db.session.commit()
    audit.record('network.delete', 'network', network_id, network=name, hosts_untagged=removed, tag_kept=kept)
    flash(f'Network {name} deleted.' + (f' Its tag is kept as a normal tag because agent grants, deny rules or '
                                        f'credential sets use it.' if kept else ''), 'success')
    return redirect(url_for('host_networks'))


# ---------------------------------------------------------------------------
# CSV import
# ---------------------------------------------------------------------------

def _warn_blocked(host_ids):
    blocked = repo.hosts_with_blocked_credentials(host_ids)
    if blocked:
        flash(f'{len(blocked)} host(s) have a credential set that is limited to tags they do not have, so it will '
              f'not be used on them: ' + ', '.join(blocked[:20]) + (' …' if len(blocked) > 20 else ''), 'warning')


def _extra_tags():
    names, bad = [], []
    for part in (_text('extra_tags', 500) or '').replace(',', ' ').replace(';', ' ').split():
        part = part.lower()
        (names if repo.valid_name(part) else bad).append(part)
    return names, bad


@app.route('/hosts/import', methods=['GET', 'POST'])
@admin_required
def hosts_import():
    preview = None
    content = ''
    default_cred = _int(request.form.get('default_credential_set_id'), 0, 0, 2 ** 31) or None
    if request.method == 'POST':
        upload = request.files.get('file')
        if upload and upload.filename:
            content = upload.read(5 * 1024 * 1024 + 1).decode('utf-8-sig', errors='replace')
        else:
            content = request.form.get('content') or ''
        if len(content) > 5 * 1024 * 1024:
            flash('The file is larger than 5 MB.', 'danger')
            return redirect(url_for('hosts_import'))
        extra, bad = _extra_tags()
        if bad:
            flash(f'Tags must be {repo.NAME_HELP}: {", ".join(bad)}', 'danger')
            return redirect(url_for('hosts_import'))
        preview = repo.parse_hosts_csv(content, default_cred)
        if request.form.get('step') == 'apply' and preview['rows']:
            created, updated, host_ids = repo.apply_rows(preview['rows'], extra)
            db.session.commit()
            _warn_blocked(host_ids)
            audit.record('host.import', 'host', None, source='csv', created=created, updated=updated,
                         rejected=len(preview['errors']), extra_tags=extra or None)
            flash(f'{created} host(s) added and {updated} updated'
                  + (f'; {len(preview["errors"])} line(s) skipped' if preview['errors'] else '') + '.', 'success')
            return redirect(url_for('hosts_list'))
    return render_template('host_import.html', preview=preview, content=content, credential_sets=_credential_sets(),
                           default_cred=default_cred, extra_tags=_text('extra_tags', 500), nav=_nav_counts())


# ---------------------------------------------------------------------------
# Discovery: a scan that only collects server info, then import its results
# ---------------------------------------------------------------------------

@app.route('/hosts/discover', methods=['GET', 'POST'])
@admin_required
def hosts_discover():
    from ssh_utils import MAX_CONCURRENCY, start_scan_session
    from subnet_utils import parse_subnet_input
    if request.method == 'POST':
        targets = (request.form.get('targets') or '').strip()
        for network in Network.query.filter(Network.id.in_(
                [int(i) for i in request.form.getlist('network') if i.isdigit()])).all():
            targets += '\n' + network.ranges
        cred_ids = [int(i) for i in request.form.getlist('credential_set') if i.isdigit()]
        creds = CredentialSet.query.filter(CredentialSet.id.in_(cred_ids)).all() if cred_ids else []
        port = _int(request.form.get('port'), 22, 1, 65535)
        concurrency = _int(request.form.get('concurrency'), 20, 1, MAX_CONCURRENCY)
        errors = []
        try:
            addresses = parse_subnet_input(targets, errors=errors) if targets.strip() else []
        except ValueError as e:
            addresses, errors = [], [str(e)]
        problem = None
        if not addresses:
            problem = 'Enter subnets or ranges, or pick networks.' + (f' ({"; ".join(errors[:3])})' if errors else '')
        elif not creds:
            problem = 'Pick at least one credential set to try.'
        else:
            problem = _target_restriction_error(addresses, block_special=False)
        if problem:
            flash(problem, 'danger')
            return redirect(url_for('hosts_discover'))
        creds.sort(key=lambda c: c.priority or 0, reverse=True)
        session = ScanSession(username=creds[0].username, auth_type=creds[0].auth_type, collect_server_info=True,
                              collect_detailed_info=False, total_ips=len(addresses), created_by_id=current_user.id)
        db.session.add(session)
        db.session.commit()
        start_scan_session(scan_session_id=session.id, ip_addresses=addresses, username=creds[0].username,
                           commands=[], collect_server_info=True, collect_detailed_info=False,
                           credential_set_ids=[c.id for c in creds], concurrency=concurrency, port=port,
                           initiated_by=current_user.username)
        audit.record('host.discover', 'scan', session.id, targets=targets[:500], ip_count=len(addresses), port=port,
                     credential_set_ids=[c.id for c in creds], concurrency=concurrency)
        return redirect(url_for('hosts_discover_result', scan_id=session.id))
    recent = (db.session.query(ScanSession, func.count(ScanResult.id))
              .outerjoin(ScanResult, (ScanResult.scan_session_id == ScanSession.id) & (ScanResult.status_code == 'success'))
              .group_by(ScanSession.id).order_by(ScanSession.id.desc()).limit(15).all())
    return render_template('host_discover.html', credential_sets=_credential_sets(),
                           networks=Network.query.order_by(Network.name).all(), recent=recent,
                           max_concurrency=MAX_CONCURRENCY, nav=_nav_counts())


@app.route('/hosts/discover/<int:scan_id>', methods=['GET', 'POST'])
@admin_required
def hosts_discover_result(scan_id):
    default_cred = _int(request.values.get('default_credential_set_id'), 0, 0, 2 ** 31) or None
    preview = repo.scan_import_preview(scan_id, default_cred)
    if preview is None:
        abort(404)
    session = preview['session']
    if request.method == 'POST':
        extra, bad = _extra_tags()
        if bad:
            flash(f'Tags must be {repo.NAME_HELP}: {", ".join(bad)}', 'danger')
            return redirect(url_for('hosts_discover_result', scan_id=scan_id))
        chosen = set(request.form.getlist('address'))
        rows = [r for r in preview['rows'] if r['address'] in chosen]
        if not rows:
            flash('Tick the hosts to import.', 'warning')
            return redirect(url_for('hosts_discover_result', scan_id=scan_id))
        created, updated, host_ids = repo.apply_rows(rows, extra)
        db.session.commit()
        _warn_blocked(host_ids)
        audit.record('host.import', 'host', None, source='scan', scan_id=scan_id, created=created, updated=updated,
                     extra_tags=extra or None)
        flash(f'{created} host(s) added and {updated} updated from scan {scan_id}.', 'success')
        return redirect(url_for('hosts_list'))
    done = db.session.query(func.count(ScanResult.id)).filter(ScanResult.scan_session_id == scan_id,
                                                               ScanResult.status_code != 'pending').scalar()
    return render_template('host_discover_result.html', session=session, rows=preview['rows'],
                           skipped=preview['skipped'], done=done, credential_sets=_credential_sets(),
                           default_cred=default_cred, nav=_nav_counts())


# ---------------------------------------------------------------------------
# Target selection: the live "runs on N hosts" count used by Scan and Schedules
# ---------------------------------------------------------------------------

@app.route('/hosts/selection', methods=['POST'])
@login_required
def hosts_selection_count():
    from flask import jsonify
    selection, problem = repo.normalize_selection(request.get_json(silent=True) or {})
    if problem:
        return jsonify({'count': 0, 'problem': problem})
    hosts, info = repo.resolve_selection(selection)
    list_args = {}
    if selection['mode'] == 'tags':
        list_args = {'tag': selection['tags'], 'mode': selection['tag_mode']}
    if selection['except_tags']:
        list_args['except'] = selection['except_tags']
    return jsonify({'count': len(hosts), 'disabled': info['disabled'], 'excluded': info['excluded'],
                    'protected': info['protected'],
                    'unknown': info['unknown'], 'sample': [h.name for h in hosts[:8]],
                    'list_url': url_for('hosts_list', enabled='yes', **list_args)
                    if selection['mode'] != 'hosts' else None,
                    'description': repo.describe_selection(selection)})


# ---------------------------------------------------------------------------
# Sync: re-check the repository, find new hosts; changes only after review
# ---------------------------------------------------------------------------

@app.route('/hosts/sync', methods=['GET', 'POST'])
@admin_required
def hosts_sync():
    import host_sync
    from ssh_utils import MAX_CONCURRENCY
    settings = host_sync.load_settings()
    if request.method == 'POST':
        networks = [int(i) for i in request.form.getlist('network') if i.isdigit()]
        settings = {
            'frequency': request.form.get('frequency') if request.form.get('frequency') in host_sync.FREQUENCIES else 'off',
            'hour': _int(request.form.get('hour'), 2, 0, 23),
            'weekday': _int(request.form.get('weekday'), 0, 0, 6),
            'networks': 'all' if request.form.get('networks_mode', 'all') == 'all' else networks,
            'credential_set_ids': [int(i) for i in request.form.getlist('credential_set') if i.isdigit()],
            'port': _int(request.form.get('port'), 22, 1, 65535),
            'concurrency': _int(request.form.get('concurrency'), 20, 1, MAX_CONCURRENCY),
        }
        upcoming = host_sync.save_settings(settings)
        audit.record('host.sync_settings', 'setting', None, **settings)
        flash('Sync settings saved.' + (f' Next scheduled sync: {upcoming:%Y-%m-%d %H:%M} UTC.' if upcoming
                                        else ' No scheduled sync (Sync now only).'), 'success')
        return redirect(url_for('hosts_sync'))
    for run in SyncRun.query.filter_by(status='running').all():
        host_sync.finish(run)
    runs = SyncRun.query.order_by(SyncRun.id.desc()).limit(20).all()
    return render_template('host_sync.html', settings=settings, runs=runs, next_run=host_sync.next_run(),
                           networks=Network.query.order_by(Network.name).all(), credential_sets=_credential_sets(),
                           weekdays=host_sync.WEEKDAYS, max_concurrency=MAX_CONCURRENCY,
                           enabled_hosts=Host.query.filter_by(enabled=True).count(), nav=_nav_counts())


@app.route('/hosts/sync/run', methods=['POST'])
@admin_required
def hosts_sync_run():
    import host_sync
    try:
        run = host_sync.start_sync('button', current_user)
    except ValueError as e:
        flash(str(e), 'warning')
        return redirect(url_for('hosts_sync'))
    return redirect(url_for('hosts_sync_review', run_id=run.id))


@app.route('/hosts/sync/<int:run_id>', methods=['GET', 'POST'])
@admin_required
def hosts_sync_review(run_id):
    import host_sync
    run = db.session.get(SyncRun, run_id) or abort(404)
    host_sync.finish(run)
    if request.method == 'POST':
        if run.status != 'review':
            flash('This review was already handled or replaced by a newer sync.', 'warning')
            return redirect(url_for('hosts_sync_review', run_id=run.id))
        if request.form.get('dismiss'):
            run.status, run.reviewed_by_id, run.reviewed_at = 'dismissed', current_user.id, datetime.utcnow()
            db.session.commit()
            audit.record('host.sync_dismiss', 'sync_run', run.id)
            flash('Review dismissed: nothing was changed.', 'info')
            return redirect(url_for('hosts_sync'))
        extra, bad = _extra_tags()
        if bad:
            flash(f'Tags must be {repo.NAME_HELP}: {", ".join(bad)}', 'danger')
            return redirect(url_for('hosts_sync_review', run_id=run.id))
        ids = lambda name: {int(i) for i in request.form.getlist(name) if i.isdigit()}  # noqa: E731
        summary, host_ids = host_sync.apply_review(run, set(request.form.getlist('new')), ids('os'), ids('disable'),
                                                   extra, current_user)
        _warn_blocked(host_ids)
        flash(f"Applied: {summary['created']} new host(s), {len(summary['os_updated'])} OS update(s), "
              f"{len(summary['disabled'])} host(s) disabled.", 'success')
        return redirect(url_for('hosts_sync_review', run_id=run.id))
    session = run.scan_session
    done = ScanResult.query.filter_by(scan_session_id=session.id).count() if session else 0
    return render_template('host_sync_review.html', run=run, found=host_sync.findings(run), done=done,
                           session=session, nav=_nav_counts())
