"""
Host Repository: one list of servers, organised with tags.

Tags are stored in the ``host_groups`` table (agent grants and deny-policy rules
already point there), so a tag and an agent "host group" are the same thing.
Memberships carry a source: ``manual`` (set by a person), ``network`` (the host
is inside a named Network) or ``os`` (from discovery). Automatic memberships are
recomputed here; manual ones are never removed automatically.

Everything here runs inside an app context and does not commit unless it says so.
"""
import csv
import io
import ipaddress
import json
import re
from collections import OrderedDict
from datetime import datetime

from sqlalchemy import and_, delete, insert, or_, select, update

from app import db
from models import (CredentialSet, Host, HostGroup, Network, ScanResult, ScanSession, credential_set_tags,
                    host_credential_sets, host_group_members)
from subnet_utils import disallowed_targets, normalize_address

NAME_RE = re.compile(r'[a-z0-9][a-z0-9_.-]{0,63}')
NAME_HELP = 'lowercase letters, digits, ".", "-" and "_" (max 64), starting with a letter or digit'
MAX_CSV_ROWS = 20000
# RHEL-like distributions are tagged by major version (rocky-9), others by VERSION_ID (ubuntu-24.04)
_MAJOR_ONLY = {'rhel', 'rocky', 'almalinux', 'centos', 'ol', 'fedora', 'amzn', 'sles', 'opensuse-leap', 'debian'}


def valid_name(name):
    return bool(NAME_RE.fullmatch(name or ''))


def slug(text, fallback='host'):
    """A valid tag or host name made from free text (hostname, OS name, ...)."""
    value = re.sub(r'[^a-z0-9_.-]+', '-', (text or '').strip().lower()).strip('-._')[:64]
    return value if valid_name(value) else fallback


# ---------------------------------------------------------------------------
# Tags
# ---------------------------------------------------------------------------

def get_or_create_tag(name, kind='custom', description=None):
    """Find a tag by name or create it. Returns (tag, created)."""
    tag = HostGroup.query.filter_by(name=name).first()
    if tag is not None:
        return tag, False
    tag = HostGroup(name=name, kind=kind, description=description)
    db.session.add(tag)
    db.session.flush()
    return tag, True


def _memberships(host_ids):
    rows = db.session.execute(select(host_group_members.c.host_id, host_group_members.c.host_group_id,
                                     host_group_members.c.source)
                              .where(host_group_members.c.host_id.in_(host_ids))).all()
    out = {}
    for host_id, tag_id, source in rows:
        out.setdefault(host_id, {})[tag_id] = source
    return out


def add_tag(host_ids, tag, source='manual'):
    """Put a tag on hosts. A manual tag also takes over an automatic membership. Returns hosts changed."""
    host_ids = list(host_ids)
    if not host_ids:
        return 0
    current = _memberships(host_ids)
    changed = 0
    for host_id in host_ids:
        existing = current.get(host_id, {}).get(tag.id)
        if existing is None:
            db.session.execute(insert(host_group_members).values(host_id=host_id, host_group_id=tag.id,
                                                                  source=source))
            changed += 1
        elif source == 'manual' and existing != 'manual':
            db.session.execute(update(host_group_members)
                               .where(and_(host_group_members.c.host_id == host_id,
                                           host_group_members.c.host_group_id == tag.id))
                               .values(source='manual'))
    db.session.expire_all()
    return changed


def remove_tag(host_ids, tag):
    """Take a tag off hosts (whatever put it there). Returns hosts changed."""
    host_ids = list(host_ids)
    if not host_ids:
        return 0
    result = db.session.execute(delete(host_group_members).where(and_(
        host_group_members.c.host_id.in_(host_ids), host_group_members.c.host_group_id == tag.id)))
    db.session.expire_all()
    return result.rowcount or 0


def tag_usage(tag):
    """What uses a tag: agent grants, deny-policy rules, networks."""
    from models import AgentGrant, AgentToken, PolicyRule
    grants = (db.session.query(AgentToken.name, db.func.count(AgentGrant.action_id))
              .join(AgentGrant, AgentGrant.agent_token_id == AgentToken.id)
              .filter(AgentGrant.host_group_id == tag.id).group_by(AgentToken.name).all())
    creds = (db.session.query(CredentialSet.username, CredentialSet.description)
             .join(credential_set_tags, credential_set_tags.c.credential_set_id == CredentialSet.id)
             .filter(credential_set_tags.c.host_group_id == tag.id).order_by(CredentialSet.username).all())
    return {'grants': {name: n for name, n in grants},
            'rules': PolicyRule.query.filter_by(host_group_id=tag.id).count(),
            'networks': [n.name for n in Network.query.filter_by(tag_id=tag.id).all()],
            'credentials': [u + (f' ({d})' if d else '') for u, d in creds]}


# ---------------------------------------------------------------------------
# Networks and automatic tags
# ---------------------------------------------------------------------------

def parse_ranges(text):
    """Parse network ranges: CIDR, single addresses or a-b ranges, separated by commas,
    spaces or new lines. Returns (list of ip_network, errors)."""
    networks, errors = [], []
    for token in re.split(r'[\s,;]+', text or ''):
        if not token:
            continue
        try:
            if '-' in token and '/' not in token:
                start, end = token.split('-', 1)
                start = ipaddress.ip_address(start.strip())
                end = ipaddress.ip_address(end.strip()) if '.' in end or ':' in end else \
                    ipaddress.ip_address(str(start).rsplit('.', 1)[0] + '.' + end.strip())
                if end < start:
                    raise ValueError('the range ends before it starts')
                networks.extend(ipaddress.summarize_address_range(start, end))
            else:
                networks.append(ipaddress.ip_network(token, strict=False))
        except ValueError as e:
            errors.append(f'{token}: {e}')
    return networks, errors


def _network_index():
    index = []
    for net in Network.query.all():
        ranges, _ = parse_ranges(net.ranges)
        index.append((net.tag_id, ranges))
    return index


def apply_network_tags(host_ids=None):
    """Recompute network tags for some hosts (all when None). Returns (added, removed)."""
    index = _network_index()
    network_tag_ids = {tag_id for tag_id, _ in index}
    query = Host.query
    if host_ids is not None:
        host_ids = list(host_ids)
        if not host_ids:
            return 0, 0
        query = query.filter(Host.id.in_(host_ids))
    hosts = query.all()
    current = _memberships([h.id for h in hosts])
    added = removed = 0
    for host in hosts:
        try:
            address = ipaddress.ip_address(host.address)
        except ValueError:
            continue
        wanted = {tag_id for tag_id, ranges in index if any(address in r for r in ranges)}
        have = current.get(host.id, {})
        for tag_id in wanted - set(have):
            db.session.execute(insert(host_group_members).values(host_id=host.id, host_group_id=tag_id,
                                                                  source='network'))
            added += 1
        for tag_id, source in have.items():
            if source == 'network' and tag_id not in wanted:
                db.session.execute(delete(host_group_members).where(and_(
                    host_group_members.c.host_id == host.id, host_group_members.c.host_group_id == tag_id)))
                removed += 1
    # memberships of networks that no longer exist
    stale = db.session.execute(delete(host_group_members).where(and_(
        host_group_members.c.source == 'network',
        host_group_members.c.host_group_id.notin_(network_tag_ids) if network_tag_ids else True,
        host_group_members.c.host_id.in_([h.id for h in hosts]) if host_ids is not None else True)))
    removed += stale.rowcount or 0
    db.session.expire_all()
    return added, removed


def hosts_in_ranges(ranges):
    """Hosts whose address is inside the given ip_network list."""
    out = []
    for host in Host.query.order_by(Host.name).all():
        try:
            address = ipaddress.ip_address(host.address)
        except ValueError:
            continue
        if any(address in r for r in ranges):
            out.append(host)
    return out


def os_tag_name(os_id, version):
    os_id = slug(os_id or '', fallback='')
    if not os_id:
        return None
    version = (version or '').strip()
    if version and os_id in _MAJOR_ONLY:
        version = version.split('.')[0]
    return slug(f'{os_id}-{version}' if version else os_id, fallback=os_id)


def _os_tag(name, description=None):
    """The os tag for a name that came from a host's own os-release, or None.

    The host chooses that text, so it must never put the host on a tag a person made (custom)
    or a network tag: grants, credential set limits and protection hang on those. When the
    name is taken by such a tag, the os tag is called os-<name> instead."""
    for candidate in (name, ('os-' + name)[:64]):
        existing = HostGroup.query.filter_by(name=candidate).first()
        if existing is None:
            return get_or_create_tag(candidate, kind='os', description=description)[0]
        if existing.kind == 'os':
            return existing
    return None


def set_os(host, os_info):
    """Store OS details from os-release and set the host's single os tag."""
    os_info = os_info or {}
    host.os_name = (os_info.get('PRETTY_NAME') or os_info.get('NAME') or '')[:120] or None
    host.os_id = (os_info.get('ID') or '')[:40] or None
    host.os_version = (os_info.get('VERSION_ID') or '')[:40] or None
    name = os_tag_name(host.os_id, host.os_version)
    db.session.flush()
    current = _memberships([host.id]).get(host.id, {})
    tag = None
    if name:
        tag = _os_tag(name, host.os_name)
    for tag_id, source in current.items():
        if source == 'os' and (tag is None or tag_id != tag.id):
            db.session.execute(delete(host_group_members).where(and_(
                host_group_members.c.host_id == host.id, host_group_members.c.host_group_id == tag_id)))
    if tag is not None and tag.id not in current:
        db.session.execute(insert(host_group_members).values(host_id=host.id, host_group_id=tag.id, source='os'))
    db.session.expire_all()


# ---------------------------------------------------------------------------
# Finding hosts
# ---------------------------------------------------------------------------

def host_query(q=None, tags=None, tag_mode='any', os_tag=None, enabled=None, exclude_tags=None):
    """Hosts matching a filter. tags: tag names; tag_mode 'any' or 'all'; exclude_tags: leave out
    hosts with any of these."""
    query = Host.query
    if exclude_tags:
        query = query.filter(Host.id.notin_(
            select(host_group_members.c.host_id).join(HostGroup, HostGroup.id == host_group_members.c.host_group_id)
            .where(HostGroup.name.in_(exclude_tags))))
    if q:
        like = f'%{q.strip()}%'
        query = query.filter(or_(Host.name.ilike(like), Host.address.ilike(like), Host.description.ilike(like),
                                 Host.os_name.ilike(like), Host.discovered_hostname.ilike(like)))
    tag_ids = [t.id for t in HostGroup.query.filter(HostGroup.name.in_(tags)).all()] if tags else []
    if tags and len(tag_ids) < len(set(tags)) and tag_mode == 'all':
        return query.filter(db.false())
    if tags:
        if not tag_ids:
            return query.filter(db.false())
        if tag_mode == 'all':
            for tag_id in tag_ids:
                query = query.filter(Host.id.in_(select(host_group_members.c.host_id)
                                                 .where(host_group_members.c.host_group_id == tag_id)))
        else:
            query = query.filter(Host.id.in_(select(host_group_members.c.host_id)
                                             .where(host_group_members.c.host_group_id.in_(tag_ids))))
    if os_tag:
        tag = HostGroup.query.filter_by(name=os_tag).first()
        query = query.filter(Host.id.in_(select(host_group_members.c.host_id)
                                         .where(host_group_members.c.host_group_id == (tag.id if tag else -1))))
    if enabled is not None:
        query = query.filter(Host.enabled.is_(enabled))
    return query


def unique_host_name(wanted, address=None, taken=None):
    """A free host name based on `wanted`; reuses nothing that belongs to another host."""
    base = slug(wanted, fallback='host-' + (address or 'x').replace('.', '-').replace(':', '-'))
    taken = taken if taken is not None else set()

    def free(name):
        if name in taken:
            return False
        other = Host.query.filter_by(name=name).first()
        return other is None or (address is not None and other.address == address)
    if free(base):
        return base
    for i in range(2, 10000):
        candidate = f'{base[:58]}-{i}'
        if free(candidate):
            return candidate
    raise ValueError('no free host name')


def find_existing(address, port, name=None):
    host = Host.query.filter_by(address=address, port=port).first()
    if host is None and name:
        host = Host.query.filter_by(name=name).first()
    return host


# ---------------------------------------------------------------------------
# CSV import
# ---------------------------------------------------------------------------

CSV_COLUMNS = ('address', 'name', 'port', 'tags', 'credential_set', 'description')


def _credential_lookup():
    by_key = {}
    for cred in CredentialSet.query.all():
        by_key[str(cred.id)] = cred
        by_key.setdefault(cred.username.lower(), cred)
        if cred.description:
            by_key.setdefault(cred.description.strip().lower(), cred)
    return by_key


def parse_hosts_csv(text, default_credential_id=None):
    """Parse a hosts CSV into a preview. Nothing is saved.

    Columns (header required, case-insensitive): address (required), name, port,
    tags (separated by ; or |), credential_set (id, user name or description),
    description. Returns {'rows': [...], 'errors': [...]}; each row has 'action'
    'create' or 'update' and the values to apply.
    """
    rows, errors = [], []
    try:
        reader = csv.DictReader(io.StringIO(text or ''))
        header = [h.strip().lower() for h in (reader.fieldnames or [])]
    except csv.Error as e:
        return {'rows': [], 'errors': [f'Could not read the CSV: {e}']}
    if 'address' not in header and 'ip' not in header:
        return {'rows': [], 'errors': ['The first line must be a header with an "address" column '
                                        '(and optionally name, port, tags, credential_set, description).']}
    creds = _credential_lookup()
    default_cred = db.session.get(CredentialSet, default_credential_id) if default_credential_id else None
    seen_addresses, taken_names = set(), set()
    for number, raw in enumerate(reader, start=2):
        if number - 1 > MAX_CSV_ROWS:
            errors.append(f'Only the first {MAX_CSV_ROWS} rows are read.')
            break
        row = {(k or '').strip().lower(): (v or '').strip() for k, v in raw.items() if k}
        if not any(row.values()):
            continue
        address = row.get('address') or row.get('ip') or ''
        try:
            address = str(normalize_address(address))
        except ValueError:
            errors.append(f'Line {number}: "{address}" is not a single IP address.')
            continue
        if disallowed_targets([address]):
            errors.append(f'Line {number}: {address} is outside ALLOWED_SCAN_NETWORKS.')
            continue
        try:
            port = int(row.get('port') or 22)
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            errors.append(f'Line {number}: port "{row.get("port")}" must be 1-65535.')
            continue
        if (address, port) in seen_addresses:
            errors.append(f'Line {number}: {address}:{port} appears twice; the first line is used.')
            continue
        seen_addresses.add((address, port))
        tag_names = []
        bad_tag = None
        for part in re.split(r'[;|]', row.get('tags') or ''):
            part = part.strip().lower()
            if not part:
                continue
            if not valid_name(part):
                bad_tag = part
                break
            tag_names.append(part)
        if bad_tag:
            errors.append(f'Line {number}: tag "{bad_tag}" must be {NAME_HELP}.')
            continue
        cred_keys = [k.strip().lower() for k in re.split(r'[;|]', row.get('credential_set') or '') if k.strip()]
        missing = [k for k in cred_keys if k not in creds]
        if missing:
            errors.append(f'Line {number}: credential set "{missing[0]}" not found.')
            continue
        existing = find_existing(address, port, None)
        # Named sets replace the host's list; the default only applies to new hosts
        cred_list = list(dict.fromkeys(creds[k] for k in cred_keys)) or \
            ([default_cred] if default_cred is not None and existing is None else [])
        cred = cred_list[0] if cred_list else None
        if cred is None and existing is None:
            errors.append(f'Line {number}: {address} has no credential set'
                          ' (add the column, or choose a default credential set).')
            continue
        wanted_name = (row.get('name') or '').lower()
        if wanted_name and not valid_name(wanted_name):
            errors.append(f'Line {number}: name "{row.get("name")}" must be {NAME_HELP}.')
            continue
        if existing is not None:
            name = wanted_name or existing.name
            other = Host.query.filter_by(name=name).first()
            if (other is not None and other.id != existing.id) or name in taken_names:
                errors.append(f'Line {number}: the name {name} is used by another host.')
                continue
        else:
            if wanted_name:
                if Host.query.filter_by(name=wanted_name).first() or wanted_name in taken_names:
                    errors.append(f'Line {number}: the name {wanted_name} is used by another host.')
                    continue
                name = wanted_name
            else:
                name = unique_host_name('host-' + address.replace('.', '-').replace(':', '-'), address, taken_names)
        taken_names.add(name)
        rows.append({'line': number, 'action': 'update' if existing else 'create',
                     'host_id': existing.id if existing else None, 'name': name, 'address': address,
                     'port': port, 'tags': tag_names, 'credential_set_id': cred.id if cred else None,
                     'credential_set_ids': [c.id for c in cred_list],
                     'credential_label': ', '.join(c.username + (f' ({c.description})' if c.description else '')
                                                   for c in cred_list) or None,
                     'description': row.get('description') or None})
    return {'rows': rows, 'errors': errors}


def apply_rows(rows, extra_tags=()):
    """Create or update hosts from preview rows (CSV or scan import). Returns (created, updated, host ids)."""
    created = updated = 0
    host_ids = []
    tag_cache = {}

    def tag(name):
        if name not in tag_cache:
            tag_cache[name] = get_or_create_tag(name)[0]
        return tag_cache[name]
    for row in rows:
        host = db.session.get(Host, row['host_id']) if row.get('host_id') else None
        if host is None:
            host = Host(name=row['name'], address=row['address'], port=row['port'],
                        credential_set_id=row['credential_set_id'], enabled=True)
            db.session.add(host)
            db.session.flush()
            set_credentials(host, row.get('credential_set_ids') or [row['credential_set_id']])
            created += 1
        else:
            host.name, host.address, host.port = row['name'], row['address'], row['port']
            if row.get('credential_set_ids'):  # CSV: the listed sets replace the host's list
                set_credentials(host, row['credential_set_ids'])
            elif row.get('credential_set_id'):  # discovery: the set that logged in is added to the list
                add_credential(host, row['credential_set_id'])
            updated += 1
        if row.get('description'):
            host.description = row['description'][:255]
        if row.get('hostname'):
            host.discovered_hostname = row['hostname'][:255]
        if row.get('seen_at'):
            host.last_seen_at = row['seen_at']
            if row.get('credential_set_id') and not row.get('credential_set_ids'):
                host.last_credential_set_id = row['credential_set_id']
        db.session.flush()
        if row.get('os') is not None:
            set_os(host, row['os'])
        for name in list(row.get('tags') or []) + list(extra_tags or []):
            add_tag([host.id], tag(name))
        host_ids.append(host.id)
    apply_network_tags(host_ids)
    return created, updated, host_ids


# ---------------------------------------------------------------------------
# Import from scan results (discovery)
# ---------------------------------------------------------------------------

def scan_import_preview(scan_id, default_credential_id=None):
    """Successful results of a scan as import rows. Hosts already in the repository are
    updated. Results that logged in with typed-in credentials need a default credential set."""
    session = db.session.get(ScanSession, scan_id)
    if session is None:
        return None
    default_cred = db.session.get(CredentialSet, default_credential_id) if default_credential_id else None
    creds = {c.id: c for c in CredentialSet.query.all()}
    rows, skipped = [], []
    taken = set()
    seen = OrderedDict()
    for result in (ScanResult.query.filter_by(scan_session_id=scan_id, status_code='success')
                   .order_by(ScanResult.id).all()):
        seen[result.ip_address] = result  # the last result for an address wins
    for address, result in seen.items():
        info = {}
        try:
            info = json.loads(result.server_info) if result.server_info else {}
        except ValueError:
            pass
        port = result.port or 22
        hostname = (info.get('hostname') or '').strip()
        cred = creds.get(result.credential_set_id) or default_cred
        existing = find_existing(address, port)
        if cred is None and existing is None:
            skipped.append({'address': address, 'hostname': hostname,
                            'reason': 'logged in with typed-in credentials: choose a credential set to use'})
            continue
        name = existing.name if existing else unique_host_name(hostname.split('.')[0] or address, address, taken)
        taken.add(name)
        os_info = info.get('os') if isinstance(info.get('os'), dict) else None
        rows.append({'action': 'update' if existing else 'create', 'host_id': existing.id if existing else None,
                     'name': name, 'address': address, 'port': port, 'hostname': hostname or None,
                     'os': os_info, 'os_name': (os_info or {}).get('PRETTY_NAME'),
                     'os_tag': os_tag_name((os_info or {}).get('ID'), (os_info or {}).get('VERSION_ID')),
                     'credential_set_id': (cred.id if cred else None),
                     'credential_label': cred.username if cred else (existing.credential_set.username
                                                                      if existing and existing.credential_set else None),
                     'sudo': bool(result.sudo_status), 'seen_at': result.created_at or datetime.utcnow(),
                     'tags': []})
    return {'session': session, 'rows': rows, 'skipped': skipped}


def set_manual_tags(host, tag_ids):
    """Make the host's manual tags exactly `tag_ids`; automatic (network, os) tags stay."""
    db.session.flush()
    wanted = set(tag_ids)
    current = _memberships([host.id]).get(host.id, {})
    for tag_id, source in current.items():
        if source == 'manual' and tag_id not in wanted:
            db.session.execute(delete(host_group_members).where(and_(
                host_group_members.c.host_id == host.id, host_group_members.c.host_group_id == tag_id)))
    for tag in HostGroup.query.filter(HostGroup.id.in_(wanted)).all() if wanted else []:
        add_tag([host.id], tag, 'manual')
    db.session.expire_all()


def host_tags(host_ids):
    """{host id: [(tag, source), ...]} sorted by tag name, for display."""
    host_ids = list(host_ids)
    if not host_ids:
        return {}
    rows = db.session.execute(select(host_group_members.c.host_id, HostGroup, host_group_members.c.source)
                              .join(HostGroup, HostGroup.id == host_group_members.c.host_group_id)
                              .where(host_group_members.c.host_id.in_(host_ids))
                              .order_by(HostGroup.name)).all()
    out = {}
    for host_id, tag, source in rows:
        out.setdefault(host_id, []).append((tag, source))
    return out


# ---------------------------------------------------------------------------
# Credential sets of a host (ordered)
# ---------------------------------------------------------------------------

def credential_ids(host_ids):
    """{host id: [credential set ids in the order to try]}: the set that worked last time first,
    then the host's list in order. Hosts without a list use hosts.credential_set_id."""
    host_ids = list(host_ids)
    if not host_ids:
        return {}
    out = {}
    for host_id, cred_id in (db.session.query(host_credential_sets.c.host_id, host_credential_sets.c.credential_set_id)
                             .filter(host_credential_sets.c.host_id.in_(host_ids))
                             .order_by(host_credential_sets.c.host_id, host_credential_sets.c.position)):
        out.setdefault(host_id, []).append(cred_id)
    for host_id, primary, last in (db.session.query(Host.id, Host.credential_set_id, Host.last_credential_set_id)
                                   .filter(Host.id.in_(host_ids))):
        ids = out.setdefault(host_id, [])
        if primary and primary not in ids:
            ids.insert(0, primary)
        if last in ids and ids[0] != last:
            ids.remove(last)
            ids.insert(0, last)
    return out


def listed_credential_ids(host):
    """The host's credential sets in their configured order (without the last-worked shortcut)."""
    ids = [cred_id for (cred_id,) in db.session.query(host_credential_sets.c.credential_set_id)
           .filter(host_credential_sets.c.host_id == host.id).order_by(host_credential_sets.c.position)]
    if host.credential_set_id and host.credential_set_id not in ids:
        ids.insert(0, host.credential_set_id)
    return ids


def set_credentials(host, ids):
    """Make the host's credential sets exactly `ids`, in this order (the first is the main one)."""
    ids = list(dict.fromkeys(int(i) for i in ids if i))
    if not ids:
        raise ValueError('a host needs at least one credential set')
    db.session.flush()
    db.session.execute(delete(host_credential_sets).where(host_credential_sets.c.host_id == host.id))
    for position, cred_id in enumerate(ids):
        db.session.execute(insert(host_credential_sets).values(host_id=host.id, credential_set_id=cred_id,
                                                                position=position))
    host.credential_set_id = ids[0]
    if host.last_credential_set_id not in ids:
        host.last_credential_set_id = None


def add_credential(host, cred_id):
    """Add a credential set at the end of the host's list (no change if it is there)."""
    ids = listed_credential_ids(host)
    if cred_id not in ids:
        set_credentials(host, ids + [cred_id])


def remove_credential_everywhere(cred_id):
    """Take a credential set out of every host's list. Returns hosts that would have none left
    (nothing is changed then)."""
    hosts = Host.query.filter(or_(Host.credential_set_id == cred_id, Host.id.in_(
        select(host_credential_sets.c.host_id).where(host_credential_sets.c.credential_set_id == cred_id)))).all()
    lists = {h.id: listed_credential_ids(h) for h in hosts}
    stranded = sorted(h.name for h in hosts if lists[h.id] == [cred_id])
    if stranded:
        return stranded
    for host in hosts:
        set_credentials(host, [i for i in lists[host.id] if i != cred_id])
    return []


# ---------------------------------------------------------------------------
# Target selections (Scan, Schedules)
# ---------------------------------------------------------------------------

SELECTION_MODES = ('all', 'tags', 'hosts')
MAX_PICKED_HOSTS = 10000


def _names(value):
    if isinstance(value, str):
        value = re.split(r'[\s,;]+', value)
    return [v.strip().lower() for v in (value or []) if isinstance(v, str) and v.strip()]


def normalize_selection(data):
    """Clean a selection from a form or JSON: {'mode': all|tags|hosts, 'tags': [...], 'tag_mode':
    any|all, 'except_tags': [...], 'hosts': [names]}. Returns (selection, error or None)."""
    data = data if isinstance(data, dict) else {}
    mode = data.get('mode') if data.get('mode') in SELECTION_MODES else 'all'
    selection = {'mode': mode, 'tags': [], 'tag_mode': 'all' if data.get('tag_mode') == 'all' else 'any',
                 'except_tags': sorted(set(_names(data.get('except_tags'))))[:200], 'hosts': []}
    if mode == 'tags':
        selection['tags'] = sorted(set(_names(data.get('tags'))))[:200]
        if not selection['tags']:
            return selection, 'Choose at least one tag.'
    elif mode == 'hosts':
        selection['hosts'] = list(dict.fromkeys(_names(data.get('hosts'))))[:MAX_PICKED_HOSTS]
        if not selection['hosts']:
            return selection, 'Enter the names of the hosts.'
    return selection, None


def selection_from_form(form, prefix='tsel_'):
    """Read a selection from form fields (tsel_mode, tsel_tags, tsel_tag_mode, tsel_except, tsel_hosts)."""
    return normalize_selection({'mode': form.get(prefix + 'mode'), 'tags': form.getlist(prefix + 'tags'),
                                'tag_mode': form.get(prefix + 'tag_mode'),
                                'except_tags': form.getlist(prefix + 'except'),
                                'hosts': form.get(prefix + 'hosts') or ''})


def resolve_selection(selection):
    """Hosts a selection reaches now. Returns (enabled hosts by name, info) where info has
    'disabled' (left out), 'excluded' (left out by except tags) and 'unknown' (picked names
    that are not hosts)."""
    info = {'disabled': 0, 'excluded': 0, 'protected': 0, 'unknown': []}
    mode = selection.get('mode')
    if mode == 'hosts':
        base = Host.query.filter(Host.name.in_(selection['hosts'])) if selection['hosts'] else Host.query.filter(db.false())
        found = {name for (name,) in base.with_entities(Host.name)}
        info['unknown'] = [n for n in selection['hosts'] if n not in found][:50]
    elif mode == 'tags':
        base = host_query(tags=selection['tags'], tag_mode=selection['tag_mode'])
    else:
        base = Host.query
    wanted = base
    if selection.get('except_tags'):
        wanted = base.filter(Host.id.in_(host_query(exclude_tags=selection['except_tags']).with_entities(Host.id)))
        info['excluded'] = base.count() - wanted.count()
    protected = protected_hosts_subquery()
    info['protected'] = wanted.filter(Host.id.in_(protected)).count()
    wanted = wanted.filter(Host.id.notin_(protected))
    info['disabled'] = wanted.filter(Host.enabled.is_(False)).count()
    hosts = wanted.filter(Host.enabled.is_(True)).order_by(Host.name).all()
    return hosts, info


def describe_selection(selection):
    """One line for people: 'hosts with any of: web, db, except: dont-touch'."""
    if not selection:
        return ''
    mode = selection.get('mode')
    if mode == 'tags':
        text = f"hosts with {selection.get('tag_mode', 'any')} of: {', '.join(selection.get('tags') or [])}"
    elif mode == 'hosts':
        names = selection.get('hosts') or []
        text = f"{len(names)} picked host(s): " + ', '.join(names[:10]) + (', …' if len(names) > 10 else '')
    else:
        text = 'all hosts'
    if selection.get('except_tags'):
        text += f", except tags: {', '.join(selection['except_tags'])}"
    return text


def scan_targets(hosts, use_host_credentials, extra_credential_ids=()):
    """Scan targets for hosts: each on its own port; with use_host_credentials, each tries its
    own credential sets in order, then extra_credential_ids (in the order given)."""
    creds = credential_ids([h.id for h in hosts]) if use_host_credentials else {}
    targets = []
    for host in hosts:
        target = {'address': host.address, 'port': host.port or 22, 'host_id': host.id}
        if use_host_credentials:
            own = creds.get(host.id, [])
            target['credential_set_ids'] = own + [i for i in extra_credential_ids if i not in own]
        targets.append(target)
    return targets


# ---------------------------------------------------------------------------
# Credential sets limited to tags
# ---------------------------------------------------------------------------

def credential_tags(cred_ids):
    """{credential set id: {tag id: tag name}} for limited sets (sets usable everywhere are absent)."""
    cred_ids = list(cred_ids)
    if not cred_ids:
        return {}
    out = {}
    for cred_id, tag_id, name in (db.session.query(credential_set_tags.c.credential_set_id, HostGroup.id, HostGroup.name)
                                  .join(HostGroup, HostGroup.id == credential_set_tags.c.host_group_id)
                                  .filter(credential_set_tags.c.credential_set_id.in_(cred_ids))):
        out.setdefault(cred_id, {})[tag_id] = name
    return out


def set_credential_tags(cred, names):
    """Limit a credential set to these tags (empty: all hosts). Returns unknown tag names."""
    names = sorted(set(n.strip().lower() for n in names if n and n.strip()))
    tags = HostGroup.query.filter(HostGroup.name.in_(names)).all() if names else []
    unknown = sorted(set(names) - {t.name for t in tags})
    if unknown:
        return unknown
    db.session.flush()
    db.session.execute(delete(credential_set_tags).where(credential_set_tags.c.credential_set_id == cred.id))
    for tag in tags:
        db.session.execute(insert(credential_set_tags).values(credential_set_id=cred.id, host_group_id=tag.id))
    return []


def resolve_target_host_id(host_id=None, address=None, port=None):
    """The repository host being contacted: host_id, or the host a typed address belongs to
    (same address and port first, then any host with that address). None: not a repository host."""
    if host_id is None and address:
        try:
            address = str(normalize_address(address))  # ::ffff:10.0.0.5 is the host 10.0.0.5
        except ValueError:
            pass
        host = (Host.query.filter_by(address=address, port=port or 22).first()
                or Host.query.filter_by(address=address).order_by(Host.id).first())
        host_id = host.id if host else None
    return host_id


def target_tag_ids(host_id=None, address=None, port=None):
    """Tag ids of the repository host being contacted, or None when the address is not a
    repository host. A typed address that belongs to a host counts as that host."""
    host_id = resolve_target_host_id(host_id, address, port)
    if host_id is None:
        return None
    return {tag_id for (tag_id,) in db.session.query(host_group_members.c.host_group_id)
            .filter(host_group_members.c.host_id == host_id)}


def filter_credentials(creds, tag_ids):
    """Drop credential dicts (from ssh_utils.load_credential_sets) that are limited to tags the
    target does not have. Returns (allowed, notes for the error message)."""
    limits = credential_tags([c['id'] for c in creds if c.get('id')])
    allowed, notes = [], []
    for cred in creds:
        limit = limits.get(cred.get('id'))
        if not limit:
            allowed.append(cred)
            continue
        label = f"user {cred.get('username')} (credential set {cred.get('id')})"
        if tag_ids is None:
            notes.append(f"Skipped {label}: it is limited to tags ({', '.join(sorted(limit.values()))}) and this "
                         f"address is not a Host Repository host")
        elif not set(limit) & tag_ids:
            notes.append(f"Skipped {label}: it is limited to tags ({', '.join(sorted(limit.values()))}) and the "
                         f"host has none of them")
        else:
            allowed.append(cred)
    return allowed, notes


def disallowed_credentials(host_id, cred_ids):
    """The ids in cred_ids that are limited to tags this host does not have."""
    tag_ids = target_tag_ids(host_id=host_id)
    limits = credential_tags(cred_ids)
    return [i for i in cred_ids if limits.get(i) and not set(limits[i]) & (tag_ids or set())]


def hosts_with_blocked_credentials(host_ids):
    """Names of hosts that list a credential set limited to tags they do not have."""
    names = []
    for host in Host.query.filter(Host.id.in_(list(host_ids))).order_by(Host.name).all() if host_ids else []:
        if disallowed_credentials(host.id, listed_credential_ids(host)):
            names.append(host.name)
    return names



# ---------------------------------------------------------------------------
# Protected tags and the deny policy
# ---------------------------------------------------------------------------

def protected_hosts_subquery():
    """SELECT of host ids that have a protected tag."""
    return (select(host_group_members.c.host_id)
            .join(HostGroup, HostGroup.id == host_group_members.c.host_group_id)
            .where(HostGroup.protected.is_(True)))


def protecting_tags(host_id):
    """Names of the protected tags a host has ([] when it is not protected)."""
    if host_id is None:
        return []
    return [name for (name,) in db.session.query(HostGroup.name)
            .join(host_group_members, host_group_members.c.host_group_id == HostGroup.id)
            .filter(host_group_members.c.host_id == host_id, HostGroup.protected.is_(True))
            .order_by(HostGroup.name)]


def load_policy(audience):
    """Deny rules for 'agents' or 'scans' as plain tuples (safe to share between threads):
    (kind, value, scope, tag id, host id, frozenset of host ids). Rules saved before rules had
    an audience are agent rules."""
    from models import PolicyRule, policy_rule_hosts
    wanted = ('agents', 'both') if audience == 'agents' else ('scans', 'both')
    rules = PolicyRule.query.filter(or_(PolicyRule.applies_to.in_(wanted),
                                        PolicyRule.applies_to.is_(None) if audience == 'agents' else db.false())).all()
    lists = {}
    ids = [r.id for r in rules if r.scope == 'hosts']
    if ids:
        for rule_id, host_id in db.session.query(policy_rule_hosts.c.policy_rule_id, policy_rule_hosts.c.host_id) \
                .filter(policy_rule_hosts.c.policy_rule_id.in_(ids)):
            lists.setdefault(rule_id, set()).add(host_id)
    return [(r.kind, r.value, r.scope, r.host_group_id, r.host_id, frozenset(lists.get(r.id, ())))
            for r in rules]


def policy_for(rules, host_id, tag_ids):
    """(denied commands, denied paths) of the rules that apply to one host. host_id None (an
    address that is not a repository host) gets only the rules for all hosts."""
    commands, paths = [], []
    for kind, value, scope, tag_id, rule_host_id, host_ids in rules:
        if scope == 'global' or (host_id is not None and (
                (scope == 'group' and tag_id in (tag_ids or ())) or
                (scope == 'host' and rule_host_id == host_id) or
                (scope == 'hosts' and host_id in host_ids))):
            (commands if kind == 'command' else paths).append(value)
    return commands, paths


def delete_host_links(host_ids):
    """Remove what points at hosts that are being deleted: credential lists, deny rules on
    them (a host list rule loses the host; a rule left with no host is deleted)."""
    from models import PolicyRule, policy_rule_hosts
    host_ids = list(host_ids)
    if not host_ids:
        return 0
    db.session.execute(delete(host_credential_sets).where(host_credential_sets.c.host_id.in_(host_ids)))
    removed = PolicyRule.query.filter(PolicyRule.scope == 'host', PolicyRule.host_id.in_(host_ids)).delete(
        synchronize_session=False)
    affected = [rule_id for (rule_id,) in db.session.query(policy_rule_hosts.c.policy_rule_id)
                .filter(policy_rule_hosts.c.host_id.in_(host_ids)).distinct()]
    db.session.execute(delete(policy_rule_hosts).where(policy_rule_hosts.c.host_id.in_(host_ids)))
    for rule_id in affected:
        left = db.session.query(policy_rule_hosts).filter(policy_rule_hosts.c.policy_rule_id == rule_id).count()
        if not left:
            PolicyRule.query.filter_by(id=rule_id).delete(synchronize_session=False)
            removed += 1
    return removed


def root_access(host_ids):
    """{host id: True when at least one of the host's credential sets can give root}
    (its privilege method is not 'none'). Whether it really works is known only on connecting."""
    lists = credential_ids(host_ids)
    all_ids = {i for ids in lists.values() for i in ids}
    methods = {c.id: (c.privilege_method or 'sudo') for c in
               CredentialSet.query.filter(CredentialSet.id.in_(all_ids)).all()} if all_ids else {}
    return {h: any(methods.get(i, 'sudo') != 'none' for i in lists.get(h, [])) for h in host_ids}
