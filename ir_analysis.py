"""
Correlation of incident-investigation results across many hosts.

Investigation actions print, next to their human-readable lines, one record per
fact in a fixed format:

    REC<TAB>kind<TAB>key=value<TAB>key=value ...

for example ``REC\tlogin\tts=2026-12-03T10:00:00+00:00\tuser=deploy\tsrc=10.0.0.9\tresult=accepted``.
This module parses those records from the runs of one or more batches and looks
for what a person would look for when reading 40 servers' worth of output:

- the same user logging in to many hosts within a short time window
  (a service account, or someone moving between servers);
- the same source address logging in to several hosts;
- failed logins followed by a success from the same address (a brute force
  that worked);
- a binary whose hash differs from the other hosts with the same package
  version, and files the package manager reports as modified;
- things that exist on only one or two hosts of the group (users, SSH keys,
  listening ports, persistence entries, kernel modules, programs);
- suspicious flags an action already set (deleted binaries, fake kernel
  threads, logs wiped, auditing stopped, ...).

It reports findings for a person to judge; it decides nothing. The input comes
from the servers, so a compromised server can lie: a clean result is not proof.
Pure module (no database, no network) so it can be tested on its own.
"""
import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone

RECORD_PREFIX = 'REC\t'
MAX_FINDINGS = 200
MAX_EVIDENCE = 10
SEVERITY_ORDER = {'high': 0, 'medium': 1, 'low': 2, 'info': 3}

# Kinds compared across hosts for "only on a few hosts" (least-frequency analysis):
# kind -> (fields that identify the item, how to describe it)
RARITY_KEYS = {
    'user': (('name',), 'user account'),
    'key': (('fp',), 'SSH key'),
    'listen': (('proto', 'port', 'proc'), 'listening port'),
    'persist': (('path',), 'persistence entry'),
    'module': (('name',), 'kernel module'),
    'proc': (('exe',), 'program running'),
    'suid': (('path',), 'SUID/SGID file'),
    'cap': (('path', 'caps'), 'file capability'),
    'sudo': (('who', 'rule'), 'sudo rule'),
}

# Flags set by actions, with the severity they get when reported
FLAG_SEVERITY = {
    'deleted_exe': 'high', 'fake_kthread': 'high', 'tmp_exe': 'high', 'hidden_proc': 'high',
    'preload': 'high', 'ld_preload_env': 'high', 'shell_socket': 'high', 'miner_port': 'high',
    'uid0': 'high', 'empty_password': 'high', 'tmp_target': 'high', 'web_shell': 'high',
    'key_command': 'medium', 'recent': 'medium', 'system_shell': 'medium', 'promisc': 'medium',
    'unsigned': 'medium', 'not_packaged': 'medium', 'log_wiped': 'medium', 'history_null': 'high',
    'audit_disabled': 'high', 'audit_config_change': 'high', 'audit_stopped': 'high',
    'firewall_change': 'medium', 'firewall_open': 'medium', 'privileged_container': 'medium',
    'socket_mount': 'medium', 'journal_corrupt': 'high', 'log_missing': 'medium',
    'sudo_member': 'low', 'tainted': 'medium',
    'suspicious_command': 'medium', 'hidden_module': 'high', 'host_namespace': 'medium',
    # agent_status, security_defender, ca_trust_list (ops_actions.py)
    'agent_inactive': 'high', 'agent_disconnected': 'medium',
    'defender_unhealthy': 'high', 'defender_not_onboarded': 'high', 'defender_rtp_off': 'high',
    'defender_netprot_off': 'medium', 'defender_netprot_audit': 'low', 'defender_cloud_off': 'medium',
    'defender_passive': 'medium', 'defender_definitions_old': 'medium', 'defender_pua_off': 'medium',
    'defender_pua_audit': 'low', 'defender_no_weekly_scan': 'medium',
    'expired': 'medium', 'expires_soon': 'low',
    # security_tls_ports (checks_actions.py)
    'old_tls': 'medium', 'weak_cipher': 'high', 'weak_key': 'medium',
    # ir_ioc_search, ir_rootkit_checks, ir_lateral_movement (more_actions.py)
    'ioc_match': 'high', 'rootkit_sign': 'high', 'hidden_port': 'high', 'attack_tool': 'high',
    'agent_socket': 'medium', 'key_no_passphrase': 'medium', 'outbound_ssh': 'low',
}

# ir_web_attacks categories that can break in (answered with 2xx: check whether they worked)
_EXPLOIT_CATEGORIES = ('sql_injection', 'path_traversal', 'command_injection', 'log4shell', 'web_shell')

# Settings compared across hosts for the fleet inventory: (kind, field) -> label.
# For the kinds in _NAMED_KINDS the value is grouped per name (agent, setting, file).
INVENTORY_KEYS = {
    ('dns', 'servers'): 'DNS servers',
    ('dns', 'search'): 'DNS search domains',
    ('dns', 'manager'): 'DNS managed by',
    ('ntp', 'servers'): 'time servers',
    ('ntp', 'synced'): 'time synchronised',
    ('ntp', 'timezone'): 'timezone',
    ('syslog', 'target'): 'syslog forwarding target',
    ('defender', 'version'): 'Defender version',
    ('agent', 'version'): 'version',
    ('agent_update', 'result'): 'update result',
    ('pkgrepo', 'proxy'): 'package proxy',
    ('pkgrepo', 'mirrors'): 'package repository hosts',
    ('sysctl', 'value'): 'value',
    ('banner', 'sha256'): 'content (sha256)',
    ('tls', 'sha256'): 'certificate (sha256)',
    ('config', 'sha256'): 'settings (sha256)',
    ('patch', 'kernel'): 'running kernel',
    ('patch', 'reboot_needed'): 'reboot needed',
    ('patch', 'release'): 'release',
    ('boot', 'secure_boot'): 'Secure Boot',
    ('boot', 'root_encrypted'): 'root filesystem encrypted',
}
# Kinds whose records describe one named item each: the inventory groups them per name
_NAMED_KINDS = ('agent', 'agent_update', 'sysctl', 'banner', 'tls', 'config')


def parse_records(text):
    """Records in one run's output: list of (kind, {key: value})."""
    records = []
    for line in (text or '').splitlines():
        if not line.startswith(RECORD_PREFIX):
            continue
        parts = line.rstrip('\r').split('\t')
        if len(parts) < 2 or not parts[1]:
            continue
        fields = {}
        for part in parts[2:]:
            key, sep, value = part.partition('=')
            if sep and key:
                fields[key] = value
        records.append((parts[1], fields))
    return records


_SYSLOG_FORMATS = ('%b %d %H:%M:%S', '%b %d %H:%M:%S.%f')


def parse_time(value, now=None):
    """A UTC datetime from epoch seconds, ISO 8601 or a classic syslog time; None if unknown.

    Classic syslog times have no year or time zone: they get the current year (or the
    previous one if that would be in the future) and are treated as UTC.
    """
    if not value:
        return None
    value = value.strip()
    now = now or datetime.now(timezone.utc)
    try:
        return datetime.fromtimestamp(float(value), timezone.utc)
    except (ValueError, OverflowError, OSError):
        pass
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    text = ' '.join(value.split())  # "Dec  3" -> "Dec 3"
    for fmt in _SYSLOG_FORMATS:
        try:
            parsed = datetime.strptime(f'{now.year} {text}', f'%Y {fmt}').replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if parsed > now + timedelta(days=1):
            parsed = parsed.replace(year=now.year - 1)
        return parsed
    return None


_INTERNAL_NETWORKS = [ipaddress.ip_network(n) for n in (
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
    '0.0.0.0/8', '::1/128', 'fc00::/7', 'fe80::/10')]


def _is_public(address):
    """True for addresses outside private, carrier-grade NAT, loopback and link-local ranges."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return not any(ip in net for net in _INTERNAL_NETWORKS if net.version == ip.version)


def _finding(severity, kind, title, hosts, evidence=(), **extra):
    return {'severity': severity, 'kind': kind, 'title': title, 'hosts': sorted(set(hosts)),
            'evidence': list(evidence)[:MAX_EVIDENCE], **extra}


def _fmt_time(dt):
    return dt.strftime('%Y-%m-%d %H:%M:%S') if dt else '?'


def _failsum_findings(failsums, accepted, min_hosts):
    """Failed logins summed per (host, source): brute forces that worked, and sources trying many hosts."""
    findings = []
    for fs in failsums:
        if fs['count'] < 5:
            continue
        wins = [r for r in accepted if r['host'] == fs['host'] and r['src'] == fs['src'] and r['ts']
                and (fs['first'] is None or r['ts'] >= fs['first'])]
        if wins:
            w = wins[0]
            findings.append(_finding(
                'high', 'brute_force_success',
                f"{fs['count']} failed logins from {fs['src']} on {fs['host']} (users tried: "
                f"{fs['users'].strip(',')[:100]}), then a successful login as {w['user']} at "
                f"{_fmt_time(w['ts'])} UTC: a password guess that worked?",
                [fs['host']], [f"failures {_fmt_time(fs['first'])} to {_fmt_time(fs['last'])}"],
                source=fs['src'], user=w['user']))
    by_src = defaultdict(list)
    for fs in failsums:
        by_src[fs['src']].append(fs)
    for src, entries in by_src.items():
        hosts = {e['host'] for e in entries}
        if len(hosts) >= max(2, min_hosts - 1):
            total = sum(e['count'] for e in entries)
            succeeded = sorted({r['host'] for r in accepted if r['src'] == src})
            findings.append(_finding(
                'high' if succeeded or _is_public(src) else 'medium', 'password_spray',
                f"source {src} failed to log in on {len(hosts)} hosts ({total} attempts)"
                + (f"; it logged in successfully on {', '.join(succeeded)}" if succeeded else ''),
                hosts, [f"{e['host']}: {e['count']} failures, users {e['users'].strip(',')[:80]}"
                        for e in sorted(entries, key=lambda e: -e['count'])], source=src))
    return findings


def _account_findings(changes, window, min_hosts):
    """The same account change (new user, added to a group, password change) on several hosts."""
    findings = []
    groups = defaultdict(list)
    for c in changes:
        if c['user']:
            groups[(c['user'], c['action'])].append(c)
    for (user, action), events in groups.items():
        hosts = {e['host'] for e in events}
        timed = sorted((e for e in events if e['ts']), key=lambda e: e['ts'])
        close = timed and timed[-1]['ts'] - timed[0]['ts'] <= window * 3
        if len(hosts) >= 2:
            findings.append(_finding(
                'high' if action == 'new_user' or action.startswith('add_to_group:') else 'medium', 'account_spread',
                f"{action.replace('_', ' ')} for {user} on {len(hosts)} hosts"
                + (f" within {int((timed[-1]['ts'] - timed[0]['ts']).total_seconds() // 60)} minutes" if close else ''),
                hosts, [f"{e['host']} {_fmt_time(e['ts'])}" for e in events], user=user, action=action))
        else:
            admin = action == 'new_user' or re.match(r'add_to_group:(sudo|wheel|admin|root|docker)$', action)
            findings.append(_finding('medium' if admin else 'low', 'account_change', f"{action.replace('_', ' ')} for {user}",
                                     hosts, [f"{e['host']} {_fmt_time(e['ts'])}" for e in events],
                                     user=user, action=action))
    return findings


def _is_own(own_users, host, user):
    """own_users: {host: user name, or a collection of user names} that Subnet Whisperer logs in with."""
    names = own_users.get(host)
    return user == names if isinstance(names, str) or names is None else user in names


def _login_findings(logins, window, min_hosts, own_users):
    findings = []
    accepted = [r for r in logins if r['result'] == 'accepted' and r['ts']]
    by_user = defaultdict(list)
    for r in accepted:
        by_user[r['user']].append(r)
    for user, events in by_user.items():
        events.sort(key=lambda r: r['ts'])
        best, start = [], 0
        for end in range(len(events)):
            while events[end]['ts'] - events[start]['ts'] > window:
                start += 1
            hosts = {e['host'] for e in events[start:end + 1]}
            if len(hosts) > len({e['host'] for e in best}):
                best = events[start:end + 1]
        hosts = {e['host'] for e in best}
        if len(hosts) >= min_hosts:
            own = all(_is_own(own_users, e['host'], user) for e in best)
            sources = sorted({e['src'] for e in best if e['src']})
            minutes = int(window.total_seconds() // 60)
            findings.append(_finding(
                'info' if own else 'high', 'login_spread',
                f"user {user} logged in to {len(hosts)} hosts within {minutes} minutes "
                f"({_fmt_time(best[0]['ts'])} to {_fmt_time(best[-1]['ts'])} UTC) from "
                f"{len(sources)} source(s): {', '.join(sources[:5])}"
                + (" - this is the account Subnet Whisperer itself uses on these hosts" if own else
                   " - a service or automation account, or someone moving between servers: check "
                   "whether this is expected"),
                hosts, [f"{e['host']} {_fmt_time(e['ts'])} from {e['src'] or '?'} ({e['method'] or '?'})"
                        for e in best], user=user, sources=sources, own_account=own))
    by_src = defaultdict(list)
    for r in accepted:
        if r['src']:
            by_src[r['src']].append(r)
    for src, events in by_src.items():
        hosts = {e['host'] for e in events}
        users = sorted({e['user'] for e in events})
        own = all(_is_own(own_users, e['host'], e['user']) for e in events)
        if len(hosts) >= 2 and not own:
            public = _is_public(src)
            findings.append(_finding(
                'high' if public else 'medium', 'source_spread',
                f"source {src}{' (public address)' if public else ''} logged in to {len(hosts)} hosts "
                f"as {', '.join(users[:5])}: an admin workstation or jump host, or lateral movement",
                hosts, [f"{e['host']} {_fmt_time(e['ts'])} user {e['user']}" for e in
                        sorted(events, key=lambda r: r['ts'])], source=src, users=users))
    failed = defaultdict(list)
    for r in logins:
        if r['result'] == 'failed' and r['src']:
            failed[(r['host'], r['src'])].append(r)
    for r in accepted:
        fails = [f for f in failed.get((r['host'], r['src']), []) if f['ts'] and f['ts'] <= r['ts']]
        if len(fails) >= 5:
            findings.append(_finding(
                'high', 'brute_force_success',
                f"{len(fails)} failed logins from {r['src']} on {r['host']}, then a successful login as "
                f"{r['user']} at {_fmt_time(r['ts'])} UTC: a password guess that worked?",
                [r['host']], [f"first failure {_fmt_time(fails[0]['ts'])}, last {_fmt_time(fails[-1]['ts'])}"],
                source=r['src'], user=r['user']))
            failed[(r['host'], r['src'])] = []  # report once per series
    return findings


def _hash_findings(hashes):
    findings = []
    by_path = defaultdict(list)
    for h in hashes:
        by_path[h['path']].append(h)
    for path, entries in by_path.items():
        by_version = defaultdict(list)
        for e in entries:
            by_version[(e.get('pkg', ''), e.get('ver', ''))].append(e)
        for (pkg, ver), group in by_version.items():
            hosts_by_hash = defaultdict(set)
            for e in group:
                hosts_by_hash[e['sha256']].add(e['host'])
            if len(hosts_by_hash) < 2:
                continue
            total = sum(len(h) for h in hosts_by_hash.values())
            majority_hash, majority_hosts = max(hosts_by_hash.items(), key=lambda kv: len(kv[1]))
            label = f"{pkg} {ver}".strip() or 'no package information'
            if len(majority_hosts) * 2 > total:
                for sha, hosts in hosts_by_hash.items():
                    if sha == majority_hash:
                        continue
                    findings.append(_finding(
                        'high', 'hash_outlier',
                        f"{path} on {', '.join(sorted(hosts))} has a different SHA-256 than on "
                        f"{len(majority_hosts)} other host(s) with the same package version ({label})",
                        hosts, [f"outlier {sha}", f"usual {majority_hash}"], path=path, sha256=sha))
            else:
                findings.append(_finding(
                    'medium', 'hash_mismatch',
                    f"{path} has {len(hosts_by_hash)} different hashes across {total} hosts with the same "
                    f"package version ({label}) and no clear majority",
                    [h for hs in hosts_by_hash.values() for h in hs],
                    [f"{sha}: {', '.join(sorted(hs))}" for sha, hs in hosts_by_hash.items()], path=path))
    return findings


def _webattack_findings(attacks, min_hosts):
    """Web attacks per source address: sources attacking several servers, and exploits answered with 2xx."""
    findings = []
    by_ip = defaultdict(list)
    for a in attacks:
        by_ip[a['ip']].append(a)
    for ip, entries in by_ip.items():
        hosts = sorted({e['host'] for e in entries})
        answered = sorted({e['host'] for e in entries if e['ok'] > 0 and e['category'] in _EXPLOIT_CATEGORIES})
        cats = sorted({e['category'] for e in entries})
        total = sum(e['hits'] for e in entries)
        evidence = [f"{e['host']}: {e['category']} {e['hits']} requests, {e['ok']} answered 2xx"
                    for e in sorted(entries, key=lambda e: -e['hits'])]
        if answered:
            findings.append(_finding(
                'high', 'web_attack_answered',
                f"{ip} sent {', '.join(c for c in cats if c in _EXPLOIT_CATEGORIES)} requests that "
                f"{', '.join(answered)} answered with 2xx: check whether they worked", answered, evidence, source=ip))
        if len(hosts) >= max(2, min_hosts - 1):
            findings.append(_finding(
                'high' if _is_public(ip) and answered else 'medium', 'web_attack_multi_host',
                f"{ip} attacked {len(hosts)} web servers ({total} requests: {', '.join(cats)})",
                hosts, evidence, source=ip))
    return findings


def _key_reach_findings(per_host):
    """A private key kept on one host (ir_lateral_movement) that other hosts accept (ir_ssh_keys)."""
    accepted = defaultdict(set)  # fingerprint -> {(host, user)}
    for host, records in per_host.items():
        for kind, fields in records:
            if kind == 'key' and fields.get('fp', '').startswith('SHA256:'):
                accepted[fields['fp']].add((host, fields.get('user', '?')))
    findings = []
    for host, records in per_host.items():
        for kind, fields in records:
            fp = fields.get('fp', '')
            if kind != 'privkey' or fp not in accepted:
                continue
            reach = sorted(h for h in accepted[fp] if h[0] != host)
            if not reach:
                continue
            open_key = 'key_no_passphrase' in fields.get('flag', '')
            targets = sorted({h for h, _ in reach})
            findings.append(_finding(
                'high' if open_key else 'medium', 'key_reach',
                f"the private key {fields.get('path', '?')} on {host} "
                f"({'no passphrase' if open_key else 'passphrase protected'}) logs in to {len(targets)} other "
                f"hosts: whoever controls {host} can reach them",
                [host] + targets, [f"{h} as {u}" for h, u in reach][:40], fp=fp))
    return findings


def _rarity_findings(per_host, hosts_reporting, rare_fraction):
    findings = []
    for kind, (keys, label) in RARITY_KEYS.items():
        reporting = hosts_reporting.get(kind, set())
        if len(reporting) < 3:
            continue
        limit = max(1, int(len(reporting) * rare_fraction))
        seen = defaultdict(set)
        sample = {}
        for host, records in per_host.items():
            for rkind, fields in records:
                if rkind != kind:
                    continue
                item = tuple(fields.get(k, '') for k in keys)
                if not any(item):
                    continue
                seen[item].add(host)
                sample.setdefault(item, fields)
        for item, hosts in seen.items():
            if len(hosts) <= limit:
                fields = sample[item]
                detail = ' '.join(f'{k}={v}' for k, v in fields.items() if v)[:300]
                findings.append(_finding(
                    'medium', 'rare',
                    f"{label} {' '.join(i for i in item if i)} exists on only {len(hosts)} of "
                    f"{len(reporting)} hosts",
                    hosts, [detail], item_kind=kind))
    return findings


def _inventory(per_host, action_hosts, kind_actions):
    """Which hosts have which value of each compared setting, most common first."""
    latest = {}  # (setting, host) -> value; runs are in order, so a later batch wins (before/after a change)
    agent_hosts = defaultdict(set)
    for host, records in per_host.items():
        for kind, fields in records:
            if kind == 'agent' and fields.get('name'):
                agent_hosts[fields['name']].add(host)
            for (ikind, field), label in INVENTORY_KEYS.items():
                if kind != ikind or field not in fields:
                    continue
                what = f"{fields.get('name', '?')} {label}" if kind in _NAMED_KINDS else label
                latest[(what, host)] = fields[field] or '(none)'
    groups = defaultdict(lambda: defaultdict(set))
    for (what, host), value in latest.items():
        groups[what][value].add(host)
    inventory, findings = [], []
    for what in sorted(groups):
        values = sorted(groups[what].items(), key=lambda kv: (-len(kv[1]), kv[0]))
        total = len(set().union(*(h for _, h in values)))
        inventory.append({'setting': what, 'hosts': total,
                          'values': [{'value': v, 'count': len(h), 'hosts': sorted(h)} for v, h in values]})
        if len(values) > 1:
            least = values[-1]
            findings.append(_finding(
                'info', 'config_spread',
                f"{what}: {len(values)} different values on {total} hosts; most common "
                f"{values[0][0]} ({len(values[0][1])} hosts), least common {least[0]} ({len(least[1])} hosts)",
                sorted(least[1]), [f"{v}: {len(h)} hosts" for v, h in values], setting=what))
    # An agent that most hosts have, missing on a few of the hosts that listed all agents
    listed = set().union(*(action_hosts[a] for a in kind_actions.get('agent', ())))
    if len(listed) >= 3:
        for name, hosts in sorted(agent_hosts.items()):
            missing = listed - hosts
            if missing and len(hosts) >= len(listed) / 2:
                findings.append(_finding(
                    'medium', 'agent_missing',
                    f"agent {name} is installed on {len(hosts)} of {len(listed)} hosts, missing on "
                    f"{len(missing)}", sorted(missing), agent=name))
    return inventory, findings


def analyze(runs, window_minutes=20, min_hosts=3, rare_fraction=0.2, own_users=None, now=None):
    """Findings from investigation runs.

    runs: iterable of {'host': name, 'action': name, 'stdout': text}.
    own_users: {host: the SSH user Subnet Whisperer logs in with}, to label its own logins.
    """
    own_users = own_users or {}
    window = timedelta(minutes=max(1, int(window_minutes)))
    min_hosts = max(2, int(min_hosts))
    per_host = defaultdict(list)
    record_count = 0
    action_hosts = defaultdict(set)  # hosts that ran an action, whether or not it printed a given kind
    kind_actions = defaultdict(set)
    for run in runs:
        action_hosts[run.get('action')].add(run['host'])
        for kind, fields in parse_records(run.get('stdout')):
            per_host[run['host']].append((kind, fields))
            kind_actions[kind].add(run.get('action'))
            record_count += 1

    logins, hashes, findings, failsums, changes, attacks = [], [], [], [], [], []
    for host, records in per_host.items():
        for kind, fields in records:
            if kind == 'login':
                logins.append({'host': host, 'ts': parse_time(fields.get('ts'), now),
                               'user': fields.get('user', '?'), 'src': fields.get('src', ''),
                               'method': fields.get('method', ''),
                               'result': 'accepted' if fields.get('result') == 'accepted' else
                                         ('failed' if fields.get('result') == 'failed' else 'other')})
            elif kind == 'failsum' and fields.get('src'):
                try:
                    count = int(fields.get('count', 0))
                except ValueError:
                    count = 0
                failsums.append({'host': host, 'src': fields['src'], 'count': count,
                                 'first': parse_time(fields.get('first'), now),
                                 'last': parse_time(fields.get('last'), now), 'users': fields.get('users', '')})
            elif kind == 'acct' and fields.get('action'):
                changes.append({'host': host, 'ts': parse_time(fields.get('ts'), now),
                                'user': fields.get('user', ''), 'action': fields['action']})
            elif kind == 'hash' and fields.get('sha256') and fields.get('path'):
                hashes.append({'host': host, **fields})
            elif kind == 'webattack' and fields.get('ip'):
                try:
                    hits, ok = int(fields.get('hits', 0)), int(fields.get('ok', 0))
                except ValueError:
                    hits, ok = 0, 0
                attacks.append({'host': host, 'ip': fields['ip'], 'category': fields.get('category', '?'),
                                'hits': hits, 'ok': ok})
            elif kind == 'miner':
                what = fields.get('remote') or f"pid {fields.get('pid', '?')} {fields.get('name', '')} {fields.get('exe', '')}"
                findings.append(_finding('high', 'cryptominer', f"cryptominer {fields.get('kind', '')}: {what.strip()}",
                                         [host], [f"{host}: {what.strip()}"]))
            elif kind == 'modified' and fields.get('path'):
                findings.append(_finding('high', 'package_modified',
                                         f"{fields['path']} differs from its package "
                                         f"({fields.get('pkg', '?')}): {fields.get('detail', 'modified')}",
                                         [host], [f"{host}: {fields.get('detail', '')}"], path=fields['path']))
            for flag in filter(None, fields.get('flag', '').split(',')):
                severity = FLAG_SEVERITY.get(flag, 'low')
                detail = ' '.join(f'{k}={v}' for k, v in fields.items() if k != 'flag' and v)[:300]
                label = flag[len(kind) + 1:] if flag.startswith(kind + '_') else flag
                findings.append(_finding(severity, f'flag:{flag}', f"{kind} {label.replace('_', ' ')}: {detail}",
                                         [host], [f"{host}: {detail}"], flag=flag))

    findings += _login_findings(logins, window, min_hosts, own_users)
    findings += _failsum_findings(failsums, [r for r in logins if r['result'] == 'accepted'], min_hosts)
    findings += _account_findings(changes, window, min_hosts)
    findings += _hash_findings(hashes)
    findings += _webattack_findings(attacks, min_hosts)
    hosts_reporting = {kind: set().union(*(action_hosts[a] for a in actions)) for kind, actions in kind_actions.items()}
    findings += _rarity_findings(per_host, hosts_reporting, rare_fraction)
    findings += _key_reach_findings(per_host)
    inventory, fleet_findings = _inventory(per_host, action_hosts, kind_actions)
    findings += fleet_findings

    # The same flag/package finding on several hosts: merge into one finding listing the hosts
    merged = {}
    for f in findings:
        if f['kind'].startswith('flag:') or f['kind'] == 'package_modified':
            key = (f['kind'], f['title'].split(': ', 1)[-1] if f['kind'] == 'package_modified' else f['title'])
            if key in merged:
                merged[key]['hosts'] = sorted(set(merged[key]['hosts']) | set(f['hosts']))
                merged[key]['evidence'] = (merged[key]['evidence'] + f['evidence'])[:MAX_EVIDENCE]
                continue
            merged[key] = f
        else:
            merged[(f['kind'], id(f))] = f
    findings = sorted(merged.values(), key=lambda f: (SEVERITY_ORDER.get(f['severity'], 9), f['kind'], f['title']))

    distinct_hashes = {}
    for h in hashes:
        entry = distinct_hashes.setdefault((h['path'], h['sha256']), {
            'path': h['path'], 'sha256': h['sha256'], 'pkg': h.get('pkg', ''), 'ver': h.get('ver', ''),
            'hosts': 0})
        entry['hosts'] += 1
    summary = defaultdict(int)
    for f in findings:
        summary[f['severity']] += 1
    return {
        'hosts': sorted(per_host),
        'records': record_count,
        'summary': dict(summary),
        'findings': findings[:MAX_FINDINGS],
        'findings_truncated': len(findings) > MAX_FINDINGS,
        'inventory': inventory[:100],
        'hashes_to_check': sorted(distinct_hashes.values(), key=lambda e: (e['path'], -e['hosts']))[:300],
    }
