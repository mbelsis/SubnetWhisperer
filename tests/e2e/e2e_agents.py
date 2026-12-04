"""End-to-end: configure agent access through the web UI, then act as an agent over MCP.

Run it with tests/e2e/run.sh, which builds the lab, creates per-run secrets and starts this script.
Set E2E_VMS=1 to include the optional Ubuntu 24.04 and Rocky 9 VMs (tests/e2e/vms, Vagrant).
"""
import asyncio
import html
import json
import os
import re
import shlex
import subprocess
import sys
import time

import httpx2
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client

WEB = 'http://127.0.0.1:5088'
MCP = 'http://127.0.0.1:8788/mcp'
LAB = os.path.dirname(os.path.abspath(__file__))
RUN = os.environ.get('E2E_RUN_DIR', os.path.join(LAB, 'run'))
INITIAL_ADMIN_PW = os.environ['SW_ADMIN_PASSWORD']
ADMIN_PW = 'New-Admin-Passw0rd!'
USE_VMS = os.environ.get('E2E_VMS') == '1'
results = []


def check(name, ok, detail=''):
    results.append(bool(ok))
    print(('PASS ' if ok else 'FAIL ') + name + (f'  [{detail}]' if detail and not ok else ''))


web = httpx2.Client(base_url=WEB, follow_redirects=True, timeout=30)


def csrf(path):
    page = web.get(path).text
    m = (re.search(r'name="csrf-token" content="([^"]+)"', page)
         or re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page))
    return m.group(1)


def post(path, data, page=None):
    data = {**data, 'csrf_token': csrf(page or path)}
    return web.post(path, data=data)


def lab_cells(detail_page):
    """{action name: grant checkbox value} in the `lab` tag column of an agent's grant matrix."""
    return {a: v for v, a, g in re.findall(r'name="grant" value="(\d+:\d+)"[^>]*aria-label="([a-z_0-9]+) on ([^"]+)"',
                                           detail_page) if g == 'lab'}


# --- admin setup through the web UI -----------------------------------------
post('/login', {'username': 'admin', 'password': INITIAL_ADMIN_PW}, '/login')
r = post('/change_password', {'current_password': INITIAL_ADMIN_PW, 'new_password': ADMIN_PW,
                               'confirm_password': ADMIN_PW})
check('admin logged in and changed password', 'Agents' in web.get('/agents').text)
with open('run/instance/subnet_whisperer.db', 'rb') as f:
    check('the database file is encrypted (SQLCipher)', f.read(16) != b'SQLite format 3\x00')
check('settings show the encrypted database', 'encrypted (SQLCipher, key from DATABASE_KEY_FILE)'
      in web.get('/settings').text)

post('/credentials', {'username': 'ops', 'auth_type': 'password', 'password': 'Ops-Login-Pw1',
                      'sudo_password': 'Ops-Login-Pw1', 'description': 'lab ops'})
cred_id = re.search(r'<option value="(\d+)"', web.get('/hosts/new').text).group(1)
post('/agents/groups', {'name': 'lab', 'description': 'lab servers'}, '/agents/hosts')
group_id = re.search(r'name="groups" value="(\d+)"', web.get('/hosts/new').text).group(1)
post('/agents/hosts', {'name': 'target1', 'address': '172.30.98.10', 'port': '22',
                       'credential_set_id': cred_id, 'groups': group_id, 'enabled': 'on',
                       'description': 'Alpine lab box'})
check('host added', 'target1' in web.get('/agents/hosts').text)

# Host Repository: discovery logs in, reads the OS and updates the existing host (no duplicate)
r = post('/hosts/discover', {'targets': '172.30.98.10', 'credential_set': cred_id, 'port': '22',
                             'concurrency': '2'}, '/hosts/discover')
m = re.search(r'/hosts/discover/(\d+)', str(r.url))
disc_page = ''
for _ in range(60):
    disc_page = web.get(f'/hosts/discover/{m.group(1)}').text if m else ''
    if 'Still running' not in disc_page:
        break
    time.sleep(1)
check('discovery found the lab host as an update', m and 'target1' in disc_page and '>update<' in disc_page, disc_page[-300:])
if m:
    post(f'/hosts/discover/{m.group(1)}', {'address': '172.30.98.10', 'extra_tags': 'discovered'})
hosts_page = web.get('/hosts?q=target1').text
check('discovery set the OS tag', re.search(r'tag-os[^>]*>[^<]*<i[^>]*></i>alpine-', hosts_page), hosts_page[-500:])
check('no duplicate host after discovery', 'Showing 1–1 of 1' in web.get('/hosts?q=172.30.98.10').text)

# Scan by tag: hosts from the repository, each with its own port and credential sets
count = web.post('/hosts/selection', json={'mode': 'tags', 'tags': ['lab']},
                 headers={'X-CSRFToken': csrf('/scan')}).json()
check('selection counts the lab hosts', count.get('count') == 1 and count.get('sample') == ['target1'], count)
r = post('/start_scan', {'target_source': 'hosts', 'tsel_mode': 'tags', 'tsel_tags': 'lab', 'tsel_tag_mode': 'any',
                         'use_host_credentials': 'on', 'customCommands': 'hostname', 'concurrency': '2'}, '/scan')
scan_json = r.json() if r.headers.get('content-type', '').startswith('application/json') else {}
status = {}
for _ in range(60):
    status = web.get(f"/scan_status/{scan_json.get('scan_id', 0)}").json() if scan_json.get('scan_id') else {}
    if status.get('status') in ('completed', 'failed'):
        break
    time.sleep(1)
check('scan by tag with the hosts\' own credential sets', status.get('status') == 'completed'
      and status.get('completed') == 1, [scan_json, status])
host_page = web.get('/hosts?q=target1').text
target1_id = re.search(r'href="/hosts/(\d+)"><strong>target1<', host_page)
check('the host remembers the credential set that worked',
      target1_id and 'worked last' in web.get(f'/hosts/{target1_id.group(1)}').text)


def typed_scan(commands, cred=None, address='172.30.98.10'):
    """Scan a lab host by typed address (default: the ops set on target1); returns the JSON export text."""
    r = post('/start_scan', {'target_source': 'addresses', 'subnets': address, 'use_credential_sets': 'on',
                             'credentialSet': cred or cred_id, 'customCommands': commands, 'concurrency': '1'}, '/scan')
    scan_id = r.json().get('scan_id') if r.headers.get('content-type', '').startswith('application/json') else None
    for _ in range(60):
        if not scan_id or web.get(f'/scan_status/{scan_id}').json().get('status') in ('completed', 'failed'):
            break
        time.sleep(1)
    return web.get(f'/scan_results/{scan_id}/export/json').text if scan_id else ''


# Deny policy for scans on a list of hosts; a typed address counts as its repository host
post('/agents/policy', {'kind': 'command', 'value': 'hostname', 'applies_to': 'scans', 'scope': 'hosts',
                        'host_names': 'target1'})
export = typed_scan('hostname\nuname -s')
check('scan deny rule blocks the command on the listed host', 'deny policy' in export and 'Linux' in export,
      export[-600:])
rows = [row for row in web.get('/agents/policy').text.split('<tr>') if 'target1' in row and 'hostname' in row]
rule_id = re.search(r'/agents/policy/(\d+)/delete', rows[0]) if rows else None
check('the rule is listed as a scans rule', rows and '<td>scans</td>' in rows[0], rows)
if rule_id:
    post(f'/agents/policy/{rule_id.group(1)}/delete', {}, '/agents/policy')

# Protected tag: the host is never contacted, even by typed address
post(f'/hosts/{target1_id.group(1)}/tags', {'tag_name': 'dont-touch'}, f'/hosts/{target1_id.group(1)}')
protect_forms = re.findall(r'action="/hosts/tags/(\d+)/protect"([\s\S]*?)</form>', web.get('/hosts/tags').text)
dt = [tid for tid, body in protect_forms if 'Protect tag dont-touch' in body]
check('protect button shown for the new tag', bool(dt), protect_forms[-1:])
if dt:
    post(f'/hosts/tags/{dt[0]}/protect', {'protected': 'on'}, '/hosts/tags')
    export = typed_scan('hostname')
    check('protected host is not contacted by a typed scan', 'the host is protected (tag dont-touch)' in export,
          export[-600:])
    post(f'/hosts/tags/{dt[0]}/protect', {}, '/hosts/tags')
    post(f'/hosts/{target1_id.group(1)}/tags/{dt[0]}/remove', {}, f'/hosts/{target1_id.group(1)}')

# Root without sudo: the 'plain' account is not in sudoers; root comes from su (root password),
# doas (passwordless rule) or not at all. Reading /etc/sudoers.d/ops needs root on both images.
def add_plain(description, method, password=''):
    post('/credentials', {'username': 'plain', 'auth_type': 'password', 'password': 'Plain-Login-Pw1',
                          'privilege_method': method, 'sudo_password': password, 'description': description,
                          'priority': '0'})
    rows = [row for row in web.get('/credentials').text.split('<tr>') if description in row]
    found = re.search(r'data-id="(\d+)"', rows[0]) if rows else None
    return found.group(1) if found else None


root_cmd = 'sudo cat /etc/sudoers.d/ops'
plain_su = add_plain('lab su', 'su', 'Root-Lab-Pw1')
plain_doas = add_plain('lab doas', 'doas')
plain_none = add_plain('lab no root', 'none')
plain_bad = add_plain('lab su wrong', 'su', 'Not-The-Root-Pw')
check('credential sets with root access methods saved', all((plain_su, plain_doas, plain_none, plain_bad)))
for label, address in (('Alpine (BusyBox su)', '172.30.98.10'), ('Debian (util-linux su)', '172.30.98.12')):
    export = typed_scan(root_cmd, plain_su, address)
    check(f'su with the root password gives root on {label}', 'ops ALL=(ALL) ALL' in export
          and 'Root-Lab-Pw1' not in export, export[-600:])
    export = typed_scan(root_cmd, plain_doas, address)
    check(f"doas gives root on {label.split(' (')[0]}", 'ops ALL=(ALL) ALL' in export, export[-600:])
export = typed_scan(root_cmd, plain_none)
check('no root access: sudo lines run as the user, marked', 'ran without root' in export
      and 'ops ALL=(ALL) ALL' not in export, export[-600:])
export = typed_scan(root_cmd, plain_bad)
check('su with a wrong root password is reported, not retried', 'su refused the root password' in export
      and 'Not-The-Root-Pw' not in export, export[-600:])

# Sync: re-checks the hosts, finds the Debian box in a network, and changes nothing until reviewed
post('/hosts/networks', {'name': 'sync-lab', 'ranges': '172.30.98.10-172.30.98.12'}, '/hosts/networks')
post('/hosts/sync', {'frequency': 'off', 'hour': '2', 'weekday': '0', 'networks_mode': 'all',
                     'credential_set': cred_id, 'port': '22', 'concurrency': '4'}, '/hosts/sync')
r = post('/hosts/sync/run', {}, '/hosts/sync')
sync_id = re.search(r'/hosts/sync/(\d+)', str(r.url))
review = ''
for _ in range(90):
    review = web.get(f'/hosts/sync/{sync_id.group(1)}').text if sync_id else ''
    if 'Still running' not in review:
        break
    time.sleep(1)
new_part = review.split('New hosts')[-1] if 'New hosts' in review else ''
check('sync finds the Debian box as a new host', '172.30.98.12' in new_part and 'Debian' in new_part, review[-800:])
check('sync: the lab host answered', 'Not answering' not in review, review[-800:])
check('sync changed nothing before review', 'No host matches' in web.get('/hosts?q=172.30.98.12').text)
if sync_id:
    post(f'/hosts/sync/{sync_id.group(1)}', {'dismiss': '1'}, f'/hosts/sync/{sync_id.group(1)}')
net = re.search(r'/hosts/networks/(\d+)/delete', web.get('/hosts/networks').text)
if net:
    post(f'/hosts/networks/{net.group(1)}/delete', {}, '/hosts/networks')

actions_page = web.get('/agents/actions').text
ids = {name: aid for name, aid in re.findall(r'<td><strong>([a-z_0-9]+)</strong>[\s\S]*?/agents/actions/(\d+)/edit', actions_page)}
check('starter actions present and disabled', {'disk_usage', 'tail_log', 'service_status'} <= set(ids)
      and 'badge bg-success">enabled' not in actions_page)


def enable(name, change=None):
    """Save the action enabled, as it is; change(form) can edit the form first."""
    page = web.get(f'/agents/actions/{ids[name]}/edit').text
    form = {
        'name': name,
        'title': html.unescape(re.search(r'id="title" name="title"[^>]*value="([^"]*)"', page).group(1)),
        'description': html.unescape(re.search(r'name="description"[^>]*>([^<]*)</textarea>', page).group(1)),
        'command_template': html.unescape(re.search(r'name="command_template"[^>]*>([\s\S]*?)</textarea>', page).group(1)),
        'parameters': html.unescape(re.search(r'name="parameters"[^>]*>([\s\S]*?)</textarea>', page).group(1)),
        'timeout_seconds': re.search(r'name="timeout_seconds"[^>]*value="(\d+)"', page).group(1),
        'enabled': 'on', 'acknowledge': 'on',
        'risk': next((r for r in ('write', 'critical') if f'<option value="{r}" selected' in page), 'read'),
        'category': html.unescape(re.search(r'name="category"[^>]*value="([^"]*)"', page).group(1)),
        'exempt_paths': html.unescape(re.search(r'name="exempt_paths"[^>]*>([^<]*)</textarea>', page).group(1)),
    }
    if 'id="use_sudo" name="use_sudo" checked' in page:
        form['use_sudo'] = 'on'
    if change:
        change(form)
    return post(f'/agents/actions/{ids[name]}/edit', form)


for name in ('disk_usage', 'tail_log', 'uptime_load'):
    enable(name)
check('actions enabled', web.get('/agents/actions').text.count('badge bg-success">enabled') == 3)

page = post('/agents/new', {'name': 'lab-agent', 'expires_days': '1', 'rate_limit_per_minute': '30',
                            'max_concurrent_runs': '2'}, '/agents').text
token = re.search(r'value="(swa_[A-Za-z0-9_-]+)"', page).group(1)
agent_id = re.search(r'/agents/(\d+)"', page).group(1)
check('token created and shown once', token and token not in web.get('/agents').text)

detail = web.get(f'/agents/{agent_id}').text
grants = [g for g in re.findall(r'name="grant" value="([\d:]+)"', detail)]
by_action = lab_cells(detail)
wanted = [by_action['disk_usage'], by_action['tail_log']]  # uptime_load enabled but NOT granted
r = web.post(f'/agents/{agent_id}/grants', data={'csrf_token': csrf(f'/agents/{agent_id}'), 'grant': wanted})
check('grants saved', 'Grants saved (2 added' in r.text, r.text[-300:])


# --- act as the agent over MCP --------------------------------------------------
async def agent_session(tok, calls):
    async with Client(streamable_http_client(MCP, http_client=httpx2.AsyncClient(
            headers={'Authorization': f'Bearer {tok}'}, timeout=600))) as c:
        out = []
        for name, args in calls:
            out.append(await c.call_tool(name, args))
        return out


hosts, actions, disk, tail, shadow, injected, ungranted = asyncio.run(agent_session(token, [
    ('list_hosts', {}), ('list_actions', {}),
    ('run_action', {'host': 'target1', 'action': 'disk_usage'}),
    ('run_action', {'host': 'target1', 'action': 'tail_log', 'parameters': {'file': '/var/log/app.log', 'lines': 10}}),
    ('run_action', {'host': 'target1', 'action': 'tail_log', 'parameters': {'file': '/var/log/../../etc/shadow'}}),
    ('run_action', {'host': 'target1', 'action': 'tail_log', 'parameters': {'file': '/var/log/app.log; id'}}),
    ('run_action', {'host': 'target1', 'action': 'uptime_load'}),
]))
h = hosts.structured_content['hosts']
check('list_hosts shows the granted host only by name', [x['name'] for x in h] == ['target1']
      and '172.30.98.10' not in json.dumps(h) and h[0]['actions'] == ['disk_usage', 'tail_log'], json.dumps(h))
check('list_actions shows granted actions', {a['name'] for a in actions.structured_content['actions']} == {'disk_usage', 'tail_log'})
d = disk.structured_content
check('disk_usage ran over real SSH', not disk.is_error and d['status'] == 'succeeded' and 'Filesystem' in d['stdout'], json.dumps(d)[:300])
t = tail.structured_content or {}
check('tail_log ran as root via sudo with password', not tail.is_error and t.get('status') == 'succeeded'
      and 'last line' in t.get('stdout', '') and 'app started' in t.get('stdout', ''), json.dumps(t)[:400])
check('secret in log output masked', 'hunter2' not in json.dumps(t), t.get('stdout'))
check('sudo/login password never returned', 'Ops-Login-Pw1' not in json.dumps(t) + json.dumps(d))
check('command shown to agent uses sudo -S, no password', t.get('command', '').startswith("sudo -k -S -p '' sh -c"), t.get('command'))
check('untrusted-output note present', 'untrusted' in t.get('note', ''))
check('path traversal refused', shadow.is_error and 'must be an absolute, normalised path' in shadow.content[0].text, shadow.content[0].text)
inj = injected.structured_content or {}
check('shell metacharacters in a parameter are quoted, not executed', 'uid=' not in inj.get('stdout', '')
      and "can't open '/var/log/app.log; id'" in inj.get('stderr', ''), json.dumps(inj)[:300])
check('enabled but ungranted action refused', ungranted.is_error and 'no grant' in ungranted.content[0].text)

# kill switch
post('/agents/kill-switch', {'state': 'on'}, '/agents')
(killed,) = asyncio.run(agent_session(token, [('list_hosts', {})]))
check('kill switch refuses calls', killed.is_error and 'kill switch' in killed.content[0].text)
post('/agents/kill-switch', {'state': 'off'}, '/agents')
(back,) = asyncio.run(agent_session(token, [('list_hosts', {})]))
check('kill switch off restores access', not back.is_error)

# activity page and audit
activity = web.get('/agents/activity').text
check('activity page lists the runs', activity.count('/agents/runs/') >= 2 and 'lab-agent' in activity)
run_page = web.get(f"/agents/runs/{t.get('run_id')}").text
check('run detail page shows command and output', 'tail -n 10' in run_page and 'last line' in run_page and 'hunter2' not in run_page)
audit_page = web.get('/audit?action=agent').text
check('refusals in audit log', 'agent.denied' in audit_page and 'agent.create' in audit_page and 'agent.grants' in audit_page)

# --- phase 2: write actions, deny policy, bulk runs, Docker, Compose --------------
post('/agents/hosts', {'name': 'dind1', 'address': '172.30.98.11', 'port': '22',
                       'credential_set_id': cred_id, 'groups': group_id, 'enabled': 'on',
                       'description': 'Docker host'})
P2 = ['server_health', 'docker_health', 'docker_containers', 'docker_log_errors', 'docker_restart_failed',
      'compose_projects', 'compose_read', 'compose_write', 'compose_apply']
for name in P2:
    enable(name)
actions_page = web.get('/agents/actions').text
check('phase 2 actions enabled, risk kept', actions_page.count('badge bg-success">enabled') == 3 + len(P2)
      and actions_page.count('badge bg-danger">write') >= 5 and 'data-category="Docker Compose"' in actions_page)
detail = web.get(f'/agents/{agent_id}').text
by_action = lab_cells(detail)
r = web.post(f'/agents/{agent_id}/grants', data={'csrf_token': csrf(f'/agents/{agent_id}'),
             'grant': [by_action[n] for n in ['disk_usage', 'tail_log'] + P2]})
check('phase 2 grants saved', 'Grants saved' in r.text)

pol = web.get('/agents/policy').text
check('default deny policy seeded', '<code>reboot</code>' in pol and '<code>/etc/shadow</code>' in pol)
target_id = re.search(r'<option value="(\d+)">target1 ', pol).group(1)
post('/agents/policy', {'kind': 'command', 'value': 'df', 'scope': 'host', 'host_id': target_id,
                        'description': 'lab: no df on target1'})
check('host rule added through the UI', 'host target1' in web.get('/agents/policy').text)

# A fresh token: the first one is revoked later by the phase 1 checks
page = post('/agents/new', {'name': 'ops-agent', 'expires_days': '1', 'rate_limit_per_minute': '300',
                            'max_concurrent_runs': '2'}, '/agents').text
token2 = re.search(r'value="(swa_[A-Za-z0-9_-]+)"', page).group(1)
agent2 = re.search(r'/agents/(\d+)"', page).group(1)
detail = web.get(f'/agents/{agent2}').text
by_action = lab_cells(detail)
web.post(f'/agents/{agent2}/grants', data={'csrf_token': csrf(f'/agents/{agent2}'),
         'grant': [by_action[n] for n in ['disk_usage', 'tail_log'] + P2]})


def sc(result):
    return result.structured_content or {'error_text': result.content[0].text if result.content else ''}


# the inner containers' health checks need a few seconds after the lab starts
for _ in range(30):
    states = subprocess.run(['docker', 'compose', '-f', f'{LAB}/compose.yml', 'exec', '-T', 'dind', 'sh', '-c',
                             "docker ps -a --format '{{.Names}} {{.Status}}'"], capture_output=True, text=True).stdout
    if '(healthy)' in states and '(unhealthy)' in states:
        break
    time.sleep(2)

groups, health, disks, dh, errs, symlink = asyncio.run(agent_session(token2, [
    ('list_groups', {}),
    ('run_action_on_hosts', {'action': 'server_health', 'group': 'lab'}),
    ('run_action_on_hosts', {'action': 'disk_usage', 'hosts': ['target1', 'dind1']}),
    ('run_action', {'host': 'dind1', 'action': 'docker_health'}),
    ('run_action', {'host': 'dind1', 'action': 'docker_log_errors', 'parameters': {'container': 'app-sick-1'}}),
    ('run_action', {'host': 'dind1', 'action': 'tail_log', 'parameters': {'file': '/var/log/shadowlink'}}),
]))
g = sc(groups)['groups']
check('list_groups', g and g[0]['name'] == 'lab' and g[0]['hosts'] == 2 and 'compose_write' in g[0]['actions'], json.dumps(g)[:300])
hs = sc(health)
hb = {r['host']: r for r in hs.get('results', [])}
check('bulk server_health: dind1 runs, target1 refused (its host rule denies df, used inside the action)',
      hs.get('summary') == {'succeeded': 1, 'refused': 1} and '== memory' in hb['dind1']['stdout']
      and "'df' is denied by policy" in hb['target1']['error'], json.dumps(hs)[:500])
ds = sc(disks)
by = {r['host']: r for r in ds.get('results', [])}
check('host deny rule refuses df on target1 only', by.get('target1', {}).get('status') == 'refused'
      and 'denied by policy' in by['target1'].get('error', '') and by.get('dind1', {}).get('status') == 'succeeded',
      json.dumps(ds)[:500])
out = sc(dh).get('stdout', '')
check('docker_health finds unhealthy and crashed containers', 'app-sick-1 state=running health=unhealthy' in out
      and re.search(r'app-crasher-1 state=exited .*exit_code=3', out) and 'app-web-1 state=running health=healthy' in out, out)
check('docker_log_errors shows the error', 'database connection refused' in sc(errs).get('stdout', ''), json.dumps(sc(errs))[:300])
sl = sc(symlink)
check('symlink to /etc/shadow refused after resolving on the server', sl.get('status') == 'refused'
      and 'resolves to /etc/shadow' in sl.get('error', ''), json.dumps(sl)[:300])

(restart,) = asyncio.run(agent_session(token2, [('run_action', {'host': 'dind1', 'action': 'docker_restart_failed'})]))
rs = sc(restart)
check('docker_restart_failed restarts the failed containers', rs.get('status') == 'succeeded'
      and len([x for x in rs.get('stdout', '').split() if x]) == 2, json.dumps(rs)[:400])

COMPOSE = '/opt/app/compose.yaml'
(read,) = asyncio.run(agent_session(token2, [('run_action', {'host': 'dind1', 'action': 'compose_read', 'parameters': {'file': COMPOSE}})]))
original = sc(read).get('stdout', '')
check('compose_read', 'crasher:' in original, original[:200])
fixed = original.replace('echo FATAL config missing; exit 3', 'echo config ok; sleep 100000')
escalate = fixed.replace('  crasher:\n', '  crasher:\n    privileged: true\n')
hostmount = fixed.replace('["./html:/srv/html:ro"]', '["./html:/srv/html:ro", "/:/host"]')
invalid = fixed.replace('image: alpine:3.20\n    command: ["sh", "-c", "echo config ok', 'imagez: alpine:3.20\n    command: ["sh", "-c", "echo config ok')
bad1, bad2, bad3, good, apply_, after = asyncio.run(agent_session(token2, [
    ('run_action', {'host': 'dind1', 'action': 'compose_write', 'parameters': {'file': COMPOSE, 'content': escalate}}),
    ('run_action', {'host': 'dind1', 'action': 'compose_write', 'parameters': {'file': COMPOSE, 'content': hostmount}}),
    ('run_action', {'host': 'dind1', 'action': 'compose_write', 'parameters': {'file': COMPOSE, 'content': invalid}}),
    ('run_action', {'host': 'dind1', 'action': 'compose_write', 'parameters': {'file': COMPOSE, 'content': fixed}}),
    ('run_action', {'host': 'dind1', 'action': 'compose_apply', 'parameters': {'file': COMPOSE}}),
    ('run_action', {'host': 'dind1', 'action': 'docker_health'}),
]))
check('compose edit adding privileged refused', sc(bad1).get('status') == 'refused' and 'privileged' in sc(bad1).get('error', ''), json.dumps(sc(bad1))[:300])
check('compose edit adding a / bind mount refused', sc(bad2).get('status') == 'refused' and 'bind mount /' in sc(bad2).get('error', ''), json.dumps(sc(bad2))[:300])
b3 = sc(bad3)
check('invalid compose rejected by docker compose config, file untouched', b3.get('status') == 'failed'
      and 'saved' not in b3.get('stdout', ''), json.dumps(b3)[:400])
gd = sc(good)
check('compose_write saves with a backup', gd.get('status') == 'succeeded' and '.bak-' in gd.get('stdout', ''), json.dumps(gd)[:400])
check('compose content not stored, only size and hash', re.match(r'^<\d+ bytes, sha256 [0-9a-f]{16}>$', gd.get('parameters', {}).get('content', '')) is not None)
check('compose_apply', sc(apply_).get('status') == 'succeeded', json.dumps(sc(apply_))[:400])
check('crasher fixed and running', 'app-crasher-1 state=running' in sc(after).get('stdout', ''), sc(after).get('stdout', ''))

backup = subprocess.run(['docker', 'compose', '-f', f'{LAB}/compose.yml', 'exec', '-T', 'dind', 'sh', '-c',
                         'ls /opt/app; cat /opt/app/compose.yaml'], capture_output=True, text=True).stdout
check('file on the server changed and backup present', 'compose.yaml.bak-' in backup and 'echo config ok' in backup
      and 'imagez' not in backup and 'privileged' not in backup, backup[:400])


async def read_skill():
    async with Client(streamable_http_client(MCP, http_client=httpx2.AsyncClient(
            headers={'Authorization': f'Bearer {token2}'}, timeout=60))) as c:
        return await c.read_resource('skill://subnet-whisperer/SKILL.md')
check('skill served as MCP resource', 'name: subnet-whisperer' in asyncio.run(read_skill()).contents[0].text)
setup = web.get('/agents/setup').text
z = web.get('/agents/skill.zip')
check('setup page and skill download', 'claude mcp add' in setup and z.status_code == 200 and z.content[:2] == b'PK')
activity = web.get('/agents/activity?status=refused').text
check('refused runs on the activity page', 'shadowlink' in web.get(f"/agents/runs/{sl.get('run_id')}").text and 'refused' in activity)
audit_page = web.get('/audit?action=agent').text + web.get('/audit').text
check('batch and policy events audited', 'run.batch' in audit_page and 'policy.create' in audit_page)
mcp_log = open(f'{RUN}/logs/mcp_server.log').read()
check('compose content and secrets not in logs', 'echo config ok' not in mcp_log and 'Ops-Login-Pw1' not in mcp_log
      and 'batch=' in mcp_log)


# --- security audit actions ------------------------------------------------------
post('/agents/hosts', {'name': 'deb1', 'address': '172.30.98.12', 'port': '22',
                       'credential_set_id': cred_id, 'groups': group_id, 'enabled': 'on',
                       'description': 'Debian server with planted weaknesses'})
SEC = ['security_audit', 'security_users', 'security_password_policy', 'security_auditd', 'security_logging',
       'security_insecure_services', 'security_ssh', 'security_firewall', 'security_updates', 'security_suid_files',
       'security_mac', 'security_kernel', 'security_failed_logins', 'security_cron']
actions_page = web.get('/agents/actions').text
ids.update({name: aid for name, aid in re.findall(r'<td><strong>([a-z_0-9]+)</strong>[\s\S]*?/agents/actions/(\d+)/edit', actions_page)})
for name in SEC:
    enable(name)
check('security actions enabled', web.get('/agents/actions').text.count('badge bg-success">enabled') == 3 + len(P2) + len(SEC))
detail = web.get(f'/agents/{agent2}').text
by_action = lab_cells(detail)
web.post(f'/agents/{agent2}/grants', data={'csrf_token': csrf(f'/agents/{agent2}'),
         'grant': [by_action[n] for n in ['disk_usage', 'tail_log'] + P2 + SEC]})

(audit_run,) = asyncio.run(agent_session(token2, [
    ('run_action_on_hosts', {'action': 'security_audit', 'group': 'lab', 'max_output_per_host': 4000})]))
au = sc(audit_run)
ab = {r['host']: r for r in au.get('results', [])}
check('security_audit on 3 hosts in one bulk call', au.get('summary') == {'succeeded': 3}
      and all('== summary:' in r['stdout'] for r in ab.values()), json.dumps(au)[:800])
deb = ab.get('deb1', {}).get('stdout', '')
check('audit finds the extra UID 0 account', 'FAIL users: UID 0 account toor' in deb, deb)
check('audit finds the empty password', 'FAIL users: empty password for user nopass' in deb, deb)
check('audit sees log forwarding on deb1, and none on dind1', 'OK logging: forwarded to a remote server' in deb
      and 'WARN logging: not forwarded' in ab['dind1']['stdout'], deb)
check('audit flags root login over SSH', 'WARN ssh: PermitRootLogin yes' in deb, deb)
check('audit flags missing auditd and firewall', 'FAIL auditd: not installed' in deb and 'FAIL firewall:' in deb, deb)
print('---- security_audit output on deb1 ----\n' + deb + '\n--------')

sec_results = {}
for name in SEC[1:]:
    (r,) = asyncio.run(agent_session(token2, [
        ('run_action_on_hosts', {'action': name, 'group': 'lab', 'max_output_per_host': 16000})]))
    sec_results[name] = sc(r)
bad = {n: [(x['host'], x['status'], x.get('error'), (x.get('stderr') or '')[:200]) for x in r.get('results', [])
           if x['status'] != 'succeeded'] for n, r in sec_results.items()}
bad = {n: v for n, v in bad.items() if v or not sec_results[n].get('results')}
check('all 13 detail actions succeed on Debian, Alpine and Docker hosts', not bad, json.dumps(bad)[:1500])
out = {n: {x['host']: x.get('stdout', '') for x in r.get('results', [])} for n, r in sec_results.items()}
alltext = json.dumps(sec_results)
check('no password hash in any output', not re.search(r'\$(1|2[aby]?|5|6|y|gy|7)\$[./A-Za-z0-9]', alltext))
check('security_users lists the planted accounts', 'FAIL UID 0 account: toor' in out['security_users']['deb1']
      and 'FAIL empty password for user nopass' in out['security_users']['deb1'], out['security_users']['deb1'])
check('security_insecure_services finds the telnet package', 'WARN package installed: inetutils-telnetd'
      in out['security_insecure_services']['deb1'], out['security_insecure_services']['deb1'])
check('security_ssh reads sshd -T', 'FAIL PermitRootLogin yes' in out['security_ssh']['deb1']
      and 'WARN PasswordAuthentication yes' in out['security_ssh']['deb1'], out['security_ssh']['deb1'])
check('security_logging shows the forwarding target', 'logs.example.internal' in out['security_logging']['deb1'],
      out['security_logging']['deb1'])
check('security_suid_files finds the world-writable folder', '/srv/share' in out['security_suid_files']['deb1'],
      out['security_suid_files']['deb1'])
check('security_cron shows the cron.d job', '/usr/local/bin/backup.sh' in out['security_cron']['deb1'],
      out['security_cron']['deb1'])
check('security_password_policy reads login.defs', 'PASS_MAX_DAYS' in out['security_password_policy']['deb1'],
      out['security_password_policy']['deb1'])
check('security_kernel reads sysctl', 'kernel.randomize_va_space' in out['security_kernel']['deb1'],
      out['security_kernel']['deb1'])
for name in SEC[1:]:
    print(f'---- {name} on deb1 ----\n' + out[name].get('deb1', '')[:1500])


# --- incident investigation --------------------------------------------------------
post('/agents/groups', {'name': 'ir', 'description': 'incident investigation hosts'}, '/agents/hosts')
ir_group = re.search(r'name="groups" value="(\d+)"[^>]*>\s*<label[^>]*>\s*ir\b', web.get('/hosts/new').text)
ir_group = ir_group.group(1) if ir_group else re.findall(r'name="groups" value="(\d+)"', web.get('/hosts/new').text)[-1]
for n, ip in (('deb2', '172.30.98.13'), ('deb3', '172.30.98.14'), ('deb4', '172.30.98.15')):
    post('/agents/hosts', {'name': n, 'address': ip, 'port': '22', 'credential_set_id': cred_id, 'groups': ir_group,
                           'enabled': 'on', 'description': 'IR lab host'})
IR = ['ir_triage', 'ir_processes', 'ir_network', 'ir_sessions', 'ir_users', 'ir_ssh_keys', 'ir_persistence',
      'ir_kernel_modules', 'ir_web_shells', 'ir_package_integrity', 'ir_binary_hashes', 'ir_recent_changes',
      'ir_log_tampering', 'ir_audit_tampering', 'ir_firewall_tampering', 'ir_auth_events', 'ir_containers']
actions_page = web.get('/agents/actions').text
ids.update({name: aid for name, aid in re.findall(r'<td><strong>([a-z_0-9]+)</strong>[\s\S]*?/agents/actions/(\d+)/edit', actions_page)})
for name in IR:
    enable(name)
check('IR actions enabled with their exemptions kept', 'policy exempt' in web.get('/agents/actions').text
      and '/root/.ssh/' in web.get(f"/agents/actions/{ids['ir_ssh_keys']}/edit").text)
detail = web.get(f'/agents/{agent2}').text
cells = re.findall(r'name="grant" value="(\d+:\d+)"[^>]*aria-label="([a-z_0-9]+) on ([^"]+)"', detail)
keep = [v for v, a, g in cells if (g == 'lab' and a in ['disk_usage', 'tail_log'] + P2 + SEC) or (g == 'ir' and a in IR)]
web.post(f'/agents/{agent2}/grants', data={'csrf_token': csrf(f'/agents/{agent2}'), 'grant': keep})

ir_runs = {}
for name in IR:
    (r,) = asyncio.run(agent_session(token2, [
        ('run_action_on_hosts', {'action': name, 'group': 'ir', 'max_output_per_host': 2000})]))
    ir_runs[name] = sc(r)
bad = {n: [(x['host'], x['status'], x.get('error'), (x.get('stderr') or '')[:300]) for x in r.get('results', [])
           if x['status'] != 'succeeded'] or (None if r.get('results') else r) for n, r in ir_runs.items()}
bad = {n: v for n, v in bad.items() if v}
check('all 17 IR actions succeed on 3 hosts', not bad, json.dumps(bad)[:2500])
batches = [r['batch_id'] for r in ir_runs.values() if r.get('batch_id')]
(an,) = asyncio.run(agent_session(token2, [('analyze_batches', {'batch_ids': batches, 'window_minutes': 30,
                                                                 'min_hosts': 3})]))
an = sc(an)
F = an.get('findings', [])
print('---- analyze_batches ----')
for f in F:
    print(f"{f['severity']:6} {f['kind']:22} {','.join(f['hosts'])}  {f['title'][:150]}")
print('hashes_to_check:', len(an.get('hashes_to_check', [])), ' runs:', an.get('runs'), ' summary:', an.get('summary'))


def found(kind, host=None, text=''):
    return any(f['kind'] == kind and (host is None or host in f['hosts']) and text in f['title'] for f in F)


check('login spread: deploy from 203.0.113.50 on all 3 hosts', found('login_spread', text='deploy'))
check('own account logins are labelled info', any(f['kind'] == 'login_spread' and f.get('own_account')
                                                  and f['severity'] == 'info' for f in F))
check('brute force that worked on deb3', found('brute_force_success', 'deb3', '198.51.100.7'))
check('fake kernel thread from a deleted file on deb3', found('flag:fake_kthread', 'deb3') and found('flag:deleted_exe', 'deb3'))
check('listener on 4444 only on deb3 (rare)', any(f['kind'] == 'rare' and f['hosts'] == ['deb3'] and '4444' in f['title'] for f in F))
check('planted root key on deb3', any(f['hosts'] == ['deb3'] and 'attacker@kali' in json.dumps(f) for f in F))
check('backdoor user sysupd on deb3', any('sysupd' in json.dumps(f) and 'deb3' in f['hosts'] for f in F))
check('persistence pointing to /var/tmp on deb3', found('flag:tmp_target', 'deb3') or found('flag:suspicious_command', 'deb3'))
check('modified /usr/bin/w on deb3 (package and hash)', any(f['kind'] in ('package_modified', 'hash_outlier')
                                                            and '/usr/bin/w' in f['title'] and f['hosts'] == ['deb3'] for f in F))
check('history linked to /dev/null on deb3', found('flag:history_null', 'deb3'))
check('clean hosts are not flagged high except the shared login spread', not any(
    f['severity'] == 'high' and set(f['hosts']) & {'deb2', 'deb4'} and f['kind'] not in ('login_spread', 'source_spread',
                                                                                         'hash_mismatch', 'flag:uid0',
                                                                                         'flag:empty_password')
    for f in F), json.dumps([f for f in F if f['severity'] == 'high'])[:1500])
alltext = json.dumps(ir_runs) + json.dumps(an)
check('no private key or password hash in IR output', 'PRIVATE KEY' not in alltext
      and not re.search(r'$(1|2[aby]?|5|6|y|gy|7)$[./A-Za-z0-9]', alltext))
(tri,) = asyncio.run(agent_session(token2, [('run_action', {'host': 'deb3', 'action': 'ir_triage'})]))
print('---- ir_triage on deb3 ----\n' + sc(tri).get('stdout', '')[:3000])


# --- operations: agents, Defender, NGINX, fleet configuration -----------------------
OPS = ['agent_status', 'agent_update', 'agent_set_manager', 'security_defender', 'defender_update_definitions',
       'nginx_sites', 'nginx_config_read', 'nginx_config_write', 'nginx_site_enable', 'nginx_site_disable',
       'dns_config', 'dns_set_servers', 'ntp_config', 'ntp_set_servers', 'timezone_set', 'syslog_set_target',
       'ca_trust_list', 'ca_trust_add', 'ca_trust_remove', 'hosts_entry_set', 'hosts_entry_remove',
       'pkg_repo_config', 'pkg_proxy_set', 'pkg_mirror_set', 'tls_cert_list', 'tls_cert_install', 'sysctl_show',
       'sysctl_set', 'sysctl_unset', 'logrotate_config', 'logrotate_set', 'logrotate_tune', 'logrotate_run',
       'banner_show', 'banner_set']
actions_page = web.get('/agents/actions').text
ids.update({name: aid for name, aid in re.findall(r'<td><strong>([a-z_0-9]+)</strong>[\s\S]*?/agents/actions/(\d+)/edit', actions_page)})
check('all 35 operations actions seeded', set(OPS) <= set(ids), sorted(set(OPS) - set(ids)))
for name in OPS:
    r = enable(name)
check('operations actions enabled through the UI', web.get('/agents/actions').text.count('badge bg-success">enabled')
      >= 3 + len(P2) + len(SEC) + len(IR) + len(OPS))
detail = web.get(f'/agents/{agent2}').text
cells = re.findall(r'name="grant" value="(\d+:\d+)"[^>]*aria-label="([a-z_0-9]+) on ([^"]+)"', detail)
keep = [v for v, a, g in cells if (g == 'lab' and a in ['disk_usage', 'tail_log'] + P2 + SEC + OPS)
        or (g == 'ir' and a in IR + OPS)]
web.post(f'/agents/{agent2}/grants', data={'csrf_token': csrf(f'/agents/{agent2}'), 'grant': keep})
FLEET = ['deb1', 'deb2', 'deb3', 'deb4']


def one(host, action, params=None):
    (r,) = asyncio.run(agent_session(token2, [('run_action', {'host': host, 'action': action,
                                                              'parameters': params or {}})]))
    return sc(r)


def bulk(action, params=None, hosts=FLEET):
    (r,) = asyncio.run(agent_session(token2, [('run_action_on_hosts', {'action': action, 'hosts': hosts,
                                                                       'parameters': params or {}})]))
    r = sc(r)
    return r, {x['host']: x for x in r.get('results', [])}


def show(title, text):
    print(f'---- {title} ----\n' + (text or '')[:1800])


# Agents: status, point to the new manager, conditional update
st1, by = bulk('agent_status')
show('agent_status deb1', by.get('deb1', {}).get('stdout'))
check('agent_status: wazuh 4.7.0-1 disconnected on deb1-3, none on deb4',
      all('WARN wazuh 4.7.0-1' in by[h]['stdout'] and 'connected: no' in by[h]['stdout'] for h in FLEET[:3])
      and 'none of the known agents' in by['deb4']['stdout'], json.dumps({h: by.get(h, {}).get('stdout') for h in FLEET})[:800])
_, by = bulk('agent_set_manager', {'agent': 'wazuh', 'addresses': '172.30.98.5'}, FLEET[:3])
show('agent_set_manager deb1', by.get('deb1', {}).get('stdout'))
check('agent_set_manager: wazuh connected to the new manager on 3 hosts',
      all(by[h]['status'] == 'succeeded' and 'OK wazuh now uses 172.30.98.5' in by[h]['stdout'] for h in FLEET[:3]),
      json.dumps({h: (by[h]['status'], by[h]['stdout'][-300:]) for h in by})[:900])
again = one('deb1', 'agent_set_manager', {'agent': 'wazuh', 'addresses': '172.30.98.5'})
check('agent_set_manager is idempotent', 'already uses 172.30.98.5' in again.get('stdout', ''), again.get('stdout'))
up = one('deb2', 'agent_update', {'agent': 'wazuh', 'only_if_older_than': '4.8.0'})
show('agent_update deb2', up.get('stdout'))
check('agent_update: 4.7.0-1 -> 4.8.1-1, restarted and connected', up.get('status') == 'succeeded'
      and 'OK wazuh updated 4.7.0-1 -> 4.8.1-1' in up.get('stdout', '') and 'connected: yes' in up.get('stdout', ''),
      json.dumps(up)[:900])
skip = one('deb2', 'agent_update', {'agent': 'wazuh', 'only_if_older_than': '4.8.0'})
check('agent_update skips a host that is not older', 'SKIP wazuh 4.8.1-1 is not older than 4.8.0' in skip.get('stdout', ''),
      skip.get('stdout'))
na = one('deb3', 'agent_update', {'agent': 'wazuh', 'target_version': '4.9.0'})
check('agent_update: unavailable target version fails, nothing changed', na.get('status') == 'failed'
      and 'version 4.9.0 of wazuh-agent is not available' in na.get('stdout', ''), json.dumps(na)[:600])
ni = one('deb4', 'agent_update', {'agent': 'wazuh'})
check('agent_update skips a host without the agent', 'SKIP wazuh is not installed' in ni.get('stdout', ''), ni.get('stdout'))
st2, by = bulk('agent_status')

# Defender
df, by = bulk('security_defender')
show('security_defender deb3 (bad)', by.get('deb3', {}).get('stdout'))
show('security_defender deb2 (good)', by.get('deb2', {}).get('stdout'))
check('Defender healthy host: no FAIL or WARN', '== summary: 0 FAIL, 0 WARN' in by['deb2']['stdout']
      and 'OK weekly scan scheduled' in by['deb2']['stdout'] and 'OK onboarded' in by['deb2']['stdout'], by['deb2']['stdout'])
d3 = by['deb3']['stdout']
check('Defender bad host: RTP off, old signatures, PUA off, no weekly scan, network protection audit',
      all(x in d3 for x in ('FAIL real-time protection off', 'FAIL signatures out_of_date', 'FAIL potentially unwanted applications: off',
                            'FAIL no scheduled scan', 'WARN network protection: audit only', 'FAIL not healthy')), d3)
check('Defender not installed is INFO', 'INFO Microsoft Defender for Endpoint (mdatp) is not installed' in by['deb4']['stdout'])
du = one('deb3', 'defender_update_definitions')
check('defender_update_definitions shows before and after', 'signatures 1.421.80.0 -> 1.421.100.0' in du.get('stdout', ''),
      du.get('stdout'))

# NGINX
site = ('server {\n    listen 8081;\n    server_name shop.lab;\n    access_log /var/log/nginx/shop.log;\n'
        '    location / { proxy_pass http://127.0.0.1:3000; }\n}\n')
w = one('deb1', 'nginx_config_write', {'file': '/etc/nginx/conf.d/shop.conf', 'content': site})
check('nginx_config_write: new proxy port saved and nginx reloaded', w.get('status') == 'succeeded'
      and 'OK saved /etc/nginx/conf.d/shop.conf and reloaded nginx' in w.get('stdout', ''), json.dumps(w)[:600])
ns = one('deb1', 'nginx_sites')
show('nginx_sites deb1', ns.get('stdout'))
check('nginx_sites lists the new port and proxy', '/etc/nginx/conf.d/shop.conf: listen 8081' in ns.get('stdout', '')
      and 'shop.conf: proxy_pass http://127.0.0.1:3000' in ns.get('stdout', ''), ns.get('stdout'))
upd = one('deb1', 'nginx_config_write', {'file': '/etc/nginx/conf.d/shop.conf', 'content': site.replace('8081', '8082')})
check('nginx_config_write keeps the previous version', 'previous version: /etc/nginx/conf.d/shop.conf.bak-' in upd.get('stdout', ''),
      upd.get('stdout'))
bad = one('deb1', 'nginx_config_write', {'file': '/etc/nginx/conf.d/shop.conf',
                                         'content': site.replace('listen 8081;', 'listen 8082;\n    no_such_directive on;')})
check('nginx -t failure is undone', bad.get('status') == 'failed' and 'change undone' in bad.get('stdout', ''), json.dumps(bad)[:600])
cur = one('deb1', 'nginx_config_read', {'file': '/etc/nginx/conf.d/shop.conf'})
check('previous file restored after the failed test', 'listen 8082;' in cur.get('stdout', '')
      and 'no_such_directive' not in cur.get('stdout', ''), cur.get('stdout'))
nf = one('deb1', 'nginx_config_write', {'file': '/etc/nginx/conf.d/broken.conf', 'content': 'server { listen 8083; nope on; }\n'})
gone = one('deb1', 'nginx_config_read', {'file': '/etc/nginx/conf.d/broken.conf'})
check('a new file that fails nginx -t is removed', nf.get('status') == 'failed' and gone.get('status') == 'failed')
esc = one('deb1', 'nginx_config_write', {'file': '/etc/nginx/conf.d/shop.conf',
                                         'content': site.replace('/var/log/nginx/shop.log', '/etc/cron.d/pwn')})
check('nginx guard refuses a log file in /etc/cron.d', esc.get('status') == 'refused'
      and 'access_log /etc/cron.d/pwn' in esc.get('error', ''), json.dumps(esc)[:400])
dis = one('deb1', 'nginx_site_disable', {'site': 'default'})
ena = one('deb1', 'nginx_site_enable', {'site': 'default'})
check('nginx site disable and enable', 'OK disabled default' in dis.get('stdout', '') and 'OK enabled default' in ena.get('stdout', ''),
      json.dumps([dis, ena])[:600])

# DNS: report, change on one host, failed change rolled back, report again
d1, by = bulk('dns_config')
show('dns_config deb1', by['deb1']['stdout'])
check('dns_config reports the plain resolv.conf and Docker DNS', all('== DNS managed by: file' in by[h]['stdout']
      and '127.0.0.11' in by[h]['stdout'] for h in FLEET), by['deb1']['stdout'])
ds = one('deb2', 'dns_set_servers', {'servers': '127.0.0.11,172.30.98.5', 'search': 'corp.example', 'test_name': 'deb3'})
show('dns_set_servers deb2', ds.get('stdout'))
check('dns_set_servers: new servers tested and applied', ds.get('status') == 'succeeded'
      and 'OK 127.0.0.11 answers for deb3' in ds.get('stdout', '') and 'OK DNS servers now: 127.0.0.11 172.30.98.5' in ds.get('stdout', ''),
      json.dumps(ds)[:800])
db = one('deb4', 'dns_set_servers', {'servers': '10.255.255.1', 'test_name': 'deb3'})
show('dns_set_servers deb4 (unreachable server)', db.get('stdout'))
check('dns_set_servers: unreachable server rolled back', db.get('status') == 'failed' and 'change undone' in db.get('stdout', '')
      and 'resolves again with the previous settings' in db.get('stdout', ''), json.dumps(db)[:800])
d2, by = bulk('dns_config')
check('DNS of deb4 unchanged after the rollback', 'effective DNS servers: 127.0.0.11' in by['deb4']['stdout'], by['deb4']['stdout'])

# Time, timezone, syslog, /etc/hosts, CA
nt = one('deb1', 'ntp_set_servers', {'servers': '172.30.98.5,ntp.example.invalid'})
show('ntp_set_servers deb1', nt.get('stdout'))
check('ntp_set_servers: chrony restarted with the new servers', nt.get('status') == 'succeeded'
      and 'OK chrony now uses: 172.30.98.5 ntp.example.invalid' in nt.get('stdout', '')
      and re.search(r'\^. 172\.30\.98\.5 ', nt.get('stdout', '')) and 'pool.ntp' not in nt.get('stdout', ''), json.dumps(nt)[:800])
nc = one('deb1', 'ntp_config')
check('ntp_config shows the new servers', '172.30.98.5' in nc.get('stdout', '') and 'chrony' in nc.get('stdout', ''), nc.get('stdout'))
tz = one('deb1', 'timezone_set', {'timezone': 'Europe/Athens'})
tz2 = one('deb1', 'timezone_set', {'timezone': 'Etc/UTC'})
check('timezone_set and back', 'OK timezone Europe/Athens' in tz.get('stdout', '') and 'EET' in tz.get('stdout', '')
      and 'OK timezone Etc/UTC (was Europe/Athens)' in tz2.get('stdout', ''), json.dumps([tz, tz2])[:600])
sl = one('deb1', 'syslog_set_target', {'target': '172.30.98.5', 'port': 6514, 'protocol': 'tcp'})
show('syslog_set_target deb1', sl.get('stdout'))
check('syslog_set_target: old forwarding commented out, new target configured', sl.get('status') == 'succeeded'
      and '90-forward.conf' in sl.get('stdout', '') and '172.30.98.5:6514' in sl.get('stdout', ''), json.dumps(sl)[:800])
he = one('deb1', 'hosts_entry_set', {'ip': '10.9.9.9', 'names': 'db1.corp,db1'})
hr = one('deb1', 'hosts_entry_remove', {'names': 'db1.corp db1'})
check('/etc/hosts entry set and removed', 'OK db1.corp -> 10.9.9.9' in he.get('stdout', '') and 'OK db1 -> 10.9.9.9' in he.get('stdout', '')
      and 'OK db1 removed from the managed block' in hr.get('stdout', ''), json.dumps([he, hr])[:700])

import datetime
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
key = ec.generate_private_key(ec.SECP256R1())
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Lab Corp Root CA')])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(7)
        .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(key, hashes.SHA256()))
pem = cert.public_bytes(serialization.Encoding.PEM).decode()
key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
ca, by = bulk('ca_trust_add', {'name': 'lab-corp-root', 'content': pem}, FLEET[:2])
show('ca_trust_add deb1', by.get('deb1', {}).get('stdout'))
check('ca_trust_add: trusted on 2 hosts', all('OK trusted: CN=Lab Corp Root CA' in by[h]['stdout'] for h in FLEET[:2]),
      json.dumps(by)[:800])
(withkey,) = asyncio.run(agent_session(token2, [('run_action', {'host': 'deb1', 'action': 'ca_trust_add',
                                                                'parameters': {'name': 'x', 'content': pem + key_pem}})]))
check('ca_trust_add refuses a private key', withkey.is_error and 'PEM certificate' in withkey.content[0].text,
      withkey.content[0].text if withkey.content else '')
cl, by = bulk('ca_trust_list')
check('ca_trust_list shows it on 2 of 4 hosts', 'Lab Corp Root CA' in by['deb1']['stdout'] and 'Lab Corp Root CA' not in by['deb3']['stdout'])
cr = one('deb2', 'ca_trust_remove', {'name': 'lab-corp-root'})
check('ca_trust_remove', 'OK removed lab-corp-root' in cr.get('stdout', ''), cr.get('stdout'))

# Fleet analysis
(an2,) = asyncio.run(agent_session(token2, [('analyze_batches', {'batch_ids': [st1['batch_id'], st2['batch_id'], df['batch_id'],
                                                                              d2['batch_id'], cl['batch_id']]})]))
an2 = sc(an2)
print('---- analyze_batches (fleet) ----')
for f in an2.get('findings', []):
    print(f"{f['severity']:6} {f['kind']:26} {','.join(f['hosts'])}  {f['title'][:140]}")
for item in an2.get('inventory', []):
    print('inventory', item['setting'], [(v['value'], v['hosts']) for v in item['values']])
inv = {i['setting']: i for i in an2.get('inventory', [])}
check('inventory: wazuh versions per host', {v['value']: v['hosts'] for v in inv.get('wazuh version', {}).get('values', [])}
      .get('4.8.1-1') == ['deb2'], json.dumps(inv.get('wazuh version')))
check('inventory: DNS servers per host', {v['value']: v['hosts'] for v in inv.get('DNS servers', {}).get('values', [])}
      .get('127.0.0.11 172.30.98.5') == ['deb2'], json.dumps(inv.get('DNS servers')))
F2 = an2.get('findings', [])
check('agent missing on deb4', any(f['kind'] == 'agent_missing' and f['hosts'] == ['deb4'] for f in F2))
check('Defender RTP off on deb3 is high', any(f['kind'] == 'flag:defender_rtp_off' and f['hosts'] == ['deb3']
                                              and f['severity'] == 'high' for f in F2))
check('no wazuh disconnected after the manager change', not any(f['kind'] == 'flag:agent_disconnected'
                                                                and set(f['hosts']) & {'deb1', 'deb2', 'deb3'}
                                                                and 'version=4.8.1-1' in f['title'] for f in F2))


# --- package mirror and proxy, TLS renewal, sysctl, logrotate, banners --------------
pr, by = bulk('pkg_repo_config')
show('pkg_repo_config deb3', by['deb3']['stdout'])
check('pkg_repo_config lists the old mirror and no proxy', all('old-mirror.invalid' in by[h]['stdout']
      and '== proxy for packages: none' in by[h]['stdout'] for h in FLEET), by['deb3']['stdout'])
mb = one('deb3', 'pkg_mirror_set', {'old_host': 'old-mirror.invalid', 'new_base': '10.255.255.1'})
show('pkg_mirror_set deb3 (unreachable mirror)', mb.get('stdout'))
check('pkg_mirror_set: unreachable mirror rolled back', mb.get('status') == 'failed' and 'change undone' in mb.get('stdout', ''),
      json.dumps(mb)[:800])
mg = one('deb3', 'pkg_mirror_set', {'old_host': 'old-mirror.invalid', 'new_base': '172.30.98.12:8088'})
show('pkg_mirror_set deb3', mg.get('stdout'))
check('pkg_mirror_set: moved to the internal mirror, fewer errors', mg.get('status') == 'succeeded'
      and 'OK old-mirror.invalid replaced by 172.30.98.12:8088' in mg.get('stdout', ''), json.dumps(mg)[:800])
fwd = 'server {\n    listen 3128;\n    location / { proxy_pass http://$http_host; }\n}\n'
fp = one('deb2', 'nginx_config_write', {'file': '/etc/nginx/conf.d/fwd-proxy.conf', 'content': fwd})
check('lab forward proxy on deb2 (nginx_config_write)', fp.get('status') == 'succeeded', json.dumps(fp)[:500])
px = one('deb3', 'pkg_proxy_set', {'proxy': 'http://172.30.98.13:3128'})
show('pkg_proxy_set deb3', px.get('stdout'))
check('pkg_proxy_set: repositories reachable through the proxy', px.get('status') == 'succeeded'
      and 'OK package repositories reachable through http://172.30.98.13:3128' in px.get('stdout', ''), json.dumps(px)[:800])
pxb = one('deb3', 'pkg_proxy_set', {'proxy': 'http://10.255.255.1:3128'})
check('pkg_proxy_set: unreachable proxy rolled back', pxb.get('status') == 'failed' and 'change undone' in pxb.get('stdout', ''),
      json.dumps(pxb)[:800])
pc = one('deb3', 'pkg_repo_config')
check('proxy still the working one after the rollback', '== proxy for packages: http://172.30.98.13:3128' in pc.get('stdout', ''),
      pc.get('stdout'))
pxr = one('deb3', 'pkg_proxy_set', {'proxy': ''})
check('pkg_proxy_set: proxy removed', pxr.get('status') == 'succeeded' and 'without a proxy' in pxr.get('stdout', ''), json.dumps(pxr)[:600])

tl = one('deb1', 'tls_cert_list')
show('tls_cert_list deb1', tl.get('stdout'))
check('tls_cert_list: lab certificate expires soon', 'WARN nginx /etc/ssl/certs/lab-web.crt: CN=web.lab' in tl.get('stdout', '')
      and 'ca-certificates.crt' not in tl.get('stdout', ''), tl.get('stdout'))
lab_key = serialization.load_pem_private_key(subprocess.run(
    ['docker', 'compose', '-f', f'{LAB}/compose.yml', 'exec', '-T', 'debian', 'cat', '/etc/ssl/private/lab-web.key'],
    capture_output=True).stdout, None)  # the lab host creates its own key at start
web_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'web.lab')])


def web_cert(k, days):
    c = (x509.CertificateBuilder().subject_name(web_name).issuer_name(web_name).public_key(k.public_key()).serial_number(days)
         .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=days))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName('web.lab')]), critical=False).sign(k, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.PEM).decode()


other = one('deb1', 'tls_cert_install', {'file': '/etc/ssl/certs/lab-web.crt', 'service': 'nginx', 'port': 8443,
                                          'content': web_cert(ec.generate_private_key(ec.SECP256R1()), 365)})
check('tls_cert_install refuses a certificate for another key', other.get('status') == 'failed'
      and 'different private key' in other.get('stdout', ''), json.dumps(other)[:600])
rn = one('deb1', 'tls_cert_install', {'file': '/etc/ssl/certs/lab-web.crt', 'service': 'nginx', 'port': 8443,
                                       'content': web_cert(lab_key, 365)})
show('tls_cert_install deb1', rn.get('stdout'))
check('tls_cert_install: renewed, nginx reloaded, port 8443 serves it', rn.get('status') == 'succeeded'
      and 'OK /etc/ssl/certs/lab-web.crt renewed' in rn.get('stdout', '') and 'OK port 8443 now serves the new certificate for web.lab' in rn.get('stdout', ''),
      json.dumps(rn)[:900])
tl2 = one('deb1', 'tls_cert_list')
check('tls_cert_list: renewed certificate is OK', 'OK nginx /etc/ssl/certs/lab-web.crt' in tl2.get('stdout', ''), tl2.get('stdout'))

sx = one('deb1', 'sysctl_set', {'name': 'net.ipv4.tcp_keepalive_time', 'value': '600'})
check('sysctl_set in an unprivileged container: refused by the kernel, nothing saved', sx.get('status') == 'failed'
      and 'nothing changed' in sx.get('stdout', ''), json.dumps(sx)[:600])
sd = one('dind1', 'sysctl_set', {'name': 'net.ipv4.tcp_keepalive_time', 'value': '600'})
show('sysctl_set dind1', sd.get('stdout'))
check('sysctl_set on dind1: set and kept', sd.get('status') == 'succeeded'
      and 'OK net.ipv4.tcp_keepalive_time = 600' in sd.get('stdout', ''), json.dumps(sd)[:800])
ss = one('dind1', 'sysctl_show', {'names': 'net.ipv4.tcp_keepalive_time,vm.swappiness'})
check('sysctl_show shows the value and the file', 'net.ipv4.tcp_keepalive_time = 600' in ss.get('stdout', '')
      and '90-subnet-whisperer.conf' in ss.get('stdout', ''), ss.get('stdout'))
su = one('dind1', 'sysctl_unset', {'name': 'net.ipv4.tcp_keepalive_time'})
check('sysctl_unset', 'OK net.ipv4.tcp_keepalive_time removed' in su.get('stdout', ''), su.get('stdout'))

lc = one('deb1', 'logrotate_config')
show('logrotate_config deb1', lc.get('stdout'))
check('logrotate_config lists rsyslog', 'rsyslog:' in lc.get('stdout', ''), lc.get('stdout'))
lt = one('deb1', 'logrotate_tune', {'file': 'rsyslog', 'rotate': 14, 'frequency': 'daily', 'max_size': '100M'})
show('logrotate_tune deb1', lt.get('stdout'))
check('logrotate_tune: rsyslog keeps 14 daily, max 100M', lt.get('status') == 'succeeded' and '+    rotate 14' in lt.get('stdout', '')
      and '+    maxsize 100M' in lt.get('stdout', ''), json.dumps(lt)[:800])
ls_ = one('deb1', 'logrotate_set', {'name': 'myapp', 'logs': '/var/log/myapp/*.log', 'rotate': 30, 'max_size': '500M'})
check('logrotate_set: new file for an application', ls_.get('status') == 'succeeded'
      and 'OK /etc/logrotate.d/myapp' in ls_.get('stdout', ''), json.dumps(ls_)[:700])
dup = one('deb1', 'logrotate_set', {'name': 'dup', 'logs': '/var/log/syslog'})
check('logrotate_set refuses logs already rotated elsewhere', dup.get('status') == 'failed'
      and 'already rotated by /etc/logrotate.d/rsyslog' in dup.get('stdout', ''), json.dumps(dup)[:600])
lr = one('deb1', 'logrotate_run', {'file': 'rsyslog'})
show('logrotate_run deb1', lr.get('stdout'))
check('logrotate_run rotates now', lr.get('status') == 'succeeded' and 'OK rotated the logs of /etc/logrotate.d/rsyslog' in lr.get('stdout', ''),
      json.dumps(lr)[:700])

bn = one('deb1', 'banner_set', {'target': 'login', 'content': 'Authorised use only.\nAll activity is logged.'})
show('banner_set deb1', bn.get('stdout'))
check('banner_set: /etc/issue and /etc/issue.net', bn.get('status') == 'succeeded' and 'OK /etc/issue updated' in bn.get('stdout', '')
      and 'OK /etc/issue.net updated' in bn.get('stdout', ''), json.dumps(bn)[:700])
(esc_,) = asyncio.run(agent_session(token2, [('run_action', {'host': 'deb1', 'action': 'banner_set',
                                                             'parameters': {'target': 'motd', 'content': 'x\x1b[2Jy'}})]))
check('banner_set refuses terminal escapes', esc_.is_error and 'plain text' in esc_.content[0].text)
bs, by = bulk('banner_show')
check('banner_show shows the new text', 'Authorised use only.' in by['deb1']['stdout'], by['deb1']['stdout'])
(an3,) = asyncio.run(agent_session(token2, [('analyze_batches', {'batch_ids': [pr['batch_id'], bs['batch_id']]})]))
inv3 = {i['setting']: i for i in sc(an3).get('inventory', [])}
print('inventory', json.dumps(inv3)[:1500])
check('inventory: banner differs on deb1, package hosts per server',
      [v['hosts'] for v in inv3.get('/etc/issue.net content (sha256)', {}).get('values', [])][-1:] == [['deb1']]
      and 'package repository hosts' in inv3, json.dumps(inv3)[:800])


# --- Red Hat family: dnf (Rocky 9), classic yum (CentOS 7), Apache ------------------
def resume_writes():
    """The admin's Resume button: this suite makes changes fail on purpose, more than the failure budget allows."""
    web.post(f'/agents/{agent2}/resume-writes', data={'csrf_token': csrf(f'/agents/{agent2}')})


resume_writes()
def sh_in(service, cmd):
    return subprocess.run(['docker', 'compose', '-f', f'{LAB}/compose.yml', 'exec', '-T', service, 'sh', '-c', cmd],
                          capture_output=True, text=True)


post('/agents/groups', {'name': 'rhel', 'description': 'Red Hat family hosts'}, '/agents/hosts')
hp = web.get('/hosts/new').text
m = re.search(r'name="groups" value="(\d+)"[^>]*>\s*<label[^>]*>\s*rhel\b', hp)
rhel_group = m.group(1) if m else re.findall(r'name="groups" value="(\d+)"', hp)[-1]
for n, ip in (('rocky', '172.30.98.16'), ('centos7', '172.30.98.17')):
    post('/agents/hosts', {'name': n, 'address': ip, 'port': '22', 'credential_set_id': cred_id, 'groups': rhel_group,
                           'enabled': 'on', 'description': 'RHEL lab host'})
detail = web.get(f'/agents/{agent2}').text
cells = re.findall(r'name="grant" value="(\d+:\d+)"[^>]*aria-label="([a-z_0-9]+) on ([^"]+)"', detail)
keep = [v for v, a, g in cells if (g == 'lab' and a in ['disk_usage', 'tail_log'] + P2 + SEC + OPS)
        or (g == 'ir' and a in IR + OPS) or (g == 'rhel' and a in OPS)]
web.post(f'/agents/{agent2}/grants', data={'csrf_token': csrf(f'/agents/{agent2}'), 'grant': keep})

for h, mirror in (('rocky', '172.30.98.16:8088'), ('centos7', '172.30.98.16:8088')):
    rc = one(h, 'pkg_repo_config')
    show(f'pkg_repo_config {h}', rc.get('stdout'))
    check(f'{h}: pkg_repo_config shows yum/dnf repositories and the old mirror', '== yum/dnf repositories' in rc.get('stdout', '')
          and 'old-mirror.invalid' in rc.get('stdout', '') and '== proxy for packages: none' in rc.get('stdout', ''), json.dumps(rc)[:800])
    mb = one(h, 'pkg_mirror_set', {'old_host': 'old-mirror.invalid', 'new_base': '10.255.255.1'})
    show(f'pkg_mirror_set {h} (unreachable)', mb.get('stdout'))
    check(f'{h}: unreachable mirror rolled back', mb.get('status') == 'failed' and 'change undone' in mb.get('stdout', ''),
          json.dumps(mb)[:900])
    after = sh_in(h, 'cat /etc/yum.repos.d/lab-app.repo').stdout
    check(f'{h}: repo file restored exactly', 'baseurl=http://old-mirror.invalid/repo/lab' in after and '10.255.255.1' not in after, after)
    mg = one(h, 'pkg_mirror_set', {'old_host': 'old-mirror.invalid', 'new_base': mirror})
    show(f'pkg_mirror_set {h}', mg.get('stdout'))
    after = sh_in(h, 'cat /etc/yum.repos.d/lab-app.repo').stdout
    check(f'{h}: moved to the internal mirror', mg.get('status') == 'succeeded' and f'baseurl=http://{mirror}/repo/lab' in after,
          json.dumps(mg)[:900] + after)
    if h == 'rocky':
        check('rocky: mirrorlist repository reported and left alone', 'mirrorlist/metalink: not changed' in mg.get('stdout', '')
              and 'mirrorlist=http://old-mirror.invalid/mirrorlist' in after, after)
    px = one(h, 'pkg_proxy_set', {'proxy': 'http://172.30.98.13:3128'})
    show(f'pkg_proxy_set {h}', px.get('stdout'))
    conf = sh_in(h, 'cat /etc/dnf/dnf.conf 2>/dev/null || cat /etc/yum.conf').stdout
    check(f'{h}: proxy set in [main] and repositories reachable through it', px.get('status') == 'succeeded'
          and 'proxy=http://172.30.98.13:3128' in conf and 'through http://172.30.98.13:3128' in px.get('stdout', ''),
          json.dumps(px)[:800] + conf)
    pxb = one(h, 'pkg_proxy_set', {'proxy': 'http://10.255.255.1:3128'})
    conf = sh_in(h, 'cat /etc/dnf/dnf.conf 2>/dev/null || cat /etc/yum.conf').stdout
    check(f'{h}: dead proxy rolled back, working proxy kept', pxb.get('status') == 'failed' and 'change undone' in pxb.get('stdout', '')
          and 'proxy=http://172.30.98.13:3128' in conf and '10.255.255.1' not in conf, json.dumps(pxb)[:800] + conf)
    pxr = one(h, 'pkg_proxy_set', {'proxy': ''})
    conf = sh_in(h, 'cat /etc/dnf/dnf.conf 2>/dev/null || cat /etc/yum.conf').stdout
    check(f'{h}: proxy removed', pxr.get('status') == 'succeeded' and 'proxy=' not in conf, json.dumps(pxr)[:600] + conf)

# Apache certificate renewal on Rocky
from cryptography.hazmat.primitives.asymmetric import rsa
shop_key = serialization.load_pem_private_key(sh_in('rocky', 'cat /etc/pki/tls/private/shop.key').stdout.encode(), None)
shop_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'shop.lab')])


def shop_cert(k, start_days, end_days, serial):
    c = (x509.CertificateBuilder().subject_name(shop_name).issuer_name(shop_name).public_key(k.public_key()).serial_number(serial)
         .not_valid_before(now + datetime.timedelta(days=start_days)).not_valid_after(now + datetime.timedelta(days=end_days))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName('shop.lab')]), critical=False).sign(k, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.PEM).decode()


tl = one('rocky', 'tls_cert_list')
show('tls_cert_list rocky', tl.get('stdout'))
check('rocky: Apache certificate found, expiring soon, CA bundle skipped', 'WARN apache /etc/pki/tls/certs/shop.crt: CN=shop.lab' in tl.get('stdout', '')
      and 'ca-bundle' not in tl.get('stdout', ''), tl.get('stdout'))
args = {'file': '/etc/pki/tls/certs/shop.crt', 'service': 'apache', 'port': 8443}
ex = one('rocky', 'tls_cert_install', dict(args, content=shop_cert(shop_key, -30, -1, 301)))
check('tls_cert_install refuses an expired certificate', ex.get('status') == 'failed' and 'has expired; nothing changed' in ex.get('stdout', ''),
      json.dumps(ex)[:600])
ok = one('rocky', 'tls_cert_install', dict(args, content=shop_cert(shop_key, -1, 365, 302)))
show('tls_cert_install rocky (Apache)', ok.get('stdout'))
check('rocky: Apache certificate renewed, configtest, graceful reload, port 8443 serves it', ok.get('status') == 'succeeded'
      and 'apache reloaded' in ok.get('stdout', '') and 'OK port 8443 now serves the new certificate for shop.lab' in ok.get('stdout', ''),
      json.dumps(ok)[:900])
tl2 = one('rocky', 'tls_cert_list')
check('rocky: renewed certificate listed as OK', 'OK apache /etc/pki/tls/certs/shop.crt' in tl2.get('stdout', ''), tl2.get('stdout'))
sh_in('rocky', 'cat /etc/pki/tls/certs/shop.crt /etc/pki/tls/private/shop.key > /etc/pki/tls/certs/combo.pem; '
               'cp /etc/pki/tls/certs/shop.crt /etc/pki/tls/certs/other.crt')
kc = one('rocky', 'tls_cert_install', {'file': '/etc/pki/tls/certs/combo.pem', 'service': 'apache', 'port': 0,
                                       'content': shop_cert(shop_key, -1, 365, 303)})
check('tls_cert_install refuses a file that holds a private key', kc.get('status') == 'failed'
      and 'also holds a private key' in kc.get('stdout', ''), json.dumps(kc)[:600])
nw = one('rocky', 'tls_cert_install', {'file': '/etc/pki/tls/certs/other.crt', 'service': 'none', 'port': 8443,
                                       'content': shop_cert(shop_key, -1, 365, 304)})
show('tls_cert_install rocky (file not served on the port)', nw.get('stdout'))
check('tls_cert_install warns when the port serves another certificate (exit 5)', nw.get('status') == 'failed'
      and nw.get('exit_status') == 5 and 'still serves another certificate' in nw.get('stdout', ''), json.dumps(nw)[:800])

# logrotate on Rocky (no rotate count in the httpd file, scripts present)
lt = one('rocky', 'logrotate_tune', {'file': 'httpd', 'rotate': 14, 'frequency': 'daily'})
show('logrotate_tune rocky', lt.get('stdout'))
lf = sh_in('rocky', 'cat /etc/logrotate.d/httpd').stdout
check('rocky: logrotate_tune adds rotate and frequency, keeps the postrotate script', lt.get('status') == 'succeeded'
      and 'rotate 14' in lf and 'daily' in lf and 'systemctl reload httpd.service' in lf and 'endscript' in lf, lf)
ls_ = one('rocky', 'logrotate_set', {'name': 'billing', 'logs': '/opt/billing/logs/*.log', 'max_size': '500M'})
lr = one('rocky', 'logrotate_run', {'file': 'billing'})
show('logrotate_run rocky', lr.get('stdout'))
check('rocky: logrotate_set and logrotate_run', ls_.get('status') == 'succeeded' and lr.get('status') == 'succeeded'
      and 'OK rotated the logs of /etc/logrotate.d/billing' in lr.get('stdout', ''), json.dumps([ls_, lr])[:900])

# sysctl: a file read later at boot overrides the managed one (net.* is per container on dind)
sh_in('dind', 'echo "net.ipv4.tcp_fin_timeout = 30" > /etc/sysctl.d/99-zz-local.conf')
so = one('dind1', 'sysctl_set', {'name': 'net.ipv4.tcp_fin_timeout', 'value': '45'})
show('sysctl_set dind1 (override warning)', so.get('stdout'))
check('sysctl_set warns about a later file setting the same key', so.get('status') == 'succeeded'
      and 'is also set in /etc/sysctl.d/99-zz-local.conf' in so.get('stdout', ''), json.dumps(so)[:700])
one('dind1', 'sysctl_unset', {'name': 'net.ipv4.tcp_fin_timeout'})
sh_in('dind', 'rm -f /etc/sysctl.d/99-zz-local.conf; sysctl -qw net.ipv4.tcp_fin_timeout=60')


# --- troubleshooting, service hardening, more investigation (checks_actions.py) ------
CHK = ['net_check', 'http_check', 'kernel_errors', 'resource_hogs', 'disk_hogs', 'service_diagnose', 'network_health',
       'security_nginx', 'security_apache', 'security_tls_ports', 'security_docker', 'security_datastores',
       'security_file_permissions', 'ir_web_attacks', 'ir_cryptominer', 'ir_process_detail', 'ir_preserve_evidence']
actions_page = web.get('/agents/actions').text
ids.update({name: aid for name, aid in re.findall(r'<td><strong>([a-z_0-9]+)</strong>[\s\S]*?/agents/actions/(\d+)/edit', actions_page)})
check('all 17 check actions seeded', set(CHK) <= set(ids), sorted(set(CHK) - set(ids)))
for name in CHK:
    enable(name)

VMDIR = os.path.join(LAB, 'vms')
VMS = {}
if USE_VMS:
    # Lab containers reach the VMs' forwarded SSH ports on the Docker host (Docker Desktop: host.docker.internal)
    vm_host = os.environ.get('E2E_VM_HOST') or subprocess.run(
        ['docker', 'compose', '-f', f'{LAB}/compose.yml', 'exec', '-T', 'debian', 'getent', 'ahostsv4', 'host.docker.internal'],
        capture_output=True, text=True).stdout.split()[0]
    VMS = {n: subprocess.run(['vagrant', 'port', n, '--guest', '22'], capture_output=True, text=True, cwd=VMDIR).stdout.strip()
           for n in ('ubu', 'rockyvm')}
    post('/agents/groups', {'name': 'vms', 'description': 'Ubuntu 24.04 and Rocky 9 VMs with systemd and SELinux'}, '/agents/hosts')
    hp = web.get('/hosts/new').text
    m = re.search(r'name="groups" value="(\d+)"[^>]*>\s*<label[^>]*>\s*vms\b', hp)
    vms_group = m.group(1) if m else re.findall(r'name="groups" value="(\d+)"', hp)[-1]
    for n, port in VMS.items():
        post('/agents/hosts', {'name': n, 'address': vm_host, 'port': port, 'credential_set_id': cred_id,
                               'groups': vms_group, 'enabled': 'on', 'description': 'VirtualBox VM'})
detail = web.get(f'/agents/{agent2}').text
cells = re.findall(r'name="grant" value="(\d+:\d+)"[^>]*aria-label="([a-z_0-9]+) on ([^"]+)"', detail)
keep = [v for v, a, g in cells if (g == 'lab' and a in ['disk_usage', 'tail_log'] + P2 + SEC + OPS + CHK)
        or (g == 'ir' and a in IR + OPS + CHK) or (g == 'rhel' and a in OPS + CHK)
        or (g == 'vms' and a in ['server_health'] + SEC + IR + OPS + CHK)]
web.post(f'/agents/{agent2}/grants', data={'csrf_token': csrf(f'/agents/{agent2}'), 'grant': keep})

# Troubleshooting on containers
nc_ = one('deb1', 'net_check', {'target': '172.30.98.16', 'port': 8443})
show('net_check deb1 -> rocky:8443', nc_.get('stdout'))
check('net_check: TCP and TLS certificate of another host', nc_.get('status') == 'succeeded'
      and 'OK TCP connection to 172.30.98.16:8443' in nc_.get('stdout', '') and 'CN=shop.lab' in nc_.get('stdout', ''), json.dumps(nc_)[:800])
nr = one('deb1', 'net_check', {'target': '172.30.98.16', 'port': 9})
nd = one('deb1', 'net_check', {'target': '10.255.255.1', 'port': 443})
nn = one('deb1', 'net_check', {'target': 'nothing.invalid', 'port': 80})
check('net_check tells refused, dropped and unresolvable apart', 'connection refused' in nr.get('stdout', '')
      and 'a firewall drops the traffic' in nd.get('stdout', '') and 'does not resolve' in nn.get('stdout', '')
      and all(x.get('status') == 'failed' for x in (nr, nd, nn)), json.dumps([nr, nd, nn])[:900])
(bad_t,) = asyncio.run(agent_session(token2, [('run_action', {'host': 'deb1', 'action': 'net_check',
                                                              'parameters': {'target': 'x;id', 'port': 80}})]))
check('net_check refuses a target with shell characters', bad_t.is_error)
hc = one('rocky', 'http_check', {'url': 'http://127.0.0.1:8088/repo/'})
check('http_check: status and timings', hc.get('status') == 'succeeded' and 'OK HTTP 200' in hc.get('stdout', '')
      and 'first byte' in hc.get('stdout', ''), json.dumps(hc)[:600])
sh_in('debian', 'dd if=/dev/zero of=/var/tmp/held.bin bs=1M count=24 2>/dev/null; '
              '(nohup sh -c "exec 3</var/tmp/held.bin; sleep 900" >/dev/null 2>&1 &); sleep 1; rm -f /var/tmp/held.bin')
dh = one('deb1', 'disk_hogs', {'path': '/var', 'min_size_mb': 1})
show('disk_hogs deb1', dh.get('stdout'))
check('disk_hogs: finds a deleted file still held open', dh.get('status') == 'succeeded'
      and re.search(r'WARN +2\d\.\d MB held by pid \d+ \(sleep\): /var/tmp/held.bin', dh.get('stdout', '')), dh.get('stdout'))
sh_in('debian', 'pkill -f "sleep 900"')
(bad_p,) = asyncio.run(agent_session(token2, [('run_action', {'host': 'deb1', 'action': 'disk_hogs',
                                                              'parameters': {'path': '/var/../etc'}})]))
check('disk_hogs refuses paths outside the data folders', bad_p.is_error)
sd = one('deb1', 'service_diagnose', {'service': 'nginx'})
check('service_diagnose without systemd: status and nginx -t', sd.get('status') == 'succeeded'
      and 'test is successful' in sd.get('stdout', ''), json.dumps(sd)[:600])
rh, by = bulk('resource_hogs')
nh, by2 = bulk('network_health')
check('resource_hogs and network_health on the fleet', all(by[h]['status'] == 'succeeded' and '== top CPU' in by[h]['stdout']
      and by2[h]['status'] == 'succeeded' and '== DNS servers' in by2[h]['stdout'] for h in FLEET), json.dumps(by)[:600])

# Hardening checks on containers
sn = one('deb1', 'security_nginx')
show('security_nginx deb1', sn.get('stdout'))
check('security_nginx: old TLS versions in the configuration, server_tokens, summary', sn.get('status') == 'succeeded'
      and 'FAIL old TLS versions enabled' in sn.get('stdout', '') and 'WARN server_tokens is not off' in sn.get('stdout', '')
      and '== summary:' in sn.get('stdout', ''), sn.get('stdout'))
tp = one('deb1', 'security_tls_ports')
show('security_tls_ports deb1', tp.get('stdout'))
check('security_tls_ports: what the port really accepts (OpenSSL 3 refuses TLS 1.0/1.1)', tp.get('status') == 'succeeded'
      and 'OK port 8443 (nginx) TLS versions: TLS1.2 TLS1.3' in tp.get('stdout', '') and 'REC\ttls_port\tport=8443' in tp.get('stdout', ''),
      tp.get('stdout'))
sa = one('rocky', 'security_apache')
show('security_apache rocky', sa.get('stdout'))
check('security_apache: ServerTokens, TraceEnable, Indexes, key permissions', sa.get('status') == 'succeeded'
      and 'WARN ServerTokens' in sa.get('stdout', '') and 'WARN TraceEnable' in sa.get('stdout', '')
      and 'WARN Options Indexes' in sa.get('stdout', '') and 'OK private key /etc/pki/tls/private/shop.key permissions 600' in sa.get('stdout', ''),
      sa.get('stdout'))
sa7 = one('centos7', 'security_apache')
check('security_apache on CentOS 7: mod_info and mod_userdir', 'WARN mod_info is loaded' in sa7.get('stdout', '')
      and 'WARN mod_userdir is loaded' in sa7.get('stdout', ''), sa7.get('stdout'))
sh_in('dind', 'docker run -d --name risky --privileged --cap-add SYS_ADMIN -v /var/run/docker.sock:/var/run/docker.sock '
              '-v /etc:/host-etc -p 6380:6379 alpine:3.20 sleep 900')
sk = one('dind1', 'security_docker')
show('security_docker dind1', sk.get('stdout'))
check('security_docker: privileged, SYS_ADMIN, Docker socket, database port', sk.get('status') == 'succeeded'
      and 'FAIL risky runs privileged' in sk.get('stdout', '') and 'FAIL risky has capability SYS_ADMIN' in sk.get('stdout', '')
      and 'FAIL risky has the Docker socket mounted' in sk.get('stdout', '') and 'OK app-web-1' in sk.get('stdout', ''),
      sk.get('stdout'))
sh_in('dind', 'docker rm -f risky')
sh_in('deb3', 'mkdir -p /etc/redis /etc/postgresql/16/main; printf "bind 0.0.0.0\\nprotected-mode no\\n" > /etc/redis/redis.conf; '
              'printf "local all postgres peer\\nhost all all 0.0.0.0/0 trust\\n" > /etc/postgresql/16/main/pg_hba.conf; '
              '(nohup nc -l -p 6379 >/dev/null 2>&1 &); sleep 1')
ds = one('deb3', 'security_datastores')
show('security_datastores deb3', ds.get('stdout'))
check('security_datastores: Redis without password on the network, pg_hba trust', ds.get('status') == 'succeeded'
      and 'FAIL reachable from the network WITHOUT a password' in ds.get('stdout', '')
      and 'trust (no password)' in ds.get('stdout', '') and '== summary: 2 FAIL' in ds.get('stdout', ''), ds.get('stdout'))
sh_in('deb3', 'pkill -f "nc -l"; rm -rf /etc/redis /etc/postgresql')
fp_ = one('deb2', 'security_file_permissions')
check('security_file_permissions runs and stays off protected files', fp_.get('status') == 'succeeded'
      and 'OK /etc/passwd 644' in fp_.get('stdout', '') and 'shadow' not in fp_.get('stdout', ''), fp_.get('stdout'))

# Investigation: web attacks against two servers from one address, a miner, evidence
for tgt in ('172.30.98.12', '172.30.98.13'):
    sh_in('rocky', f'for u in "/?id=1%27%20OR%20%271%27=%271" "/?q=1%20UNION%20SELECT%20pw%20FROM%20users" "/../../etc/passwd" '
                   f'"/.env" "/.git/config" "/uploads/x.php?cmd=id"; do curl -s -o /dev/null "http://{tgt}$u"; done; '
                   f'curl -s -o /dev/null -A "sqlmap/1.7" http://{tgt}/; '
                   f'for i in $(seq 60); do curl -s -o /dev/null -X POST http://{tgt}/wp-login.php; done')
wa, by = bulk('ir_web_attacks', {'days': 1}, ['deb1', 'deb2'])
show('ir_web_attacks deb1', by['deb1']['stdout'])
check('ir_web_attacks: SQL injection answered 2xx is FAIL, brute force, REC records',
      all('FAIL sql_injection' in by[h]['stdout'] and re.search(r'WARN login brute force: [1-9][0-9]+ POSTs', by[h]['stdout'])
          and 'REC\twebattack\tip=172.30.98.16' in by[h]['stdout'] for h in ('deb1', 'deb2')), by['deb1']['stdout'])
(anw,) = asyncio.run(agent_session(token2, [('analyze_batches', {'batch_ids': [wa['batch_id']]})]))
kinds = {f['kind']: f for f in sc(anw).get('findings', [])}
print('webattack findings', json.dumps(kinds)[:1200])
check('analyze_batches: the same address attacked both web servers, and an attack was answered',
      kinds.get('web_attack_multi_host', {}).get('hosts') == ['deb1', 'deb2'] and 'web_attack_answered' in kinds,
      json.dumps(kinds)[:900])
sh_in('deb3', 'cp /bin/sleep /tmp/xmrig; (nohup bash -c "exec -a xmrig /tmp/xmrig 900" >/dev/null 2>&1 &); sleep 1')
cm = one('deb3', 'ir_cryptominer')
show('ir_cryptominer deb3', cm.get('stdout'))
check('ir_cryptominer: miner process found', 'FAIL miner process pid' in cm.get('stdout', '')
      and 'REC\tminer\tkind=process' in cm.get('stdout', ''), cm.get('stdout'))
mpid = sh_in('deb3', 'pgrep -f "xmrig 900" | head -n 1').stdout.strip()
pd = one('deb3', 'ir_process_detail', {'pid': int(mpid or 1)})
show('ir_process_detail deb3', pd.get('stdout'))
check('ir_process_detail: hash, not packaged, temporary folder', 'WARN runs from a temporary or hidden folder' in pd.get('stdout', '')
      and 'WARN program does not belong to any installed package' in pd.get('stdout', '') and 'sha256: ' in pd.get('stdout', ''),
      pd.get('stdout'))
sh_in('deb3', 'pkill -f "xmrig 900"; rm -f /tmp/xmrig')
ev = one('deb3', 'ir_preserve_evidence')
show('ir_preserve_evidence deb3', ev.get('stdout'))
evf = re.search(r'file=(\S+)\tsha256=([0-9a-f]{64})', ev.get('stdout', ''))
evc = sh_in('deb3', f'sha256sum {evf.group(1)}; stat -c %a {evf.group(1)}; tar -xzOf {evf.group(1)} --wildcards "*/03-process-exe.txt" | head -n 3'
            ).stdout if evf else ''
check('ir_preserve_evidence: archive root-only, hash matches, running programs hashed', ev.get('status') == 'succeeded'
      and evf and evf.group(2) in evc and '\n600\n' in evc, json.dumps(ev)[:600] + evc)

# --- Docker Swarm, Java and Python troubleshooting (apps_actions.py) ----------------------
setup = subprocess.run([f'{LAB}/hosts/swarm/setup.sh', f'{LAB}/compose.yml'], capture_output=True, text=True, timeout=900)
check('swarm lab built (3 nodes, problem services, a JVM in a container)', 'swarm ready' in setup.stdout,
      setup.stdout[-400:] + setup.stderr[-400:])
APPS = ['swarm_status', 'swarm_services', 'swarm_service_tasks', 'swarm_service_logs', 'swarm_capacity', 'swarm_network',
        'java_processes', 'java_health', 'java_threads', 'java_heap_histogram',
        'python_processes', 'python_errors', 'python_stack', 'python_env_check']
actions_page = web.get('/agents/actions').text
ids.update({name: aid for name, aid in re.findall(r'<td><strong>([a-z_0-9]+)</strong>[\s\S]*?/agents/actions/(\d+)/edit', actions_page)})
check('all 14 Swarm, Java and Python actions seeded', set(APPS) <= set(ids), sorted(set(APPS) - set(ids)))
for name in APPS:
    enable(name)
for name, address in (('apps1', '172.30.98.20'), ('swarm1', '172.30.98.21'), ('swarm3', '172.30.98.23')):
    post('/agents/hosts', {'name': name, 'address': address, 'port': '22', 'credential_set_id': cred_id,
                           'groups': group_id, 'enabled': 'on', 'description': 'apps lab'})
detail = web.get(f'/agents/{agent2}').text
cells = re.findall(r'name="grant" value="(\d+:\d+)"[^>]*aria-label="([a-z_0-9]+) on ([^"]+)"', detail)
keep = [v for v, a, g in cells if (g == 'lab' and a in ['disk_usage', 'tail_log'] + P2 + SEC + OPS + CHK + APPS)
        or (g == 'ir' and a in IR + OPS + CHK) or (g == 'rhel' and a in OPS + CHK)
        or (g == 'vms' and a in ['server_health'] + SEC + IR + OPS + CHK)]
web.post(f'/agents/{agent2}/grants', data={'csrf_token': csrf(f'/agents/{agent2}'), 'grant': keep})


def out(r):
    return r.get('stdout', '') or json.dumps(r)[:600]


ss_ = one('swarm1', 'swarm_status')
show('swarm_status swarm1', out(ss_))
check('swarm_status: nodes, even number of managers, services not running, failed tasks',
      'OK nodes: 3 of 3 ready' in out(ss_) and 'WARN 2 managers is an even number' in out(ss_)
      and 'WARN services: 2 of 5 fully running' in out(ss_) and 'failed or rejected tasks' in out(ss_), out(ss_))
check('swarm_status on a worker points to the managers', 'this node is a worker' in out(one('swarm3', 'swarm_status')))
sv_ = one('swarm1', 'swarm_services')
show('swarm_services', out(sv_))
check('swarm_services: down services and why', 'OK web: 3/3 running' in out(sv_)
      and 'FAIL api: 0 of 2 running' in out(sv_) and 'scheduling constraints not satisfied' in out(sv_)
      and 'non-zero exit (3)' in out(sv_) and 'insufficient resources' in out(sv_), out(sv_))
tk_ = one('swarm1', 'swarm_service_tasks', {'service': 'crashy'})
show('swarm_service_tasks crashy', out(tk_))
check('swarm_service_tasks: restart loop and exit code grouped, with a hint', 'keeps restarting' in out(tk_)
      and 'non-zero exit (3)' in out(tk_) and 'swarm_service_logs' in out(tk_), out(tk_))
hg_ = one('swarm1', 'swarm_service_tasks', {'service': 'hog'})
check('swarm_service_tasks: unplaceable task explained', 'insufficient resources' in out(hg_)
      and 'MemoryBytes' in out(hg_) and 'see swarm_capacity' in out(hg_), out(hg_))
lg_ = one('swarm1', 'swarm_service_logs', {'service': 'chatty', 'minutes': 30})
check('swarm_service_logs: errors from all replicas grouped', 'payment gateway timed out' in out(lg_)
      and 'chatty.1@' in out(lg_) and 'chatty.2@' in out(lg_), out(lg_))
cp_ = one('swarm1', 'swarm_capacity')
show('swarm_capacity', out(cp_))
check('swarm_capacity: what cannot be placed and why', 'FAIL hog: 1 task(s) cannot be placed' in out(cp_)
      and 'memory 900.0G' in out(cp_) and 'have no reservations' in out(cp_), out(cp_))
nw_ = one('swarm1', 'swarm_network')
check('swarm_network: node ports and overlay networks', 'TCP 2377 reachable' in out(nw_)
      and 'TCP 7946 reachable' in out(nw_) and 'overlay ingress' in out(nw_), out(nw_))
bad = asyncio.run(agent_session(token2, [('run_action', {'host': 'swarm1', 'action': 'swarm_service_tasks',
                                                          'parameters': {'service': 'web; id'}})]))[0]
check('swarm_service_tasks refuses a service name with shell characters', bad.is_error)

# Java: on a server (JDK 17, as user app) and in a container (Java 21, through docker exec)
jp_ = one('apps1', 'java_processes')
show('java_processes apps1', out(jp_))
check('java_processes: JVM, heap setting, password masked', 'JVM' in out(jp_) and 'max 96M (-Xmx)' in out(jp_)
      and 'Lab-Secret-1' not in out(jp_), out(jp_))
jh_ = one('apps1', 'java_health', {'seconds': 5})
show('java_health apps1', out(jh_))
check('java_health: GC overhead, full heap, OutOfMemoryError in the log', 'of the time in GC' in out(jh_)
      and 'FAIL the JVM spends' in out(jh_) and 'OutOfMemoryError: Java heap space' in out(jh_), out(jh_))
jt_ = one('apps1', 'java_threads')
show('java_threads apps1', out(jt_))
check('java_threads: deadlock and lock contention found', 'FAIL deadlock' in out(jt_) and '"order-worker"' in out(jt_)
      and 'held by "cache-refresher"' in out(jt_), out(jt_))
check('java_heap_histogram: biggest classes', 'INFO total:' in out(one('apps1', 'java_heap_histogram', {'top': 5})))
jc_ = one('swarm1', 'java_processes')
check('java_processes: JVM in a container with -Xmx equal to its memory limit', 'in container orders' in out(jc_)
      and 'FAIL -Xmx 160M is not below the memory limit 160M' in out(jc_), out(jc_))
check('java_threads in a container (docker exec, Java 21)',
      'FAIL deadlock' in out(one('swarm1', 'java_threads', {'target': 'orders'})))

# Python: gunicorn app with errors, worker timeouts, a thread stuck on a lock, a broken dependency
pp_ = one('apps1', 'python_processes')
show('python_processes apps1', out(pp_))
check('python_processes: gunicorn, workers, virtualenv', 'gunicorn' in out(pp_) and '2 worker(s)' in out(pp_)
      and 'virtualenv /opt/pyapp/venv' in out(pp_), out(pp_))
pe_ = one('apps1', 'python_errors', {'source': '/var/log/pyapp/error.log'})
show('python_errors apps1', out(pe_))
check('python_errors: tracebacks grouped by the app line, worker timeouts, hints',
      'ConnectionRefusedError at pyapp/app.py:' in out(pe_) and 'ValueError at pyapp/app.py:' in out(pe_)
      and 'WORKER TIMEOUT' in out(pe_) and 'net_check' in out(pe_), out(pe_))
check('python_errors refuses a file outside the allowed folders', asyncio.run(agent_session(token2, [
    ('run_action', {'host': 'apps1', 'action': 'python_errors', 'parameters': {'source': '/etc/shadow'}})]))[0].is_error)
pk_ = one('apps1', 'python_stack')
show('python_stack apps1', out(pk_))
check('python_stack: py-spy shows the thread stuck on a lock', '_refresh (app.py' in out(pk_), out(pk_))
pv_ = one('apps1', 'python_env_check', {'target': '/opt/pyapp/venv'})
check('python_env_check: missing dependencies found', 'requests 2.32.3 requires urllib3' in out(pv_)
      and 'Flask 3.0.3' in out(pv_), out(pv_))

# A worker node goes down, then a manager: quorum is lost
sh = ['docker', 'compose', '-f', f'{LAB}/compose.yml']
subprocess.run(sh + ['stop', 'swarm3'], capture_output=True)
for _ in range(40):
    if 'FAIL nodes: 2 of 3 ready' in out(one('swarm1', 'swarm_status')):
        break
    time.sleep(3)
ss_ = one('swarm1', 'swarm_status')
check('swarm_status: a node that is down', 'is Down' in out(ss_), out(ss_))
check('swarm_network: the down node is not reachable', 'TCP 7946 not reachable' in out(one('swarm1', 'swarm_network')))
subprocess.run(sh + ['stop', 'swarm2'], capture_output=True)
for _ in range(40):
    ss_ = one('swarm1', 'swarm_status')
    if 'quorum lost' in out(ss_) or 'does not answer' in out(ss_):
        break
    time.sleep(3)
show('swarm_status after a manager stopped', out(ss_))
check('swarm_status: quorum lost', 'quorum lost' in out(ss_) or 'quorum is lost' in out(ss_), out(ss_))

# --- Staged rollout of write actions (server-side canary, waves and failure budget) ------
resume_writes()
SERVICE = {'deb1': 'debian', 'deb2': 'deb2', 'deb3': 'deb3', 'deb4': 'deb4'}
before = {h: sh_in(SERVICE[h], 'cat /etc/resolv.conf').stdout for h in FLEET}
sr, by = bulk('dns_set_servers', {'servers': '10.255.255.1', 'test_name': 'deb3'}, FLEET)
show('staged rollout: dead DNS server on the fleet', json.dumps(sr.get('rollout')) + '\n' + json.dumps(sr.get('summary')))
after = {h: sh_in(SERVICE[h], 'cat /etc/resolv.conf').stdout for h in FLEET}
check('staged rollout: the canary failed, so deb3 and deb4 were never touched',
      sr.get('rollout', {}).get('stopped') and sr['rollout']['canary'] == ['deb1', 'deb2']
      and [by[h]['status'] for h in FLEET] == ['failed', 'failed', 'skipped', 'skipped']
      and 'canary hosts did not all succeed' in by['deb3'].get('error', '') and after == before,
      json.dumps(sr)[:1200])
ok_, by = bulk('hosts_entry_set', {'ip': '10.9.9.8', 'names': 'staged.corp.lan'}, FLEET)
check('staged rollout: canary succeeded, then the remaining wave', ok_.get('summary') == {'succeeded': 4}
      and ok_.get('rollout', {}).get('waves_run') == 2 and not ok_['rollout']['stopped'], json.dumps(ok_)[:900])
bulk('hosts_entry_remove', {'names': 'staged.corp.lan'}, FLEET)
rd = (asyncio.run(agent_session(token2, [('run_action_on_hosts', {'action': 'dns_config', 'hosts': FLEET})])))[0]
check('read actions are not staged', 'rollout' not in sc(rd) and sc(rd).get('summary') == {'succeeded': 4}, json.dumps(sc(rd))[:400])
for _ in range(3):  # two failures above, three more reach the budget of 5
    one('deb4', 'dns_set_servers', {'servers': '10.255.255.1', 'test_name': 'deb3'})
(paused_,) = asyncio.run(agent_session(token2, [('run_action', {'host': 'deb4', 'action': 'dns_set_servers', 'parameters':
                                                               {'servers': '127.0.0.11', 'test_name': 'deb3'}})]))
check('failure budget: after 5 failed changes the action is paused for the agent', paused_.is_error
      and 'dns_set_servers is paused for this agent' in paused_.content[0].text, str(paused_.content)[:400])
page = web.get(f'/agents/{agent2}').text
check('the agent page shows the paused action', 'Write actions paused' in page and 'dns_set_servers' in page)
resume_writes()
again = one('deb4', 'dns_set_servers', {'servers': '127.0.0.11', 'test_name': 'deb3'})
check('after Resume the action runs again', again.get('status') == 'succeeded', json.dumps(again)[:600])

# --- more_actions.py, and the protections for changes ----------------------------------------
resume_writes()
MORE_READ = ['log_search', 'journal_search', 'recent_changes', 'io_pressure', 'storage_health', 'path_trace',
             'timer_status', 'postgres_health', 'mysql_health', 'redis_health', 'docker_inspect', 'docker_disk_usage',
             'docker_events', 'security_sudoers', 'security_patch_status', 'security_secrets_exposure',
             'security_boot_integrity', 'config_fingerprint', 'ir_ioc_search', 'ir_file_detail', 'ir_timeline',
             'ir_rootkit_checks', 'ir_audit_search', 'ir_lateral_movement', 'ir_user_activity']
MORE_CHANGE = ['service_reload', 'journal_vacuum', 'ir_process_control', 'ir_quarantine_file', 'ir_restore_file']
MORE = MORE_READ + MORE_CHANGE
actions_page = web.get('/agents/actions').text
ids.update({name: aid for name, aid in re.findall(r'<td><strong>([a-z_0-9]+)</strong>[\s\S]*?/agents/actions/(\d+)/edit', actions_page)})
check('all 30 actions of more_actions.py seeded', set(MORE) <= set(ids), sorted(set(MORE) - set(ids)))
for name in MORE:
    enable(name)
check('a critical action keeps its risk when saved through the UI',
      '<option value="critical" selected' in web.get(f"/agents/actions/{ids['ir_process_control']}/edit").text)
USED = MORE + ['hosts_entry_set', 'hosts_entry_remove', 'dns_config', 'net_check', 'sysctl_show', 'ir_ssh_keys']
detail = web.get(f'/agents/{agent2}').text
cells = re.findall(r'name="grant" value="(\d+:\d+)"\s+(checked)?\s*aria-label="([a-z_0-9]+) on ([^"]+)"', detail)
keep = [v for v, on, a, g in cells if on or (a in USED and g in ('lab', 'ir', 'rhel', 'vms'))]
web.post(f'/agents/{agent2}/grants', data={'csrf_token': csrf(f'/agents/{agent2}'), 'grant': keep})


def call(tool, args):
    (r,) = asyncio.run(agent_session(token2, [(tool, args)]))
    return r


# The database host: a session that holds a lock, one that waits for it, and a long MariaDB statement.
# They are looked at further down, once the statement has run for more than a minute.
post('/agents/hosts', {'name': 'db1', 'address': '172.30.98.18', 'port': '22', 'credential_set_id': cred_id,
                       'groups': group_id, 'enabled': 'on', 'description': 'PostgreSQL, MariaDB and Redis'})
sh_in('db', '''su postgres -c "psql -q -c 'create table if not exists t(i int); insert into t values (4242)'"
(su postgres -c "psql -q -c 'begin; lock table t in access exclusive mode; select pg_sleep(900)'" >/dev/null 2>&1 &)
sleep 1; (su postgres -c "psql -q -c 'select * from t'" >/dev/null 2>&1 &)
(mariadb -e "select sleep(900)" >/dev/null 2>&1 &)
redis-cli set labkey labvalue4242 >/dev/null; sleep 1''')
db_t0 = time.time()


def refusal(r):
    return r.content[0].text if r.is_error and r.content else ''


def analysis(batch_ids):
    return sc(call('analyze_batches', {'batch_ids': batch_ids, 'min_hosts': 3}))


# Every read action that needs no value, on Debian 12, Rocky 9 and CentOS 7
EVERY = ['deb1', 'deb3', 'rocky', 'centos7']
NOARG = ['recent_changes', 'io_pressure', 'storage_health', 'timer_status', 'postgres_health', 'mysql_health',
         'redis_health', 'security_sudoers', 'security_patch_status', 'security_secrets_exposure',
         'security_boot_integrity', 'config_fingerprint', 'ir_rootkit_checks', 'ir_lateral_movement']
bad, outs = {}, {}
for name in NOARG:
    r, by = bulk(name, hosts=EVERY)
    outs[name] = by
    wrong = [(h, x['status'], x.get('error'), (x.get('stderr') or '')[-300:]) for h, x in by.items() if x['status'] != 'succeeded']
    if wrong or len(by) != len(EVERY):
        bad[name] = wrong or r
check('14 read actions of more_actions.py succeed on Debian 12, Rocky 9 and CentOS 7', not bad, json.dumps(bad)[:3000])
noise = {f'{n}@{h}': x['stderr'][-200:] for n, by in outs.items() for h, x in by.items()
         if re.search(r'syntax error|not found|unexpected|invalid option|unrecognized', x.get('stderr') or '')}
check('and print no shell or tool errors', not noise, json.dumps(noise)[:3000])
sud = one('deb1', 'security_sudoers')
show('security_sudoers deb1', sud.get('stdout'))
check('security_sudoers: full root for ops, REC sudo records', 'ops ALL=(ALL) ALL: full root for ops' in sud.get('stdout', '')
      and 'REC\tsudo\twho=ops' in sud.get('stdout', ''), sud.get('stdout'))
pat = outs['security_patch_status']
check('security_patch_status: release and patch record on each family', 'REC\tpatch\tkernel=' in pat['rocky']['stdout']
      and 'release=debian 12' in pat['deb1']['stdout'] and 'release=centos 7' in pat['centos7']['stdout']
      and 'FAIL CentOS Linux 7' in pat['centos7']['stdout'], json.dumps({h: x['stdout'][-400:] for h, x in pat.items()}))

# Logs: the brute force lines on deb3, never this action's own sudo line; paths outside /var/log refused
lg = one('deb3', 'log_search', {'file': '/var/log/auth.log', 'text': '198.51.100.7'})
show('log_search deb3', lg.get('stdout'))
check('log_search finds the 8 brute force lines and not its own command', 'INFO 8 matching lines' in lg.get('stdout', '')
      and 'Accepted password for root from 198.51.100.7' in lg.get('stdout', '') and 'COMMAND=' not in lg.get('stdout', ''),
      lg.get('stdout'))
lg2 = one('deb3', 'log_search', {'file': '/var/log/auth.log', 'text': '198.51.100.7'})
check('log_search gives the same count when run again', 'INFO 8 matching lines' in lg2.get('stdout', ''), lg2.get('stdout'))
for path in ('/etc/passwd', '/var/log/../../etc/passwd'):
    r = call('run_action', {'host': 'deb3', 'action': 'log_search', 'parameters': {'file': path, 'text': 'root'}})
    check(f'log_search refuses {path}', r.is_error, str(r.content)[:300])
js = one('deb1', 'journal_search', {})
check('journal_search without a journal says where to look', js.get('status') == 'failed'
      and 'no systemd journal: use log_search' in js.get('stdout', ''), json.dumps(js)[:400])
pt = one('deb1', 'path_trace', {'target': '172.30.98.10'})
show('path_trace deb1', pt.get('stdout'))
check('path_trace to a lab host', pt.get('status') == 'succeeded' and '172.30.98.10' in pt.get('stdout', ''), json.dumps(pt)[:600])

# Docker
di = one('dind1', 'docker_inspect', {'container': 'app-sick-1'})
show('docker_inspect dind1', di.get('stdout'))
dd, de = one('dind1', 'docker_disk_usage'), one('dind1', 'docker_events', {'hours': 2})
check('docker_inspect, docker_disk_usage and docker_events on the Docker host', all(x.get('status') == 'succeeded' for x in (di, dd, de))
      and 'compose project: app service: sick' in di.get('stdout', '') and 'health: unhealthy' in di.get('stdout', '') and '<no value>' not in di.get('stdout', '') + de.get('stdout', ''),
      json.dumps([x.get('stdout') or x for x in (di, dd, de)])[:2500])

# Configuration drift: one host with a changed sshd_config stands out in the inventory
sh_in('deb4', "cp -p /etc/ssh/sshd_config /tmp/sshd_config.lab; echo 'X11Forwarding yes' >> /etc/ssh/sshd_config; "
              "echo '# only a comment' >> /etc/login.defs")
cf, by = bulk('config_fingerprint', hosts=FLEET)
an_cf = analysis([cf.get('batch_id')])
sh_in('deb4', 'cat /tmp/sshd_config.lab > /etc/ssh/sshd_config; rm -f /tmp/sshd_config.lab; sed -i "/^# only a comment$/d" /etc/login.defs')
inv = {i['setting']: i['values'] for i in an_cf.get('inventory', [])}
ssh_inv = inv.get('/etc/ssh/sshd_config settings (sha256)', [])
check('config_fingerprint: the host with a changed sshd_config stands out', [v['count'] for v in ssh_inv] == [3, 1]
      and ssh_inv[1]['hosts'] == ['deb4'], json.dumps(ssh_inv))
check('config_fingerprint: a change in comments only is not drift', len(inv.get('/etc/login.defs settings (sha256)', [])) == 1,
      json.dumps(inv.get('/etc/login.defs settings (sha256)')))
check('config_fingerprint prints hashes, never content', 'PermitRootLogin' not in json.dumps(by) and 'X11Forwarding' not in json.dumps(by))

# Indicators: an address and a program hash from deb3, searched on all investigation hosts
IRH = ['deb2', 'deb3', 'deb4']
io, by = bulk('ir_ioc_search', {'kind': 'address', 'value': '198.51.100.7'}, IRH)
show('ir_ioc_search address', '\n'.join(f"{h}: {x.get('stdout', '')[:500]}" for h, x in by.items()))
check('ir_ioc_search: the attacker address is found on deb3 only (sudo logging the search is not a match)',
      'FAIL log /var/log/auth.log' in by['deb3'].get('stdout', '') and all('OK no trace of address' in by[h].get('stdout', '')
                                                                         for h in ('deb2', 'deb4')), json.dumps(by)[:1500])
io2, by2 = bulk('ir_ioc_search', {'kind': 'address', 'value': '198.51.100.7'}, IRH)
check('ir_ioc_search: still clean on the other hosts when run again', all('OK no trace of address' in by2[h].get('stdout', '')
                                                                        for h in ('deb2', 'deb4')), json.dumps(by2)[:1500])
implant = sh_in('deb3', "for d in /proc/[0-9]*; do grep -qa 4444 $d/cmdline 2>/dev/null && [ \"$(cat $d/comm)\" != sh ] && "
                        "echo ${d#/proc/} $(sha256sum $d/exe | cut -d' ' -f1); done | head -n 1").stdout.split()
check('lab: the implant runs on deb3', len(implant) == 2, str(implant))
ipid, isha = (int(implant[0]), implant[1]) if len(implant) == 2 else (2, '0' * 64)
ih, byh = bulk('ir_ioc_search', {'kind': 'sha256', 'value': isha}, IRH)
show('ir_ioc_search sha256 deb3', byh['deb3'].get('stdout'))
check('ir_ioc_search: the hash of the implant matches the running program on deb3 only',
      'FAIL running program' in byh['deb3'].get('stdout', '') and 'OK no trace' in byh['deb2'].get('stdout', ''), json.dumps(byh)[:1500])
an_io = analysis([io.get('batch_id'), ih.get('batch_id')])
iocs = [f for f in an_io.get('findings', []) if f['kind'] == 'flag:ioc_match']
check('analyze_batches: ioc_match findings are high and name deb3 only', iocs and all(f['severity'] == 'high'
      and f['hosts'] == ['deb3'] for f in iocs), json.dumps(an_io.get('findings'))[:1500])
r = call('run_action', {'host': 'deb3', 'action': 'ir_ioc_search', 'parameters': {'kind': 'text', 'value': 'x; id'}})
check('ir_ioc_search refuses a value with shell characters', r.is_error, str(r.content)[:300])

fd = one('deb3', 'ir_file_detail', {'file': '/usr/bin/w'})
show('ir_file_detail deb3 /usr/bin/w', fd.get('stdout'))
check('ir_file_detail: the trojaned program differs from its package', 'belongs to package procps' in fd.get('stdout', '')
      and 'FAIL it differs from the file the package installed' in fd.get('stdout', '') and 'sha256: ' in fd.get('stdout', ''),
      json.dumps(fd)[:900])
r = call('run_action', {'host': 'deb3', 'action': 'ir_file_detail', 'parameters': {'file': '/etc/shadow'}})
check('ir_file_detail: the deny policy still protects /etc/shadow', r.is_error or sc(r).get('status') == 'refused', str(r.content)[:300])
tl = one('deb3', 'ir_timeline', {'from_hours_ago': 6, 'to_hours_ago': 0})
show('ir_timeline deb3', tl.get('stdout'))
check('ir_timeline: the planted persistence files are on the timeline', '/etc/cron.d/sysupd' in tl.get('stdout', '')
      and '/etc/systemd/system/dbus-helper.service' in tl.get('stdout', ''), json.dumps(tl)[:900])
tb = one('deb3', 'ir_timeline', {'from_hours_ago': 1, 'to_hours_ago': 5})
check('ir_timeline: a period that ends before it starts fails with an explanation', tb.get('status') == 'failed'
      and 'from_hours_ago must be larger' in tb.get('stdout', ''), json.dumps(tb)[:400])
ua = one('deb3', 'ir_user_activity', {'user': 'sysupd'})
show('ir_user_activity deb3 sysupd', ua.get('stdout'))
check('ir_user_activity: the backdoor account, its groups and sudo rights', ua.get('status') == 'succeeded'
      and 'uid 1500' in ua.get('stdout', '') and re.search(r'groups: .*\bsudo\b', ua.get('stdout', ''))
      and '$' not in ua.get('stdout', '').split('== what the account may run')[0], json.dumps(ua)[:900])
au = one('deb3', 'ir_audit_search', {'what': 'logins'})
check('ir_audit_search without auditd says so', au.get('status') == 'succeeded' and 'auditd is not installed' in au.get('stdout', ''),
      json.dumps(au)[:400])

# Lateral movement: a private key on deb2 that deb4 accepts
sh_in('deb2', "mkdir -p /root/.ssh && chmod 700 /root/.ssh && rm -f /root/.ssh/id_lab* && ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_lab")
pub = sh_in('deb2', 'cat /root/.ssh/id_lab.pub').stdout.strip()
sh_in('deb4', f"mkdir -p /home/ops/.ssh && echo {shlex.quote(pub)} >> /home/ops/.ssh/authorized_keys && chown -R ops: /home/ops/.ssh")
lm, bylm = bulk('ir_lateral_movement', hosts=IRH)
sk, _ = bulk('ir_ssh_keys', hosts=IRH)
show('ir_lateral_movement deb2', bylm['deb2'].get('stdout'))
an_lm = analysis([lm.get('batch_id'), sk.get('batch_id')])
reach = [f for f in an_lm.get('findings', []) if f['kind'] == 'key_reach']
check('ir_lateral_movement: the key without a passphrase is reported by path and fingerprint, never its content',
      'WARN /root/.ssh/id_lab has no passphrase SHA256:' in bylm['deb2'].get('stdout', '')
      and 'PRIVATE KEY' not in json.dumps(bylm) and pub.split()[1] not in json.dumps(bylm), bylm['deb2'].get('stdout'))
check('analyze_batches: key_reach says the key on deb2 logs in to deb4', len(reach) == 1 and reach[0]['severity'] == 'high'
      and sorted(reach[0]['hosts']) == ['deb2', 'deb4'], json.dumps(an_lm.get('findings'))[:1500])
sh_in('deb2', 'rm -f /root/.ssh/id_lab /root/.ssh/id_lab.pub')
sh_in('deb4', 'rm -rf /home/ops/.ssh')

# Databases: statistics only, from the local socket; a Redis password is read on the server and never shown
time.sleep(max(0, 70 - (time.time() - db_t0)))
pg, my, rd = one('db1', 'postgres_health'), one('db1', 'mysql_health'), one('db1', 'redis_health')
for title, r in (('postgres_health', pg), ('mysql_health', my), ('redis_health', rd)):
    show(f'{title} db1', r.get('stdout'))
check('postgres_health: version, connections against the limit, the waiting lock', pg.get('status') == 'succeeded'
      and 'OK PostgreSQL 15' in pg.get('stdout', '') and 'of 100 connections in use' in pg.get('stdout', '')
      and 'lock requests are waiting' in pg.get('stdout', ''), json.dumps(pg)[:1200])
check('mysql_health: MariaDB through the socket, the statement running for more than a minute', my.get('status') == 'succeeded'
      and 'MariaDB' in my.get('stdout', '') and 'WARN statements running for more than 60 s' in my.get('stdout', '')
      and 'select sleep(900)' in my.get('stdout', ''), json.dumps(my)[:1200])
check('redis_health: answers, memory, keys per database', rd.get('status') == 'succeeded' and ' answers, up ' in rd.get('stdout', '')
      and 'db0:keys=1' in rd.get('stdout', ''), json.dumps(rd)[:1200])
check('database health shows no data from the databases', '4242' not in pg.get('stdout', '') + my.get('stdout', '') + rd.get('stdout', ''))
sh_in('db', "echo 'requirepass Lab-Redis-Secret-1' >> /etc/redis/redis.conf")
rd1 = one('db1', 'redis_health')
check('redis_health: a password in the configuration that the running server does not have yet is reported',
      rd1.get('status') == 'succeeded' and 'WARN the configuration sets a password but the running Redis asks for none'
      in rd1.get('stdout', '') and 'Lab-Redis-Secret-1' not in json.dumps(rd1), json.dumps(rd1)[:1200])
sh_in('db', 'redis-cli shutdown nosave >/dev/null 2>&1; sleep 1; service redis-server start >/dev/null 2>&1; sleep 2')
rd2 = one('db1', 'redis_health')
check('redis_health with a password: it is read on the server and appears nowhere in the run', rd2.get('status') == 'succeeded'
      and ' answers, up ' in rd2.get('stdout', '') and 'WARN' not in rd2.get('stdout', '').split('\n')[0]
      and 'Lab-Redis-Secret-1' not in json.dumps(rd2)
      and 'NOAUTH' in sh_in('db', 'redis-cli ping').stdout, json.dumps(rd2)[:1200])
rd3 = one('db1', 'redis_health', {'port': 6380})
check('redis_health on a port where nothing answers fails with an explanation', rd3.get('status') == 'failed'
      and 'FAIL Redis on port 6380 does not answer' in rd3.get('stdout', ''), json.dumps(rd3)[:600])

# A path that is re-pointed between the check and the run. The window is too short to hit on purpose, so the
# lab opens it: a readlink that answers and then swings the link to a file outside the allowed folder.
sh_in('debian', "echo LAB-RACE-SECRET > /etc/lab-secret; ln -sfn /var/log/auth.log /var/log/flip.log")
steady = one('deb1', 'log_search', {'file': '/var/log/flip.log', 'text': 'sshd'})
check('a link that stays inside the allowed folder is followed', steady.get('status') == 'succeeded'
      and 'matching lines in /var/log/flip.log' in steady.get('stdout', ''), json.dumps(steady)[:600])
sh_in('debian', "printf '%s\\n' '#!/bin/sh' '/usr/bin/readlink \"$@\"; r=$?' "
                "'case \"$*\" in *flip.log*) ln -sfn /etc/lab-secret /var/log/flip.log;; esac; exit $r' "
                "> /usr/local/bin/readlink; chmod 755 /usr/local/bin/readlink")
raced = one('deb1', 'log_search', {'file': '/var/log/flip.log', 'text': 'LAB'})
now_at = sh_in('debian', 'readlink /var/log/flip.log').stdout.strip()
sh_in('debian', 'rm -f /usr/local/bin/readlink')
check('a link re-pointed between the check and the run: the command does not run', raced.get('status') == 'refused'
      and 're-pointed on the host between the check and the run' in (raced.get('error') or '')
      and 'LAB-RACE-SECRET' not in json.dumps(raced) and now_at == '/etc/lab-secret', json.dumps(raced)[:900] + now_at)
outside = one('deb1', 'log_search', {'file': '/var/log/flip.log', 'text': 'LAB'})
check('and a link that points outside the allowed folder is refused at the check', outside.get('status') == 'refused'
      and 'resolves to /etc/lab-secret' in (outside.get('error') or '') and 'LAB-RACE-SECRET' not in json.dumps(outside),
      json.dumps(outside)[:900])
sh_in('debian', 'rm -f /var/log/flip.log /etc/lab-secret')

# --- protections for changes ---------------------------------------------------------------
# service_reload tests the configuration first; verify_action checks every changed host
rl, by = bulk('service_reload', {'service': 'nginx'}, ['deb1'])
check('service_reload: configuration test, then reload', by['deb1']['status'] == 'succeeded'
      and 'OK configuration test passed' in by['deb1']['stdout'] and 'OK nginx reloaded' in by['deb1']['stdout'], json.dumps(by)[:900])
sh_in('debian', "echo 'broken {' > /etc/nginx/conf.d/zz-broken.conf")
rb = one('deb1', 'service_reload', {'service': 'nginx'})
sh_in('debian', 'rm -f /etc/nginx/conf.d/zz-broken.conf')
check('service_reload: a broken configuration is not loaded', rb.get('status') == 'failed'
      and 'FAIL the configuration test failed, nothing was reloaded' in rb.get('stdout', '')
      and sh_in('debian', 'pgrep -x nginx >/dev/null && echo up').stdout.strip() == 'up', json.dumps(rb)[:900])
resume_writes()

vr = sc(call('run_action_on_hosts', {'action': 'hosts_entry_set', 'hosts': FLEET,
                                     'parameters': {'ip': '10.9.9.7', 'names': 'verify.corp.lan'},
                                     'verify_action': 'dns_config'}))
byv = {x['host']: x for x in vr.get('results', [])}
check('verify_action: the check ran on every changed host and the rollout went on', vr.get('summary') == {'succeeded': 4}
      and all(byv[h].get('verify', {}).get('status') == 'succeeded' for h in FLEET), json.dumps(vr)[:1500])
bulk('hosts_entry_remove', {'names': 'verify.corp.lan'}, FLEET)
vf = sc(call('run_action_on_hosts', {'action': 'hosts_entry_set', 'hosts': FLEET,
                                     'parameters': {'ip': '10.9.9.7', 'names': 'verify.corp.lan'},
                                     'verify_action': 'log_search',
                                     'verify_parameters': {'file': '/var/log/not-there.log', 'text': 'anything'}}))
byv = {x['host']: x for x in vf.get('results', [])}
show('verify_action that fails', json.dumps(vf.get('rollout')) + '\n' + json.dumps(vf.get('summary')))
left = {h: 'verify.corp.lan' in sh_in(SERVICE[h], 'cat /etc/hosts').stdout for h in FLEET}
check('verify_action: a failed check on the canary stops the rollout, the other hosts are never changed',
      vf.get('rollout', {}).get('stopped') and [byv[h]['status'] for h in FLEET][2:] == ['skipped', 'skipped']
      and left == {'deb1': True, 'deb2': True, 'deb3': False, 'deb4': False}
      and 'log_search failed after the change' in json.dumps(vf), json.dumps(vf)[:1800] + str(left))
bulk('hosts_entry_remove', {'names': 'verify.corp.lan'}, ['deb1', 'deb2'])
resume_writes()
r = call('run_action_on_hosts', {'action': 'hosts_entry_set', 'hosts': FLEET, 'parameters': {'ip': '10.9.9.7', 'names': 'v.corp.lan'},
                                 'verify_action': 'hosts_entry_remove'})
check('verify_action must be a read action', 'verify_action must be a read action' in refusal(r), str(r.content)[:300])
r = call('run_action_on_hosts', {'action': 'dns_config', 'hosts': FLEET, 'verify_action': 'dns_config'})
check('verify_action is refused for read actions', 'verify_action is for write actions' in refusal(r), str(r.content)[:300])

# The kill switch stops a rollout that is under way (the slow check keeps the canary busy for 5 seconds)
import threading
held = {}
t = threading.Thread(target=lambda: held.update(r=sc(call('run_action_on_hosts', {
    'action': 'hosts_entry_set', 'hosts': FLEET, 'parameters': {'ip': '10.9.9.6', 'names': 'halt.corp.lan'},
    'verify_action': 'io_pressure'}))))
t.start()
time.sleep(2.5)
post('/agents/kill-switch', {'state': 'on'}, '/agents')
t.join(120)
post('/agents/kill-switch', {'state': 'off'}, '/agents')
hr = held.get('r', {})
byk = {x['host']: x for x in hr.get('results', [])}
show('kill switch during a rollout', json.dumps(hr.get('rollout')) + '\n' + json.dumps(hr.get('summary')))
left = {h: 'halt.corp.lan' in sh_in(SERVICE[h], 'cat /etc/hosts').stdout for h in FLEET}
check('kill switch: a rollout under way stops, the hosts of the next wave are never changed',
      [byk.get(h, {}).get('status') for h in ('deb3', 'deb4')] == ['skipped', 'skipped'] and 'kill switch' in json.dumps(hr)
      and not left['deb3'] and not left['deb4'], json.dumps(hr)[:1800] + str(left))
check('kill switch off: the agent works again', not call('list_hosts', {}).is_error)
resume_writes()
bulk('hosts_entry_remove', {'names': 'halt.corp.lan'}, ['deb1', 'deb2'])

# Containment: critical actions take few hosts, need the hash, and can be undone
six = ['deb1', 'deb2', 'deb3', 'deb4', 'rocky', 'centos7']
r = call('run_action_on_hosts', {'action': 'ir_restore_file', 'hosts': six, 'parameters': {'sha256': 'a' * 64}})
check('a critical action is refused on more than 5 hosts in one call', 'is a critical action: at most 5 hosts' in refusal(r),
      str(r.content)[:300])
wrong = one('deb3', 'ir_process_control', {'pid': ipid, 'sha256': 'b' * 64, 'do': 'kill'})
check('ir_process_control refuses when the hash is not the one of the program', wrong.get('status') == 'failed'
      and 'not the one given' in wrong.get('stdout', '') and sh_in('deb3', f'test -d /proc/{ipid} && echo there').stdout.strip() == 'there',
      json.dumps(wrong)[:600])
fz = one('deb3', 'ir_process_control', {'pid': ipid, 'sha256': isha, 'do': 'freeze'})
state = sh_in('deb3', f'grep State /proc/{ipid}/status').stdout
check('ir_process_control freeze: the implant is stopped and still there', fz.get('status') == 'succeeded' and 'T (stopped)' in state,
      json.dumps(fz)[:600] + state)
kl = one('deb3', 'ir_process_control', {'pid': ipid, 'sha256': isha, 'do': 'kill'})
show('ir_process_control kill deb3', kl.get('stdout'))
kept = sh_in('deb3', f'ls -l /var/tmp/sw-killed-{ipid}-*; ss -Hltn | grep -c ":4444 "').stdout
check('ir_process_control kill: the implant is gone, its details and program are kept for root only', kl.get('status') == 'succeeded'
      and 'OK process' in kl.get('stdout', '') and '.txt' in kept and '---------- ' in kept and kept.strip().endswith('0')
      and sh_in('deb3', f'grep -c . /proc/{ipid}/cmdline 2>/dev/null').stdout.strip() in ('', '0'), json.dumps(kl)[:600] + kept)
r = call('run_action', {'host': 'deb3', 'action': 'ir_process_control', 'parameters': {'pid': 1, 'sha256': isha, 'do': 'kill'}})
check('ir_process_control refuses process 1', r.is_error, str(r.content)[:300])
sh_in('deb3', "printf '#!/bin/sh\\necho dropper\\n' > /tmp/dropper; chmod 750 /tmp/dropper; chown ops: /tmp/dropper")
dsha = sh_in('deb3', 'sha256sum /tmp/dropper').stdout.split()[0]
qw = one('deb3', 'ir_quarantine_file', {'file': '/tmp/dropper', 'sha256': 'c' * 64})
check('ir_quarantine_file refuses when the hash does not match', qw.get('status') == 'failed' and 'not the one given' in qw.get('stdout', '')
      and sh_in('deb3', 'test -f /tmp/dropper && echo there').stdout.strip() == 'there', json.dumps(qw)[:600])
q = one('deb3', 'ir_quarantine_file', {'file': '/tmp/dropper', 'sha256': dsha})
qdir = sh_in('deb3', 'ls -l /var/lib/subnet-whisperer/quarantine; stat -c %a /var/lib/subnet-whisperer/quarantine; ls /tmp/dropper 2>&1').stdout
check('ir_quarantine_file: the file is moved to a root-only folder without permissions', q.get('status') == 'succeeded'
      and re.search(r'---------- 1 ops +ops ', qdir) and re.search(r'-rw------- 1 root +root .*\.info', qdir) and '\n700\n' in qdir and 'No such file' in qdir, qdir + json.dumps(q)[-500:])
rs = one('deb3', 'ir_restore_file', {'sha256': dsha})
back = sh_in('deb3', 'stat -c "%a %U" /tmp/dropper; sha256sum /tmp/dropper').stdout
check('ir_restore_file: back in place with its owner, permissions and content', rs.get('status') == 'succeeded'
      and back.startswith('750 ops') and dsha in back, json.dumps(rs)[:600] + back)
sh_in('deb3', 'rm -f /tmp/dropper')
for path in ('/usr/bin/w', '/etc/passwd', '/tmp/../etc/passwd'):
    r = call('run_action', {'host': 'deb3', 'action': 'ir_quarantine_file', 'parameters': {'file': path, 'sha256': dsha}})
    check(f'ir_quarantine_file refuses {path}', r.is_error, str(r.content)[:300])
resume_writes()

# One change at a time per host: while a kill waits for a process that ignores TERM, a second change is refused
sh_in('debian', "nohup sh -c 'trap \"\" TERM; while :; do sleep 1; done' >/dev/null 2>&1 & sleep 1")
stub = sh_in('debian', "for d in /proc/[0-9]*; do grep -qa 'trap' $d/cmdline 2>/dev/null && grep -qa 'while' $d/cmdline && "
                       "echo ${d#/proc/} $(sha256sum $d/exe | cut -d' ' -f1); done | head -n 1").stdout.split()
both = {}
if len(stub) == 2:
    t = threading.Thread(target=lambda: both.update(kill=one('deb1', 'ir_process_control', {'pid': int(stub[0]), 'sha256': stub[1],
                                                                                         'do': 'kill'})))
    t.start()
    time.sleep(3)
    both['second'] = one('deb1', 'hosts_entry_set', {'ip': '10.9.9.5', 'names': 'lock.corp.lan'})
    t.join(120)
check('one change at a time per host: the second change is refused while the first runs', both.get('kill', {}).get('status') == 'succeeded'
      and both.get('second', {}).get('status') == 'refused' and 'another change (ir_process_control) is running on this host'
      in both['second'].get('error', '') and 'lock.corp.lan' not in sh_in('debian', 'cat /etc/hosts').stdout,
      json.dumps(both)[:1500] + str(stub))
after_lock = one('deb1', 'hosts_entry_set', {'ip': '10.9.9.5', 'names': 'lock.corp.lan'})
check('and accepted once the first has ended', after_lock.get('status') == 'succeeded', json.dumps(after_lock)[:600])
one('deb1', 'hosts_entry_remove', {'names': 'lock.corp.lan'})

# A list of allowed values, set by the administrator on a built-in action
def allow(form):
    params = json.loads(form['parameters'])
    for p in params:
        if p['name'] == 'target':
            p['allowed'] = ['172.30.98.*', '*.corp.lan']
    form['parameters'] = json.dumps(params)


def disallow(form):
    params = json.loads(form['parameters'])
    for p in params:
        p.pop('allowed', None)
    form['parameters'] = json.dumps(params)


r = enable('net_check', allow)
check('the administrator saves a list of allowed values', '172.30.98.*' in web.get(f"/agents/actions/{ids['net_check']}/edit").text)
ok_ = one('deb1', 'net_check', {'target': '172.30.98.10', 'port': 22})
r = call('run_action', {'host': 'deb1', 'action': 'net_check', 'parameters': {'target': '10.255.255.1', 'port': 22}})
check('allowed values: a listed target runs, any other is refused before anything is sent', ok_.get('status') == 'succeeded'
      and 'is not one of the values an administrator allows' in refusal(r), json.dumps(ok_)[:300] + str(r.content)[:300])
enable('net_check', disallow)
again = one('deb1', 'net_check', {'target': '172.30.98.11', 'port': 22})
check('without the list the action is as before', again.get('status') == 'succeeded', json.dumps(again)[:300])

# sysctl_show reads settings only, never a file through the name
sh_in('rocky', 'echo lab-secret-file > /tmp/secret; chmod 600 /tmp/secret')
for names in ('kernel/../../../tmp/secret', 'kernel.hostname,../../tmp/secret', '/tmp/secret'):
    r = call('run_action', {'host': 'rocky', 'action': 'sysctl_show', 'parameters': {'names': names}})
    check(f'sysctl_show refuses the name {names}', r.is_error and 'lab-secret-file' not in str(r.content), str(r.content)[:300])
sy = one('rocky', 'sysctl_show', {'names': 'kernel.hostname'})
check('sysctl_show still shows a setting', sy.get('status') == 'succeeded' and 'kernel.hostname' in sy.get('stdout', ''), json.dumps(sy)[:400])

# The timeout also ends the command on the server itself
r = post('/agents/actions/new', {'name': 'lab_slow', 'title': 'Lab: a command that never ends', 'description': 'timeout test',
                                 'command_template': 'sleep 4321', 'parameters': '[]', 'timeout_seconds': '4', 'risk': 'read',
                                 'category': 'Lab', 'enabled': 'on', 'acknowledge': 'on', 'exempt_paths': ''})
ids.update({name: aid for name, aid in re.findall(r'<td><strong>([a-z_0-9]+)</strong>[\s\S]*?/agents/actions/(\d+)/edit',
                                                  web.get('/agents/actions').text)})
detail = web.get(f'/agents/{agent2}').text
cells = re.findall(r'name="grant" value="(\d+:\d+)"\s+(checked)?\s*aria-label="([a-z_0-9]+) on ([^"]+)"', detail)
web.post(f'/agents/{agent2}/grants', data={'csrf_token': csrf(f'/agents/{agent2}'),
                                            'grant': [v for v, on, a, g in cells if on or (a == 'lab_slow' and g == 'lab')]})
slow = one('deb1', 'lab_slow')
time.sleep(1)
running = sh_in('debian', "ps -eo args | grep -c '^sleep 4321'").stdout.strip()
check('timeout: the run is reported as timed out and the command is no longer running on the server',
      slow.get('status') == 'timed_out' and running == '0', json.dumps(slow)[:600] + f' still running: {running}')
# --- end of more_actions.py checks ---


if USE_VMS:
    # --- Ubuntu 24.04 and Rocky 9 VMs: real systemd, systemd-resolved, NetworkManager, SELinux enforcing
    resume_writes()


    def vm_sh(name, cmd):
        return subprocess.run(['vagrant', 'ssh', name, '-c', f'sudo sh -c {shlex.quote(cmd)}'], capture_output=True,
                              text=True, cwd=VMDIR, timeout=300).stdout


    vm_sh('rockyvm', 'date +%s > /var/tmp/sw-test-start')
    avc_since = vm_sh('rockyvm', 'date +%H:%M:%S').strip()
    pre = {h: vm_sh(h, 'cat /etc/os-release | grep ^PRETTY; getenforce 2>/dev/null; systemctl is-system-running') for h in VMS}
    print('VMs', json.dumps(pre))
    check('VMs run systemd; Rocky has SELinux enforcing', 'Enforcing' in pre['rockyvm'] and 'Ubuntu 24.04' in pre['ubu'], json.dumps(pre))
    st, by = bulk('server_health', hosts=list(VMS))
    check('VMs reachable through the MCP with sudo', all(by[h]['status'] == 'succeeded' for h in VMS), json.dumps(by)[:600])

    # DNS: systemd-resolved (Ubuntu) and NetworkManager (Rocky); a dead server is rolled back
    dc, by = bulk('dns_config', hosts=list(VMS))
    check('dns_config: systemd-resolved and NetworkManager detected', 'managed by: systemd-resolved' in by['ubu']['stdout']
          and 'managed by: NetworkManager' in by['rockyvm']['stdout'], json.dumps(by)[:900])
    orig = {h: re.search(r'servers=([^\t\n]*)', by[h]['stdout']).group(1) for h in VMS}
    db_, by = bulk('dns_set_servers', {'servers': '10.255.255.1', 'test_name': 'deb.debian.org'}, list(VMS))
    after = {h: vm_sh(h, 'resolvectl dns 2>/dev/null; cat /etc/resolv.conf') for h in VMS}
    check('dns_set_servers: dead server undone on both VMs', all(by[h]['status'] == 'failed' and 'change undone' in by[h]['stdout']
          and '10.255.255.1' not in after[h] for h in VMS), json.dumps(by)[:1200] + json.dumps(after))
    dg, by = bulk('dns_set_servers', {'servers': '1.1.1.1 9.9.9.9', 'search': 'corp.lan', 'test_name': 'deb.debian.org'}, list(VMS))
    show('dns_set_servers ubu', by['ubu']['stdout']); show('dns_set_servers rockyvm', by['rockyvm']['stdout'])
    after = {h: vm_sh(h, 'resolvectl dns 2>/dev/null; resolvectl domain 2>/dev/null; cat /etc/resolv.conf; '
                         'nmcli -g ipv4.dns,ipv4.dns-search,ipv4.ignore-auto-dns con show enp0s8 2>/dev/null') for h in VMS}
    check('dns_set_servers: applied through resolved and NetworkManager', all(by[h]['status'] == 'succeeded'
          and '1.1.1.1' in after[h] and 'corp.lan' in after[h] for h in VMS), json.dumps(by)[:1200] + json.dumps(after))
    for h in VMS:
        one(h, 'dns_set_servers', {'servers': orig[h], 'test_name': 'deb.debian.org'})

    # Time: timesyncd (Ubuntu), chrony (Rocky); timezone with timedatectl
    nt, by = bulk('ntp_set_servers', {'servers': 'time.cloudflare.com'}, list(VMS))
    show('ntp_set_servers ubu', by['ubu']['stdout']); show('ntp_set_servers rockyvm', by['rockyvm']['stdout'])
    nconf = {h: vm_sh(h, 'cat /etc/systemd/timesyncd.conf.d/90-subnet-whisperer.conf 2>/dev/null; grep -n "time.cloudflare" /etc/chrony.conf 2>/dev/null')
             for h in VMS}
    check('ntp_set_servers: timesyncd drop-in and chrony.conf, synchronised', all(by[h]['status'] == 'succeeded'
          and 'time.cloudflare.com' in nconf[h] for h in VMS), json.dumps(by)[:1200] + json.dumps(nconf))
    tz, by = bulk('timezone_set', {'timezone': 'Europe/Athens'}, list(VMS))
    tzv = {h: vm_sh(h, 'timedatectl show -p Timezone --value') for h in VMS}
    check('timezone_set with timedatectl', all(by[h]['status'] == 'succeeded' and 'Europe/Athens' in tzv[h] for h in VMS),
          json.dumps(by)[:800] + json.dumps(tzv))
    bulk('timezone_set', {'timezone': 'UTC'}, list(VMS))

    # Central logging: rsyslog forwarding to the lab collector through NAT
    for h in VMS:  # a run that was interrupted may have left the forwarding file
        vm_sh(h, 'rm -f /etc/rsyslog.d/90-subnet-whisperer-forward.conf; systemctl restart rsyslog')
    se = one('rockyvm', 'syslog_set_target', {'target': '10.0.2.2', 'port': 15514, 'protocol': 'tcp'})
    check('rockyvm: syslog_set_target refuses a port SELinux would block, and changes nothing', se.get('status') == 'failed'
          and 'SELinux on this server lets rsyslog send only to these tcp ports' in se.get('stdout', '')
          and not vm_sh('rockyvm', 'grep -rl 10.0.2.2 /etc/rsyslog.d/').strip(), json.dumps(se)[:900])
    resume_writes()
    sl, by = bulk('syslog_set_target', {'target': '10.0.2.2', 'port': 20514, 'protocol': 'tcp'}, list(VMS))
    show('syslog_set_target rockyvm', by['rockyvm']['stdout'])
    fw = {h: vm_sh(h, 'grep -rl 10.0.2.2 /etc/rsyslog.d/; systemctl is-active rsyslog') for h in VMS}
    check('syslog_set_target on systemd hosts: forwarding file, rsyslog active, unreachable collector reported',
          all(by[h]['status'] == 'succeeded' and 'forwarding configured to 10.0.2.2:20514' in by[h]['stdout']
              and 'connected=no' in by[h]['stdout'] and '\nactive' in fw[h] for h in VMS), json.dumps(by)[:1200] + json.dumps(fw))

    # Kernel settings on a real kernel, banner, hosts entry, CA trust
    sy, by = bulk('sysctl_set', {'name': 'vm.swappiness', 'value': '10'}, list(VMS))
    sv = {h: vm_sh(h, 'cat /proc/sys/vm/swappiness') for h in VMS}
    check('sysctl_set vm.swappiness on real kernels', all(by[h]['status'] == 'succeeded' and sv[h].strip() == '10' for h in VMS),
          json.dumps(by)[:800] + json.dumps(sv))
    bulk('sysctl_unset', {'name': 'vm.swappiness'}, list(VMS))
    he, by = bulk('hosts_entry_set', {'ip': '10.9.9.9', 'names': 'db1.corp.lan'}, list(VMS))
    gh = {h: vm_sh(h, 'getent hosts db1.corp.lan') for h in VMS}
    check('hosts_entry_set resolves on both VMs', all('10.9.9.9' in gh[h] for h in VMS), json.dumps(gh))
    bulk('hosts_entry_remove', {'names': 'db1.corp.lan'}, list(VMS))
    ca_, by = bulk('ca_trust_add', {'name': 'lab-corp-root', 'content': pem}, list(VMS))
    show('ca_trust_add rockyvm', by['rockyvm']['stdout'])
    check('ca_trust_add: update-ca-certificates (Ubuntu) and update-ca-trust (Rocky)', all(by[h]['status'] == 'succeeded'
          and 'OK trusted: CN=Lab Corp Root CA' in by[h]['stdout'] for h in VMS), json.dumps(by)[:1000])
    bulk('ca_trust_remove', {'name': 'lab-corp-root'}, list(VMS))
    bn, by = bulk('banner_set', {'target': 'issue.net', 'content': 'Authorised use only.\n'}, list(VMS))
    check('banner_set on both VMs', all(by[h]['status'] == 'succeeded' for h in VMS), json.dumps(by)[:600])

    # Packages: proxy through squid (https mirrorlists need CONNECT), then the internal mirror
    vm_sh('rockyvm', 'mkdir -p /etc/rhsm; printf "[server]\nhostname = subscription.rhsm.redhat.com\nproxy_hostname =\n\n[rhsm]\nbaseurl = https://cdn.redhat.com\n" > /etc/rhsm/rhsm.conf')
    for h, mirror in (('ubu', '10.0.2.2:18088'), ('rockyvm', '10.0.2.2:18089')):
        px = one(h, 'pkg_proxy_set', {'proxy': 'http://10.0.2.2:13128'})
        show(f'pkg_proxy_set {h}', px.get('stdout'))
        check(f'{h}: package proxy set, real distribution mirrors reachable through it', px.get('status') == 'succeeded'
              and 'through http://10.0.2.2:13128' in px.get('stdout', ''), json.dumps(px)[:900])
        if h == 'rockyvm':
            check('rockyvm: subscription-manager proxy setting mentioned', 'subscription-manager' in px.get('stdout', ''), px.get('stdout'))
        one(h, 'pkg_proxy_set', {'proxy': ''})
        mg = one(h, 'pkg_mirror_set', {'old_host': 'old-mirror.invalid', 'new_base': mirror})
        show(f'pkg_mirror_set {h}', mg.get('stdout'))
        files = vm_sh(h, 'cat /etc/apt/sources.list.d/old.list /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null; '
                         'cat /etc/yum.repos.d/lab-app.repo /etc/yum.repos.d/redhat.repo 2>/dev/null')
        check(f'{h}: moved to the internal mirror', mg.get('status') == 'succeeded' and f'http://{mirror}/repo' in files, json.dumps(mg)[:900] + files)
        if h == 'ubu':
            check('ubu: deb822 ubuntu.sources left alone', 'URIs: http://ports.ubuntu.com/ubuntu-ports/' in files, files)
        else:
            check('rockyvm: redhat.repo (subscription-manager) not changed, with a warning',
                  'managed by subscription-manager' in mg.get('stdout', '') and 'baseurl = http://old-mirror.invalid/rhsm/lab' in files,
                  mg.get('stdout', '') + files)

    # Certificates: renewal with systemctl reload (nginx on Ubuntu, httpd on Rocky with SELinux)
    from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: F811


    def vm_cert(vm, keyfile, cn, serial):
        k = serialization.load_pem_private_key(vm_sh(vm, f'cat {keyfile}').encode(), None)  # created at provisioning
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(serial)
             .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=365))
             .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False).sign(k, hashes.SHA256()))
        return c.public_bytes(serialization.Encoding.PEM).decode()


    tu = one('ubu', 'tls_cert_install', {'file': '/etc/ssl/certs/ubu-web.crt', 'service': 'nginx', 'port': 8443,
                                         'content': vm_cert('ubu', '/etc/ssl/private/ubu-web.key', 'ubu.lab', 501)})
    show('tls_cert_install ubu', tu.get('stdout'))
    check('ubu: nginx certificate renewed with systemctl reload, port serves it', tu.get('status') == 'succeeded'
          and 'OK port 8443 now serves the new certificate' in tu.get('stdout', ''), json.dumps(tu)[:900])
    tr = one('rockyvm', 'tls_cert_install', {'file': '/etc/pki/tls/certs/vm-shop.crt', 'service': 'apache', 'port': 8443,
                                             'content': vm_cert('rockyvm', '/etc/pki/tls/private/vm-shop.key', 'rockyvm.lab', 502)})
    show('tls_cert_install rockyvm', tr.get('stdout'))
    ctx = vm_sh('rockyvm', 'ls -Z /etc/pki/tls/certs/vm-shop.crt; systemctl is-active httpd')
    check('rockyvm: Apache certificate renewed under SELinux, file keeps cert_t, httpd active', tr.get('status') == 'succeeded'
          and 'OK port 8443 now serves the new certificate' in tr.get('stdout', '') and 'cert_t' in ctx and 'active' in ctx,
          json.dumps(tr)[:900] + ctx)

    # logrotate: systemd timer, rule for an application, run it
    for h in VMS:
        lc = one(h, 'logrotate_config')
        check(f'{h}: logrotate.timer detected', 'INFO logrotate.timer: active' in lc.get('stdout', ''), lc.get('stdout'))
        vm_sh(h, 'mkdir -p /opt/billing/logs; head -c 300000 /dev/urandom | base64 > /opt/billing/logs/app.log')
        ls_ = one(h, 'logrotate_set', {'name': 'billing', 'logs': '/opt/billing/logs/*.log', 'max_size': '100k'})
        lr = one(h, 'logrotate_run', {'file': 'billing'})
        rot = vm_sh(h, 'ls /opt/billing/logs')
        check(f'{h}: logrotate_set and logrotate_run rotate the application log', ls_.get('status') == 'succeeded'
              and lr.get('status') == 'succeeded' and ('app.log.1' in rot or 'app.log-' in rot), json.dumps([ls_, lr])[:900] + rot)

    # Checks on the VMs: systemd service diagnosis, journal, hardening
    sd, by = bulk('service_diagnose', {'service': 'nginx'}, ['ubu'])
    check('service_diagnose ubu nginx: systemd unit, ports, journal, nginx -t', 'OK nginx.service is active' in by['ubu']['stdout']
          and '== ports of its processes' in by['ubu']['stdout'] and 'test is successful' in by['ubu']['stdout'], by['ubu']['stdout'])
    sd2 = one('rockyvm', 'service_diagnose', {'service': 'httpd'})
    check('service_diagnose rockyvm httpd', 'OK httpd.service is active' in sd2.get('stdout', '') and 'Syntax OK' in sd2.get('stdout', ''),
          sd2.get('stdout'))
    ke, by = bulk('kernel_errors', {'hours': 24}, list(VMS))
    check('kernel_errors reads the journal on the VMs', all('(journal)' in by[h]['stdout'] for h in VMS), json.dumps(by)[:600])
    sv_, by = bulk('security_tls_ports', hosts=list(VMS))
    check('security_tls_ports on the VMs: renewed certificates, TLS 1.2+ only', all('TLS versions: TLS1.2 TLS1.3' in by[h]['stdout']
          for h in VMS) and 'ubu.lab' in by['ubu']['stdout'], json.dumps(by)[:900])
    sa_ = one('rockyvm', 'security_apache')
    su_ = one('ubu', 'security_nginx')
    check('hardening checks on the VMs', sa_.get('status') == 'succeeded' and '== summary:' in sa_.get('stdout', '')
          and su_.get('status') == 'succeeded' and '== summary:' in su_.get('stdout', ''), sa_.get('stdout', '') + su_.get('stdout', ''))
    au, by = bulk('security_audit', hosts=list(VMS))
    check('security_audit on the VMs', all(by[h]['status'] == 'succeeded' for h in VMS), json.dumps(by)[:600])
    it, by = bulk('ir_triage', hosts=list(VMS))
    check('ir_triage on the VMs', all(by[h]['status'] == 'succeeded' for h in VMS), json.dumps(by)[:600])

    # --- more_actions.py on the VMs: journal, timers, auditd, reload through systemd, containment under SELinux
    VMH = list(VMS)
    bad, noise = {}, {}
    for name in NOARG:
        r, by = bulk(name, hosts=VMH)
        for h, x in by.items():
            if x['status'] != 'succeeded':
                bad[f'{name}@{h}'] = (x['status'], x.get('error'), (x.get('stderr') or '')[-300:])
            if re.search(r'syntax error|not found|unexpected|invalid option|unrecognized', x.get('stderr') or ''):
                noise[f'{name}@{h}'] = x['stderr'][-200:]
        if name in ('ir_rootkit_checks', 'timer_status', 'security_boot_integrity', 'recent_changes'):
            for h in VMH:
                show(f'{name} {h}', by.get(h, {}).get('stdout'))
        outs[name] = by
    check('VMs: 14 read actions of more_actions.py succeed, without shell or tool errors', not bad and not noise,
          json.dumps([bad, noise])[:3000])
    check('VMs: ir_rootkit_checks on a real kernel reports no hidden process, port or rootkit trace',
          all(not re.search(r'^FAIL', outs['ir_rootkit_checks'][h]['stdout'], re.M)
              and 'kernel task count' in outs['ir_rootkit_checks'][h]['stdout'] for h in VMH),
          json.dumps({h: outs['ir_rootkit_checks'][h]['stdout'] for h in VMH})[:2500])
    check('VMs: timer_status lists the systemd timers', all('logrotate.timer' in outs['timer_status'][h]['stdout'] for h in VMH),
          json.dumps({h: outs['timer_status'][h]['stdout'][:800] for h in VMH}))
    check('VMs: recent_changes reads the journal and the package log', all(outs['recent_changes'][h]['stdout'].count('==') >= 3
          for h in VMH), json.dumps({h: outs['recent_changes'][h]['stdout'][:800] for h in VMH}))
    for h in VMH:
        jn = one(h, 'journal_search', {'text': 'Accepted password', 'hours': 2})
        show(f'journal_search {h}', jn.get('stdout'))
        check(f'{h}: journal_search finds the SSH logins and not its own command', jn.get('status') == 'succeeded'
              and 'Accepted password for ops' in jn.get('stdout', '') and 'COMMAND=' not in jn.get('stdout', ''), json.dumps(jn)[:900])
        tv = one(h, 'ir_timeline', {'from_hours_ago': 1, 'to_hours_ago': 0})
        check(f'{h}: ir_timeline has the logins from the journal', tv.get('status') == 'succeeded'
              and re.search(r' log .*Accepted password for ops', tv.get('stdout', '')), (tv.get('stdout') or json.dumps(tv))[:1200])
        uv = one(h, 'ir_user_activity', {'user': 'ops', 'days': 1})
        check(f'{h}: ir_user_activity shows the account, its sudo rights and logins', uv.get('status') == 'succeeded'
              and '(ALL) ALL' in uv.get('stdout', '') and '== logins' in uv.get('stdout', ''), (uv.get('stdout') or json.dumps(uv))[:1500])
        jv = one(h, 'journal_vacuum', {'keep': '2G'})
        check(f'{h}: journal_vacuum', jv.get('status') == 'succeeded' and 'before: ' in jv.get('stdout', '')
              and 'after: ' in jv.get('stdout', ''), json.dumps(jv)[:900])
    for h, svc in (('ubu', 'nginx'), ('rockyvm', 'httpd')):
        rv = sc(call('run_action_on_hosts', {'action': 'service_reload', 'hosts': [h], 'parameters': {'service': svc},
                                             'verify_action': 'service_diagnose', 'verify_parameters': {'service': svc}}))
        x = (rv.get('results') or [{}])[0]
        check(f'{h}: service_reload {svc} through systemd, verified with service_diagnose', x.get('status') == 'succeeded'
              and f'OK {svc} reloaded, now active' in x.get('stdout', '') and x.get('verify', {}).get('status') == 'succeeded',
              json.dumps(rv)[:1500])
    for what in ('logins', 'commands_as_root'):
        av = one('rockyvm', 'ir_audit_search', {'what': what, 'since': 'today', 'user': 'ops'})
        show(f'ir_audit_search rockyvm {what}', av.get('stdout'))
        check(f'rockyvm: ir_audit_search {what} of ops from the auditd log', av.get('status') == 'succeeded'
              and re.search(r'INFO \d+ audit records', av.get('stdout', '')) and '== last 25 records' in av.get('stdout', ''),
              json.dumps(av)[:1200])
    nu = one('rockyvm', 'ir_audit_search', {'what': 'logins', 'since': 'today', 'user': 'nosuchuser'})
    check('rockyvm: ir_audit_search for an unknown account fails with an explanation', nu.get('status') == 'failed'
          and 'no user nosuchuser' in nu.get('stdout', ''), json.dumps(nu)[:600])
    # containment under SELinux enforcing
    vm_sh('rockyvm', 'cp /usr/bin/sleep /var/tmp/labproc; nohup /var/tmp/labproc 900 >/dev/null 2>&1 & sleep 1; '
                     "printf '#!/bin/sh\\necho dropper\\n' > /tmp/dropper; chmod 750 /tmp/dropper")
    lp = vm_sh('rockyvm', 'p=$(pgrep -x labproc | head -n 1); echo $p $(sha256sum /proc/$p/exe | cut -d" " -f1); '
                          'sha256sum /tmp/dropper | cut -d" " -f1').split()
    check('rockyvm: lab process and file prepared', len(lp) == 3, str(lp))
    if len(lp) == 3:
        fz = one('rockyvm', 'ir_process_control', {'pid': int(lp[0]), 'sha256': lp[1], 'do': 'freeze'})
        st_ = vm_sh('rockyvm', f'grep State /proc/{lp[0]}/status')
        kl = one('rockyvm', 'ir_process_control', {'pid': int(lp[0]), 'sha256': lp[1], 'do': 'kill'})
        gone = vm_sh('rockyvm', f'pgrep -x labproc | wc -l; ls /var/tmp/sw-killed-{lp[0]}-*').strip()
        check('rockyvm: freeze, then kill with the evidence kept', fz.get('status') == 'succeeded' and 'T (stopped)' in st_
              and kl.get('status') == 'succeeded' and gone.startswith('0') and '.txt' in gone and '.bin' in gone,
              json.dumps([fz.get('stdout'), st_, kl.get('stdout'), gone])[:1500])
        q = one('rockyvm', 'ir_quarantine_file', {'file': '/tmp/dropper', 'sha256': lp[2]})
        rs = one('rockyvm', 'ir_restore_file', {'sha256': lp[2]})
        back = vm_sh('rockyvm', 'stat -c %a /tmp/dropper; sha256sum /tmp/dropper')
        check('rockyvm: quarantine and restore a file', q.get('status') == 'succeeded' and rs.get('status') == 'succeeded'
              and back.startswith('750') and lp[2] in back, json.dumps([q.get('stdout'), rs.get('stdout'), back])[:1500])
    vm_sh('rockyvm', 'pkill -x labproc; rm -rf /var/tmp/labproc /tmp/dropper /var/tmp/sw-killed-* /var/lib/subnet-whisperer')
    resume_writes()
    # --- end of more_actions.py on the VMs ---

    # SELinux: none of the changes above caused a denial
    avc = vm_sh('rockyvm', f'ausearch --input-logs -m AVC,USER_AVC -ts {avc_since} 2>&1 | grep -v "^----" | tail -n 20')
    print('AVC since', avc_since, avc)
    check('rockyvm: no SELinux denials caused by the actions', '<no matches>' in avc or not avc.strip(), avc)

    # put the VMs back to their starting state, so the run can be repeated
    for h in VMS:
        vm_sh(h, 'rm -f /etc/rsyslog.d/90-subnet-whisperer-forward.conf; systemctl restart rsyslog')
    vm_sh('ubu', "echo 'deb [trusted=yes] http://old-mirror.invalid/repo ./' > /etc/apt/sources.list.d/old.list; "
                 "rm -f /etc/logrotate.d/billing /opt/billing/logs/app.log.* /opt/billing/logs/*.log-*")
    vm_sh('rockyvm', "sed -i 's#^baseurl=.*#baseurl=http://old-mirror.invalid/repo/lab#' /etc/yum.repos.d/lab-app.repo; "
                     "rm -rf /etc/rhsm /etc/logrotate.d/billing /opt/billing/logs/app.log.* /opt/billing/logs/*.log-*")


# revoke
post(f'/agents/{agent_id}/revoke', {}, f'/agents/{agent_id}')
status = httpx2.post(MCP, json={'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'},
                     headers={'Authorization': f'Bearer {token}'}).status_code
check('revoked token gets 401', status == 401, str(status))

# backup of the whole configuration (from the encrypted database), with a passphrase
import io as _io, zipfile as _zipfile, sys as _sys
_sys.path.insert(0, os.path.abspath(f'{LAB}/../..'))
import backup as _backup
r = post('/backup/export', {'passphrase': 'Lab-Backup-Pass-1', 'passphrase_again': 'Lab-Backup-Pass-1'}, '/backup')
backup_file = r.content
ok = r.status_code == 200 and _backup.is_encrypted(r.content) and b'172.30.98' not in r.content
check('backup download is encrypted with the passphrase', ok, r.status_code)
if ok:
    with _zipfile.ZipFile(_io.BytesIO(_backup.decrypt_bytes(r.content, 'Lab-Backup-Pass-1'))) as z:
        manifest = json.loads(z.read('manifest.json'))
        hosts_csv = z.read('csv/hosts.csv').decode()
        policy_csv = z.read('csv/deny_policy.csv').decode()
    check('backup has hosts with tags, grants and deny policy',
          'deb1' in hosts_csv and manifest['tables'].get('agent_grants', 0) > 0
          and manifest['tables'].get('policy_rules', 0) > 0 and 'Ops-Login-Pw1' not in hosts_csv + policy_csv,
          manifest['tables'])

# Disaster recovery: restore that backup into a second, empty install (web-restore: its own
# database and database key, the same credential key), then check the configuration works there
dr = httpx2.Client(base_url='http://127.0.0.1:5089', follow_redirects=True, timeout=60)


def dr_csrf(path):
    page = dr.get(path).text
    m = (re.search(r'name="csrf-token" content="([^"]+)"', page)
         or re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page))
    return m.group(1)


def dr_restore(passphrase):
    return dr.post('/backup/restore', data={'csrf_token': dr_csrf('/backup'), 'passphrase': passphrase},
                   files={'backup_file': ('lab.swbackup', backup_file, 'application/octet-stream')})


for _ in range(60):
    try:
        if dr.get('/login').status_code == 200:
            break
    except httpx2.HTTPError:
        pass
    time.sleep(2)
dr.post('/login', data={'csrf_token': dr_csrf('/login'), 'username': 'admin', 'password': INITIAL_ADMIN_PW})
dr.post('/change_password', data={'csrf_token': dr_csrf('/change_password'), 'current_password': INITIAL_ADMIN_PW,
                                  'new_password': 'Restore-Admin-Pw1!', 'confirm_password': 'Restore-Admin-Pw1!'})
check('restore: a new install offers the restore upload', 'enctype="multipart/form-data"' in dr.get('/backup').text)
r = dr_restore('not-the-passphrase')
check('restore: wrong passphrase refused, nothing changed', 'Wrong passphrase' in r.text
      and 'deb1' not in dr.get('/hosts').text, r.status_code)
r = dr_restore('Lab-Backup-Pass-1')
check('restore: backup loaded, admin signed out', str(r.url).endswith('/login') and 'Restored' in r.text,
      f'{r.status_code} {r.url}')
# The accounts are now the backup's: the old admin password works, the new install's one does not
dr.post('/login', data={'csrf_token': dr_csrf('/login'), 'username': 'admin', 'password': 'Restore-Admin-Pw1!'})
check('restore: the new install\'s own admin account is gone', 'Sign' in dr.get('/hosts').text
      and 'deb1' not in dr.get('/hosts').text)
dr.post('/login', data={'csrf_token': dr_csrf('/login'), 'username': 'admin', 'password': ADMIN_PW})
hosts_page = dr.get('/hosts').text
check('restore: hosts are back', all(h in hosts_page for h in ('deb1', 'deb2', 'target1', 'dind1')))
tags_page = dr.get('/hosts/tags').text
check('restore: tags are back (lab, ir, discovered, dont-touch)',
      all(f'>{t}<' in tags_page or f' {t}<' in tags_page or f'{t}</' in tags_page
          for t in ('lab', 'ir', 'discovered', 'dont-touch')), tags_page[-300:])
check('restore: deny policy is back', 'lab: no df on target1' in dr.get('/agents/policy').text)
check('restore: agents are back', 'ops-agent' in dr.get('/agents').text)
check('restore: upload no longer offered (database in use)',
      'already holds a configuration' in dr.get('/backup').text or 'backup.py restore FILE --replace' in dr.get('/backup').text)
# Inside the restored container: the agent token authenticates, stored credentials decrypt with
# the same credential key, and the restore is in the audit log
probe = subprocess.run(
    ['docker', 'compose', '-f', f'{LAB}/compose.yml', 'exec', '-T', '-e', f'AGENT_TOKEN={token2}', 'web-restore',
     'python', '-'], capture_output=True, text=True, timeout=120, input=(
        "import os\n"
        "from app import app\n"
        "import agent_service\n"
        "from encryption_utils import decrypt_data\n"
        "from models import AuditEvent, CredentialSet\n"
        "with app.app_context():\n"
        "    print('agent=' + agent_service.authenticate(os.environ['AGENT_TOKEN'], '172.30.98.1').name)\n"
        "    secrets = [decrypt_data(c.password_encrypted) for c in CredentialSet.query if c.password_encrypted]\n"
        "    print('credentials=' + str(bool(secrets) and 'Ops-Login-Pw1' in secrets))\n"
        "    print('audit=' + str(AuditEvent.query.filter_by(action='backup.restore').count()))\n"))
check('restore: agent token works on the new install', 'agent=ops-agent' in probe.stdout, probe.stderr[-400:])
check('restore: stored credentials decrypt (same credential key)', 'credentials=True' in probe.stdout,
      probe.stderr[-400:])
check('restore: recorded in the audit log', 'audit=1' in probe.stdout, probe.stdout[-200:])
with open(f'{RUN}/restore-instance/subnet_whisperer.db', 'rb') as f:
    check('restore: new install\'s database is encrypted with its own key', f.read(16) != b'SQLite format 3\x00')

# log files
mcp_log = open(f'{RUN}/logs/mcp_server.log').read()
web_log = open(f'{RUN}/logs/subnet_whisperer.log').read()
check('mcp log has requested/finished/denied lines', 'event=requested' in mcp_log and 'event=finished status=succeeded' in mcp_log
      and 'event=denied' in mcp_log and 'event=auth_failed' in mcp_log)
both = mcp_log + web_log
check('no token or passwords in log files', token not in both and token[12:] not in both and 'Ops-Login-Pw1' not in both
      and 'hunter2' not in both and ADMIN_PW not in both)
check('scheduler not running in MCP process', 'Scheduler' not in subprocess.run(
    ['docker', 'compose', '-f', f'{LAB}/compose.yml', 'logs', 'mcp'], capture_output=True, text=True).stdout.replace('START_SCHEDULER', ''))

print(f"\n{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
