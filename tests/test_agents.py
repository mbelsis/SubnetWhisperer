"""Tests for agent access through MCP: actions, authorisation, limits, logging, MCP endpoint, admin pages."""
import asyncio
import json
import logging
import os
import socket
import threading
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

import test_app as base


# ---------------------------------------------------------------------------
# Pure: templates, parameters, rendering (no database)
# ---------------------------------------------------------------------------

class AgentActionsTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib
        import sys
        sys.modules.pop('agent_actions', None)
        cls.aa = importlib.import_module('agent_actions')

    def test_template_placeholders_must_be_separate_unquoted_words(self):
        parse = self.aa.parse_template
        self.assertEqual(parse('tail -n {lines} -- {file}')[1], [])
        self.assertTrue(parse("grep '{pattern}' /var/log/syslog")[1])
        self.assertTrue(parse('grep "{pattern}" /var/log/syslog')[1])
        self.assertTrue(parse('cat /var/log/{file}')[1])
        self.assertTrue(parse('cat {file}.log')[1])
        self.assertTrue(parse("echo 'unbalanced")[1])
        self.assertTrue(parse('echo {Bad}')[1])
        self.assertTrue(parse('echo }')[1])
        self.assertTrue(parse('df -h\nrm -rf /')[1])
        segments, errors = parse("awk '{{print $1}}' /etc/hostname")
        self.assertEqual(errors, [])
        self.assertEqual(self.aa.render_command("awk '{{print $1}}' /etc/hostname", {}),
                         "awk '{print $1}' /etc/hostname")

    def test_render_quotes_every_value(self):
        render = self.aa.render_command
        self.assertEqual(render('tail -n {lines} -- {file}', {'lines': 5, 'file': '/var/log/my app.log'}),
                         "tail -n 5 -- '/var/log/my app.log'")
        self.assertEqual(render('echo {x}', {'x': "a'; rm -rf / #"}), "echo 'a'\"'\"'; rm -rf / #'")
        self.assertEqual(render('echo {x}', {'x': '$(id)'}), "echo '$(id)'")

    def test_parameter_validation(self):
        defs = [
            {'name': 'service', 'type': 'enum', 'values': ['nginx', 'cron']},
            {'name': 'lines', 'type': 'int', 'min': 1, 'max': 500, 'default': 100},
            {'name': 'file', 'type': 'path', 'allowed_prefixes': ['/var/log/']},
            {'name': 'unit', 'type': 'pattern', 'regex': '[a-z0-9@._-]+', 'max_length': 20},
        ]
        self.assertEqual(self.aa.validate_parameter_definitions(defs), [])
        ok = dict(service='nginx', file='/var/log/syslog', unit='ssh.service')
        values = self.aa.validate_arguments(defs, ok)
        self.assertEqual(values['lines'], 100)
        self.assertEqual(self.aa.validate_arguments(defs, {**ok, 'lines': '7'})['lines'], 7)
        bad = [
            {**ok, 'service': 'nginx; id'},
            {**ok, 'service': 'NGINX'},
            {**ok, 'lines': 0}, {**ok, 'lines': 501}, {**ok, 'lines': True}, {**ok, 'lines': 1.5},
            {**ok, 'file': '/var/log/../../etc/shadow'}, {**ok, 'file': '/var/logs/x'},
            {**ok, 'file': 'var/log/syslog'}, {**ok, 'file': '/var/log//syslog'},
            {**ok, 'file': '/var/log/syslog\nid'}, {**ok, 'file': '/etc/shadow'},
            {**ok, 'unit': '-rf'}, {**ok, 'unit': 'a b'}, {**ok, 'unit': '$(id)'}, {**ok, 'unit': 'x' * 21},
            {**ok, 'extra': 1}, {'file': '/var/log/syslog', 'unit': 'x'},
        ]
        for arguments in bad:
            with self.subTest(arguments=arguments):
                with self.assertRaises(self.aa.ArgumentError):
                    self.aa.validate_arguments(defs, arguments)
        with self.assertRaises(self.aa.ArgumentError):
            self.aa.validate_arguments(defs, ['not', 'a', 'dict'])

    def test_parameter_definition_errors(self):
        check = self.aa.validate_parameter_definitions
        self.assertTrue(check({}))
        self.assertTrue(check([{'name': 'x', 'type': 'text'}]))
        self.assertTrue(check([{'name': 'x', 'type': 'enum', 'values': []}]))
        self.assertTrue(check([{'name': 'x', 'type': 'int', 'min': 5, 'max': 1}]))
        self.assertTrue(check([{'name': 'x', 'type': 'path', 'allowed_prefixes': ['/var/log']}]))
        self.assertTrue(check([{'name': 'x', 'type': 'path', 'allowed_prefixes': ['/var/../etc/']}]))
        self.assertTrue(check([{'name': 'x', 'type': 'pattern', 'regex': '('}]))
        self.assertTrue(check([{'name': 'x', 'type': 'enum', 'values': ['a'], 'default': 'b'}]))
        self.assertTrue(check([{'name': 'x', 'type': 'enum', 'values': ['a'], 'shell': True}]))
        self.assertTrue(check([{'name': 'x', 'type': 'enum', 'values': ['a']},
                               {'name': 'x', 'type': 'enum', 'values': ['a']}]))

    def test_validate_action(self):
        defs = [{'name': 'file', 'type': 'path', 'allowed_prefixes': ['/var/log/']}]
        errors, warnings, preview = self.aa.validate_action('tail_log', 'tail -- {file}', defs)
        self.assertEqual(errors, [])
        self.assertEqual(preview, 'tail -- /var/log/example')
        self.assertTrue(self.aa.validate_action('tail_log', 'tail -- {other}', defs)[0])
        self.assertTrue(self.aa.validate_action('tail_log', 'tail /var/log/syslog', defs)[0])
        self.assertTrue(self.aa.validate_action('Bad Name', 'df -h', [])[0])
        blocked = self.aa.validate_action('wipe', 'rm -rf /', [])[0]
        self.assertTrue(any('always-blocked' in e for e in blocked))
        self.assertTrue(self.aa.validate_action('fmt', 'mkfs.ext4 /dev/sda1', [])[0])
        _, warnings, _ = self.aa.validate_action('pipe', 'ps aux | head -n 20', [])
        self.assertTrue(any('shell operators' in w for w in warnings))
        _, warnings, _ = self.aa.validate_action(
            'finder', 'find -- {file}', [{'name': 'file', 'type': 'path', 'allowed_prefixes': ['/var/log/']}])
        self.assertTrue(any('find' in w for w in warnings))

    def test_wrap_sudo(self):
        self.assertEqual(self.aa.wrap_sudo("tail -- '/var/log/a b'", True),
                         "sudo -k -S -p '' sh -c 'tail -- '\"'\"'/var/log/a b'\"'\"''")
        self.assertEqual(self.aa.wrap_sudo('df -h', False), "sudo -n sh -c 'df -h'")

    def test_starter_actions_are_valid(self):
        for spec in self.aa.STARTER_ACTIONS:
            with self.subTest(action=spec['name']):
                errors, _, _ = self.aa.validate_action(spec['name'], spec['command_template'],
                                                       spec.get('parameters', []))
                self.assertEqual(errors, [])


# ---------------------------------------------------------------------------
# Database-backed: service, MCP endpoint, admin pages
# ---------------------------------------------------------------------------

def _free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class _LogCapture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


class AgentAccessTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        had_log_file = 'LOG_FILE' in os.environ
        cls.db_path, cls.app_module = base.load_app_with_temp_db()
        cls.app = cls.app_module.app
        cls.db = cls.app_module.db
        import agent_service
        import mcp_server
        import models
        if not had_log_file:
            os.environ.pop('LOG_FILE', None)
        cls.svc, cls.mcp_server, cls.models = agent_service, mcp_server, models
        cls.capture = _LogCapture()
        logging.getLogger('agent').addHandler(cls.capture)
        logging.getLogger('audit').addHandler(cls.capture)

        import uvicorn
        cls.port = _free_port()
        cls.server = uvicorn.Server(uvicorn.Config(mcp_server.create_app(), host='127.0.0.1',
                                                   port=cls.port, log_config=None, log_level='warning'))
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()
        deadline = time.time() + 10
        while not cls.server.started and time.time() < deadline:
            time.sleep(0.05)

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(timeout=10)
        logging.getLogger('agent').removeHandler(cls.capture)
        logging.getLogger('audit').removeHandler(cls.capture)
        with cls.app.app_context():
            cls.db.session.remove()
            cls.db.drop_all()
            cls.db.engine.dispose()
        db_file = Path(cls.db_path)
        if db_file.exists():
            db_file.unlink()

    def setUp(self):
        m = self.models
        self.capture.lines.clear()
        self.svc.rate_limiter.reset()
        self.mcp_server.auth_failures.reset()
        self.client = self.app.test_client()
        os.environ.pop('ALLOWED_SCAN_NETWORKS', None)
        with self.app.app_context():
            for model in (m.ActionRun, m.AgentGrant, m.AgentToken, m.AuditEvent, m.AppSetting):
                self.db.session.query(model).delete()
            self.db.session.execute(m.host_group_members.delete())
            for model in (m.Host, m.HostGroup, m.Action, m.CredentialSet, m.User):
                self.db.session.query(model).delete()
            admin = m.User(username='admin', is_admin=True)
            admin.set_password(base.ADMIN_PASSWORD)
            viewer = m.User(username='viewer', is_admin=False)
            viewer.set_password(base.VIEWER_PASSWORD)
            self.db.session.add_all([admin, viewer])
            self.db.session.commit()
            self.svc.seed_starter_actions()  # already seeded flag was cleared with AppSetting

            from encryption_utils import encrypt_data
            cred = m.CredentialSet(username='ops', auth_type='password', priority=1,
                                   password_encrypted=encrypt_data('Ssh-Pa55word!'),
                                   sudo_password_encrypted=encrypt_data('Sud0-Pa55word!'))
            self.db.session.add(cred)
            self.db.session.commit()
            web = m.HostGroup(name='web')
            db_group = m.HostGroup(name='db')
            self.db.session.add_all([web, db_group])
            web1 = m.Host(name='web1', address='10.0.0.11', port=22, credential_set_id=cred.id)
            db1 = m.Host(name='db1', address='10.0.0.21', port=22, credential_set_id=cred.id)
            web1.groups.append(web)
            db1.groups.append(db_group)
            self.db.session.add_all([web1, db1])
            for name in ('disk_usage', 'tail_log', 'memory_usage'):
                m.Action.query.filter_by(name=name).one().enabled = True
            self.db.session.commit()
            agent, self.token = self.svc.create_agent_token('bot1', admin.id, expires_days=30)
            other, self.other_token = self.svc.create_agent_token('bot2', admin.id)
            disk = m.Action.query.filter_by(name='disk_usage').one()
            tail = m.Action.query.filter_by(name='tail_log').one()
            memory = m.Action.query.filter_by(name='memory_usage').one()
            uptime = m.Action.query.filter_by(name='uptime_load').one()  # granted but disabled
            self.db.session.add_all([
                m.AgentGrant(agent_token_id=agent.id, host_group_id=web.id, action_id=disk.id),
                m.AgentGrant(agent_token_id=agent.id, host_group_id=web.id, action_id=tail.id),
                m.AgentGrant(agent_token_id=agent.id, host_group_id=web.id, action_id=uptime.id),
                m.AgentGrant(agent_token_id=agent.id, host_group_id=db_group.id, action_id=memory.id),
                m.AgentGrant(agent_token_id=other.id, host_group_id=db_group.id, action_id=memory.id),
            ])
            self.db.session.commit()
            self.agent_id, self.other_id = agent.id, other.id

    # -- helpers ---------------------------------------------------------

    def call(self, tool, *args, agent_id=None, ip='192.0.2.10'):
        with self.app.app_context():
            agent = self.svc.load_active_agent(agent_id or self.agent_id)
            return getattr(self.svc, f'tool_{tool}')(agent, ip, *args)

    def fake_ssh(self, stdout='ok\n', stderr='', exit_status=0, timed_out=False, needs_password=True):
        client = mock.MagicMock()
        calls = {}

        def try_connect(ip, port, attempts, errors):
            calls['connect'] = (ip, port, attempts[0]['username'])
            return client, attempts[0]

        def run_command(c, command, timeout=None, stdin_data=None, max_bytes=None):
            calls['command'], calls['stdin'], calls['max_bytes'] = command, stdin_data, max_bytes
            calls['timeout'] = timeout
            return {'exit_status': exit_status, 'stdout': stdout, 'stderr': stderr, 'timed_out': timed_out}

        patches = [mock.patch.object(self.svc.ssh_utils, '_try_connect', side_effect=try_connect),
                   mock.patch.object(self.svc.ssh_utils, 'run_command', side_effect=run_command),
                   mock.patch.object(self.svc.ssh_utils, 'check_sudo', return_value=(True, needs_password))]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        return calls

    def audit_actions(self):
        with self.app.app_context():
            return [e.action for e in self.models.AuditEvent.query.order_by(self.models.AuditEvent.id)]

    def login(self, username='admin', password=base.ADMIN_PASSWORD):
        return self.client.post('/login', data={'username': username, 'password': password})

    # -- authentication ----------------------------------------------------

    def test_tokens_are_stored_hashed(self):
        with self.app.app_context():
            agent = self.db.session.get(self.models.AgentToken, self.agent_id)
            self.assertTrue(self.token.startswith('swa_'))
            self.assertNotEqual(agent.token_hash, self.token)
            self.assertEqual(agent.token_hash, self.svc.hash_token(self.token))
            self.assertEqual(agent.token_prefix, self.token[:12])

    def test_authenticate(self):
        Denied = self.svc.AgentDenied
        with self.app.app_context():
            self.assertEqual(self.svc.authenticate(self.token, '192.0.2.1').id, self.agent_id)
            for bad in (None, '', 'nope', 'swa_unknown', self.token + 'x'):
                with self.assertRaises(Denied):
                    self.svc.authenticate(bad, '192.0.2.1')
            agent = self.db.session.get(self.models.AgentToken, self.agent_id)
            agent.allowed_source_networks = '10.1.0.0/16'
            self.db.session.commit()
            with self.assertRaises(Denied):
                self.svc.authenticate(self.token, '192.0.2.1')
            self.assertEqual(self.svc.authenticate(self.token, '10.1.2.3').id, self.agent_id)
            agent.allowed_source_networks = 'not-a-network'  # unparsable restriction fails closed
            self.db.session.commit()
            with self.assertRaises(Denied):
                self.svc.authenticate(self.token, '10.1.2.3')
            agent.allowed_source_networks = '10.1.0.0/16'
            self.db.session.commit()
            agent.expires_at = datetime.utcnow() - timedelta(seconds=1)
            self.db.session.commit()
            with self.assertRaisesRegex(Denied, 'expired'):
                self.svc.authenticate(self.token, '10.1.2.3')
            agent.expires_at, agent.revoked_at = None, datetime.utcnow()
            self.db.session.commit()
            with self.assertRaisesRegex(Denied, 'revoked'):
                self.svc.authenticate(self.token, '10.1.2.3')
            with self.assertRaises(Denied):
                self.svc.load_active_agent(self.agent_id)

    # -- grants --------------------------------------------------------------

    def test_agent_sees_only_granted_enabled_hosts_and_actions(self):
        hosts = {h['name']: h for h in self.call('list_hosts')['hosts']}
        self.assertEqual(set(hosts), {'web1', 'db1'})
        self.assertEqual(hosts['web1']['actions'], ['disk_usage', 'tail_log'])  # uptime_load disabled
        self.assertEqual(hosts['db1']['actions'], ['memory_usage'])
        actions = {a['name']: a for a in self.call('list_actions')['actions']}
        self.assertEqual(set(actions), {'disk_usage', 'memory_usage', 'tail_log'})
        self.assertTrue(actions['tail_log']['runs_as_root'])
        self.assertEqual(actions['tail_log']['parameters'][1]['allowed_prefixes'], ['/var/log/'])
        other_hosts = [h['name'] for h in self.call('list_hosts', agent_id=self.other_id)['hosts']]
        self.assertEqual(other_hosts, ['db1'])
        dumped = json.dumps(self.call('list_hosts'))
        self.assertNotIn('10.0.0.11', dumped)
        self.assertNotIn('ops', dumped)

    def test_run_without_grant_is_refused_and_logged(self):
        self.fake_ssh()
        Denied = self.svc.AgentDenied
        cases = [('db1', 'disk_usage'), ('web1', 'memory_usage'), ('web1', 'uptime_load'),
                 ('nohost', 'disk_usage'), ('web1', 'nosuchaction')]
        for host, action in cases:
            with self.subTest(host=host, action=action):
                with self.assertRaisesRegex(Denied, 'no grant'):
                    self.call('run_action', host, action, {})
        with self.assertRaisesRegex(Denied, 'no grant'):
            self.call('run_action', 'web1', 'disk_usage', {}, agent_id=self.other_id)
        self.assertEqual(self.audit_actions(), ['agent.denied'] * 6)
        denied_lines = [line for line in self.capture.lines if 'event=denied' in line]
        self.assertEqual(len(denied_lines), 6)
        self.assertIn('agent="bot1" ip=192.0.2.10', denied_lines[0])
        with self.app.app_context():
            self.assertEqual(self.models.ActionRun.query.count(), 0)
            host = self.models.Host.query.filter_by(name='web1').one()
            host.enabled = False
            self.db.session.commit()
        with self.assertRaisesRegex(Denied, 'no grant'):
            self.call('run_action', 'web1', 'disk_usage', {})

    def test_invalid_parameters_are_refused_before_connecting(self):
        calls = self.fake_ssh()
        for params in ({'file': '/etc/shadow'}, {'file': '/var/log/../../etc/shadow'},
                       {'file': '/var/log/syslog', 'lines': 100000}, {'file': '/var/log/syslog', 'cmd': 'id'},
                       {'lines': 5}):
            with self.subTest(params=params):
                with self.assertRaises(self.svc.AgentDenied):
                    self.call('run_action', 'web1', 'tail_log', params)
        self.assertNotIn('connect', calls)
        self.assertEqual(self.audit_actions(), ['agent.denied'] * 5)

    def test_allowed_scan_networks_apply_to_hosts(self):
        self.fake_ssh()
        os.environ['ALLOWED_SCAN_NETWORKS'] = '192.168.0.0/16'
        try:
            with self.assertRaisesRegex(self.svc.AgentDenied, 'ALLOWED_SCAN_NETWORKS'):
                self.call('run_action', 'web1', 'disk_usage', {})
        finally:
            os.environ.pop('ALLOWED_SCAN_NETWORKS', None)

    # -- limits ----------------------------------------------------------------

    def test_kill_switch_refuses_everything(self):
        with self.app.app_context():
            self.svc.set_kill_switch(True)
        for tool, args in (('list_hosts', ()), ('list_actions', ()), ('run_action', ('web1', 'disk_usage', {}))):
            with self.subTest(tool=tool):
                with self.assertRaisesRegex(self.svc.AgentDenied, 'kill switch'):
                    self.call(tool, *args)
        with self.app.app_context():
            self.svc.set_kill_switch(False)
        self.assertTrue(self.call('list_hosts')['hosts'])

    def test_rate_limit(self):
        with self.app.app_context():
            agent = self.db.session.get(self.models.AgentToken, self.agent_id)
            agent.rate_limit_per_minute = 3
            self.db.session.commit()
        for _ in range(3):
            self.call('list_actions')
        with self.assertRaisesRegex(self.svc.AgentDenied, 'rate limit'):
            self.call('list_actions')
        self.call('list_actions', agent_id=self.other_id)  # per agent

    def test_concurrency_limit(self):
        self.fake_ssh()
        limiter = self.svc.concurrency_limiter
        self.assertTrue(limiter.acquire(self.agent_id, 2))
        self.assertTrue(limiter.acquire(self.agent_id, 2))
        try:
            with self.assertRaisesRegex(self.svc.AgentDenied, 'too many runs'):
                self.call('run_action', 'web1', 'disk_usage', {})
        finally:
            limiter.release(self.agent_id)
            limiter.release(self.agent_id)
        self.assertEqual(self.call('run_action', 'web1', 'disk_usage', {})['status'], 'succeeded')

    # -- execution and logging ---------------------------------------------------

    def test_successful_run_is_recorded_and_logged(self):
        calls = self.fake_ssh(stdout='Filesystem Size\n/dev/sda1 10G\n')
        result = self.call('run_action', 'web1', 'disk_usage', None)
        self.assertEqual(result['status'], 'succeeded')
        self.assertEqual(result['exit_status'], 0)
        self.assertIn('/dev/sda1', result['stdout'])
        self.assertIn('untrusted', result['note'])
        self.assertEqual(calls['connect'], ('10.0.0.11', 22, 'ops'))
        self.assertEqual(calls['command'], 'df -h')
        self.assertIsNone(calls['stdin'])
        self.assertEqual(calls['max_bytes'], self.svc.AGENT_MAX_OUTPUT_BYTES)
        with self.app.app_context():
            run = self.db.session.get(self.models.ActionRun, result['run_id'])
            self.assertEqual((run.agent_name, run.source_ip, run.host_name, run.host_address, run.action_name),
                             ('bot1', '192.0.2.10', 'web1', '10.0.0.11', 'disk_usage'))
            self.assertEqual(run.rendered_command, 'df -h')
            self.assertIsNotNone(run.started_at)
            self.assertIsNotNone(run.finished_at)
        self.assertEqual(self.audit_actions(), ['run.request', 'run.finish'])
        agent_lines = [line for line in self.capture.lines if f"run={result['run_id']} " in line]
        self.assertTrue(any('event=requested' in line for line in agent_lines))
        self.assertTrue(any('event=finished status=succeeded exit=0' in line for line in agent_lines))
        everything = '\n'.join(self.capture.lines)
        self.assertNotIn(self.token, everything)
        self.assertNotIn(self.token[12:], everything)

    def test_sudo_run_sends_password_on_stdin_and_redacts_secrets(self):
        leaked = 'line1\nSsh-Pa55word! and Sud0-Pa55word!\n'
        calls = self.fake_ssh(stdout=leaked, stderr='warn Sud0-Pa55word!')
        result = self.call('run_action', 'web1', 'tail_log', {'file': '/var/log/my app.log', 'lines': 5})
        self.assertEqual(calls['command'],
                         "sudo -k -S -p '' sh -c 'tail -n 5 -- '\"'\"'/var/log/my app.log'\"'\"''")
        self.assertEqual(calls['stdin'], 'Sud0-Pa55word!\n')
        for text in (result['stdout'], result['stderr'], result['command'], json.dumps(result)):
            self.assertNotIn('Pa55word', text)
        self.assertEqual(result['parameters'], {'file': '/var/log/my app.log', 'lines': 5})
        with self.app.app_context():
            run = self.db.session.get(self.models.ActionRun, result['run_id'])
            self.assertNotIn('Pa55word', (run.stdout or '') + (run.stderr or '') + run.rendered_command)
        self.assertNotIn('Pa55word', '\n'.join(self.capture.lines))

    def test_passwordless_sudo_uses_sudo_n(self):
        calls = self.fake_ssh(needs_password=False)
        self.call('run_action', 'web1', 'tail_log', {'file': '/var/log/syslog'})
        self.assertEqual(calls['command'], "sudo -n sh -c 'tail -n 100 -- /var/log/syslog'")
        self.assertIsNone(calls['stdin'])

    def test_failed_timed_out_and_unreachable_runs(self):
        self.fake_ssh(stdout='', stderr='boom', exit_status=2)
        result = self.call('run_action', 'web1', 'disk_usage', {})
        self.assertEqual((result['status'], result['exit_status']), ('failed', 2))
        mock.patch.stopall()
        self.fake_ssh(stdout='partial', stderr='Command timed out after 30 seconds', exit_status=-1, timed_out=True)
        self.assertEqual(self.call('run_action', 'web1', 'disk_usage', {})['status'], 'timed_out')
        mock.patch.stopall()
        with mock.patch.object(self.svc.ssh_utils, '_try_connect',
                               side_effect=lambda ip, port, attempts, errors: (errors.append('Connection refused'), (None, None))[1]):
            result = self.call('run_action', 'web1', 'disk_usage', {})
        self.assertEqual(result['status'], 'failed')
        self.assertIn('Connection refused', result['error'])
        with self.app.app_context():
            self.assertEqual(self.models.ActionRun.query.filter_by(status='running').count(), 0)

    def test_truncation_flag_and_output_cap(self):
        limit = self.svc.AGENT_MAX_OUTPUT_BYTES
        self.fake_ssh(stdout='x' * 10 + f'\n[output truncated at {limit} bytes]')
        self.assertTrue(self.call('run_action', 'web1', 'disk_usage', {})['truncated'])
        mock.patch.stopall()
        self.fake_ssh(stdout='[output truncated at 5 bytes] said the server\n')
        self.assertFalse(self.call('run_action', 'web1', 'disk_usage', {})['truncated'])

    def test_runs_are_private_to_their_agent(self):
        self.fake_ssh()
        run_id = self.call('run_action', 'db1', 'memory_usage', {})['run_id']
        self.assertEqual(self.call('get_run', run_id)['run_id'], run_id)
        with self.assertRaisesRegex(self.svc.AgentDenied, 'not found'):
            self.call('get_run', run_id, agent_id=self.other_id)
        self.assertEqual([r['run_id'] for r in self.call('list_runs', None, 10)['runs']], [run_id])
        self.assertEqual(self.call('list_runs', None, 10, agent_id=self.other_id)['runs'], [])
        self.assertNotIn('stdout', self.call('list_runs', 'succeeded', 10)['runs'][0])

    def test_retention_purges_old_finished_runs(self):
        self.fake_ssh()
        run_id = self.call('run_action', 'web1', 'disk_usage', {})['run_id']
        with self.app.app_context():
            run = self.db.session.get(self.models.ActionRun, run_id)
            run.requested_at = datetime.utcnow() - timedelta(days=40)
            self.db.session.add(self.models.ActionRun(agent_name='x', action_name='y', host_name='z',
                                                      status='running',
                                                      requested_at=datetime.utcnow() - timedelta(days=40)))
            self.db.session.commit()
            self.assertEqual(self.models.purge_old_action_runs(30), 1)
            self.assertEqual(self.models.ActionRun.query.count(), 1)  # the running one stays

    def test_starter_actions_seeded_once_and_disabled(self):
        with self.app.app_context():
            names = {a.name for a in self.models.Action.query}
            self.assertIn('service_status', names)
            self.assertFalse(self.models.Action.query.filter_by(name='os_release').one().enabled)
            self.models.Action.query.filter_by(name='os_release').delete()
            self.db.session.commit()
            self.assertEqual(self.svc.seed_starter_actions(), 0)
            self.assertIsNone(self.models.Action.query.filter_by(name='os_release').first())

    # -- MCP over HTTP -------------------------------------------------------------

    def mcp(self, token, calls):
        import httpx2
        from mcp.client import Client
        from mcp.client.streamable_http import streamable_http_client
        url = f'http://127.0.0.1:{self.port}/mcp'

        async def go():
            headers = {'Authorization': f'Bearer {token}'}
            async with Client(streamable_http_client(url, http_client=httpx2.AsyncClient(headers=headers))) as c:
                results = []
                for name, args in calls:
                    results.append(await (c.list_tools() if name == '*' else c.call_tool(name, args)))
                return results
        return asyncio.run(go())

    def test_mcp_endpoint_requires_a_valid_token(self):
        import httpx2
        url = f'http://127.0.0.1:{self.port}/mcp'
        body = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'}
        self.assertEqual(httpx2.post(url, json=body).status_code, 401)
        response = httpx2.post(url, json=body, headers={'Authorization': 'Bearer swa_wrong'})
        self.assertEqual(response.status_code, 401)
        self.assertIn('Bearer', response.headers.get('www-authenticate', ''))
        self.assertEqual(httpx2.get(f'http://127.0.0.1:{self.port}/healthz').status_code, 200)
        failures = [line for line in self.capture.lines if 'event=auth_failed' in line]
        self.assertEqual(len(failures), 2)
        self.assertIn('prefix="swa_wrong"', failures[1])

    def test_mcp_tools_over_http(self):
        self.fake_ssh(stdout='Mem: 100\n')
        tools, hosts, run, denied = self.mcp(self.token, [
            ('*', None), ('list_hosts', {}),
            ('run_action', {'host': 'db1', 'action': 'memory_usage', 'parameters': {}}),
            ('run_action', {'host': 'db1', 'action': 'disk_usage'}),
        ])
        self.assertEqual({t.name for t in tools.tools},
                         {'list_hosts', 'list_actions', 'run_action', 'get_run', 'list_runs'})
        self.assertFalse(hosts.is_error)
        self.assertEqual({h['name'] for h in hosts.structured_content['hosts']}, {'web1', 'db1'})
        self.assertFalse(run.is_error)
        self.assertEqual(run.structured_content['stdout'], 'Mem: 100\n')
        self.assertEqual(run.structured_content['source_ip'], '127.0.0.1')
        self.assertTrue(denied.is_error)
        self.assertIn('no grant', denied.content[0].text)

    def test_mcp_failed_auth_throttle(self):
        import httpx2
        url = f'http://127.0.0.1:{self.port}/mcp'
        statuses = [httpx2.post(url, json={}, headers={'Authorization': 'Bearer swa_bad'}).status_code
                    for _ in range(self.mcp_server.AUTH_FAILURES_PER_IP + 1)]
        self.assertEqual(statuses[-1], 429)
        self.assertEqual(set(statuses[:-1]), {401})

    def test_client_ip_with_trusted_proxies(self):
        scope = {'client': ('10.9.9.9', 1234),
                 'headers': [(b'x-forwarded-for', b'198.51.100.7, 203.0.113.5')]}
        with mock.patch.object(self.mcp_server, 'TRUSTED_PROXY_COUNT', 0):
            self.assertEqual(self.mcp_server.client_ip(scope), '10.9.9.9')
        with mock.patch.object(self.mcp_server, 'TRUSTED_PROXY_COUNT', 1):
            self.assertEqual(self.mcp_server.client_ip(scope), '203.0.113.5')
        with mock.patch.object(self.mcp_server, 'TRUSTED_PROXY_COUNT', 2):
            self.assertEqual(self.mcp_server.client_ip(scope), '198.51.100.7')
        with mock.patch.object(self.mcp_server, 'TRUSTED_PROXY_COUNT', 3):
            self.assertEqual(self.mcp_server.client_ip(scope), '10.9.9.9')

    def test_interrupted_runs_are_failed_at_startup(self):
        with self.app.app_context():
            self.db.session.add(self.models.ActionRun(agent_name='x', action_name='y', host_name='z',
                                                      status='running', started_at=datetime.utcnow()))
            self.db.session.commit()
        self.mcp_server.fail_interrupted_runs()
        with self.app.app_context():
            run = self.models.ActionRun.query.one()
            self.assertEqual(run.status, 'failed')
            self.assertIn('interrupted', run.error_message)

    # -- admin pages ---------------------------------------------------------------

    def test_agent_pages_are_admin_only(self):
        self.login('viewer', base.VIEWER_PASSWORD)
        for url in ('/agents', '/agents/hosts', '/agents/actions', '/agents/activity',
                    f'/agents/{self.agent_id}', '/agents/actions/new'):
            with self.subTest(url=url):
                self.assertEqual(self.client.get(url).status_code, 302)
        self.assertEqual(self.client.post('/agents/new', data={'name': 'evil'}).status_code, 302)
        self.assertEqual(self.client.post('/agents/kill-switch', data={'state': 'on'}).status_code, 302)
        with self.app.app_context():
            self.assertIsNone(self.models.AgentToken.query.filter_by(name='evil').first())
            self.assertFalse(self.svc.kill_switch_on())

    def test_admin_pages_render(self):
        self.fake_ssh()
        run_id = self.call('run_action', 'web1', 'disk_usage', {})['run_id']
        self.login()
        for url in ('/agents', '/agents/hosts', '/agents/actions', '/agents/activity',
                    '/agents/activity?agent=bot1&status=succeeded', f'/agents/{self.agent_id}',
                    '/agents/actions/new', f'/agents/runs/{run_id}', '/settings',
                    '/audit?action=agent'):
            with self.subTest(url=url):
                response = self.client.get(url)
                self.assertEqual(response.status_code, 200)
        with self.app.app_context():
            action_id = self.models.Action.query.filter_by(name='tail_log').one().id
            host_id = self.models.Host.query.filter_by(name='web1').one().id
        self.assertEqual(self.client.get(f'/agents/actions/{action_id}/edit').status_code, 200)
        self.assertEqual(self.client.get(f'/agents/hosts/{host_id}/edit').status_code, 200)
        page = self.client.get(f'/agents/runs/{run_id}').get_data(as_text=True)
        self.assertIn('df -h', page)

    def test_create_token_shows_it_once(self):
        self.login()
        response = self.client.post('/agents/new', data={
            'name': 'claude-ops', 'expires_days': '0', 'rate_limit_per_minute': '10',
            'max_concurrent_runs': '1', 'allowed_source_networks': '10.0.0.0/8'})
        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        import re
        token = re.search(r'value="(swa_[A-Za-z0-9_-]+)"', page).group(1)
        with self.app.app_context():
            row = self.models.AgentToken.query.filter_by(name='claude-ops').one()
            self.assertEqual(row.token_hash, self.svc.hash_token(token))
            self.assertIsNone(row.expires_at)
            self.assertEqual((row.rate_limit_per_minute, row.max_concurrent_runs), (10, 1))
            event = self.models.AuditEvent.query.filter_by(action='agent.create').one()
            self.assertNotIn(token, event.details)
        self.assertNotIn(token, self.client.get('/agents').get_data(as_text=True))
        self.assertEqual(self.client.post('/agents/new', data={'name': 'claude-ops'}).status_code, 302)
        self.assertEqual(self.client.post('/agents/new', data={'name': 'Bad Name!'}).status_code, 302)
        self.client.post('/agents/new', data={'name': 'net', 'allowed_source_networks': 'not-a-net'})
        with self.app.app_context():
            self.assertEqual(self.models.AgentToken.query.count(), 3)

    def test_grants_form_and_revoke(self):
        self.login()
        with self.app.app_context():
            web = self.models.HostGroup.query.filter_by(name='web').one()
            disk = self.models.Action.query.filter_by(name='disk_usage').one()
            g, a = web.id, disk.id
        response = self.client.post(f'/agents/{self.other_id}/grants',
                                    data={'grant': [f'{g}:{a}', '9999:1', 'junk']})
        self.assertEqual(response.status_code, 302)
        self.assertIn('web1', [h['name'] for h in self.call('list_hosts', agent_id=self.other_id)['hosts']])
        with self.app.app_context():
            event = self.models.AuditEvent.query.filter_by(action='agent.grants').one()
            self.assertIn('web/disk_usage', event.details)
            self.assertIn('db/memory_usage', event.details)  # the grant not re-submitted is revoked
        self.client.post(f'/agents/{self.other_id}/revoke')
        with self.assertRaises(self.svc.AgentDenied):
            self.call('list_hosts', agent_id=self.other_id)
        self.client.post(f'/agents/{self.other_id}/delete')
        with self.app.app_context():
            self.assertIsNone(self.db.session.get(self.models.AgentToken, self.other_id))
            self.assertEqual(self.models.AgentGrant.query.filter_by(agent_token_id=self.other_id).count(), 0)

    def test_kill_switch_page(self):
        self.login()
        self.client.post('/agents/kill-switch', data={'state': 'on'})
        with self.app.app_context():
            self.assertTrue(self.svc.kill_switch_on())
        self.assertIn('Kill switch is', self.client.get('/agents').get_data(as_text=True))
        self.client.post('/agents/kill-switch', data={'state': 'off'})
        with self.app.app_context():
            self.assertFalse(self.svc.kill_switch_on())
        self.assertEqual(self.audit_actions()[-2:], ['agent.kill_switch', 'agent.kill_switch'])

    def test_action_form_validation(self):
        self.login()
        base_form = {'name': 'grep_log', 'title': 'Grep', 'timeout_seconds': '30', 'enabled': 'on',
                     'parameters': json.dumps([{'name': 'word', 'type': 'pattern', 'regex': '[a-z]+'}])}
        quoted = self.client.post('/agents/actions/new', data={**base_form, 'command_template': "grep '{word}' /var/log/syslog"})
        self.assertIn('inside quotes', quoted.get_data(as_text=True))
        blocked = self.client.post('/agents/actions/new', data={**base_form, 'parameters': '[]', 'command_template': 'rm -rf /'})
        self.assertIn('always-blocked', blocked.get_data(as_text=True))
        bad_json = self.client.post('/agents/actions/new', data={**base_form, 'parameters': '[{', 'command_template': 'df'})
        self.assertIn('not valid JSON', bad_json.get_data(as_text=True))
        piped = {**base_form, 'command_template': 'grep -- {word} /var/log/syslog | tail -n 20'}
        needs_ack = self.client.post('/agents/actions/new', data=piped)
        self.assertIn('I understand', needs_ack.get_data(as_text=True))
        with self.app.app_context():
            self.assertIsNone(self.models.Action.query.filter_by(name='grep_log').first())
        saved = self.client.post('/agents/actions/new', data={**piped, 'acknowledge': 'on'})
        self.assertEqual(saved.status_code, 302)
        with self.app.app_context():
            action = self.models.Action.query.filter_by(name='grep_log').one()
            self.assertTrue(action.enabled)
            self.assertEqual(action.parameter_definitions()[0]['regex'], '[a-z]+')
            self.assertEqual(action.risk, 'read')
        self.assertIn('action.create', self.audit_actions())
        duplicate = self.client.post('/agents/actions/new', data={**piped, 'acknowledge': 'on'})
        self.assertIn('already exists', duplicate.get_data(as_text=True))

    def test_credential_set_used_by_a_host_cannot_be_deleted(self):
        self.login()
        with self.app.app_context():
            cred_id = self.models.CredentialSet.query.one().id
        response = self.client.post('/delete_credential', data={'credential_id': cred_id}, follow_redirects=True)
        self.assertIn('used by agent host(s) db1, web1', response.get_data(as_text=True))
        with self.app.app_context():
            self.assertIsNotNone(self.db.session.get(self.models.CredentialSet, cred_id))

    def test_host_form_validation(self):
        self.login()
        with self.app.app_context():
            cred_id = self.models.CredentialSet.query.one().id
            group_id = self.models.HostGroup.query.filter_by(name='web').one().id
        form = {'name': 'web2', 'address': '10.0.0.12', 'port': '2222', 'credential_set_id': str(cred_id),
                'groups': [str(group_id)], 'enabled': 'on'}
        for bad in ({'address': '10.0.0.0/24'}, {'address': 'example.com'}, {'port': '70000'},
                    {'credential_set_id': '999'}, {'name': 'Web 2'}, {'name': 'web1'}):
            with self.subTest(bad=bad):
                self.client.post('/agents/hosts', data={**form, **bad})
                with self.app.app_context():
                    self.assertEqual(self.models.Host.query.count(), 2)
        os.environ['ALLOWED_SCAN_NETWORKS'] = '192.168.0.0/16'
        self.client.post('/agents/hosts', data=form)
        os.environ.pop('ALLOWED_SCAN_NETWORKS')
        with self.app.app_context():
            self.assertEqual(self.models.Host.query.count(), 2)
        self.client.post('/agents/hosts', data=form)
        with self.app.app_context():
            host = self.models.Host.query.filter_by(name='web2').one()
            self.assertEqual((host.port, [g.name for g in host.groups]), (2222, ['web']))
        self.assertIn('web2', [h['name'] for h in self.call('list_hosts')['hosts']])
        self.client.post(f'/agents/groups/{group_id}/delete')
        self.assertEqual([h['name'] for h in self.call('list_hosts')['hosts']], ['db1'])


if __name__ == '__main__':
    unittest.main()
