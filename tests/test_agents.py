"""Tests for agent access through MCP: actions, authorisation, limits, logging, MCP endpoint, admin pages."""
import asyncio
import io
import json
import re
import shlex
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
        self.assertTrue(check([{'name': 'x', 'type': 'texty'}]))
        self.assertTrue(check([{'name': 'x', 'type': 'text', 'max_length': 0}]))
        self.assertTrue(check([{'name': 'x', 'type': 'text', 'check': 'yaml'}]))
        self.assertTrue(check([{'name': 'x', 'type': 'text', 'check': 'compose'}]))  # needs one path
        self.assertTrue(check([{'name': 'x', 'type': 'path', 'allowed_prefixes': ['/a/'], 'name_pattern': '('}]))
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


class PolicyAndComposeTestCase(unittest.TestCase):
    """Phase 2 pure logic: template rules, stdin text, deny policy matching, compose guard."""

    @classmethod
    def setUpClass(cls):
        import importlib
        import sys
        for name in ('agent_actions', 'compose_guard'):
            sys.modules.pop(name, None)
        cls.aa = importlib.import_module('agent_actions')
        cls.cg = importlib.import_module('compose_guard')

    def test_assignment_and_semicolon_placeholders(self):
        parse, render = self.aa.parse_template, self.aa.render_command
        self.assertEqual(parse('f={file}; cat -- "$f"')[1], [])
        self.assertEqual(parse('ls {dir};')[1], [])
        self.assertEqual(parse('docker ps --filter name={c}')[1], [])
        for bad in ('x{file}', '{file}x', 'cat {file}.bak', '"$x"={file}', 'a=b{file}', 'echo ={file}'):
            with self.subTest(bad=bad):
                self.assertTrue(parse(bad)[1])
        self.assertEqual(render('f={file}; cat -- "$f"', {'file': "/a b/'c"}),
                         "f='/a b/'\"'\"'c'; cat -- \"$f\"")

    def test_text_parameters_go_to_stdin_only(self):
        text = {'name': 'content', 'type': 'text', 'max_length': 10}
        path = {'name': 'file', 'type': 'path', 'allowed_prefixes': ['/opt/']}
        self.assertTrue(self.aa.validate_action('write_file', 'cat > {content}', [text])[0])
        self.assertEqual(self.aa.validate_action('write_file', 'cat > {file}', [path, text])[0], [])
        self.assertTrue(self.aa.validate_action('write_file', 'cat > {file}', [path, text, {**text, 'name': 'b'}])[0])
        self.assertEqual(self.aa.validate_arguments([text], {'content': 'line\n$(id)'})['content'], 'line\n$(id)')
        for bad in ({'content': 'x' * 11}, {'content': 'a\x00b'}, {'content': 5}, {}):
            with self.subTest(bad=bad):
                with self.assertRaises(self.aa.ArgumentError):
                    self.aa.validate_arguments([text], bad)
        self.assertEqual(self.aa.stdin_parameter([path, text])['name'], 'content')

    def test_path_name_pattern(self):
        d = {'name': 'file', 'type': 'path', 'allowed_prefixes': ['/opt/'],
             'name_pattern': r'(docker-)?compose(\.[A-Za-z0-9_-]+)?\.ya?ml'}
        for ok in ('/opt/app/compose.yaml', '/opt/a/docker-compose.yml', '/opt/a/compose.prod.yml'):
            self.assertEqual(self.aa.validate_arguments([d], {'file': ok})['file'], ok)
        for bad in ('/opt/app/.env', '/opt/app/compose.yaml.bak', '/opt/app/x.yml', '/etc/compose.yml'):
            with self.subTest(bad=bad):
                with self.assertRaises(self.aa.ArgumentError):
                    self.aa.validate_arguments([d], {'file': bad})

    def test_command_policy_matching(self):
        check = self.aa.check_command_policy
        commands = ['reboot', 'mkfs*', 'docker system prune', 'systemctl stop ssh*', 'rm']
        paths = ['/etc/shadow', '/root/', '/home/*/.ssh/', '*/.env']
        refused = [
            'reboot', '/sbin/reboot', 'sudo -n reboot', 'echo hi; reboot', 'true && reboot now',
            'x=$(reboot)', 'sh -c "reboot"', "bash -c 'echo; mkfs.ext4 /dev/sdb'",
            'for i in 1 2; do rm -f /tmp/x; done', 'if true; then reboot; fi',
            'docker system prune -af', 'systemctl stop sshd', 'env FOO=1 reboot',
            'cat /etc/shadow', 'ls /root', 'ls /root/.bashrc', 'cat /home/bob/.ssh/id_rsa',
            'cat /opt/app/.env', 'grep x --file=/etc/shadow', 'cat /etc/../etc/shadow',
        ]
        for command in refused:
            with self.subTest(command=command):
                self.assertIsNotNone(check(command, commands, paths))
        allowed = ['docker system df', 'systemctl stop nginx', 'docker restart web', 'cat /etc/hosts',
                   'ls /rootfs', 'echo reboot', 'cat /home/bob/notes', 'grep -r rm /var/log/syslog',
                   'for c in a b; do docker restart "$c"; done']
        for command in allowed:
            with self.subTest(command=command):
                self.assertIsNone(check(command, commands, paths))

    def test_path_patterns_and_values(self):
        denied = self.aa.path_denied
        self.assertEqual(denied('/root', ['/root/']), '/root/')
        self.assertEqual(denied('/root/a/b', ['/root/']), '/root/')
        self.assertIsNone(denied('/rootkit', ['/root/']))
        self.assertEqual(denied('/dev/sda1', ['/dev/sd*']), '/dev/sd*')
        self.assertIsNone(denied('/etc/shadow.bak', ['/etc/shadow']))
        v = self.aa.validate_policy_value
        self.assertIsNone(v('command', 'docker system prune'))
        self.assertIsNone(v('path', '*/.env'))
        self.assertTrue(v('command', '/sbin/reboot'))
        self.assertTrue(v('path', 'etc/shadow'))
        self.assertTrue(v('other', 'x'))
        self.assertTrue(v('command', ''))

    def test_compose_guard_sees_through_variables(self):
        """Compose expands ${VAR:-default} before reading a setting: a variable is not "false"."""
        new = self.cg.new_risky_features
        base = 'services:\n  web:\n    image: nginx\n'
        for label, extra in {
                'privileged': '    privileged: ${P:-true}\n',
                'pid': '    pid: ${P:-host}\n',
                'network_mode': '    network_mode: ${N:-host}\n',
                'cap_add as text': '    cap_add: ALL\n',
                'device rules': "    device_cgroup_rules: ['b 8:* rmw']\n",
                'host network': '    networks: [h]\nnetworks:\n  h:\n    external: true\n    name: host\n',
                'external volume': '    volumes: ["o:/x"]\nvolumes:\n  o:\n    external: true\n    name: other_db\n',
        }.items():
            self.assertTrue(new(base, base + extra), label)
        self.assertEqual(new(base, base + '    privileged: false\n    networks: [app]\nnetworks:\n  app: {}\n'), [])
        self.assertEqual(new(base, base + '    cap_add: ALL\n'), ['service web: cap_add ALL'])

    def test_wrappers_and_other_spellings_do_not_hide_a_command(self):
        import security_utils
        for command in ('nice -n 10 reboot', 'timeout 5 reboot', 'timeout -s KILL 5m reboot', 'env -u X reboot',
                        'sudo --user root reboot', 'setsid reboot', 'doas reboot', 'xargs reboot', 'eval reboot',
                        'cat //etc/shadow', 'cat /etc/./shadow', 'rm -rf /.', 'rm -rf /etc /usr', 'rm -rf /usr/*',
                        'find /. -delete', 'dd if=/dev/zero of=/dev/dm-0', 'dd if=/dev/zero of=/dev/mapper/vg-root'):
            self.assertFalse(security_utils.sanitize_command(command, enforce_restrictions=False)[0], command)
        for command in ('timeout 5 ls', 'nice -n 10 ls /etc', 'rm -rf /tmp/build', 'rm -rf /var/tmp/x',
                        'find /var/log -name x -delete', 'cat /etc/passwd', 'sudo -u www-data ls'):
            self.assertTrue(security_utils.sanitize_command(command, enforce_restrictions=False)[0], command)
        check = self.aa.check_command_policy
        for command in ('nice -n 10 reboot', 'timeout 5 reboot', 'bash -lc reboot', 'xargs -a /tmp/x reboot',
                        'cat //etc/shadow'):
            self.assertIsNotNone(check(command, ['reboot'], ['/etc/shadow']), command)
        self.assertIsNone(check('ls /etc', ['reboot'], ['/etc/shadow']))
        with self.assertRaises(self.aa.ArgumentError):
            self.aa._check_value({'name': 'f', 'type': 'path', 'allowed_prefixes': ['/']}, '//etc/shadow')

    def test_allowed_values_and_sysctl_names(self):
        check = self.aa._check_value
        d = {'name': 'servers', 'type': 'pattern', 'regex': r'[A-Za-z0-9., *-]+', 'allowed': ['10.0.0.53', '*.corp.example']}
        self.assertEqual(self.aa.validate_parameter_definitions([d]), [])
        for ok in ('10.0.0.53', 'ns1.corp.example', '10.0.0.53,ns2.corp.example', 'ns1.corp.example ns2.corp.example'):
            self.assertEqual(check(d, ok), ok)
        for bad in ('8.8.8.8', '10.0.0.53,8.8.8.8', 'corp.example.evil.net'):
            with self.assertRaisesRegex(self.aa.ArgumentError, 'administrator allows'):
                check(d, bad)
        self.assertTrue(self.aa.validate_parameter_definitions([dict(d, allowed=[])]))
        # sysctl reads /proc/sys/<name>: a name must not walk out of it (old sysctl follows ../)
        show = next(a for a in self.aa.STARTER_ACTIONS if a['name'] == 'sysctl_show')
        self.assertEqual(self.aa.validate_arguments(show['parameters'], {'names': 'vm.swappiness,net.ipv4.ip_forward'}),
                         {'names': 'vm.swappiness,net.ipv4.ip_forward'})
        for bad in ('kernel/../../../etc/shadow', 'kernel..', 'net/ipv4/ip_forward'):
            with self.assertRaises(self.aa.ArgumentError):
                self.aa.validate_arguments(show['parameters'], {'names': bad})
        self.assertIn("exec \"$@\" sh -c 'uptime'", self.aa.guard_command('uptime', 30).replace("-c uptime", "-c 'uptime'"))

    def test_masking_covers_quoted_values_tokens_and_secrets(self):
        from security_utils import mask_sensitive_data as mask
        for text in ("PASSWORD='hunter2 with space' next", 'password: "hunter2 two" x', 'token=hunter2',
                     'Authorization: Bearer hunter2.abc', 'AWS_SECRET_ACCESS_KEY=hunter2', 'client_secret: hunter2',
                     'secret=hunter2', 'auth_token=hunter2'):
            masked = mask(text)
            self.assertNotIn('hunter2', masked, text)
            self.assertNotIn('with space', masked)
        for text in ('tokenizer: fast', 'the secret is out', 'basic auth is on'):
            self.assertEqual(mask(text), text)

    def test_compose_guard(self):
        new = self.cg.new_risky_features
        base = 'services:\n  web:\n    image: nginx\n'
        risky = {
            'privileged': '    privileged: true\n',
            'cap_add': '    cap_add: [SYS_ADMIN]\n',
            'pid host': '    pid: host\n',
            'network host': '    network_mode: host\n',
            'device': '    devices: ["/dev/sda:/dev/sda"]\n',
            'security_opt': '    security_opt: ["apparmor=unconfined"]\n',
            'bind root': '    volumes: ["/:/host"]\n',
            'docker socket': '    volumes: ["/var/run/docker.sock:/var/run/docker.sock"]\n',
            'home': '    volumes: ["~/:/h"]\n',
            'variable': '    volumes: ["${DATA}:/d"]\n',
            'parent': '    volumes: ["../other:/o"]\n',
            'long bind': '    volumes:\n      - type: bind\n        source: /etc\n        target: /e\n',
            'env_file': '    env_file: /etc/shadow\n',
            'build': '    build: /\n',
            'volumes_from': '    volumes_from: [db]\n',
        }
        for label, extra in risky.items():
            with self.subTest(label=label):
                self.assertTrue(new(base, base + extra))
        safe = ['    volumes: ["./html:/usr/share/nginx/html", "data:/data", "/cache"]\n',
                '    env_file: .env.web\n', '    build: ./app\n', '    ports: ["80:80"]\n',
                '    network_mode: bridge\n', '    restart: unless-stopped\n']
        for extra in safe:
            with self.subTest(extra=extra):
                self.assertEqual(new(base, base + extra), [])
        top = [base + 'include: [other.yml]\n',
               base + 'volumes:\n  data:\n    driver_opts: {type: none, o: bind, device: /}\n',
               base + 'secrets:\n  s:\n    file: /etc/shadow\n']
        for text in top:
            self.assertTrue(new(base, text))
        existing = base + '    privileged: true\n    volumes: ["/var/log:/logs"]\n'
        self.assertEqual(new(existing, existing.replace('nginx', 'nginx:1.27')), [])
        self.assertTrue(new('', existing))  # a new file gets nothing for free
        self.assertTrue(new('not: [valid', existing))  # an unreadable current file grants nothing
        with self.assertRaises(self.cg.ComposeError):
            new(base, 'services: [')
        with self.assertRaises(self.cg.ComposeError):
            new(base, '- a list')

    def test_command_substitution_inside_quotes_is_checked(self):
        check = self.aa.check_command_policy
        for command in ('echo "$(reboot)"', 'echo "a $(reboot) b"', 'echo `reboot`', 'echo "`reboot`"',
                        'v="$(sh -c reboot)"', 'echo "$(echo "$(reboot)")"',
                        'grep x | echo "$(printf \')\' ; reboot)"'):
            with self.subTest(command=command):
                self.assertIsNotNone(check(command, ['reboot'], []))
        self.assertIsNotNone(check('[ "$(cat /etc/shadow)" = x ]', [], ['/etc/shadow']))
        for command in ("echo '$(reboot)'", "awk '{print $(NF)}'", 'echo $((1+2))', 'echo "\\$(reboot)"'):
            with self.subTest(command=command):
                self.assertIsNone(check(command, ['reboot'], []))

    def test_template_length_limit(self):
        long = 'echo ' + 'x' * self.aa.MAX_TEMPLATE_LENGTH
        errors, _, preview = self.aa.validate_action('too_long', long, [])
        self.assertIn('limit is', errors[0])
        self.assertIsNone(preview)

    def test_starter_scripts_are_valid_shell_and_fit(self):
        import shutil
        import subprocess
        shells = [s for s in ('sh', 'bash', 'dash') if shutil.which(s)]
        for spec in self.aa.STARTER_ACTIONS:
            with self.subTest(action=spec['name']):
                self.assertLessEqual(len(spec['command_template']), self.aa.MAX_TEMPLATE_LENGTH)
                command = self.aa.render_command(spec['command_template'],
                                                 self.aa.sample_values(spec.get('parameters', [])))
                for shell in shells:
                    result = subprocess.run([shell, '-n', '-c', command], capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, f'{shell}: {result.stderr}')

    def test_security_audit_actions(self):
        security = [a for a in self.aa.STARTER_ACTIONS if a.get('category') == 'Security audit']
        # 14 audits + security_defender + 6 service hardening checks + 5 in more_actions.py
        self.assertEqual(len(security), 26)
        ir = [a for a in self.aa.STARTER_ACTIONS if a.get('category') == 'Incident investigation']
        self.assertEqual(len(ir), 31)
        containment = {'ir_process_control', 'ir_quarantine_file', 'ir_restore_file'}
        for spec in ir:
            with self.subTest(action=spec['name']):
                # investigation only reads; preserving evidence writes one archive under /var/tmp
                # containment changes the host on purpose: critical, never with a policy exemption
                expected = ('critical' if spec['name'] in containment else
                            'write' if spec['name'] == 'ir_preserve_evidence' else 'read')
                self.assertEqual(spec.get('risk', 'read'), expected)
                if expected == 'critical':
                    self.assertFalse(spec.get('policy_exempt_paths'))
                    self.assertIn('sha256', [p['name'] for p in spec['parameters']])
                else:
                    self.assertEqual(self.aa.validate_exemptions(spec.get('policy_exempt_paths', []), 'read'), [])
                self.assertNotIn('authorized_keys"; cat', spec['command_template'])
        for spec in security:
            with self.subTest(action=spec['name']):
                self.assertEqual(spec.get('risk', 'read'), 'read')
                self.assertTrue(spec['use_sudo'])
                self.assertIn('OK, WARN, FAIL or INFO', spec['description'])
        users = next(a for a in security if a['name'] == 'security_users')['command_template']
        self.assertIn('getent shadow', users)
        self.assertNotIn('/etc/shadow', users)  # never names the denied path
        self.assertNotIn('print $2', users)  # never prints the password field

    def test_default_actions_pass_default_policy(self):
        commands = [c for c, _ in self.aa.DEFAULT_POLICY['command']]
        paths = [p for p, _ in self.aa.DEFAULT_POLICY['path']]
        names = [a['name'] for a in self.aa.STARTER_ACTIONS]
        self.assertEqual(len(names), len(set(names)))
        for spec in self.aa.STARTER_ACTIONS:
            with self.subTest(action=spec['name']):
                errors, _, preview = self.aa.validate_action(spec['name'], spec['command_template'],
                                                             spec.get('parameters', []))
                self.assertEqual(errors, [])
                self.assertIsNone(self.aa.check_command_policy(preview, commands, paths,
                                                                spec.get('policy_exempt_paths', ())))
                self.assertIn(spec.get('risk', 'read'), self.aa.RISKS)
        for name in ('server_health', 'docker_health', 'docker_restart_failed', 'compose_write'):
            self.assertIn(name, names)


class OpsActionsTestCase(unittest.TestCase):
    """NGINX guard, certificate and optional values, and the operations starter actions (pure)."""

    @classmethod
    def setUpClass(cls):
        import importlib
        import sys
        for name in ('agent_actions', 'nginx_guard', 'ops_actions'):
            sys.modules.pop(name, None)
        cls.aa = importlib.import_module('agent_actions')
        cls.ng = importlib.import_module('nginx_guard')
        cls.ops = importlib.import_module('ops_actions')

    SITE = ('server {\n    listen 8080;\n    server_name shop.example.com;\n'
            '    access_log /var/log/nginx/shop.log;\n    location / { proxy_pass http://127.0.0.1:3000; }\n}\n')

    def test_nginx_guard_allows_ordinary_changes(self):
        new = self.ng.new_risky_features
        self.assertEqual(new(self.SITE, self.SITE.replace('8080', '8443 ssl')), [])
        self.assertEqual(new('', self.SITE), [])
        ok = ('upstream app { server 10.0.0.5:3000; server unix:/run/app.sock; }\n'
              'server { listen 80; root /var/www/html; error_log syslog:server=10.0.0.9; '
              'include /etc/nginx/snippets/ssl.conf; location /s/ { alias /srv/static/; } '
              'location /x { return 301 https://$host$request_uri; } }')
        self.assertEqual(new('', ok), [])

    def test_nginx_guard_refuses_reaching_outside(self):
        new = self.ng.new_risky_features
        bad = {
            'load_module /tmp/evil.so;': 'load_module',
            'user root;': 'user root',
            'server { location / { content_by_lua_block { os.execute("id") } } }': 'content_by_lua_block',
            'server { access_log /etc/cron.d/x; }': 'access_log /etc/cron.d/x',
            'server { error_log /var/log/../../etc/cron.d/x; }': 'error_log',
            'server { access_log /var/log/nginx/$host.log; }': 'access_log',
            'server { root /; }': 'root /',
            'server { location /e { alias /etc/; } }': 'alias /etc/',
            'server { root $document_root; }': 'root $document_root',
            'server { location / { proxy_pass http://unix:/var/run/docker.sock:/; } }': 'proxy_pass',
            'upstream d { server unix:/run/containerd/containerd.sock; }': 'server unix',
            'include /tmp/*.conf;': 'include /tmp',
            'include /etc/nginx/../shadow;': 'include',
            'client_body_temp_path /etc/cron.d;': 'client_body_temp_path',
            'pid /etc/passwd;': 'pid',
            'perl_modules /tmp;': 'perl_modules',
        }
        for text, expected in bad.items():
            with self.subTest(text=text):
                added = new(self.SITE, text)
                self.assertTrue(added and expected in added[0], added)
        # already in the current file: not new
        self.assertEqual(new('user root;', 'user root;'), [])
        for broken in ('server {', 'server { listen 80 }', '}', 'listen "80;'):
            with self.subTest(broken=broken), self.assertRaises(self.ng.NginxError):
                new('', broken)
        # comments and quotes do not hide directives
        self.assertTrue(new('', 'server { "access_log" "/etc/x"; } # load_module'))
        self.assertEqual(new('', '# load_module /tmp/x.so;'), [])

    def test_certificate_text_check(self):
        try:
            from cryptography import x509  # noqa: F401
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.x509.oid import NameOID
        except ImportError:
            self.skipTest('cryptography not installed')
        import datetime
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Test Root')])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
                .sign(key, hashes.SHA256()))
        pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()).decode()
        spec = next(a for a in self.ops.OPS_ACTIONS if a['name'] == 'ca_trust_add')
        values = self.aa.validate_arguments(spec['parameters'], {'name': 'corp-root', 'content': pem})
        self.assertEqual(values['content'], pem)
        for bad in (pem + key_pem, key_pem, pem + pem, 'hello', pem.replace('MII', 'XII'), 'x' + pem):
            with self.assertRaises(self.aa.ArgumentError):
                self.aa.validate_arguments(spec['parameters'], {'name': 'corp-root', 'content': bad})

    def test_optional_pattern_values(self):
        spec = next(a for a in self.ops.OPS_ACTIONS if a['name'] == 'agent_update')
        check = self.aa.validate_arguments
        self.assertEqual(check(spec['parameters'], {'agent': 'wazuh'}),
                         {'agent': 'wazuh', 'only_if_older_than': '', 'target_version': ''})
        self.assertEqual(check(spec['parameters'], {'agent': 'wazuh', 'only_if_older_than': '4.8.0',
                                                    'target_version': '1:4.8.2-1'})['target_version'], '1:4.8.2-1')
        for bad in ('4.8; id', '-1', ' 4.8', 'latest'):
            with self.subTest(bad=bad), self.assertRaises(self.aa.ArgumentError):
                check(spec['parameters'], {'agent': 'wazuh', 'target_version': bad})
        command = self.aa.render_command(spec['command_template'], check(spec['parameters'], {'agent': 'wazuh'}))
        self.assertIn("min=''; tv='';", command)
        # console-managed sensors are not offered for package updates
        self.assertNotIn('crowdstrike', spec['parameters'][0]['values'])
        errors = self.aa.validate_parameter_definitions(
            [{'name': 'v', 'type': 'pattern', 'regex': 'a+', 'allow_empty': 'yes'}])
        self.assertTrue(errors)

    def test_fleet_parameters_reject_injection(self):
        specs = {a['name']: a for a in self.ops.OPS_ACTIONS}
        check = self.aa.validate_arguments
        ok = {
            'dns_set_servers': {'servers': '10.1.1.10,10.1.1.11', 'search': 'corp.example.com',
                                'test_name': 'intranet.corp.example.com'},
            'ntp_set_servers': {'servers': 'ntp1.corp.example.com 10.1.1.20'},
            'timezone_set': {'timezone': 'Europe/Athens'},
            'syslog_set_target': {'target': 'siem.corp.example.com', 'port': 6514},
            'hosts_entry_set': {'ip': '10.2.0.5', 'names': 'db1.corp db1'},
            'agent_set_manager': {'agent': 'zabbix-agent', 'addresses': 'zbx1.corp:10051,zbx2.corp'},
        }
        for name, values in ok.items():
            with self.subTest(action=name):
                check(specs[name]['parameters'], values)
        bad = [
            ('dns_set_servers', {'servers': '10.1.1.10;id', 'test_name': 'a.b'}),
            ('dns_set_servers', {'servers': '10.1.1.1,10.1.1.2,10.1.1.3,10.1.1.4', 'test_name': 'a.b'}),
            ('dns_set_servers', {'servers': '999.1.1.1', 'test_name': 'a.b'}),
            ('dns_set_servers', {'servers': '10.1.1.1', 'test_name': 'a.b$(id)'}),
            ('timezone_set', {'timezone': '../../etc/passwd'}),
            ('hosts_entry_set', {'ip': '10.2.0.5', 'names': 'a\tb'}),
            ('agent_set_manager', {'agent': 'wazuh', 'addresses': 'm1.corp/../x'}),
            ('syslog_set_target', {'target': 'siem corp'}),
        ]
        for name, values in bad:
            with self.subTest(action=name, values=values), self.assertRaises(self.aa.ArgumentError):
                check(specs[name]['parameters'], values)

    def test_system_action_parameters(self):
        specs = {a['name']: a for a in self.ops.OPS_ACTIONS}
        check = self.aa.validate_arguments
        ok = [
            ('sysctl_set', {'name': 'vm.swappiness', 'value': '10'}),
            ('sysctl_set', {'name': 'net.ipv4.tcp_keepalive_time', 'value': '600'}),
            ('sysctl_set', {'name': 'kernel.sem', 'value': '250 32000 100 128'}),
            ('sysctl_set', {'name': 'net.ipv4.conf.eth0.rp_filter', 'value': '1'}),
            ('logrotate_set', {'name': 'myapp', 'logs': '/var/log/myapp/*.log /opt/app/logs/app.log'}),
            ('logrotate_tune', {'file': 'nginx', 'rotate': 30, 'max_size': '200M'}),
            ('pkg_mirror_set', {'old_host': 'deb.debian.org', 'new_base': 'nexus.corp.lan:8081/repository/apt'}),
            ('pkg_proxy_set', {'proxy': 'http://proxy.corp.lan:3128'}),
            ('pkg_proxy_set', {}),
            ('banner_set', {'target': 'login', 'content': 'Authorised use only.\n\tAll access is logged.\n'}),
        ]
        for name, values in ok:
            with self.subTest(action=name, values=values):
                check(specs[name]['parameters'], values)
        bad = [
            ('sysctl_set', {'name': 'kernel.core_pattern', 'value': '|/tmp/x'}),
            ('sysctl_set', {'name': 'kernel.modprobe', 'value': '/tmp/x'}),
            ('sysctl_set', {'name': 'kernel.modules_disabled', 'value': '1'}),
            ('sysctl_set', {'name': 'vm.swappiness', 'value': '10; id'}),
            ('sysctl_set', {'name': 'vm.swappiness', 'value': '$(id)'}),
            ('logrotate_set', {'name': 'x', 'logs': '/etc/shadow'}),
            ('logrotate_set', {'name': 'x', 'logs': '/var/log/../../etc/shadow'}),
            ('logrotate_set', {'name': 'x', 'logs': '/var/log//x'}),
            ('logrotate_set', {'name': '../x', 'logs': '/var/log/x.log'}),
            ('logrotate_tune', {'file': '../logrotate.conf'}),
            ('pkg_proxy_set', {'proxy': 'http://user:secret@proxy:3128'}),
            ('pkg_mirror_set', {'old_host': 'a.b', 'new_base': 'x#y'}),
            ('pkg_mirror_set', {'old_host': 'a.b', 'new_base': 'x/../y'}),
            ('banner_set', {'target': 'login', 'content': 'hello \x1b[2J'}),
            ('banner_set', {'target': 'login', 'content': 'bell\x07'}),
            ('tls_cert_install', {'file': '/etc/ssl/private/web.pem', 'service': 'nginx', 'content': 'x'}),
        ]
        for name, values in bad:
            with self.subTest(action=name, values=values), self.assertRaises(self.aa.ArgumentError):
                check(specs[name]['parameters'], values)

    def test_certificate_chain_check(self):
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.x509.oid import NameOID
        except ImportError:
            self.skipTest('cryptography not installed')
        import datetime
        now = datetime.datetime.now(datetime.timezone.utc)

        def make(cn):
            key = ec.generate_private_key(ec.SECP256R1())
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                    .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=9))
                    .sign(key, hashes.SHA256()))
            return (cert.public_bytes(serialization.Encoding.PEM).decode(),
                    key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()).decode())
        leaf, key = make('www.corp.lan')
        ca, _ = make('Corp CA')
        defs = next(a for a in self.ops.OPS_ACTIONS if a['name'] == 'tls_cert_install')['parameters']
        args = {'file': '/etc/ssl/certs/www.crt', 'service': 'nginx'}
        self.assertEqual(self.aa.validate_arguments(defs, dict(args, content=leaf + ca))['content'], leaf + ca)
        for bad in (leaf + key, key, '', 'text', leaf * 11):
            with self.subTest(bad=bad[:30]), self.assertRaises(self.aa.ArgumentError):
                self.aa.validate_arguments(defs, dict(args, content=bad))

    def test_check_actions(self):
        from checks_actions import CHECK_ACTIONS, TROUBLESHOOT_ACTIONS
        self.assertEqual(len(CHECK_ACTIONS), 17)
        names = {a['name'] for a in self.aa.STARTER_ACTIONS}
        self.assertTrue({a['name'] for a in CHECK_ACTIONS} <= names)
        for spec in TROUBLESHOOT_ACTIONS:
            with self.subTest(action=spec['name']):
                self.assertEqual(spec.get('risk', 'read'), 'read')
                self.assertEqual(spec['category'], 'Troubleshooting')
        specs = {a['name']: a for a in CHECK_ACTIONS}
        check = self.aa.validate_arguments
        ok = [('net_check', {'target': 'db1.corp.lan', 'port': 5432}), ('net_check', {'target': '10.1.1.10'}),
              ('http_check', {'url': 'http://127.0.0.1:8080/health?x=1&y=2'}),
              ('disk_hogs', {'path': '/var/log'}), ('disk_hogs', {'path': '/opt/app-1/data'}),
              ('service_diagnose', {'service': 'postgresql@16-main'}), ('ir_process_detail', {'pid': 4242})]
        for name, values in ok:
            with self.subTest(action=name, values=values):
                check(specs[name]['parameters'], values)
        bad = [('net_check', {'target': 'a.b; id'}), ('http_check', {'url': 'file:///etc/passwd'}),
               ('http_check', {'url': 'http://x/$(id)'}), ('disk_hogs', {'path': '/etc'}),
               ('disk_hogs', {'path': '/var/../etc'}), ('disk_hogs', {'path': '/var/lib/docker/overlay2'}),
               ('disk_hogs', {'path': '/home/u/.ssh'}), ('service_diagnose', {'service': 'x;reboot'}),
               ('ir_process_detail', {'pid': 0})]
        for name, values in bad:
            with self.subTest(action=name, values=values), self.assertRaises(self.aa.ArgumentError):
                check(specs[name]['parameters'], values)

    def test_more_actions(self):
        """more_actions.py: logs, databases, Docker, extra audits, investigation and containment."""
        from more_actions import MORE_ACTIONS
        self.assertEqual(len(MORE_ACTIONS), 30)
        names = {a['name'] for a in self.aa.STARTER_ACTIONS}
        self.assertEqual(len(names), len(self.aa.STARTER_ACTIONS))  # no name used twice
        changes = {'service_reload': 'write', 'journal_vacuum': 'write', 'ir_process_control': 'critical',
                   'ir_quarantine_file': 'critical', 'ir_restore_file': 'critical'}
        for spec in MORE_ACTIONS:
            with self.subTest(action=spec['name']):
                self.assertIn(spec['name'], names)
                self.assertEqual(spec.get('risk', 'read'), changes.get(spec['name'], 'read'))
                self.assertEqual(self.aa.validate_action(spec['name'], spec['command_template'],
                                                         spec.get('parameters', []))[0], [])
                for p in spec.get('parameters', []):
                    self.assertNotEqual(p['type'], 'text')  # every value is an enum, a number, a path or a pattern
        specs = {a['name']: a for a in MORE_ACTIONS}

        def check(name, values):
            try:
                self.aa.validate_arguments(specs[name]['parameters'], values)
            except self.aa.ArgumentError as e:
                return [str(e)]
            return []

        self.assertEqual(check('ir_ioc_search', {'kind': 'address', 'value': '203.0.113.7'}), [])
        self.assertTrue(check('ir_ioc_search', {'kind': 'address', 'value': '1.2.3.4; id'}))
        self.assertTrue(check('ir_ioc_search', {'kind': 'text', 'value': '-rf'}))
        self.assertTrue(check('ir_process_control', {'pid': 1, 'sha256': 'a' * 64, 'do': 'kill'}))
        self.assertTrue(check('ir_process_control', {'pid': 50, 'sha256': 'xyz', 'do': 'kill'}))
        self.assertEqual(check('ir_process_control', {'pid': 50, 'sha256': 'a' * 64, 'do': 'freeze'}), [])
        self.assertTrue(check('ir_quarantine_file', {'file': '/usr/bin/ls', 'sha256': 'a' * 64}))
        self.assertTrue(check('log_search', {'file': '/etc/shadow', 'text': 'root'}))
        # isolating a host, blocking an address and locking an account need commands the default
        # policy denies: they are deliberately not built in
        self.assertFalse({'ir_isolate_host', 'ir_block_address', 'ir_lock_account'} & names)

    def test_key_reach_and_ioc_findings(self):
        fp = 'SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG'
        runs = [{'host': 'jump', 'action': 'ir_lateral_movement',
                 'stdout': f'REC\tprivkey\tpath=/root/.ssh/id_ed25519\tuser=root\tfp={fp}\tflag=key_no_passphrase'},
                {'host': 'jump', 'action': 'ir_ssh_keys', 'stdout': f'REC\tkey\tuser=root\tfp={fp}'}]
        runs += [{'host': f'db{i}', 'action': 'ir_ssh_keys', 'stdout': f'REC\tkey\tuser=postgres\tfp={fp}'}
                 for i in range(2)]
        runs.append({'host': 'db0', 'action': 'ir_ioc_search',
                     'stdout': 'REC\tioc\tkind=address\tvalue=203.0.113.7\twhere=log /var/log/x\tflag=ioc_match'})
        runs += [{'host': h, 'action': 'config_fingerprint',
                  'stdout': f'REC\tconfig\tname=/etc/ssh/sshd_config\tsha256={v}'}
                 for h, v in (('jump', 'aaaa'), ('db0', 'aaaa'), ('db1', 'bbbb'))]
        import ir_analysis
        result = ir_analysis.analyze(runs)
        reach = [f for f in result['findings'] if f['kind'] == 'key_reach']
        self.assertEqual(len(reach), 1)
        self.assertEqual(reach[0]['severity'], 'high')
        self.assertEqual(sorted(reach[0]['hosts']), ['db0', 'db1', 'jump'])
        ioc = [f for f in result['findings'] if f['kind'] == 'flag:ioc_match']
        self.assertEqual((ioc[0]['severity'], ioc[0]['hosts']), ('high', ['db0']))
        drift = [i for i in result['inventory'] if i['setting'] == '/etc/ssh/sshd_config settings (sha256)']
        self.assertEqual([v['count'] for v in drift[0]['values']], [2, 1])

    def test_app_actions(self):
        """Docker Swarm, Java and Python: read-only, pass the default deny policy, strict parameters."""
        from apps_actions import APP_ACTIONS
        self.assertEqual(len(APP_ACTIONS), 14)
        self.assertEqual({a['category'] for a in APP_ACTIONS}, {'Docker Swarm', 'Java', 'Python'})
        names = {a['name'] for a in self.aa.STARTER_ACTIONS}
        programs = [v for v, _ in self.aa.DEFAULT_POLICY['command']]
        paths = [v for v, _ in self.aa.DEFAULT_POLICY['path']]
        for spec in APP_ACTIONS:
            with self.subTest(action=spec['name']):
                self.assertIn(spec['name'], names)
                self.assertEqual(spec.get('risk', 'read'), 'read')
                self.assertTrue(spec['use_sudo'])
                self.assertFalse(spec.get('policy_exempt_paths'))
                self.assertTrue(spec['command_template'].endswith('; exit 0'))
                command = self.aa.render_command(spec['command_template'],
                                                 self.aa.sample_values(spec.get('parameters', [])))
                self.assertIsNone(self.aa.check_command_policy(command, programs, paths))
                # never local variables (secrets) in Python stacks; no heap dumps written
                self.assertNotIn('--locals', spec['command_template'])
                self.assertNotIn('GC.heap_dump', spec['command_template'])
        specs = {a['name']: a for a in APP_ACTIONS}
        check = self.aa.validate_arguments
        ok = [('swarm_service_tasks', {'service': 'payments_api'}), ('java_health', {'target': ''}),
              ('java_health', {'target': '4242', 'seconds': 5}), ('java_threads', {'target': 'orders-1'}),
              ('python_errors', {'source': 'container:shop_web.1'}), ('python_errors', {'source': 'unit:app.service'}),
              ('python_errors', {'source': 'pid:812'}), ('python_errors', {'source': '/var/log/app/error.log'}),
              ('python_env_check', {'target': '/opt/app/venv'}), ('swarm_service_logs', {'service': 'web', 'minutes': 5})]
        for name, values in ok:
            with self.subTest(action=name, values=values):
                check(specs[name]['parameters'], values)
        bad = [('swarm_service_tasks', {'service': 'web; id'}), ('swarm_service_tasks', {'service': '-x'}),
               ('java_threads', {'target': '$(id)'}), ('java_health', {'target': '1', 'seconds': 600}),
               ('python_errors', {'source': '/etc/shadow'}), ('python_errors', {'source': '/var/log/../etc/passwd'}),
               ('python_errors', {'source': 'container:a b'}), ('python_env_check', {'target': '/etc'}),
               ('python_env_check', {'target': '/opt/../root/venv'}), ('java_heap_histogram', {'top': 1000})]
        for name, values in bad:
            with self.subTest(action=name, values=values), self.assertRaises(self.aa.ArgumentError):
                check(specs[name]['parameters'], values)

    def test_ops_actions_shape(self):
        names = [a['name'] for a in self.ops.OPS_ACTIONS]
        self.assertEqual(len(names), 35)
        for spec in self.ops.OPS_ACTIONS:
            with self.subTest(action=spec['name']):
                self.assertTrue(spec['use_sudo'])
                self.assertNotIn('\n', spec['command_template'])
                if spec.get('risk') == 'write':
                    self.assertGreaterEqual(spec.get('timeout_seconds', 30), 30)
                self.assertFalse(spec.get('policy_exempt_paths'))
        write = next(a for a in self.ops.OPS_ACTIONS if a['name'] == 'nginx_config_write')
        self.assertEqual(write['parameters'][1]['check'], 'nginx')
        self.assertNotIn('/etc/nginx/nginx.conf', write['parameters'][0]['allowed_prefixes'])
        for name in ('agent_status', 'security_defender', 'dns_config', 'ntp_config', 'ca_trust_list',
                     'pkg_repo_config', 'tls_cert_list', 'sysctl_show', 'banner_show'):
            self.assertIn("printf 'REC", next(a for a in self.ops.OPS_ACTIONS if a['name'] == name)['command_template'])


class IncidentAnalysisTestCase(unittest.TestCase):
    """ir_analysis: correlation of investigation records across hosts (pure)."""

    @classmethod
    def setUpClass(cls):
        import importlib
        import sys
        sys.modules.pop('ir_analysis', None)
        cls.ia = importlib.import_module('ir_analysis')

    @staticmethod
    def rec(kind, **fields):
        return 'REC\t' + kind + ''.join(f'\t{k}={v}' for k, v in fields.items())

    def run_for(self, host, *records, action='ir_auth_events'):
        return {'host': host, 'action': action, 'stdout': 'INFO header\n' + '\n'.join(records) + '\n'}

    def kinds(self, result):
        return [f['kind'] for f in result['findings']]

    def test_parse_records_ignores_other_lines(self):
        text = 'OK fine\nREC\tlogin\tuser=a\tsrc=1.2.3.4\nREC\t\tbad\nREC\tx\tnoequals\tk=v=w\n'
        self.assertEqual(self.ia.parse_records(text),
                         [('login', {'user': 'a', 'src': '1.2.3.4'}), ('x', {'k': 'v=w'})])

    def test_web_attacks_miners_and_tls_flags(self):
        att = lambda h, cat, hits, ok: self.run_for(h, self.rec('webattack', ip='203.0.113.7', category=cat,
                                                                hits=hits, ok=ok), action='ir_web_attacks')
        runs = [att('w1', 'sql_injection', 12, 3), att('w2', 'scanner', 40, 40), att('w3', 'path_traversal', 5, 0),
                self.run_for('w4', self.rec('webattack', ip='10.0.0.5', category='scanner', hits=2, ok=2),
                             action='ir_web_attacks'),
                self.run_for('w2', 'REC\tminer\tkind=process\tpid=77\tname=xmrig\texe=/tmp/.x/xmrig',
                             action='ir_cryptominer'),
                self.run_for('w3', self.rec('tls_port', port=443, program='nginx', flag='old_tls,weak_cipher'),
                             action='security_tls_ports')]
        result = self.ia.analyze(runs, min_hosts=3)
        by_kind = {}
        for f in result['findings']:
            by_kind.setdefault(f['kind'], []).append(f)
        answered = by_kind['web_attack_answered'][0]
        self.assertEqual((answered['severity'], answered['hosts']), ('high', ['w1']))
        spread = by_kind['web_attack_multi_host']
        self.assertEqual(len(spread), 1)  # 10.0.0.5 hit one server only
        self.assertEqual((spread[0]['hosts'], spread[0]['severity']), (['w1', 'w2', 'w3'], 'high'))
        self.assertIn('xmrig', by_kind['cryptominer'][0]['title'])
        self.assertEqual(by_kind['flag:weak_cipher'][0]['severity'], 'high')
        self.assertEqual(by_kind['flag:old_tls'][0]['severity'], 'medium')

    def test_same_user_on_many_hosts_in_a_short_time(self):
        runs = [self.run_for(f'h{i}', self.rec('login', ts=f'2026-12-03T10:{i:02d}:00+00:00', user='deploy',
                                                src='10.0.0.9', result='accepted', method='publickey'))
                for i in range(5)]
        result = self.ia.analyze(runs, window_minutes=20, min_hosts=3)
        spread = [f for f in result['findings'] if f['kind'] == 'login_spread']
        self.assertEqual(len(spread), 1)
        self.assertEqual(spread[0]['severity'], 'high')
        self.assertEqual(len(spread[0]['hosts']), 5)
        self.assertIn('user deploy logged in to 5 hosts within 20 minutes', spread[0]['title'])
        self.assertIn('source_spread', self.kinds(result))
        # spread over hours: not within the window
        slow = [self.run_for(f'h{i}', self.rec('login', ts=f'2026-12-03T{10 + i}:00:00+00:00', user='deploy',
                                               src='10.0.0.9', result='accepted')) for i in range(5)]
        self.assertNotIn('login_spread', self.kinds(self.ia.analyze(slow, window_minutes=20, min_hosts=3)))
        # Subnet Whisperer's own account is labelled info, not high
        own = self.ia.analyze(runs, own_users={f'h{i}': 'deploy' for i in range(5)})
        spread = [f for f in own['findings'] if f['kind'] == 'login_spread'][0]
        self.assertEqual(spread['severity'], 'info')
        self.assertTrue(spread['own_account'])
        self.assertNotIn('source_spread', self.kinds(own))

    def test_public_source_on_several_hosts_is_high(self):
        runs = [self.run_for(h, self.rec('login', ts='Dec  3 10:00:00', user=u, src='203.0.113.50',
                                         result='accepted')) for h, u in (('a', 'backup'), ('b', 'root'))]
        finding = [f for f in self.ia.analyze(runs)['findings'] if f['kind'] == 'source_spread'][0]
        self.assertEqual(finding['severity'], 'high')
        self.assertIn('203.0.113.50 (public address) logged in to 2 hosts', finding['title'])

    def test_brute_force_success_and_spray(self):
        runs = [
            self.run_for('a', self.rec('failsum', src='198.51.100.7', count=40, first='2026-12-03T09:00:00+00:00',
                                       last='2026-12-03T09:30:00+00:00', users='root,admin,'),
                         self.rec('login', ts='2026-12-03T09:31:00+00:00', user='admin', src='198.51.100.7',
                                  result='accepted', method='password')),
            self.run_for('b', self.rec('failsum', src='198.51.100.7', count=12, first='2026-12-03T09:05:00+00:00',
                                       last='2026-12-03T09:20:00+00:00', users='root,')),
            self.run_for('c', self.rec('failsum', src='198.51.100.7', count=3, first='2026-12-03T09:05:00+00:00',
                                       last='2026-12-03T09:06:00+00:00', users='root,')),
        ]
        result = self.ia.analyze(runs)
        brute = [f for f in result['findings'] if f['kind'] == 'brute_force_success']
        self.assertEqual([f['hosts'] for f in brute], [['a']])
        spray = [f for f in result['findings'] if f['kind'] == 'password_spray'][0]
        self.assertEqual(spray['hosts'], ['a', 'b', 'c'])
        self.assertEqual(spray['severity'], 'high')  # it succeeded somewhere
        self.assertIn('logged in successfully on a', spray['title'])

    def test_hash_outlier_compares_same_package_version_only(self):
        def h(host, sha, ver='1:9.2p1-2'):
            return self.run_for(host, self.rec('hash', path='/usr/sbin/sshd', sha256=sha, pkg='openssh-server', ver=ver),
                                action='ir_binary_hashes')
        runs = [h('a', 'aa'), h('b', 'aa'), h('c', 'aa'), h('d', 'ff'), h('e', 'bb', ver='1:9.6p1-1')]
        result = self.ia.analyze(runs)
        outliers = [f for f in result['findings'] if f['kind'] == 'hash_outlier']
        self.assertEqual(len(outliers), 1)
        self.assertEqual(outliers[0]['hosts'], ['d'])
        self.assertEqual({(e['sha256'], e['hosts']) for e in result['hashes_to_check']},
                         {('aa', 3), ('ff', 1), ('bb', 1)})

    def test_rare_items_and_flags(self):
        runs = []
        for i in range(6):
            records = [self.rec('listen', proto='tcp', port='22', proc='sshd'),
                       self.rec('user', name='ops', uid='1000', flag='')]
            if i == 4:
                records += [self.rec('listen', proto='tcp', port='4444', proc='bash', flag='shell_socket'),
                            self.rec('key', user='root', fp='SHA256:evil', comment='x@kali', flag='recent'),
                            self.rec('proc', pid='77', exe='/dev/shm/.x', comm='[kworker/0:1]',
                                     flag='deleted_exe,fake_kthread')]
            runs.append(self.run_for(f'h{i}', *records, action='ir_network'))
        result = self.ia.analyze(runs)
        rare = [f for f in result['findings'] if f['kind'] == 'rare']
        self.assertTrue(any('4444' in f['title'] and f['hosts'] == ['h4'] for f in rare))
        self.assertFalse(any('port 22' in f['title'] or ' 22 ' in f['title'] for f in rare))
        flags = {f['kind'] for f in result['findings'] if f['kind'].startswith('flag:')}
        self.assertTrue({'flag:shell_socket', 'flag:deleted_exe', 'flag:fake_kthread', 'flag:recent'} <= flags)
        self.assertEqual(result['findings'][0]['severity'], 'high')  # sorted by severity
        self.assertEqual(result['hosts'], [f'h{i}' for i in range(6)])

    def test_same_new_user_on_several_hosts(self):
        runs = [self.run_for(h, self.rec('acct', ts='2026-12-03T03:1%d:00+00:00' % i, action='new_user', user='sysupd'),
                             action='ir_users') for i, h in enumerate(('a', 'b', 'c'))]
        finding = [f for f in self.ia.analyze(runs)['findings'] if f['kind'] == 'account_spread'][0]
        self.assertEqual(finding['severity'], 'high')
        self.assertIn('new user for sysupd on 3 hosts within 2 minutes', finding['title'])

    def test_package_modified_is_merged_across_hosts(self):
        runs = [self.run_for(h, self.rec('modified', path='/usr/bin/ps', pkg='procps', detail='checksum differs'),
                             action='ir_package_integrity') for h in ('a', 'b')]
        mods = [f for f in self.ia.analyze(runs)['findings'] if f['kind'] == 'package_modified']
        self.assertEqual(len(mods), 1)
        self.assertEqual(mods[0]['hosts'], ['a', 'b'])

    def test_fleet_inventory_groups_hosts_by_setting(self):
        runs = [self.run_for(f'h{i}', self.rec('dns', manager='file', servers='10.0.0.2 10.0.0.3', search='corp'),
                             action='dns_config') for i in range(5)]
        runs += [self.run_for('h5', self.rec('dns', manager='file', servers='10.1.1.10 10.1.1.11', search='corp'),
                              action='dns_config')]
        result = self.ia.analyze(runs)
        dns = next(i for i in result['inventory'] if i['setting'] == 'DNS servers')
        self.assertEqual(dns['hosts'], 6)
        self.assertEqual([(v['value'], v['count']) for v in dns['values']],
                         [('10.0.0.2 10.0.0.3', 5), ('10.1.1.10 10.1.1.11', 1)])
        self.assertEqual(dns['values'][1]['hosts'], ['h5'])
        spread = [f for f in result['findings'] if f['kind'] == 'config_spread']
        self.assertEqual(len(spread), 1)
        self.assertEqual(spread[0]['severity'], 'info')
        self.assertEqual(spread[0]['hosts'], ['h5'])
        # before and after a change: the later batch is the current state
        after = [self.run_for(f'h{i}', self.rec('dns', servers='10.1.1.10 10.1.1.11'), action='dns_config')
                 for i in range(6)]
        dns = next(i for i in self.ia.analyze(runs + after)['inventory'] if i['setting'] == 'DNS servers')
        self.assertEqual([(v['value'], v['count']) for v in dns['values']], [('10.1.1.10 10.1.1.11', 6)])

    def test_agent_versions_missing_and_flags(self):
        runs = [self.run_for(f'h{i}', self.rec('agent', name='wazuh', version='4.8.1-1', state='active',
                                                connected='yes', flag=''),
                             action='agent_status') for i in range(3)]
        runs.append(self.run_for('h3', self.rec('agent', name='wazuh', version='4.7.0-1', state='inactive',
                                                 connected='no', flag='agent_inactive,agent_disconnected'),
                                 action='agent_status'))
        runs.append(self.run_for('h4', 'INFO none of the known agents is installed', action='agent_status'))
        result = self.ia.analyze(runs)
        versions = next(i for i in result['inventory'] if i['setting'] == 'wazuh version')
        self.assertEqual(versions['values'][0], {'value': '4.8.1-1', 'count': 3, 'hosts': ['h0', 'h1', 'h2']})
        missing = [f for f in result['findings'] if f['kind'] == 'agent_missing']
        self.assertEqual(len(missing), 1)
        self.assertEqual(missing[0]['hosts'], ['h4'])
        flags = {f['kind']: f['severity'] for f in result['findings'] if f['kind'].startswith('flag:')}
        self.assertEqual(flags, {'flag:agent_inactive': 'high', 'flag:agent_disconnected': 'medium'})
        defender = self.ia.analyze([self.run_for('d1', self.rec('defender', installed='yes', version='101.24',
                                                                 flag='defender_rtp_off,defender_no_weekly_scan'),
                                                 action='security_defender')])
        self.assertEqual({f['kind']: f['severity'] for f in defender['findings'] if f['kind'].startswith('flag:')},
                         {'flag:defender_rtp_off': 'high', 'flag:defender_no_weekly_scan': 'medium'})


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
            for model in (m.ActionRun, m.AgentGrant, m.AgentToken, m.AuditEvent, m.AppSetting, m.PolicyRule,
                          m.Network, m.ScanResult, m.ScanSession):
                self.db.session.query(model).delete()
            self.db.session.execute(m.host_group_members.delete())
            self.db.session.execute(m.host_credential_sets.delete())
            self.db.session.execute(m.credential_set_tags.delete())
            self.db.session.execute(m.policy_rule_hosts.delete())
            m.SyncRun.query.delete()
            self.db.session.execute(m.scheduled_scan_sessions.delete())
            self.db.session.query(m.ScheduledScan).delete()
            for model in (m.Host, m.HostGroup, m.Action, m.CredentialSet, m.User):
                self.db.session.query(model).delete()
            admin = m.User(username='admin', is_admin=True)
            admin.set_password(base.ADMIN_PASSWORD)
            viewer = m.User(username='viewer', is_admin=False)
            viewer.set_password(base.VIEWER_PASSWORD)
            self.db.session.add_all([admin, viewer])
            self.db.session.commit()
            self.svc.seed_starter_actions()  # already seeded flag was cleared with AppSetting
            self.svc.seed_default_policy()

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

    def fake_ssh(self, stdout='ok\n', stderr='', exit_status=0, timed_out=False, needs_password=True,
                 symlinks=None, files=None, readlink_fails=False):
        """Fake SSH. symlinks: {path: real path} for readlink -f; files: {path: content} for cat."""
        client = mock.MagicMock()
        calls = {'checks': [], 'commands': []}

        def try_connect(ip, port, attempts, errors):
            calls['connect'] = (ip, port, attempts[0]['username'])
            calls.setdefault('hosts', []).append(ip)
            return client, attempts[0]

        def plain(command):
            """The command without the guard added when it is sent (timeout on the host, path
            re-check): what the tests compare. Returns (command, whether it is the action itself)."""
            words = shlex.split(command)
            sudo = bool(words) and words[0] == 'sudo'
            guard = words[-1] if sudo else command
            if 'exec "$@"' not in guard:
                return command, False
            inner = re.sub(r'^(?:\[ "\$\(readlink -f -- .*?exit 97; \}; )+', '', shlex.split(guard)[-1])
            return (command[:command.index(' sh -c ')] + ' sh -c ' + shlex.quote(inner)) if sudo else inner, True

        def run_command(c, command, timeout=None, stdin_data=None, max_bytes=None):
            sent = command
            command, is_action = plain(command)
            if is_action:
                calls['sent'] = sent
            elif 'readlink -f -- ' in command:
                calls['checks'].append(command)
                # Like the real readlink -f: a path that is no symlink resolves to itself
                words = shlex.split(command)
                asked = (words if 'readlink' in words else shlex.split(words[-1]))[-1]
                target = '' if readlink_fails else (symlinks or {}).get(asked, asked)
                return {'exit_status': 0 if target else 1, 'stdout': target + '\n' if target else '',
                        'stderr': '', 'timed_out': False}
            if not is_action and files is not None and "cat -- " in command and 'mktemp' not in command:
                calls['checks'].append(command)
                content = next((text for path, text in files.items() if path in command), None)
                return {'exit_status': 0 if content is not None else 1, 'stdout': content or '',
                        'stderr': '' if content is not None else 'No such file', 'timed_out': False}
            calls['command'], calls['stdin'], calls['max_bytes'] = command, stdin_data, max_bytes
            calls['timeout'] = timeout
            calls['commands'].append(command)
            return {'exit_status': exit_status, 'stdout': stdout, 'stderr': stderr, 'timed_out': timed_out}

        patches = [mock.patch.object(self.svc.ssh_utils, '_try_connect', side_effect=try_connect),
                   mock.patch.object(self.svc.ssh_utils, 'run_command', side_effect=run_command),
                   mock.patch.object(self.svc.ssh_utils, 'check_sudo', return_value=(True, needs_password))]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        return calls

    def audit_events(self):
        with self.app.app_context():
            return [{'action': e.action, 'details': e.details} for e in self.models.AuditEvent.query]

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
        import agent_actions
        self.assertEqual(calls['command'], agent_actions._DISK)
        self.assertIsNone(calls['stdin'])
        self.assertEqual(calls['max_bytes'], self.svc.AGENT_MAX_OUTPUT_BYTES)
        with self.app.app_context():
            run = self.db.session.get(self.models.ActionRun, result['run_id'])
            self.assertEqual((run.agent_name, run.source_ip, run.host_name, run.host_address, run.action_name),
                             ('bot1', '192.0.2.10', 'web1', '10.0.0.11', 'disk_usage'))
            self.assertEqual(run.rendered_command, agent_actions._DISK)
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
                         {'list_groups', 'list_hosts', 'list_actions', 'run_action', 'run_action_on_hosts',
                          'get_run', 'list_runs', 'analyze_batches'})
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
                    f'/agents/{self.agent_id}', '/agents/actions/new', '/hosts/networks', '/hosts/import',
                    '/hosts/discover', '/hosts/new'):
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
        for url in ('/agents', '/hosts', '/hosts/tags', '/hosts/networks', '/hosts/import', '/hosts/discover',
                    '/hosts/new', '/agents/actions', '/agents/activity',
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
        self.assertEqual(self.client.get(f'/hosts/{host_id}').status_code, 200)
        self.assertEqual(self.client.get('/agents/hosts').status_code, 302)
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
        self.assertIn('the only one of host(s) db1, web1', response.get_data(as_text=True))
        with self.app.app_context():
            self.assertIsNotNone(self.db.session.get(self.models.CredentialSet, cred_id))
        # a set that is only a fallback on a host can be deleted: it leaves the host's list
        spare = self.add_credential('spare')
        self.set_host_credentials('web1', [cred_id, spare])
        self.client.post('/delete_credential', data={'credential_id': spare})
        with self.app.app_context():
            import host_repository
            web1 = self.models.Host.query.filter_by(name='web1').one()
            self.assertIsNone(self.db.session.get(self.models.CredentialSet, spare))
            self.assertEqual(host_repository.listed_credential_ids(web1), [cred_id])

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

    # -- Host Repository ------------------------------------------------------------

    def tags_of(self, name):
        with self.app.app_context():
            host = self.models.Host.query.filter_by(name=name).one()
            import host_repository
            return {t.name: source for t, source in host_repository.host_tags([host.id]).get(host.id, [])}

    # -- backup and restore ------------------------------------------------

    def _backup_fixture(self):
        """Things an admin spends time on: a custom action, a host-list deny rule, a protected tag."""
        m = self.models
        with self.app.app_context():
            self.db.session.add(m.Action(name='custom_check', title='Custom check', category='custom', risk='read',
                                         command_template='uptime', parameters='[]', enabled=True))
            db1 = m.Host.query.filter_by(name='db1').one()
            rule = m.PolicyRule(scope='hosts', kind='command', value='reboot', applies_to='both',
                                description='never reboot the database')
            rule.hosts.append(db1)
            self.db.session.add(rule)
            m.HostGroup.query.filter_by(name='db').one().protected = True
            self.db.session.commit()

    def _zip_text(self, data, name, passphrase=None):
        import backup
        import io
        import zipfile
        with zipfile.ZipFile(io.BytesIO(backup.decrypt_bytes(data, passphrase))) as archive:
            return archive.read(name).decode()

    def test_backup_and_restore(self):
        import backup
        m = self.models
        self._backup_fixture()
        with self.app.app_context():
            data, manifest = backup.export_archive(passphrase='Backup-Pass-0123')
        self.assertTrue(backup.is_encrypted(data))
        self.assertNotIn(b'10.0.0.11', data)
        self.assertNotIn('scan_results', manifest['tables'])  # history only on request
        with self.assertRaisesRegex(ValueError, 'Wrong passphrase'):
            backup.read_archive(data, 'not-the-passphrase')
        with self.assertRaisesRegex(ValueError, 'encrypted'):
            backup.read_archive(data)

        # Readable CSV files: hosts with tags and credential sets, deny policy, actions
        hosts_csv = self._zip_text(data, 'csv/hosts.csv', 'Backup-Pass-0123')
        self.assertIn('10.0.0.11,web1,22,web,ops,', hosts_csv)
        self.assertNotIn('Ssh-Pa55word', hosts_csv)
        self.assertIn('never reboot the database', self._zip_text(data, 'csv/deny_policy.csv', 'Backup-Pass-0123'))
        actions_csv = self._zip_text(data, 'csv/actions.csv', 'Backup-Pass-0123')
        self.assertIn('custom_check,Custom check,custom,read,no,yes,custom', actions_csv)
        grants_csv = self._zip_text(data, 'csv/agent_grants.csv', 'Backup-Pass-0123')
        self.assertIn('bot1,web,disk_usage', grants_csv)
        creds_csv = self._zip_text(data, 'csv/credential_sets.csv', 'Backup-Pass-0123')
        self.assertIn('has_password', creds_csv)
        self.assertNotIn('gAAAA', creds_csv)  # no encrypted secrets in the readable copy
        # hosts.csv loads on Hosts > Import CSV as it is
        with self.app.app_context():
            import host_repository
            parsed = host_repository.parse_hosts_csv(hosts_csv)
        self.assertEqual(parsed['errors'], [])
        self.assertEqual({r['address'] for r in parsed['rows']}, {'10.0.0.11', '10.0.0.21'})

        # Disaster: hosts, a tag, the rule and the custom action are gone
        with self.app.app_context():
            import host_repository
            hosts = m.Host.query.all()
            host_repository.delete_host_links([h.id for h in hosts])
            for host in hosts:
                self.db.session.delete(host)
            m.PolicyRule.query.filter_by(scope='hosts').delete()
            m.Action.query.filter_by(name='custom_check').delete()
            self.db.session.commit()
            events_before = m.AuditEvent.query.count()
            with self.assertRaisesRegex(ValueError, 'not empty'):
                backup.restore(data, 'Backup-Pass-0123')
            with mock.patch.object(backup, 'key_fingerprint', return_value='0' * 16):
                with self.assertRaisesRegex(ValueError, 'credential key'):
                    backup.restore(data, 'Backup-Pass-0123', replace=True)
            restored = backup.restore(data, 'Backup-Pass-0123', replace=True)
            self.db.session.expire_all()
            self.assertEqual(restored['hosts'], 2)
            web1 = m.Host.query.filter_by(name='web1').one()
            self.assertEqual({g.name for g in web1.groups}, {'web'})
            self.assertTrue(m.HostGroup.query.filter_by(name='db').one().protected)
            rule = m.PolicyRule.query.filter_by(scope='hosts').one()
            self.assertEqual([h.name for h in rule.hosts], ['db1'])
            self.assertIsNotNone(m.Action.query.filter_by(name='custom_check').first())
            from encryption_utils import decrypt_data
            self.assertEqual(decrypt_data(m.CredentialSet.query.one().password_encrypted), 'Ssh-Pa55word!')
            self.assertEqual(m.AgentGrant.query.count(), 5)
            # the audit log was kept, and the restore recorded in it
            self.assertGreaterEqual(m.AuditEvent.query.count(), events_before + 1)
            self.assertIsNotNone(m.AuditEvent.query.filter_by(action='backup.restore').first())
            # new rows get new ids after a restore with ids
            self.db.session.add(m.HostGroup(name='after-restore'))
            self.db.session.commit()
        # The agent token from before the restore still works
        self.assertIn('web1', json.dumps(self.call('list_hosts')))
        # With history, the audit log and scan results come back from the backup too
        with self.app.app_context():
            data, manifest = backup.export_archive(include_history=True)
            self.assertIn('audit_events', manifest['tables'])
            restored = backup.restore(data, replace=True)
            self.assertEqual(restored['audit_events'], manifest['tables']['audit_events'])
            self.assertEqual(m.AuditEvent.query.count(), manifest['tables']['audit_events'] + 1)

    def test_backup_pages(self):
        import backup
        self._backup_fixture()
        self.login('viewer', base.VIEWER_PASSWORD)
        self.assertIn(self.client.get('/backup').status_code, (302, 403))
        self.assertIn(self.client.post('/backup/export', data={}).status_code, (302, 403))
        self.client.post('/logout')
        self.login()
        page = self.client.get('/backup').get_data(as_text=True)
        self.assertIn('Download backup', page)
        self.assertIn('backup.py restore FILE --replace', page)  # not a new install: no upload form
        short = self.client.post('/backup/export', data={'passphrase': 'short', 'passphrase_again': 'short'})
        self.assertEqual(short.status_code, 302)
        response = self.client.post('/backup/export', data={'passphrase': 'Backup-Pass-0123',
                                                            'passphrase_again': 'Backup-Pass-0123'})
        self.assertEqual(response.status_code, 200)
        self.assertIn('.swbackup', response.headers['Content-Disposition'])
        data = response.data
        self.assertTrue(backup.is_encrypted(data))
        refused = self.client.post('/backup/restore', data={'passphrase': 'Backup-Pass-0123',
                                                            'backup_file': (io.BytesIO(data), 'b.swbackup')},
                                   content_type='multipart/form-data', follow_redirects=True)
        self.assertIn('already holds a configuration', refused.get_data(as_text=True))
        self.assertIn('backup.export', self.audit_actions())

        # A new install: only what it creates by itself (its first admin, starter actions, default rules)
        m = self.models
        with self.app.app_context():
            for table in reversed(self.db.metadata.sorted_tables):
                if table.name not in backup.SEEDED_TABLES:
                    self.db.session.execute(table.delete())
            m.User.query.filter_by(username='viewer').delete()
            self.db.session.commit()
        self.assertIn('enctype="multipart/form-data"', self.client.get('/backup').get_data(as_text=True))
        restored = self.client.post('/backup/restore', data={'passphrase': 'Backup-Pass-0123',
                                                             'backup_file': (io.BytesIO(data), 'b.swbackup')},
                                    content_type='multipart/form-data')
        self.assertEqual(restored.status_code, 302)
        self.assertIn('/login', restored.headers['Location'])
        with self.app.app_context():
            self.assertEqual(m.Host.query.count(), 2)
            self.assertEqual(m.User.query.count(), 2)  # the backup's accounts
            self.assertEqual(m.PolicyRule.query.filter_by(scope='hosts').count(), 1)

    def test_backup_command_line(self):
        import backup
        import tempfile
        folder = tempfile.mkdtemp()
        with mock.patch.dict(os.environ, {'BACKUP_PASSPHRASE': 'Backup-Pass-0123'}), \
                mock.patch('sys.stdout', new_callable=io.StringIO):
            for _ in range(3):
                self.assertEqual(backup.main(['export', '--out', folder, '--keep', '2']), 0)
                time.sleep(1.05)  # names carry the time to the second
        files = sorted(os.listdir(folder))
        self.assertEqual(len(files), 2)
        path = os.path.join(folder, files[-1])
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), '0o600')
        out = os.path.join(folder, 'plain.zip')
        with mock.patch.dict(os.environ, {'BACKUP_PASSPHRASE': 'Backup-Pass-0123'}), \
                mock.patch('sys.stdout', new_callable=io.StringIO):
            self.assertEqual(backup.main(['decrypt', path, '--out', out]), 0)
        with open(out, 'rb') as f:
            self.assertIn('web1', self._zip_text(f.read(), 'csv/hosts.csv'))

    def test_hosts_pages_are_read_only_for_non_admins(self):
        self.login('viewer', base.VIEWER_PASSWORD)
        page = self.client.get('/hosts').get_data(as_text=True)
        self.assertIn('web1', page)
        self.assertNotIn('bulk-form" ', page.replace('id="bulk-form"', ''))
        self.assertNotIn('name="op"', page)  # no bulk changes
        self.assertNotIn('Credential set', page)  # credentials are not shown
        self.assertEqual(self.client.get('/hosts/tags').status_code, 200)
        with self.app.app_context():
            host_id = self.models.Host.query.filter_by(name='web1').one().id
        detail = self.client.get(f'/hosts/{host_id}').get_data(as_text=True)
        # the random CSRF token can contain the letters "ops": leave token values out
        detail = re.sub(r'(csrf[-_]token"[^>]*?(?:content|value)=")[^"]*', r'\1', detail)
        self.assertNotIn('ops', detail)
        for url, data in (('/hosts/bulk', {'op': 'delete', 'host': [str(host_id)]}),
                          ('/hosts/tags', {'name': 'evil'}),
                          (f'/hosts/{host_id}/tags', {'tag_name': 'evil'}),
                          ('/hosts/networks', {'name': 'evil', 'ranges': '10.0.0.0/8'})):
            with self.subTest(url=url):
                self.assertIn(self.client.post(url, data=data).status_code, (302, 403))
        with self.app.app_context():
            self.assertEqual(self.models.Host.query.count(), 2)
            self.assertIsNone(self.models.HostGroup.query.filter_by(name='evil').first())

    def test_networks_tag_hosts_automatically(self):
        self.login()
        self.client.post('/hosts/networks', data={'name': 'lan-a', 'ranges': '10.0.0.10-10.0.0.15, 192.168.9.0/24'})
        self.assertEqual(self.tags_of('web1'), {'web': 'manual', 'lan-a': 'network'})
        self.assertNotIn('lan-a', self.tags_of('db1'))
        # a host added later inside the range is tagged too
        with self.app.app_context():
            cred_id = self.models.CredentialSet.query.one().id
            net_id = self.models.Network.query.one().id
        self.client.post('/agents/hosts', data={'name': 'web2', 'address': '192.168.9.4', 'port': '22',
                                                'credential_set_id': str(cred_id), 'enabled': 'on'})
        self.assertEqual(self.tags_of('web2'), {'lan-a': 'network'})
        # editing the host keeps its automatic tags; changing the range moves them
        with self.app.app_context():
            web1_id = self.models.Host.query.filter_by(name='web1').one().id
        self.client.post(f'/agents/hosts/{web1_id}/edit', data={'name': 'web1', 'address': '10.0.0.11', 'port': '22',
                                                               'credential_set_id': str(cred_id), 'enabled': 'on',
                                                               'keep_tags': '1'})
        self.assertEqual(self.tags_of('web1'), {'web': 'manual', 'lan-a': 'network'})
        self.client.post(f'/hosts/networks/{net_id}', data={'ranges': '10.0.0.20/30'})
        self.assertEqual(self.tags_of('web1'), {'web': 'manual'})
        self.assertEqual(self.tags_of('db1'), {'db': 'manual', 'lan-a': 'network'})
        # deleting the network removes its tag (nothing else uses it)
        self.client.post(f'/hosts/networks/{net_id}/delete')
        self.assertEqual(self.tags_of('db1'), {'db': 'manual'})
        with self.app.app_context():
            self.assertIsNone(self.models.HostGroup.query.filter_by(name='lan-a').first())

    def test_network_tag_grants_reach_new_hosts(self):
        self.login()
        self.client.post('/hosts/networks', data={'name': 'dmz', 'ranges': '10.9.0.0/24'})
        with self.app.app_context():
            m = self.models
            tag = m.HostGroup.query.filter_by(name='dmz').one()
            self.assertEqual(tag.kind, 'network')
            self.db.session.add(m.AgentGrant(agent_token_id=self.agent_id, host_group_id=tag.id,
                                             action_id=m.Action.query.filter_by(name='disk_usage').one().id))
            self.db.session.commit()
            cred_id = m.CredentialSet.query.one().id
        self.assertNotIn('edge1', [h['name'] for h in self.call('list_hosts')['hosts']])
        self.client.post('/agents/hosts', data={'name': 'edge1', 'address': '10.9.0.7', 'port': '22',
                                                'credential_set_id': str(cred_id), 'enabled': 'on'})
        self.assertIn('edge1', [h['name'] for h in self.call('list_hosts')['hosts']])
        # a network used by a grant keeps its tag (as a normal tag) when the network is deleted
        with self.app.app_context():
            net_id = self.models.Network.query.one().id
        self.client.post(f'/hosts/networks/{net_id}/delete')
        with self.app.app_context():
            self.assertEqual(self.models.HostGroup.query.filter_by(name='dmz').one().kind, 'custom')

    def test_bulk_tagging_and_all_matching(self):
        self.login()
        with self.app.app_context():
            ids = [str(h.id) for h in self.models.Host.query.all()]
        self.client.post('/hosts/bulk', data={'op': 'add_tag', 'tag_name': 'dont-touch', 'host': ids[:1]})
        self.assertEqual(sum('dont-touch' in self.tags_of(n) for n in ('web1', 'db1')), 1)
        # "all matching" uses the filter, not the ticked boxes
        self.client.post('/hosts/bulk', data={'op': 'add_tag', 'tag_name': 'linux', 'scope': 'matching', 'q': '10.0.0.'})
        self.assertIn('linux', self.tags_of('web1'))
        self.assertIn('linux', self.tags_of('db1'))
        self.client.post('/hosts/bulk', data={'op': 'remove_tag', 'tag_name': 'linux', 'scope': 'matching',
                                              'tag': ['db'], 'mode': 'any'})
        self.assertIn('linux', self.tags_of('web1'))
        self.assertNotIn('linux', self.tags_of('db1'))
        self.client.post('/hosts/bulk', data={'op': 'add_tag', 'tag_name': 'Bad Name', 'host': ids})
        self.client.post('/hosts/bulk', data={'op': 'disable', 'scope': 'matching', 'tag': ['web']})
        with self.app.app_context():
            m = self.models
            self.assertIsNone(m.HostGroup.query.filter_by(name='bad name').first())
            self.assertFalse(m.Host.query.filter_by(name='web1').one().enabled)
            self.assertTrue(m.Host.query.filter_by(name='db1').one().enabled)
            self.assertTrue(m.AuditEvent.query.filter_by(action='host.bulk').count() >= 4)
        page = self.client.get('/hosts?tag=web&tag=linux&mode=all').get_data(as_text=True)
        self.assertIn('web1', page)
        self.assertNotIn('>db1<', page)

    def test_deleting_a_tag_removes_its_grants(self):
        self.login()
        with self.app.app_context():
            web_id = self.models.HostGroup.query.filter_by(name='web').one().id
        page = self.client.get('/hosts/tags').get_data(as_text=True)
        self.assertIn('bot1', page)  # shows which agents use the tag
        self.client.post(f'/hosts/tags/{web_id}/delete')
        with self.app.app_context():
            self.assertEqual(self.models.AgentGrant.query.filter_by(host_group_id=web_id).count(), 0)
        self.assertEqual([h['name'] for h in self.call('list_hosts')['hosts']], ['db1'])

    def test_csv_import_preview_then_apply(self):
        self.login()
        csv_text = ('address,name,port,tags,credential_set,description\n'
                    '10.0.0.11,,22,pci,,updated web\n'      # existing web1: updated
                    '10.0.5.1,app-01,,app;pci,ops,App\n'
                    '10.0.5.2,,2222,app,,\n'                 # default credential set
                    'not-an-ip,x,,,,\n'
                    '10.0.5.3,app-01,,,,\n'                  # name taken by an earlier row
                    '10.0.5.4,,,BAD TAG,,\n'
                    '10.0.5.1,,,,,\n')                       # duplicate address
        preview = self.client.post('/hosts/import', data={'content': csv_text, 'step': 'preview'}).get_data(as_text=True)
        self.assertIn('10.0.5.2 has no credential set', preview)
        with self.app.app_context():
            self.assertEqual(self.models.Host.query.count(), 2)  # nothing saved by a preview
            cred_id = self.models.CredentialSet.query.one().id
        self.client.post('/hosts/import', data={'content': csv_text, 'step': 'apply', 'extra_tags': 'imported',
                                                'default_credential_set_id': str(cred_id)})
        with self.app.app_context():
            m = self.models
            self.assertEqual(sorted(h.name for h in m.Host.query.all()), ['app-01', 'db1', 'host-10-0-5-2', 'web1'])
            self.assertEqual(m.Host.query.filter_by(name='host-10-0-5-2').one().port, 2222)
            self.assertEqual(m.Host.query.filter_by(name='web1').one().description, 'updated web')
            event = m.AuditEvent.query.filter_by(action='host.import').one()
            self.assertIn('"created": 2', event.details)
        self.assertEqual(set(self.tags_of('app-01')), {'app', 'pci', 'imported'})
        self.assertEqual(set(self.tags_of('web1')), {'web', 'pci', 'imported'})

    def test_csv_import_respects_allowed_networks(self):
        self.login()
        os.environ['ALLOWED_SCAN_NETWORKS'] = '10.0.0.0/24'
        try:
            self.client.post('/hosts/import', data={'content': 'address,credential_set\n10.1.1.1,ops\n10.0.0.50,ops\n',
                                                    'step': 'apply'})
        finally:
            os.environ.pop('ALLOWED_SCAN_NETWORKS')
        with self.app.app_context():
            addresses = {h.address for h in self.models.Host.query.all()}
        self.assertIn('10.0.0.50', addresses)
        self.assertNotIn('10.1.1.1', addresses)

    def test_import_from_scan_results_sets_os_and_tags(self):
        import json
        self.login()
        with self.app.app_context():
            m = self.models
            cred_id = m.CredentialSet.query.one().id
            scan = m.ScanSession(username='ops', auth_type='password', total_ips=4, status='completed')
            self.db.session.add(scan)
            self.db.session.commit()
            info = lambda host, os_id, ver, pretty: json.dumps({'hostname': host, 'os': {  # noqa: E731
                'ID': os_id, 'VERSION_ID': ver, 'PRETTY_NAME': pretty}})
            self.db.session.add_all([
                m.ScanResult(scan_session_id=scan.id, ip_address='10.0.0.11', status_code='success', port=22,
                             credential_set_id=cred_id, server_info=info('web1.example', 'ubuntu', '24.04', 'Ubuntu 24.04 LTS')),
                m.ScanResult(scan_session_id=scan.id, ip_address='10.0.7.1', status_code='success', port=22,
                             credential_set_id=cred_id, server_info=info('db1.example', 'rocky', '9.4', 'Rocky Linux 9.4')),
                m.ScanResult(scan_session_id=scan.id, ip_address='10.0.7.2', status_code='success', port=22,
                             credential_set_id=None, server_info=info('typed.example', 'debian', '12', 'Debian 12')),
                m.ScanResult(scan_session_id=scan.id, ip_address='10.0.7.3', status_code='failed'),
            ])
            self.db.session.commit()
            scan_id = scan.id
        page = self.client.get(f'/hosts/discover/{scan_id}').get_data(as_text=True)
        self.assertIn('typed-in credentials', page)
        self.assertIn('rocky-9', page)
        self.client.post(f'/hosts/discover/{scan_id}', data={'address': ['10.0.0.11', '10.0.7.1', '10.0.7.2'],
                                                             'extra_tags': 'found'})
        with self.app.app_context():
            m = self.models
            names = sorted(h.name for h in m.Host.query.all())
            # db1 is taken by another address, so the new host gets a suffix; 10.0.7.2 needs a credential set
            self.assertEqual(names, ['db1', 'db1-2', 'web1'])
            web1 = m.Host.query.filter_by(name='web1').one()
            self.assertEqual((web1.os_name, web1.discovered_hostname), ('Ubuntu 24.04 LTS', 'web1.example'))
            self.assertIsNotNone(web1.last_seen_at)
        self.assertEqual(self.tags_of('web1'), {'web': 'manual', 'ubuntu-24.04': 'os', 'found': 'manual'})
        self.assertEqual(self.tags_of('db1-2'), {'rocky-9': 'os', 'found': 'manual'})
        self.client.post(f'/hosts/discover/{scan_id}', data={'address': ['10.0.7.2'],
                                                             'default_credential_set_id': str(cred_id)})
        self.assertEqual(self.tags_of('typed'), {'debian-12': 'os'})

    def test_host_cannot_claim_a_tag_through_its_os_release(self):
        """The os tag name comes from the host: it never lands on a tag a person made."""
        with self.app.app_context():
            import host_repository as repo
            custom, _ = repo.get_or_create_tag('finance')
            tag = repo._os_tag('finance', 'Finance OS')
            self.assertEqual((tag.name, tag.kind), ('os-finance', 'os'))
            self.assertNotEqual(tag.id, custom.id)
            self.assertEqual(repo._os_tag('finance').id, tag.id)  # reused, not duplicated
            self.assertEqual(repo._os_tag('ubuntu-24.04').kind, 'os')
            self.db.session.rollback()

    def test_ipv4_mapped_addresses_are_the_ipv4_host(self):
        import subnet_utils
        self.assertEqual(subnet_utils.parse_subnet_input('::ffff:10.0.0.5 10.0.0.5'), ['10.0.0.5'])
        nets = subnet_utils.parse_network_list('10.0.0.0/24')
        self.assertTrue(subnet_utils.ip_in_networks('::ffff:10.0.0.5', nets))
        with mock.patch.dict(os.environ, {'ALLOWED_SCAN_NETWORKS': '10.0.0.0/24'}):
            self.assertEqual(subnet_utils.disallowed_targets(['::ffff:10.0.0.5', '::ffff:10.9.0.5']),
                             ['::ffff:10.9.0.5'])

    def test_os_tag_names(self):
        with self.app.app_context():
            import host_repository as repo
            self.assertEqual(repo.os_tag_name('rocky', '9.4'), 'rocky-9')
            self.assertEqual(repo.os_tag_name('ubuntu', '24.04'), 'ubuntu-24.04')
            self.assertEqual(repo.os_tag_name('alpine', '3.20.1'), 'alpine-3.20.1')
            self.assertIsNone(repo.os_tag_name('', '1'))
            nets, errors = repo.parse_ranges('10.0.0.1-5, 10.1.0.0/16 bogus 10.0.0.9-10.0.0.1')
            self.assertEqual(len(errors), 2)
            self.assertEqual(sum(n.num_addresses for n in nets), 5 + 65536)

    # -- Host Repository phase 2: credential lists, target selections ---------------

    def add_credential(self, username, priority=0):
        from encryption_utils import encrypt_data
        with self.app.app_context():
            cred = self.models.CredentialSet(username=username, auth_type='password', priority=priority,
                                             password_encrypted=encrypt_data('Other-Pa55word!'))
            self.db.session.add(cred)
            self.db.session.commit()
            return cred.id

    def set_host_credentials(self, name, ids):
        with self.app.app_context():
            host = self.models.Host.query.filter_by(name=name).one()
            self.client.post(f'/agents/hosts/{host.id}/edit', data={
                'name': host.name, 'address': host.address, 'port': str(host.port), 'enabled': 'on',
                'keep_tags': '1', 'credential_set_ids': [str(i) for i in ids] + ['']})

    def test_host_credential_sets_are_ordered_and_remember_the_last_one(self):
        self.login()
        with self.app.app_context():
            ops = self.models.CredentialSet.query.filter_by(username='ops').one().id
        glass = self.add_credential('breakglass')
        self.set_host_credentials('web1', [glass, ops])
        with self.app.app_context():
            import host_repository
            web1 = self.models.Host.query.filter_by(name='web1').one()
            self.assertEqual(web1.credential_set_id, glass)
            self.assertEqual(host_repository.credential_ids([web1.id])[web1.id], [glass, ops])
            web1.last_credential_set_id = ops
            self.db.session.commit()
            self.assertEqual(host_repository.credential_ids([web1.id])[web1.id], [ops, glass])
            web1.last_credential_set_id = None
            self.db.session.commit()
            host_id = web1.id
        page = self.client.get(f'/hosts/{host_id}').get_data(as_text=True)
        self.assertIn('1. breakglass', page)
        self.assertIn('2. ops', page)
        # agent runs try them in that order and remember the one that worked
        calls = self.fake_ssh()
        self.assertEqual(self.call('run_action', 'web1', 'disk_usage', {})['status'], 'succeeded')
        self.assertEqual(calls['connect'][2], 'breakglass')
        with self.app.app_context():
            self.assertEqual(self.db.session.get(self.models.Host, host_id).last_credential_set_id, glass)
        # bulk: add a set to the end, remove one (never the last one)
        self.client.post('/hosts/bulk', data={'op': 'remove_credential', 'credential_set_id': str(glass),
                                              'scope': 'matching'})
        self.client.post('/hosts/bulk', data={'op': 'remove_credential', 'credential_set_id': str(ops),
                                              'scope': 'matching'})
        self.client.post('/hosts/bulk', data={'op': 'add_credential', 'credential_set_id': str(glass),
                                              'scope': 'matching', 'tag': ['db']})
        with self.app.app_context():
            import host_repository
            m = self.models
            self.assertEqual(host_repository.listed_credential_ids(m.Host.query.filter_by(name='web1').one()), [ops])
            self.assertEqual(host_repository.listed_credential_ids(m.Host.query.filter_by(name='db1').one()),
                             [ops, glass])

    def test_target_selection_and_live_count(self):
        self.login()
        with self.app.app_context():
            m = self.models
            cred_id = m.CredentialSet.query.one().id
            web, db_tag = (m.HostGroup.query.filter_by(name=n).one() for n in ('web', 'db'))
            for name, address, tags, enabled in (('web2', '10.0.0.12', [web], True), ('web3', '10.0.0.13', [web], False),
                                                 ('both', '10.0.0.30', [web, db_tag], True)):
                host = m.Host(name=name, address=address, port=22, credential_set_id=cred_id, enabled=enabled)
                host.groups.extend(tags)
                self.db.session.add(host)
            self.db.session.commit()
        count = lambda sel: self.client.post('/hosts/selection', json=sel).get_json()  # noqa: E731
        r = count({'mode': 'tags', 'tags': ['web']})
        self.assertEqual((r['count'], r['disabled']), (3, 1))  # web1, web2, both; web3 is disabled
        self.assertEqual(count({'mode': 'tags', 'tags': ['web', 'db'], 'tag_mode': 'all'})['count'], 1)
        r = count({'mode': 'tags', 'tags': ['web'], 'except_tags': ['db']})
        self.assertEqual((r['count'], r['excluded']), (2, 1))
        self.assertIn('except=db', r['list_url'])
        self.assertIn('both', self.client.get('/hosts?tag=web').get_data(as_text=True))
        self.assertNotIn('>both<', self.client.get(r['list_url']).get_data(as_text=True))
        r = count({'mode': 'hosts', 'hosts': 'web1, nosuch\ndb1'})
        self.assertEqual((r['count'], r['unknown']), (2, ['nosuch']))
        self.assertEqual(count({'mode': 'all'})['count'], 4)
        self.assertIn('Choose at least one tag', count({'mode': 'tags'})['problem'])
        # viewers can count too (they see the repository read-only)
        self.client.post('/logout')
        self.login('viewer', base.VIEWER_PASSWORD)
        self.assertEqual(count({'mode': 'all'})['count'], 4)

    def test_scan_targets_repository_hosts(self):
        self.login()
        with self.app.app_context():
            m = self.models
            ops = m.CredentialSet.query.one().id
            web1 = m.Host.query.filter_by(name='web1').one()
            web1.port = 2222
            self.db.session.commit()
            web1_id = web1.id
        glass = self.add_credential('breakglass', priority=5)
        payload = {'target_source': 'hosts', 'targets': {'mode': 'tags', 'tags': ['web', 'db']},
                   'use_host_credentials': True, 'custom_commands': 'uptime', 'concurrency': 2}
        with mock.patch('ssh_utils.start_scan_session') as start:
            response = self.client.post('/start_scan', json=payload)
            self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
            targets = start.call_args.kwargs['ip_addresses']
            self.assertIsNone(start.call_args.kwargs['username'])
        by_address = {t['address']: t for t in targets}
        self.assertEqual(by_address['10.0.0.11'], {'address': '10.0.0.11', 'port': 2222, 'host_id': web1_id,
                                                   'credential_set_ids': [ops]})
        # "also try the others" adds the remaining sets after the host's own, by priority
        with mock.patch('ssh_utils.start_scan_session') as start:
            self.client.post('/start_scan', json={**payload, 'try_other_credentials': True})
            target = start.call_args.kwargs['ip_addresses'][0]
        self.assertEqual(target['credential_set_ids'], [ops, glass])
        with self.app.app_context():
            session = self.models.ScanSession.query.order_by(self.models.ScanSession.id.desc()).first()
            self.assertEqual(json.loads(session.target_selection)['tags'], ['db', 'web'])
            self.assertEqual(session.total_ips, 2)
        # unknown names and empty selections are refused
        with mock.patch('ssh_utils.start_scan_session') as start:
            bad = self.client.post('/start_scan', json={**payload, 'targets': {'mode': 'hosts', 'hosts': 'nosuch'}})
            self.assertIn('not in the Host Repository', bad.get_json()['error'])
            start.assert_not_called()
        # non-admins may pick repository hosts with typed-in credentials, not the hosts' saved ones
        self.client.post('/logout')
        self.login('viewer', base.VIEWER_PASSWORD)
        with mock.patch('ssh_utils.start_scan_session') as start:
            self.assertEqual(self.client.post('/start_scan', json=payload).status_code, 403)
            typed = {**payload, 'use_host_credentials': False, 'username': 'me', 'auth_type': 'password',
                     'password': 'x'}
            self.assertEqual(self.client.post('/start_scan', json=typed).status_code, 200)
            target = start.call_args.kwargs['ip_addresses'][0]
        self.assertNotIn('credential_set_ids', target)
        self.assertEqual(start.call_args.kwargs['username'], 'me')

    def test_scan_engine_uses_each_hosts_port_and_credentials(self):
        import ssh_utils
        with self.app.app_context():
            m = self.models
            ops = m.CredentialSet.query.one().id
            web1 = m.Host.query.filter_by(name='web1').one()
            session = m.ScanSession(username='x', auth_type='password', total_ips=2)
            self.db.session.add(session)
            self.db.session.commit()
            session_id, web1_id = session.id, web1.id
        glass = self.add_credential('breakglass', priority=9)
        seen = []

        def fake_scan(ip, port, attempts, *args):
            seen.append((ip, port, [a['username'] for a in attempts]))
            return {'status_code': 'success', 'ssh_status': True, 'credential_set_id': attempts[-1]['id']}
        targets = [{'address': '10.0.0.11', 'port': 2222, 'host_id': web1_id, 'credential_set_ids': [ops, glass]},
                   '10.0.0.99']
        with mock.patch.object(ssh_utils, '_scan_host', side_effect=fake_scan):
            ssh_utils.start_scan_session(session_id, targets, None, credential_set_ids=[ops, glass],
                                         port=22).join(10)
        self.assertEqual(sorted(seen), [('10.0.0.11', 2222, ['ops', 'breakglass']),   # host order kept
                                        ('10.0.0.99', 22, ['breakglass', 'ops'])])  # by priority
        with self.app.app_context():
            m = self.models
            result = m.ScanResult.query.filter_by(scan_session_id=session_id, ip_address='10.0.0.11').one()
            self.assertEqual((result.host_id, result.port), (web1_id, 2222))
            web1 = self.db.session.get(m.Host, web1_id)
            self.assertEqual(web1.last_credential_set_id, glass)
            self.assertIsNotNone(web1.last_seen_at)
            self.assertEqual(self.db.session.get(m.ScanSession, session_id).status, 'completed')

    def test_schedule_keeps_the_selection_and_resolves_it_each_run(self):
        self.login()
        form = {'name': 'nightly web', 'schedule_frequency': 'daily', 'start_date': '2026-01-01T00:00',
                'is_active': 'y', 'concurrency': '5', 'command_template': '0', 'credential_set_id': '0',
                'custom_commands': 'uptime', 'target_source': 'hosts', 'tsel_mode': 'tags', 'tsel_tags': ['web'],
                'tsel_tag_mode': 'any', 'use_host_credentials': 'on'}
        response = self.client.post('/schedules/create', data=form)
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[-2000:])
        with self.app.app_context():
            m = self.models
            schedule = m.ScheduledScan.query.one()
            self.assertEqual((schedule.target_source, schedule.use_host_credentials, schedule.subnets),
                             ('hosts', True, ''))
            schedule_id = schedule.id
        self.assertIn('nosuch', self.client.post('/schedules/create', data={
            **form, 'name': 'bad', 'tsel_mode': 'hosts', 'tsel_hosts': 'nosuch'}).get_data(as_text=True))
        edit_page = self.client.get(f'/schedules/{schedule_id}/edit').get_data(as_text=True)
        self.assertRegex(edit_page, r'<option value="web" selected>')

        import scheduler

        def run_once():
            with mock.patch.object(scheduler, 'start_scan_session') as start, self.app.app_context():
                scheduler.scheduler_service._execute_scheduled_scan(
                    self.db.session.get(self.models.ScheduledScan, schedule_id))
                return [t['address'] for t in start.call_args.kwargs['ip_addresses']]
        self.assertEqual(run_once(), ['10.0.0.11'])
        # a host tagged later is in the next run
        self.client.post('/hosts/bulk', data={'op': 'add_tag', 'tag_name': 'web', 'scope': 'matching', 'tag': ['db']})
        self.assertEqual(sorted(run_once()), ['10.0.0.11', '10.0.0.21'])

    # -- Host Repository phase 3: credential sets limited to tags --------------------

    def test_credential_sets_limited_to_tags(self):
        import ssh_utils
        self.login()
        base_form = {'username': 'dbadmin', 'auth_type': 'password', 'password': 'Db-Pa55word!', 'priority': '50',
                     'description': 'database admin'}
        page = self.client.post('/add_credential', data={**base_form, 'usable_on': 'tags'},
                                follow_redirects=True).get_data(as_text=True)
        self.assertIn('Choose the tags', page)
        self.client.post('/add_credential', data={**base_form, 'usable_on': 'tags', 'usable_tags': ['db']})
        with self.app.app_context():
            m = self.models
            ops = m.CredentialSet.query.filter_by(username='ops').one().id
            dba = m.CredentialSet.query.filter_by(username='dbadmin').one().id
            web1, db1 = (m.Host.query.filter_by(name=n).one().id for n in ('web1', 'db1'))
            session = m.ScanSession(username='x', auth_type='password', total_ips=4)
            self.db.session.add(session)
            self.db.session.commit()
            session_id = session.id
        self.assertEqual(self.client.get(f'/credential/{dba}').get_json()['usable_tags'], ['db'])
        listing = self.client.get('/credentials').get_data(as_text=True)
        self.assertIn('all hosts', listing)
        self.assertIn('tag-custom me-1">db<', listing)

        # scans: the set is only sent to hosts with the tag; typed addresses count as their host
        seen = {}

        def fake_scan(ip, port, attempts, *args):
            seen[ip] = [a['username'] for a in attempts]
            return {'status_code': 'failed', 'error_message': 'Authentication failed'}
        targets = [{'address': '10.0.0.11', 'port': 22, 'host_id': web1, 'credential_set_ids': [dba, ops]},
                   {'address': '10.0.0.21', 'port': 22, 'host_id': db1, 'credential_set_ids': [dba, ops]},
                   '10.0.0.21', '10.9.9.9']
        with mock.patch.object(ssh_utils, '_scan_host', side_effect=fake_scan):
            ssh_utils.start_scan_session(session_id, targets, None, credential_set_ids=[dba, ops]).join(10)
        self.assertEqual(seen['10.0.0.11'], ['ops'])
        self.assertEqual(seen['10.0.0.21'], ['dbadmin', 'ops'])
        self.assertEqual(seen['10.9.9.9'], ['ops'])
        with self.app.app_context():
            errors = {r.ip_address: r.error_message for r in self.models.ScanResult.query.filter_by(
                scan_session_id=session_id)}
        self.assertIn('limited to tags (db) and the host has none of them', errors['10.0.0.11'])
        self.assertIn('not a Host Repository host', errors['10.9.9.9'])

        # hosts can only be given the set if they have its tag
        self.set_host_credentials('web1', [dba])
        self.set_host_credentials('db1', [dba, ops])
        self.client.post('/hosts/bulk', data={'op': 'add_credential', 'credential_set_id': str(dba), 'scope': 'matching'})
        with self.app.app_context():
            import host_repository
            m = self.models
            self.assertEqual(host_repository.listed_credential_ids(self.db.session.get(m.Host, web1)), [ops])
            self.assertEqual(host_repository.listed_credential_ids(self.db.session.get(m.Host, db1)), [dba, ops])

        # agents: same rule
        calls = self.fake_ssh()
        self.assertEqual(self.call('run_action', 'db1', 'memory_usage', {}, agent_id=self.other_id)['status'],
                         'succeeded')
        self.assertEqual(calls['connect'][2], 'dbadmin')

        # the tag cannot be deleted while it limits a set (that would widen it to all hosts)
        with self.app.app_context():
            db_tag = self.models.HostGroup.query.filter_by(name='db').one().id
        self.client.post(f'/hosts/tags/{db_tag}/delete')
        with self.app.app_context():
            self.assertIsNotNone(self.db.session.get(self.models.HostGroup, db_tag))
        self.assertIn('dbadmin', self.client.get('/hosts/tags').get_data(as_text=True))

        # narrowing a set warns about hosts that list it, and they then skip it
        page = self.client.post('/edit_credential', data={**base_form, 'id': str(dba), 'password': '',
                                                          'usable_on': 'tags', 'usable_tags': ['web']},
                                follow_redirects=True).get_data(as_text=True)
        self.assertIn('will not be used on them: db1', page)
        self.assertIn('limited to tags this host does not have', self.client.get(f'/hosts/{db1}').get_data(as_text=True))
        calls = self.fake_ssh()
        self.call('run_action', 'db1', 'memory_usage', {}, agent_id=self.other_id)
        self.assertEqual(calls['connect'][2], 'ops')

    # -- Host Repository phase 4: protected tags, deny policy for scans and host lists -----

    def run_scan(self, targets, commands):
        """Run a scan with SSH faked below _scan_host; returns {address: ScanResult fields}."""
        import ssh_utils
        ran = []

        def fake_run(client, command, **kwargs):
            ran.append(command)
            return {'exit_status': 0, 'stdout': 'ok', 'stderr': '', 'timed_out': False}
        with self.app.app_context():
            session = self.models.ScanSession(username='x', auth_type='password', total_ips=len(targets))
            self.db.session.add(session)
            self.db.session.commit()
            session_id = session.id
            cred = self.models.CredentialSet.query.filter_by(username='ops').one().id
        with mock.patch.object(ssh_utils, '_try_connect', side_effect=lambda ip, port, attempts, errors:
                               (mock.MagicMock(), attempts[0])), \
                mock.patch.object(ssh_utils, 'check_sudo', return_value=(True, False)), \
                mock.patch.object(ssh_utils, 'run_command', side_effect=fake_run):
            ssh_utils.start_scan_session(session_id, targets, None, commands=commands,
                                         credential_set_ids=[cred]).join(10)
        with self.app.app_context():
            rows = self.models.ScanResult.query.filter_by(scan_session_id=session_id).all()
            return {r.ip_address: {'error': r.error_message, 'ssh': r.ssh_status,
                                   'output': json.loads(r.command_output) if r.command_output else []}
                    for r in rows}, ran

    def test_protected_tags(self):
        self.login()
        with self.app.app_context():
            db_tag = self.models.HostGroup.query.filter_by(name='db').one().id
        page = self.client.post(f'/hosts/tags/{db_tag}/protect', data={'protected': 'on'},
                                follow_redirects=True).get_data(as_text=True)
        self.assertIn('Tag db is protected', page)
        self.assertIn('Protected now:', self.client.get('/agents/policy').get_data(as_text=True))

        # agents can neither see nor reach the host, alone or through its tag
        self.assertNotIn('db1', [h['name'] for h in self.call('list_hosts', agent_id=self.other_id)['hosts']])
        calls = self.fake_ssh()
        with self.assertRaises(self.svc.AgentDenied):
            self.call('run_action', 'db1', 'memory_usage', {}, agent_id=self.other_id)
        with self.assertRaises(self.svc.AgentDenied):  # the tag alone now names no host
            self.call('run_action_on_hosts', 'memory_usage', None, 'db', agent_id=self.other_id)
        self.assertNotIn('connect', calls)

        # target selections leave the host out and say so
        count = self.client.post('/hosts/selection', json={'mode': 'all'}).get_json()
        self.assertEqual((count['count'], count['protected']), (1, 1))

        # a typed address of a protected host is never contacted
        results, ran = self.run_scan(['10.0.0.21', '10.0.0.11'], ['uptime'])
        self.assertIn('the host is protected (tag db)', results['10.0.0.21']['error'])
        self.assertFalse(results['10.0.0.21']['ssh'])
        self.assertEqual(ran, ['uptime'])

        # protection can be lifted
        self.client.post(f'/hosts/tags/{db_tag}/protect', data={})
        self.assertIn('db1', [h['name'] for h in self.call('list_hosts', agent_id=self.other_id)['hosts']])
        self.assertEqual(self.call('run_action', 'db1', 'memory_usage', {}, agent_id=self.other_id)['status'],
                         'succeeded')

    def test_deny_policy_for_scans_and_host_lists(self):
        self.login()
        post = lambda **form: self.client.post('/agents/policy', data=form, follow_redirects=True)  # noqa: E731
        page = post(kind='command', value='uptime', applies_to='scans', scope='hosts',
                    host_names='web1, nosuch').get_data(as_text=True)
        self.assertIn('not in the Host Repository: nosuch', page)
        page = post(kind='command', value='uptime', applies_to='scans', scope='hosts',
                    host_names='web1').get_data(as_text=True)
        self.assertIn('scans may not use uptime on 1 hosts: web1', page)
        post(kind='path', value='/etc/secret', applies_to='both', scope='global')
        post(kind='command', value='free', applies_to='agents', scope='hosts', host_names='db1\nweb1')

        # scans: the host-list rule applies to web1 only (also when typed), the global rule everywhere
        results, ran = self.run_scan(['10.0.0.11', '10.0.0.21', '10.9.9.9'],
                                     ['uptime', 'cat /etc/secret', 'free -m'])
        blocked = {ip: [o['command'] for o in r['output'] if o.get('security_blocked')] for ip, r in results.items()}
        self.assertEqual(blocked['10.0.0.11'], ['uptime', 'cat /etc/secret'])
        self.assertEqual(blocked['10.0.0.21'], ['cat /etc/secret'])
        self.assertEqual(blocked['10.9.9.9'], ['cat /etc/secret'])
        self.assertIn('deny policy', results['10.0.0.11']['output'][0]['stderr'])
        self.assertEqual(ran.count('free -m'), 3)  # an agents-only rule does not touch scans

        # agents: the scans-only rule does not apply; the agents host-list rule does
        with self.app.app_context():
            rules = self.svc.load_policy_rules()
            web1 = self.models.Host.query.filter_by(name='web1').one()
            commands, paths = self.svc.policy_for(rules, web1.id, {g.id for g in web1.groups})
        self.assertIn('free', commands)
        self.assertNotIn('uptime', commands)
        self.assertIn('/etc/secret', paths)
        self.assertIn('agents and scans', self.client.get('/agents/policy').get_data(as_text=True))

        # deleting a host takes it off host lists; a list left empty is removed
        with self.app.app_context():
            db1 = self.models.Host.query.filter_by(name='db1').one().id
        self.client.post(f'/agents/hosts/{db1}/delete')
        self.client.post('/hosts/bulk', data={'op': 'delete', 'scope': 'selected', 'host': str(web1.id)})
        with self.app.app_context():
            left = self.models.PolicyRule.query.filter_by(scope='hosts').all()
            self.assertEqual(left, [])
            self.assertEqual(self.db.session.query(self.models.policy_rule_hosts).count(), 0)

    # -- Host Repository phase 5: sync with review -------------------------------------

    def test_sync_proposes_changes_and_applies_only_ticked_ones(self):
        import ssh_utils
        import host_sync
        self.login()
        with self.app.app_context():
            m = self.models
            ops = m.CredentialSet.query.filter_by(username='ops').one().id
        self.client.post('/hosts/networks', data={'name': 'lab', 'ranges': '10.0.0.10-10.0.0.12'})
        self.client.post('/hosts/sync', data={'frequency': 'daily', 'hour': '3', 'networks_mode': 'all',
                                              'credential_set': [str(ops)], 'port': '22', 'concurrency': '5'})
        info = lambda host, os_id, ver, pretty: json.dumps({'hostname': host, 'os': {  # noqa: E731
            'ID': os_id, 'VERSION_ID': ver, 'PRETTY_NAME': pretty}})
        seen = []

        def fake_scan(ip, port, attempts, *args):
            seen.append(ip)
            if ip == '10.0.0.11':
                return {'status_code': 'success', 'ssh_status': True, 'credential_set_id': ops,
                        'server_info': info('web1', 'ubuntu', '24.04', 'Ubuntu 24.04 LTS')}
            if ip == '10.0.0.10':
                return {'status_code': 'success', 'ssh_status': True, 'credential_set_id': ops,
                        'server_info': info('newbox.example', 'rocky', '9.4', 'Rocky Linux 9.4')}
            if ip == '10.0.0.21':
                return {'status_code': 'failed', 'ssh_status': False, 'error_message': 'Connection timed out'}
            return {'status_code': 'failed', 'ssh_status': False, 'error_message': 'Connection refused'}
        with mock.patch.object(ssh_utils, '_scan_host', side_effect=fake_scan):
            response = self.client.post('/hosts/sync/run')
            run_id = int(response.headers['Location'].rstrip('/').split('/')[-1])
            with self.app.app_context():
                run = self.db.session.get(self.models.SyncRun, run_id)
                for _ in range(100):
                    if self.db.session.get(self.models.ScanSession, run.scan_session_id).status != 'running':
                        break
                    self.db.session.expire_all()
                    time.sleep(0.05)
        # repository hosts with their own credentials; the network minus known addresses
        self.assertEqual(sorted(seen), ['10.0.0.10', '10.0.0.11', '10.0.0.12', '10.0.0.21'])
        page = self.client.get(f'/hosts/sync/{run_id}').get_data(as_text=True)
        self.assertIn('Not answering', page)
        self.assertIn('Connection timed out', page)
        self.assertIn('Ubuntu 24.04 LTS', page)
        self.assertIn('newbox', page)
        self.assertNotIn('10.0.0.12', page.split('New hosts')[-1])  # no answer: not a new host
        # nothing has changed yet
        with self.app.app_context():
            m = self.models
            self.assertEqual(m.Host.query.count(), 2)
            self.assertIsNone(m.Host.query.filter_by(name='web1').one().os_name)
            self.assertTrue(m.Host.query.filter_by(name='db1').one().enabled)
            self.assertEqual(self.db.session.get(m.SyncRun, run_id).status, 'review')
            db1 = m.Host.query.filter_by(name='db1').one().id
            web1 = m.Host.query.filter_by(name='web1').one().id
        self.assertIn('Nothing changes until you review them', self.client.get('/hosts').get_data(as_text=True))

        # apply: add the new host and disable db1, but leave the OS change unticked
        self.client.post(f'/hosts/sync/{run_id}', data={'new': '10.0.0.10', 'disable': str(db1), 'extra_tags': 'found'})
        with self.app.app_context():
            m = self.models
            new = m.Host.query.filter_by(address='10.0.0.10').one()
            self.assertEqual(new.name, 'newbox')
            self.assertEqual(new.os_name, 'Rocky Linux 9.4')
            self.assertEqual({t.name for t in new.groups}, {'found', 'lab', 'rocky-9'})
            self.assertFalse(self.db.session.get(m.Host, db1).enabled)
            self.assertIsNone(self.db.session.get(m.Host, web1).os_name)
            self.assertEqual(self.db.session.get(m.SyncRun, run_id).status, 'done')
            actions = [e.action for e in m.AuditEvent.query.order_by(m.AuditEvent.id)]
        self.assertIn('host.sync', actions)
        self.assertIn('host.sync_review', actions)
        # a review is applied once
        self.assertIn('already handled', self.client.post(f'/hosts/sync/{run_id}', data={'os': str(web1)},
                                                          follow_redirects=True).get_data(as_text=True))

    def test_sync_schedule(self):
        import host_sync
        from datetime import datetime
        settings = {**host_sync.DEFAULTS, 'frequency': 'daily', 'hour': 2}
        self.assertEqual(host_sync.next_run_after(settings, datetime(2026, 1, 5, 1, 0)), datetime(2026, 1, 5, 2, 0))
        self.assertEqual(host_sync.next_run_after(settings, datetime(2026, 1, 5, 2, 0)), datetime(2026, 1, 6, 2, 0))
        weekly = {**settings, 'frequency': 'weekly', 'weekday': 2}  # Wednesday
        self.assertEqual(host_sync.next_run_after(weekly, datetime(2026, 1, 5, 9, 0)), datetime(2026, 1, 7, 2, 0))
        self.assertIsNone(host_sync.next_run_after({**settings, 'frequency': 'off'}, datetime(2026, 1, 5)))
        with self.app.app_context():
            host_sync.save_settings(settings, now=datetime(2026, 1, 5, 1, 0))
            with mock.patch.object(host_sync, 'start_sync') as start:
                self.assertIsNone(host_sync.scheduler_tick(now=datetime(2026, 1, 5, 1, 30)))  # not due
                host_sync.scheduler_tick(now=datetime(2026, 1, 5, 2, 1))
                host_sync.scheduler_tick(now=datetime(2026, 1, 5, 2, 2))  # already claimed
            self.assertEqual(start.call_count, 1)
            self.assertEqual(start.call_args[0][0], 'schedule')
            self.assertEqual(host_sync.next_run(), datetime(2026, 1, 6, 2, 0))

    # -- Host Repository phase 6: privilege methods ------------------------------------

    def set_privilege(self, username, method, password=None):
        from encryption_utils import encrypt_data
        with self.app.app_context():
            cred = self.models.CredentialSet.query.filter_by(username=username).one()
            cred.privilege_method = method
            cred.sudo_password_encrypted = encrypt_data(password) if password else None
            self.db.session.commit()

    def test_privilege_wrapping(self):
        import privilege
        import ssh_utils
        seen = []

        def fake_run(client, command, timeout=None, stdin_data=None, max_bytes=None):
            seen.append((command, stdin_data))
            ok = not command.startswith('dzdo -n')  # dzdo needs its password
            return {'exit_status': 0 if ok else 1, 'stdout': 'x', 'stderr': '', 'timed_out': False}
        with mock.patch.object(ssh_utils, 'run_command', side_effect=fake_run):
            root = privilege.Root(object(), 'dzdo', 'Dz-Pa55')
            self.assertTrue(root.check())
            root.run('cat /etc/x', 'input')
            self.assertEqual(seen[-1], ("dzdo -k -S -p '' sh -c 'cat /etc/x'", 'Dz-Pa55\ninput'))
            root = privilege.Root(object(), 'doas', 'ignored')
            self.assertTrue(root.check())
            root.run('id -u')
            self.assertEqual(seen[-1], ("doas -n sh -c 'id -u'", None))
            root = privilege.Root(object(), 'none')
            self.assertFalse(root.check())
            with self.assertRaises(PermissionError):
                root.run('id -u')
        self.assertEqual(privilege.normalize('bogus'), 'sudo')

    def test_su_through_a_terminal(self):
        import privilege

        class Channel:
            def __init__(self, password_ok=True):
                self.out = [b'Password: ']
                self.status = None
                self.password_ok = password_ok
                self.command = self.pty = None
                self.sent = b''

            def get_pty(self, **kw):
                self.pty = kw

            def exec_command(self, command):
                self.command = command

            def recv_ready(self):
                return bool(self.out)

            def recv(self, n):
                return self.out.pop(0)

            def sendall(self, data):
                self.sent += data
                if self.password_ok:
                    self.out += [b'\r\n', b'root-output\r\nline 2\r\n']
                    self.status = 0
                else:
                    self.out += [b'\r\nsu: Authentication failure\r\n']
                    self.status = 1

            def exit_status_ready(self):
                return self.status is not None and not self.out

            def recv_exit_status(self):
                return self.status

            def close(self):
                pass

        def client_for(channel):
            transport = mock.MagicMock()
            transport.open_session.return_value = channel
            client = mock.MagicMock()
            client.get_transport.return_value = transport
            return client
        chan = Channel()
        res = privilege.run_su(client_for(chan), 'cat /etc/shadow', 'R00t-Pa55', 5)
        self.assertEqual(res['exit_status'], 0)
        self.assertEqual(res['stdout'], 'root-output\nline 2\n')
        self.assertEqual(chan.sent, b'R00t-Pa55\n')
        self.assertEqual(chan.command, "LC_ALL=C LANG=C su root -c 'cat /etc/shadow'")
        self.assertNotIn('R00t', res['stdout'])
        bad = Channel(password_ok=False)
        root = privilege.Root(client_for(bad), 'su', 'wrong')
        self.assertFalse(root.check())
        self.assertIn('su refused the root password', root.reason)

        # agent runs: su with stdin goes through a private temporary file
        self.set_privilege('ops', 'su', 'R00t-Pa55')
        calls = self.fake_ssh(stdout='/tmp/tmp.abc')
        def fake_su(client, command, password, timeout, max_bytes=None):
            out = '/var/log/syslog\n' if command.startswith('readlink') else 'ok'
            return {'exit_status': 0, 'stdout': out, 'stderr': '', 'timed_out': False}
        with mock.patch.object(privilege, 'run_su', side_effect=fake_su) as su:
            result = self.call('run_action', 'web1', 'tail_log', {'file': '/var/log/syslog'})
        self.assertEqual(result['status'], 'succeeded', result)
        commands = [c.args[1] for c in su.call_args_list]
        self.assertEqual(commands[0], 'true')  # the check
        self.assertIn('tail', commands[-1])
        self.assertEqual(su.call_args_list[-1].args[2], 'R00t-Pa55')
        self.assertTrue(result['command'].startswith('su root -c'))
        self.assertNotIn('R00t-Pa55', json.dumps(result))

    def test_no_root_access(self):
        self.set_privilege('ops', 'none')
        hosts = {h['name']: h for h in self.call('list_hosts')['hosts']}
        self.assertFalse(hosts['web1']['root_access'])
        self.assertNotIn('tail_log', hosts['web1']['actions'])  # needs root
        self.assertIn('disk_usage', hosts['web1']['actions'])
        calls = self.fake_ssh()
        with self.assertRaises(self.svc.AgentDenied) as refused:
            self.call('run_action', 'web1', 'tail_log', {'file': '/var/log/syslog'})
        self.assertIn('no root access', str(refused.exception))
        self.assertNotIn('connect', calls)
        self.assertEqual(self.call('run_action', 'web1', 'disk_usage', {})['status'], 'succeeded')

        # scans: sudo lines run as the user, marked; other methods translate them
        results, ran = self.run_scan(['10.0.0.11'], ['sudo cat /etc/hosts', 'uptime'])
        self.assertEqual(ran, ['cat /etc/hosts', 'uptime'])
        self.assertIn('ran without root', results['10.0.0.11']['output'][0]['stderr'])
        self.set_privilege('ops', 'doas')
        results, ran = self.run_scan(['10.0.0.11'], ['sudo cat /etc/hosts', 'sudo -u postgres psql'])
        self.assertIn("doas -n sh -c 'cat /etc/hosts'", ran)
        self.assertIn('need the sudo privilege method', results['10.0.0.11']['output'][1]['stderr'])

    def test_credentials_page_root_access(self):
        self.login()
        form = {'username': 'rootie', 'auth_type': 'password', 'password': 'Login-Pa55', 'priority': '5',
                'description': 'root via su', 'privilege_method': 'su'}
        page = self.client.post('/add_credential', data=form, follow_redirects=True).get_data(as_text=True)
        self.assertIn('su needs the root password', page)
        self.client.post('/add_credential', data={**form, 'sudo_password': 'R00t-Pa55'})
        with self.app.app_context():
            cred = self.models.CredentialSet.query.filter_by(username='rootie').one()
            cred_id = cred.id
            self.assertEqual(cred.privilege_method, 'su')
            self.assertIsNotNone(cred.sudo_password_encrypted)
        self.assertEqual(self.client.get(f'/credential/{cred_id}').get_json()['privilege_method'], 'su')
        self.assertIn('Root access', self.client.get('/credentials').get_data(as_text=True))
        # moving away from su never keeps the root password as a sudo password
        self.client.post('/edit_credential', data={**form, 'id': str(cred_id), 'password': '', 'privilege_method': 'sudo'})
        with self.app.app_context():
            cred = self.db.session.get(self.models.CredentialSet, cred_id)
            self.assertEqual(cred.privilege_method, 'sudo')
            self.assertIsNone(cred.sudo_password_encrypted)
        self.assertIn('root_access', json.dumps([e['details'] for e in self.audit_events()]))

    # -- phase 2: deny policy, write actions, stdin, compose, bulk ------------------

    def add_rule(self, kind, value, scope='global', group=None, host=None):
        m = self.models
        with self.app.app_context():
            rule = m.PolicyRule(kind=kind, value=value, scope=scope,
                                host_group_id=m.HostGroup.query.filter_by(name=group).one().id if group else None,
                                host_id=m.Host.query.filter_by(name=host).one().id if host else None)
            self.db.session.add(rule)
            self.db.session.commit()

    def grant(self, action_name, group='web', agent_id=None, enable=True):
        m = self.models
        with self.app.app_context():
            action = m.Action.query.filter_by(name=action_name).one()
            action.enabled = enable
            group_id = m.HostGroup.query.filter_by(name=group).one().id
            self.db.session.add(m.AgentGrant(agent_token_id=agent_id or self.agent_id,
                                             host_group_id=group_id, action_id=action.id))
            self.db.session.commit()

    def test_default_policy_is_seeded_once(self):
        with self.app.app_context():
            rules = {(r.kind, r.value) for r in self.models.PolicyRule.query}
            self.assertIn(('command', 'reboot'), rules)
            self.assertIn(('path', '/etc/shadow'), rules)
            self.models.PolicyRule.query.filter_by(value='reboot').delete()
            self.db.session.commit()
            self.assertEqual(self.svc.seed_default_policy(), 0)
            self.assertIsNone(self.models.PolicyRule.query.filter_by(value='reboot').first())

    def test_policy_scopes(self):
        calls = self.fake_ssh()
        with self.app.app_context():
            uptime = self.models.Action.query.filter_by(name='uptime_load').one()
            uptime.enabled = True
            self.db.session.commit()
        self.grant('uptime_load', group='db')
        self.add_rule('command', 'uptime', scope='group', group='db')
        with self.assertRaisesRegex(self.svc.AgentDenied, "'uptime' is denied by policy"):
            self.call('run_action', 'db1', 'uptime_load', {})
        self.assertEqual(self.call('run_action', 'web1', 'uptime_load', {})['status'], 'succeeded')
        self.add_rule('command', 'df', scope='host', host='web1')
        with self.assertRaisesRegex(self.svc.AgentDenied, 'denied by policy'):
            self.call('run_action', 'web1', 'disk_usage', {})
        self.add_rule('path', '/var/log/secure')
        with self.assertRaisesRegex(self.svc.AgentDenied, 'denied by policy'):
            self.call('run_action', 'web1', 'tail_log', {'file': '/var/log/secure'})
        self.assertEqual(calls['commands'], ['uptime'])
        self.assertEqual(self.audit_actions().count('agent.denied'), 3)

    def test_symlink_into_denied_or_outside_folder_is_refused(self):
        calls = self.fake_ssh(symlinks={'/var/log/link': '/etc/shadow', '/var/log/out': '/opt/app/log'})
        result = self.call('run_action', 'web1', 'tail_log', {'file': '/var/log/link'})
        self.assertEqual(result['status'], 'refused')
        self.assertIn('resolves to /etc/shadow', result['error'])
        result = self.call('run_action', 'web1', 'tail_log', {'file': '/var/log/out'})
        self.assertEqual(result['status'], 'refused')
        self.assertIn('must be under /var/log/', result['error'])
        self.assertEqual(calls['commands'], [])  # tail never ran
        self.assertTrue(all('sudo -k -S' in c for c in calls['checks']))  # checked with the action's rights
        self.assertEqual(self.audit_actions().count('agent.denied'), 2)
        self.assertTrue(any('event=denied' in line and 'resolves to /etc/shadow' in line
                            for line in self.capture.lines))
        ok = self.call('run_action', 'web1', 'tail_log', {'file': '/var/log/syslog'})
        self.assertEqual(ok['status'], 'succeeded')

    def test_path_that_cannot_be_resolved_is_refused(self):
        calls = self.fake_ssh(readlink_fails=True)
        result = self.call('run_action', 'web1', 'tail_log', {'file': '/var/log/syslog'})
        self.assertEqual(result['status'], 'refused')
        self.assertIn('could not be resolved', result['error'])
        self.assertEqual(calls['commands'], [])  # tail never ran

    def test_write_actions_run_without_approval_when_granted(self):
        calls = self.fake_ssh(stdout='web\n')
        self.grant('docker_restart')
        result = self.call('run_action', 'web1', 'docker_restart', {'container': 'web'})
        self.assertEqual(result['status'], 'succeeded')
        self.assertIn('docker restart -- web', calls['command'])
        actions = {a['name']: a for a in self.call('list_actions')['actions']}
        self.assertEqual(actions['docker_restart']['risk'], 'write')
        self.assertEqual(actions['docker_restart']['category'], 'Docker')
        with self.assertRaises(self.svc.AgentDenied):
            self.call('run_action', 'web1', 'docker_restart', {'container': '-rf'})

    def test_compose_write_sends_content_on_stdin_and_hides_it(self):
        current = 'services:\n  web:\n    image: nginx:1.26\n    environment: [DB_PASSWORD=Hunter2-Secret]\n'
        new = current.replace('1.26', '1.27')
        calls = self.fake_ssh(stdout='saved\n', files={'/opt/app/compose.yaml': current})
        self.grant('compose_write')
        result = self.call('run_action', 'web1', 'compose_write', {'file': '/opt/app/compose.yaml', 'content': new})
        self.assertEqual(result['status'], 'succeeded', result)
        self.assertEqual(calls['stdin'], 'Sud0-Pa55word!\n' + new)
        self.assertNotIn('Hunter2', calls['command'])
        self.assertRegex(result['parameters']['content'], r'^<\d+ bytes, sha256 [0-9a-f]{16}>$')
        with self.app.app_context():
            run = self.db.session.get(self.models.ActionRun, result['run_id'])
            self.assertNotIn('Hunter2', run.parameters + run.rendered_command)
        self.assertNotIn('Hunter2', '\n'.join(self.capture.lines))

    def test_compose_write_refuses_new_host_access(self):
        current = 'services:\n  web:\n    image: nginx\n    volumes: ["/var/log/nginx:/logs"]\n'
        calls = self.fake_ssh(files={'/opt/app/compose.yaml': current})
        self.grant('compose_write')
        escalate = current + '    privileged: true\n'
        result = self.call('run_action', 'web1', 'compose_write', {'file': '/opt/app/compose.yaml', 'content': escalate})
        self.assertEqual(result['status'], 'refused')
        self.assertIn('privileged', result['error'])
        mount = current.replace('"/var/log/nginx:/logs"', '"/var/log/nginx:/logs", "/:/host"')
        result = self.call('run_action', 'web1', 'compose_write', {'file': '/opt/app/compose.yaml', 'content': mount})
        self.assertIn('bind mount /', result['error'])
        broken = self.call('run_action', 'web1', 'compose_write', {'file': '/opt/app/compose.yaml', 'content': 'services: ['})
        self.assertIn('not a valid compose file', broken['error'])
        self.assertEqual(calls['commands'], [])
        same = self.call('run_action', 'web1', 'compose_write',
                         {'file': '/opt/app/compose.yaml', 'content': current.replace('nginx', 'nginx:1.27')})
        self.assertEqual(same['status'], 'succeeded')
        with self.assertRaises(self.svc.AgentDenied):  # file name pattern
            self.call('run_action', 'web1', 'compose_write', {'file': '/opt/app/.env', 'content': 'X=1'})

    def test_nginx_config_write_checks_the_current_file(self):
        current = 'server {\n    listen 80;\n    location / { proxy_pass http://127.0.0.1:3000; }\n}\n'
        calls = self.fake_ssh(stdout='OK saved\n', files={'/etc/nginx/conf.d/shop.conf': current})
        self.grant('nginx_config_write')
        args = {'file': '/etc/nginx/conf.d/shop.conf'}
        added_port = current.replace('listen 80;', 'listen 80;\n    listen 8081;')
        result = self.call('run_action', 'web1', 'nginx_config_write', dict(args, content=added_port))
        self.assertEqual(result['status'], 'succeeded', result)
        self.assertTrue(calls['stdin'].endswith(added_port))
        escape = current.replace('listen 80;', 'listen 80;\n    access_log /etc/cron.d/pwn;')
        result = self.call('run_action', 'web1', 'nginx_config_write', dict(args, content=escape))
        self.assertEqual(result['status'], 'refused')
        self.assertIn('access_log /etc/cron.d/pwn', result['error'])
        broken = self.call('run_action', 'web1', 'nginx_config_write', dict(args, content='server {'))
        self.assertIn('not a valid nginx configuration', broken['error'])
        with self.assertRaises(self.svc.AgentDenied):  # nginx.conf itself is not writable
            self.call('run_action', 'web1', 'nginx_config_write', {'file': '/etc/nginx/nginx.conf', 'content': ''})

    def test_bulk_run_on_group_and_hosts(self):
        m = self.models
        with self.app.app_context():
            cred_id = m.CredentialSet.query.one().id
            web = m.HostGroup.query.filter_by(name='web').one()
            for i in range(2, 6):
                host = m.Host(name=f'web{i}', address=f'10.0.0.{10 + i}', credential_set_id=cred_id)
                host.groups.append(web)
                self.db.session.add(host)
            self.db.session.commit()
        self.add_rule('command', 'df', scope='host', host='web3')
        calls = self.fake_ssh(stdout='Filesystem\n' + 'x' * 5000)
        result = self.call('run_action_on_hosts', 'disk_usage', None, 'web', None, 300)
        self.assertEqual(result['hosts'], 5)
        self.assertEqual(result['summary'], {'succeeded': 4, 'refused': 1})
        by_host = {r['host']: r for r in result['results']}
        self.assertEqual(by_host['web3']['status'], 'refused')
        self.assertIn('[... ', by_host['web1']['stdout'])
        self.assertLess(len(by_host['web1']['stdout']), 400)
        self.assertEqual(sorted(calls['hosts']), ['10.0.0.11', '10.0.0.12', '10.0.0.14', '10.0.0.15'])
        runs = self.call('list_runs', None, 100, result['batch_id'])['runs']
        self.assertEqual(len(runs), 4)
        self.assertTrue(all(r['batch_id'] == result['batch_id'] for r in runs))
        full = self.call('get_run', by_host['web1']['run_id'])
        self.assertGreater(len(full['stdout']), 5000)
        mixed = self.call('run_action_on_hosts', 'disk_usage', ['web1', 'db1', 'nohost'], None, None, 2000)
        self.assertEqual({r['host']: r['status'] for r in mixed['results']},
                         {'web1': 'succeeded', 'db1': 'refused', 'nohost': 'refused'})
        actions = self.audit_actions()
        self.assertEqual(actions.count('run.batch'), 2)
        self.assertNotIn('run.request', actions)  # bulk runs are not audited one by one
        with self.assertRaisesRegex(self.svc.AgentDenied, 'no grant for this action on group db'):
            self.call('run_action_on_hosts', 'disk_usage', None, 'db', None, 2000)
        with self.assertRaisesRegex(self.svc.AgentDenied, 'give hosts'):
            self.call('run_action_on_hosts', 'disk_usage', [], None, None, 2000)
        with mock.patch.object(self.svc, 'AGENT_MAX_HOSTS_PER_CALL', 3):
            with self.assertRaisesRegex(self.svc.AgentDenied, 'too many hosts'):
                self.call('run_action_on_hosts', 'disk_usage', None, 'web', None, 2000)

    def staged_lab(self, failing=()):
        """web1..web6 with disk_usage turned into a write action; hosts in `failing` exit 1."""
        m = self.models
        with self.app.app_context():
            cred_id = m.CredentialSet.query.one().id
            web = m.HostGroup.query.filter_by(name='web').one()
            for i in range(2, 7):
                host = m.Host(name=f'web{i}', address=f'10.0.0.{10 + i}', credential_set_id=cred_id)
                host.groups.append(web)
                self.db.session.add(host)
            m.Action.query.filter_by(name='disk_usage').one().risk = 'write'
            self.db.session.commit()
        bad = {f'10.0.0.{10 + int(h[3:])}' for h in failing}
        connected = []

        def try_connect(ip, port, attempts, errors):
            connected.append(ip)
            client = mock.MagicMock()
            client.ip = ip
            return client, attempts[0]

        def run_command(c, command, timeout=None, stdin_data=None, max_bytes=None):
            fail = c.ip in bad
            return {'exit_status': 1 if fail else 0, 'stdout': 'FAIL\n' if fail else 'OK\n', 'stderr': '',
                    'timed_out': False}

        for p in (mock.patch.object(self.svc.ssh_utils, '_try_connect', side_effect=try_connect),
                  mock.patch.object(self.svc.ssh_utils, 'run_command', side_effect=run_command),
                  mock.patch.object(self.svc.ssh_utils, 'check_sudo', return_value=(True, True))):
            p.start()
            self.addCleanup(p.stop)
        return connected

    def test_staged_rollout_canary_then_waves(self):
        connected = self.staged_lab()
        with mock.patch.object(self.svc, 'AGENT_ROLLOUT_WAVE_HOSTS', 3):
            result = self.call('run_action_on_hosts', 'disk_usage', None, 'web', None, 2000)
        self.assertEqual(result['summary'], {'succeeded': 6})
        self.assertEqual(result['rollout'], {'staged': True, 'canary': ['web1', 'web2'], 'waves': 3, 'waves_run': 3,
                                             'stopped': False, 'reason': None, 'skipped': 0})
        self.assertEqual(sorted(connected[:2]), ['10.0.0.11', '10.0.0.12'])  # the canary runs first (in parallel)
        # read actions are not staged
        with self.app.app_context():
            self.models.Action.query.filter_by(name='disk_usage').one().risk = 'read'
            self.db.session.commit()
        self.assertNotIn('rollout', self.call('run_action_on_hosts', 'disk_usage', None, 'web', None, 2000))

    def test_staged_rollout_stops_when_the_canary_fails(self):
        connected = self.staged_lab(failing={'web2'})
        result = self.call('run_action_on_hosts', 'disk_usage', ['web1', 'web2', 'web3', 'web4'], None, None, 2000)
        by_host = {r['host']: r['status'] for r in result['results']}
        self.assertEqual(by_host, {'web1': 'succeeded', 'web2': 'failed', 'web3': 'skipped', 'web4': 'skipped'})
        self.assertTrue(result['rollout']['stopped'])
        self.assertIn('canary hosts did not all succeed', result['rollout']['reason'])
        self.assertEqual(sorted(connected), ['10.0.0.11', '10.0.0.12'])  # the others were never touched
        self.assertIn('run.rollout_stopped', self.audit_actions())

    def verify_lab(self, broken=()):
        """staged_lab where the change always succeeds and `uptime` (the check) fails on `broken`."""
        self.staged_lab()
        with self.app.app_context():  # granted in setUp, but disabled
            self.models.Action.query.filter_by(name='uptime_load').one().enabled = True
            self.db.session.commit()
        bad = {f'10.0.0.{10 + int(h[3:])}' for h in broken}
        seen = []

        def run_command(c, command, timeout=None, stdin_data=None, max_bytes=None):
            check = 'uptime' in command
            seen.append((c.ip, 'check' if check else 'change'))
            fail = check and c.ip in bad
            return {'exit_status': 1 if fail else 0, 'stdout': 'down\n' if fail else 'OK\n', 'stderr': '',
                    'timed_out': False}

        p = mock.patch.object(self.svc.ssh_utils, 'run_command', side_effect=run_command)
        p.start()
        self.addCleanup(p.stop)
        return seen

    def test_verify_action_stops_a_rollout_that_breaks_hosts(self):
        seen = self.verify_lab(broken={'web2'})
        result = self.call('run_action_on_hosts', 'disk_usage', ['web1', 'web2', 'web3', 'web4'], None, None, 2000,
                           'uptime_load', None)
        by_host = {r['host']: r for r in result['results']}
        self.assertEqual({h: r['status'] for h, r in by_host.items()},
                         {'web1': 'succeeded', 'web2': 'succeeded', 'web3': 'skipped', 'web4': 'skipped'})
        self.assertEqual(by_host['web1']['verify']['status'], 'succeeded')
        self.assertEqual(by_host['web2']['verify']['status'], 'failed')
        self.assertIn('uptime_load failed after the change on web2', result['rollout']['reason'])
        self.assertNotIn(('10.0.0.13', 'change'), seen)
        # it passes everywhere: every host is changed and checked
        seen.clear()
        result = self.call('run_action_on_hosts', 'disk_usage', ['web3', 'web4', 'web5'], None, None, 2000,
                           'uptime_load', None)
        self.assertEqual(result['summary'], {'succeeded': 3})
        self.assertEqual(sorted(seen).count(('10.0.0.15', 'check')), 1)
        # only a read action the agent was granted can be the check, and only for a change
        with self.assertRaisesRegex(self.svc.AgentDenied, 'must be a read action you were granted'):
            self.call('run_action_on_hosts', 'disk_usage', ['web1'], None, None, 2000, 'disk_usage', None)
        with self.assertRaisesRegex(self.svc.AgentDenied, 'verify_action is for write actions'):
            self.call('run_action_on_hosts', 'uptime_load', ['web1'], None, None, 2000, 'uptime_load', None)

    def test_kill_switch_stops_a_rollout_under_way(self):
        self.staged_lab()
        calls = []

        def run_command(c, command, timeout=None, stdin_data=None, max_bytes=None):
            calls.append(c.ip)
            with self.app.app_context():
                self.svc.set_kill_switch(True)  # an administrator pulls it while the canary runs
            return {'exit_status': 0, 'stdout': 'OK\n', 'stderr': '', 'timed_out': False}

        with mock.patch.object(self.svc.ssh_utils, 'run_command', side_effect=run_command), \
                mock.patch.object(self.svc, 'AGENT_ROLLOUT_CANARY_HOSTS', 1):
            result = self.call('run_action_on_hosts', 'disk_usage', ['web1', 'web2', 'web3'], None, None, 2000)
        self.assertEqual([r['status'] for r in result['results']], ['succeeded', 'skipped', 'skipped'])
        self.assertIn('kill switch', result['rollout']['reason'])
        self.assertEqual(calls, ['10.0.0.11'])

    def test_one_change_at_a_time_per_host_and_critical_actions_take_few_hosts(self):
        self.staged_lab()
        with self.app.app_context():
            host_id = self.models.Host.query.filter_by(name='web1').one().id
        self.assertIsNone(self.svc.host_changes.acquire(host_id, 'nginx_config_write'))
        try:
            result = self.call('run_action', 'web1', 'disk_usage', {})
            self.assertEqual(result['status'], 'refused')
            self.assertIn('another change (nginx_config_write) is running', result['error'])
        finally:
            self.svc.host_changes.release(host_id)
        self.assertEqual(self.call('run_action', 'web1', 'disk_usage', {})['status'], 'succeeded')
        self.assertIsNone(self.svc.host_changes.acquire(host_id, 'x'))  # released after the run
        self.svc.host_changes.release(host_id)
        with self.app.app_context():
            self.models.Action.query.filter_by(name='disk_usage').one().risk = 'critical'
            self.db.session.commit()
        with mock.patch.object(self.svc, 'AGENT_CRITICAL_MAX_HOSTS', 2):
            with self.assertRaisesRegex(self.svc.AgentDenied, 'critical action: at most 2 hosts'):
                self.call('run_action_on_hosts', 'disk_usage', ['web1', 'web2', 'web3'], None, None, 2000)
            result = self.call('run_action_on_hosts', 'disk_usage', ['web1', 'web2'], None, None, 2000)
        self.assertEqual(result['summary'], {'succeeded': 2})

    def test_command_is_sent_with_a_host_side_timeout_and_path_recheck(self):
        calls = self.fake_ssh()
        self.call('run_action', 'web1', 'tail_log', {'file': '/var/log/syslog'})
        self.assertIn('set -- "$t" -k 5 30', calls['sent'])
        self.assertIn('readlink -f -- /var/log/syslog', calls['sent'])
        # the link was re-pointed between the check and the run: nothing ran
        with mock.patch.object(self.svc.ssh_utils, 'run_command', side_effect=lambda c, command, **kw: (
                {'exit_status': 0, 'stdout': '/var/log/syslog\n', 'stderr': '', 'timed_out': False}
                if 'exec "$@"' not in command else
                {'exit_status': 97, 'stdout': '', 'stderr': 'sw-path-changed: /var/log/syslog\n', 'timed_out': False})):
            result = self.call('run_action', 'web1', 'tail_log', {'file': '/var/log/syslog'})
        self.assertEqual(result['status'], 'refused')
        self.assertIn('re-pointed', result['error'])

    def test_failure_budget_pauses_a_write_action_until_resumed(self):
        self.staged_lab(failing={'web3', 'web4', 'web5'})
        with mock.patch.object(self.svc, 'AGENT_WRITE_FAILURE_LIMIT', 2), \
                mock.patch.object(self.svc, 'AGENT_ROLLOUT_CANARY_HOSTS', 1), \
                mock.patch.object(self.svc, 'AGENT_ROLLOUT_WAVE_HOSTS', 1):
            result = self.call('run_action_on_hosts', 'disk_usage', ['web1', 'web3', 'web4', 'web5', 'web6'],
                               None, None, 2000)
            statuses = [r['status'] for r in result['results']]
            self.assertEqual(statuses, ['succeeded', 'failed', 'failed', 'skipped', 'skipped'])
            self.assertIn('2 changes failed', result['rollout']['reason'])
            # small calls cannot get around it: the action is paused for this agent
            with self.assertRaisesRegex(self.svc.AgentDenied, 'disk_usage is paused for this agent'):
                self.call('run_action', 'web6', 'disk_usage', {})
            with self.assertRaisesRegex(self.svc.AgentDenied, 'is paused'):
                self.call('run_action_on_hosts', 'disk_usage', ['web6'], None, None, 2000)
            with self.app.app_context():
                self.assertEqual(self.svc.paused_write_actions(self.agent_id), {'disk_usage': 2})
            # the administrator sees it on the agent's page and resumes
            self.login()
            page = self.client.get(f'/agents/{self.agent_id}').get_data(as_text=True)
            self.assertIn('Write actions paused', page)
            self.client.post(f'/agents/{self.agent_id}/resume-writes')
            self.assertEqual(self.call('run_action', 'web6', 'disk_usage', {})['status'], 'succeeded')
            self.assertNotIn('Write actions paused', self.client.get(f'/agents/{self.agent_id}').get_data(as_text=True))
        self.assertIn('agent.resume_writes', self.audit_actions())

    def test_builtin_actions_can_be_reset_to_this_release(self):
        m = self.models
        with self.app.app_context():
            self.svc.seed_starter_actions()
            fresh = [a.name for a in m.Action.query if self.svc.builtin_differences(a)]
            self.assertEqual(fresh, [])  # a new installation matches the release
            action = m.Action.query.filter_by(name='disk_usage').one()
            action.command_template = 'df -h  # old version'
            action.timeout_seconds = 99
            self.db.session.commit()
            self.assertEqual(self.svc.builtin_differences(action), ['command_template', 'timeout_seconds'])
            action_id, enabled = action.id, action.enabled
            grants = m.AgentGrant.query.filter_by(action_id=action_id).count()
            custom = m.Action(name='my_custom', title='Mine', command_template='uptime', parameters='[]')
            self.db.session.add(custom)
            self.db.session.commit()
            self.assertIsNone(self.svc.builtin_differences(custom))
        self.login()
        listing = self.client.get('/agents/actions').get_data(as_text=True)
        self.assertIn('1 built-in action differs', listing)
        form = self.client.get(f'/agents/actions/{action_id}/edit').get_data(as_text=True)
        self.assertIn('Reset to built-in version', form)
        self.assertIn('command_template, timeout_seconds', form)
        self.client.post(f'/agents/actions/{action_id}/reset')
        with self.app.app_context():
            action = self.db.session.get(m.Action, action_id)
            self.assertEqual(self.svc.builtin_differences(action), [])
            self.assertEqual(action.enabled, enabled)
            self.assertEqual(m.AgentGrant.query.filter_by(action_id=action_id).count(), grants)
        self.assertIn('action.reset_builtin', self.audit_actions())
        self.assertNotIn('built-in action', self.client.get('/agents/actions').get_data(as_text=True).split('<p class="lead">')[0])
        # update all; a built-in version the global deny policy forbids is not applied
        with self.app.app_context():
            for name in ('disk_usage', 'memory_usage'):
                m.Action.query.filter_by(name=name).one().command_template = 'true  # old'
            self.db.session.commit()
        self.add_rule('command', 'df')
        self.client.post('/agents/actions/reset-builtin')
        with self.app.app_context():
            self.assertEqual(self.svc.builtin_differences(m.Action.query.filter_by(name='memory_usage').one()), [])
            self.assertEqual(m.Action.query.filter_by(name='disk_usage').one().command_template, 'true  # old')
        self.assertEqual(self.client.post('/agents/actions/99999/reset').status_code, 404)

    def test_list_groups_and_paged_hosts(self):
        groups = {g['name']: g for g in self.call('list_groups')['groups']}
        self.assertEqual(groups['web']['actions'], ['disk_usage', 'tail_log'])
        self.assertEqual(groups['db']['hosts'], 1)
        page = self.call('list_hosts', None, 1, 1)
        self.assertEqual((page['total'], len(page['hosts'])), (2, 1))
        self.assertEqual([h['name'] for h in self.call('list_hosts', 'db', 200, 0)['hosts']], ['db1'])

    def test_upgrade_from_phase1_seeds_new_actions_only(self):
        m = self.models
        with self.app.app_context():
            m.AppSetting.query.delete()
            m.AgentGrant.query.delete()
            m.Action.query.filter(m.Action.name.notin_(['disk_usage', 'tail_log'])).delete()
            m.Action.query.filter_by(name='tail_log').one().category = None
            self.db.session.commit()
            m.set_setting(self.svc.STARTER_SEEDED_KEY, 'yes')  # a phase 1 installation
            created = self.svc.seed_starter_actions()
            names = {a.name for a in m.Action.query}
            self.assertIn('server_health', names)
            self.assertIn('compose_write', names)
            self.assertNotIn('os_release', names)  # deleted by the admin in phase 1: stays deleted
            new_names = {a['name'] for a in self.aa_starter()} - set(self.phase1())
            self.assertEqual(created, len(new_names))
            self.assertEqual(m.Action.query.filter_by(name='tail_log').one().category, 'Logs')
            self.assertFalse(m.Action.query.filter_by(name='server_health').one().enabled)
            self.assertEqual(self.svc.seed_starter_actions(), 0)

    def aa_starter(self):
        import agent_actions
        return agent_actions.STARTER_ACTIONS

    def phase1(self):
        import agent_actions
        return agent_actions.PHASE1_STARTER_NAMES

    def test_policy_page(self):
        self.login()
        with self.app.app_context():
            group_id = self.models.HostGroup.query.filter_by(name='db').one().id
        self.assertEqual(self.client.get('/agents/policy').status_code, 200)
        self.client.post('/agents/policy', data={'kind': 'command', 'value': ' docker   compose  restart ',
                                                 'scope': 'group', 'host_group_id': str(group_id)})
        self.client.post('/agents/policy', data={'kind': 'path', 'value': 'relative/path', 'scope': 'global'})
        self.client.post('/agents/policy', data={'kind': 'path', 'value': '/srv/x', 'scope': 'host', 'host_id': '999'})
        with self.app.app_context():
            rule = self.models.PolicyRule.query.filter_by(value='docker compose restart').one()
            self.assertEqual(rule.scope_label(), 'tag db')
            self.assertIsNone(self.models.PolicyRule.query.filter_by(value='relative/path').first())
            self.assertIsNone(self.models.PolicyRule.query.filter_by(value='/srv/x').first())
            rule_id = rule.id
        self.client.post(f'/agents/policy/{rule_id}/delete')
        self.assertEqual(self.audit_actions()[-2:], ['policy.create', 'policy.delete'])
        self.login('viewer', base.VIEWER_PASSWORD)
        self.assertEqual(self.client.post('/agents/policy', data={'kind': 'command', 'value': 'x'}).status_code, 302)

    def test_action_form_refuses_global_policy_conflict_and_saves_risk(self):
        self.login()
        form = {'name': 'list_cron', 'title': 'Cron', 'command_template': 'crontab -l', 'parameters': '[]',
                'timeout_seconds': '30', 'risk': 'write', 'category': 'Power'}
        page = self.client.post('/agents/actions/new', data=form).get_data(as_text=True)
        self.assertIn('conflicts with the deny policy', page)
        form.update(name='restart_nginx', command_template='systemctl restart nginx')
        self.assertEqual(self.client.post('/agents/actions/new', data=form).status_code, 302)
        with self.app.app_context():
            action = self.models.Action.query.filter_by(name='restart_nginx').one()
            self.assertEqual((action.risk, action.category), ('write', 'Power'))

    def test_setup_page_and_skill_download(self):
        import io
        import re
        import zipfile
        self.login()
        page = self.client.get('/agents/setup').get_data(as_text=True)
        self.assertIn('http://localhost:8765/mcp', page)
        response = self.client.get('/agents/skill.zip')
        self.assertEqual(response.status_code, 200)
        archive = zipfile.ZipFile(io.BytesIO(response.data))
        self.assertEqual(archive.namelist(), ['subnet-whisperer/SKILL.md'])
        text = archive.read('subnet-whisperer/SKILL.md').decode()
        front = re.match(r'^---\n(.*?)\n---\n', text, re.S).group(1)
        import yaml
        meta = yaml.safe_load(front)
        self.assertEqual(meta['name'], 'subnet-whisperer')  # must match the folder name
        self.assertRegex(meta['name'], r'^[a-z0-9]+(-[a-z0-9]+)*$')
        self.assertLessEqual(len(meta['description']), 1024)
        self.assertLessEqual(len(meta.get('compatibility', '')), 500)
        for tool in ('list_groups', 'run_action_on_hosts', 'get_run'):
            self.assertIn(tool, text)

    def test_mcp_skill_resource(self):
        import httpx2
        from mcp.client import Client
        from mcp.client.streamable_http import streamable_http_client
        url = f'http://127.0.0.1:{self.port}/mcp'

        async def go():
            headers = {'Authorization': f'Bearer {self.token}'}
            async with Client(streamable_http_client(url, http_client=httpx2.AsyncClient(headers=headers))) as c:
                resources = await c.list_resources()
                content = await c.read_resource('skill://subnet-whisperer/SKILL.md')
                return resources, content
        resources, content = asyncio.run(go())
        self.assertIn('skill://subnet-whisperer/SKILL.md', [str(r.uri) for r in resources.resources])
        self.assertIn('name: subnet-whisperer', content.contents[0].text)

    def test_policy_exemption_lets_read_action_use_protected_path(self):
        m = self.models
        with self.app.app_context():
            keys = m.Action.query.filter_by(name='ir_ssh_keys').one()
            self.assertEqual(keys.exempt_paths(), ['/root/.ssh/', '/home/*/.ssh/'])
            self.assertIn('/root/.ssh/authorized_keys', keys.command_template)
        calls = self.fake_ssh(stdout='REC\tkey\tuser=root\tfp=SHA256:x\n')
        self.grant('ir_ssh_keys')
        result = self.call('run_action', 'web1', 'ir_ssh_keys', {})
        self.assertEqual(result['status'], 'succeeded', result)
        self.assertIn('/root/.ssh/authorized_keys', calls['command'])
        listed = {a['name']: a for a in self.call('list_actions')['actions']}
        self.assertEqual(listed['ir_ssh_keys']['policy_exemptions'], ['/root/.ssh/', '/home/*/.ssh/'])
        # a write action never gets the exemption, even if one is stored
        with self.app.app_context():
            keys = m.Action.query.filter_by(name='ir_ssh_keys').one()
            keys.risk = 'write'
            self.db.session.commit()
        with self.assertRaisesRegex(self.svc.AgentDenied, 'denied by policy'):
            self.call('run_action', 'web1', 'ir_ssh_keys', {})
        # exemptions are per path: another protected path in the same action is still refused
        with self.app.app_context():
            keys = m.Action.query.filter_by(name='ir_ssh_keys').one()
            keys.risk = 'read'
            keys.command_template += '; cat /etc/shadow'
            self.db.session.commit()
        with self.assertRaisesRegex(self.svc.AgentDenied, '/etc/shadow is (denied|blocked)'):
            self.call('run_action', 'web1', 'ir_ssh_keys', {})

    def test_action_form_exemptions(self):
        self.login()
        form = {'name': 'read_root_keys', 'title': 'Keys', 'command_template': 'ls -l /root/.ssh/authorized_keys',
                'parameters': '[]', 'timeout_seconds': '30', 'risk': 'read', 'exempt_paths': ''}
        page = self.client.post('/agents/actions/new', data=form).get_data(as_text=True)
        self.assertIn('conflicts with the deny policy', page)
        form['exempt_paths'] = '/root/.ssh/\n'
        self.assertEqual(self.client.post('/agents/actions/new', data=form).status_code, 302)
        with self.app.app_context():
            self.assertEqual(self.models.Action.query.filter_by(name='read_root_keys').one().exempt_paths(),
                             ['/root/.ssh/'])
        bad = dict(form, name='write_root_keys', risk='write')
        self.assertIn('Only read actions can have policy exemptions',
                      self.client.post('/agents/actions/new', data=bad).get_data(as_text=True))
        broad = dict(form, name='everything', exempt_paths='/')
        self.assertIn('too broad', self.client.post('/agents/actions/new', data=broad).get_data(as_text=True))
        self.assertIn('policy exempt', self.client.get('/agents/actions').get_data(as_text=True))

    def test_analyze_batches_tool(self):
        m = self.models
        with self.app.app_context():
            cred_id = m.CredentialSet.query.one().id
            web = m.HostGroup.query.filter_by(name='web').one()
            for i in range(2, 5):
                host = m.Host(name=f'web{i}', address=f'10.0.0.{10 + i}', credential_set_id=cred_id)
                host.groups.append(web)
                self.db.session.add(host)
            self.db.session.commit()
        self.grant('ir_auth_events')
        stdout = ('REC\tlogin\tts=2026-12-03T10:00:00+00:00\tuser=intruder\tsrc=203.0.113.9\tresult=accepted\n'
                  'REC\tlogin\tts=2026-12-03T10:01:00+00:00\tuser=deploy\tsrc=10.0.0.5\tresult=accepted\n')
        self.fake_ssh(stdout=stdout)
        batch = self.call('run_action_on_hosts', 'ir_auth_events', None, 'web', {}, 2000)
        self.assertEqual(batch['summary'], {'succeeded': 4})
        result = self.call('analyze_batches', [batch['batch_id']], 20, 3)
        titles = ' | '.join(f['title'] for f in result['findings'])
        self.assertIn('user intruder logged in to 4 hosts', titles)
        self.assertIn('203.0.113.9 (public address)', titles)
        self.assertEqual(result['runs'], 4)
        self.assertIn('not verdicts', result['note'])
        with self.assertRaisesRegex(self.svc.AgentDenied, 'batch_ids'):
            self.call('analyze_batches', ['not-a-batch'], 20, 3)
        with self.assertRaisesRegex(self.svc.AgentDenied, 'no runs of yours'):
            self.call('analyze_batches', ['0123456789abcdef'], 20, 3)


if __name__ == '__main__':
    unittest.main()
