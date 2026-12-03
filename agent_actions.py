"""
Agent actions: admin-written command templates with typed parameters.

This module is pure (no database, no network) so it can be tested exhaustively.

Safety model (see docs/design/mcp-agent-access.md, section 5):

1. The template is written by an admin; agents only supply parameter values.
2. Values are validated by type (enum, int, path, pattern). There is no
   free-text type.
3. Every value is inserted with shlex.quote, and a placeholder may only appear
   as a separate, unquoted word, so a value can never become shell syntax.
4. The rendered command must still pass the always-blocked command list.
"""
import fnmatch
import json
import os
import posixpath
import re
import shlex

from security_utils import _split_simple_commands, _strip_prefixes, _tokenize, sanitize_command

PARAM_TYPES = ('enum', 'int', 'path', 'pattern', 'text')
RISKS = ('read', 'write')
MAX_TEXT_BYTES = 1024 * 1024
NAME_RE = re.compile(r'^[a-z][a-z0-9_]{0,31}$')
ACTION_NAME_RE = re.compile(r'^[a-z][a-z0-9_]{1,63}$')
_PLACEHOLDER_RE = re.compile(r'\{([a-z][a-z0-9_]{0,31})\}')
_MAX_VALUE_CHARS = 4096
_CONTROL_RE = re.compile(r'[\x00-\x1f\x7f]')

# Programs that can run other programs, or read/write arbitrary files, from
# their arguments. With agent-supplied parameters they can become an escape
# route (e.g. `find {dir} -exec ...`), so the admin must acknowledge a warning.
EXEC_CAPABLE_PROGRAMS = {
    'find', 'xargs', 'awk', 'gawk', 'mawk', 'nawk', 'sed', 'tar', 'zip', 'unzip', 'vi', 'vim',
    'nano', 'less', 'more', 'man', 'env', 'ssh', 'scp', 'rsync', 'git', 'python', 'python2',
    'python3', 'perl', 'ruby', 'php', 'node', 'lua', 'bash', 'sh', 'dash', 'zsh', 'ksh', 'busybox',
    'nsenter', 'chroot', 'timeout', 'nice', 'nohup', 'watch', 'strace', 'tee', 'dd', 'cp', 'mv',
    'install', 'crontab', 'docker', 'kubectl', 'systemd-run', 'script', 'expect', 'socat', 'nc',
    'ncat', 'curl', 'wget', 'openssl', 'gdb', 'make',
}
_SHELL_OPERATORS = ('|', ';', '&&', '||', '>', '<', '$(', '`', '&')

_ALLOWED_KEYS = {
    'enum': {'name', 'type', 'description', 'values', 'default'},
    'int': {'name', 'type', 'description', 'min', 'max', 'default'},
    'path': {'name', 'type', 'description', 'allowed_prefixes', 'name_pattern', 'default'},
    'pattern': {'name', 'type', 'description', 'regex', 'max_length', 'default'},
    # Free text, e.g. a file's new content. Only ever sent on stdin, never on the command line.
    # check "compose": refuse new content that adds host access (see compose_guard.py)
    'text': {'name', 'type', 'description', 'max_length', 'check'},
}
_ASSIGNMENT_BEFORE_RE = re.compile(r'(?:^|[\s;&|(])[A-Za-z_][A-Za-z0-9_]*=$')


class ArgumentError(ValueError):
    """An agent-supplied argument is invalid."""


# ---------------------------------------------------------------------------
# Templates
# ---------------------------------------------------------------------------

def parse_template(template):
    """Split a template into ('text', str) and ('param', name) segments.

    Returns (segments, errors). Literal braces are written as {{ and }}.
    A placeholder must be a separate word and must not be inside quotes.
    """
    errors = []
    segments = []
    if not isinstance(template, str) or not template.strip():
        return [], ['The command template is empty.']
    if '\n' in template or '\r' in template:
        return [], ['The command template must be a single line.']
    buf = []
    quote = None
    i, n = 0, len(template)
    while i < n:
        c = template[i]
        if c == '{':
            if template.startswith('{{', i):
                buf.append('{')
                i += 2
                continue
            match = _PLACEHOLDER_RE.match(template, i)
            if not match:
                errors.append(f"Unexpected '{{' at position {i + 1}: write {{{{ for a literal brace, "
                              "or {name} for a parameter (lowercase letters, digits, _).")
                buf.append(c)
                i += 1
                continue
            name = match.group(1)
            if quote:
                errors.append(f"Parameter {{{name}}} is inside quotes. Placeholders must not be "
                              "quoted: the value is quoted automatically.")
            before = template[i - 1] if i > 0 else ''
            after = template[match.end()] if match.end() < n else ''
            # Allowed: a separate word, or a shell variable assignment (f={file}),
            # optionally followed by ';'. The value is quoted either way.
            before_ok = not before or before.isspace() or (
                before == '=' and _ASSIGNMENT_BEFORE_RE.search(template[:i]))
            after_ok = not after or after.isspace() or after == ';'
            if not (before_ok and after_ok):
                errors.append(f"Parameter {{{name}}} must be a separate word (or a variable "
                              f"assignment such as f={{{name}}}), with a space, ';' or the "
                              "start/end of the template after it.")
            segments.append(('text', ''.join(buf)))
            buf = []
            segments.append(('param', name))
            i = match.end()
            continue
        if c == '}':
            if template.startswith('}}', i):
                buf.append('}')
                i += 2
                continue
            errors.append(f"Unexpected '}}' at position {i + 1}: write }}}} for a literal brace.")
            buf.append(c)
            i += 1
            continue
        if quote == "'":
            if c == "'":
                quote = None
        elif quote == '"':
            if c == '\\' and i + 1 < n:
                buf.append(template[i:i + 2])
                i += 2
                continue
            if c == '"':
                quote = None
        else:
            if c == '\\' and i + 1 < n:
                buf.append(template[i:i + 2])
                i += 2
                continue
            if c in ('"', "'"):
                quote = c
        buf.append(c)
        i += 1
    if quote:
        errors.append('The command template has an unbalanced quote.')
    segments.append(('text', ''.join(buf)))
    return segments, errors


def template_placeholders(template):
    segments, _ = parse_template(template)
    return [value for kind, value in segments if kind == 'param']


def _literal_text(segments):
    return ' '.join(value for kind, value in segments if kind == 'text')


def template_warnings(template, definitions):
    """Warnings the admin must acknowledge before saving (not errors)."""
    segments, _ = parse_template(template)
    literal = _literal_text(segments)
    warnings = []
    ops = [op for op in _SHELL_OPERATORS if op in literal]
    if ops:
        warnings.append(
            "The template uses shell operators (" + ' '.join(ops) + "). That is allowed for "
            "admin-written pipelines; parameter values are still quoted and cannot extend them.")
    if definitions:
        try:
            words = shlex.split(literal.replace('|', ' | ').replace(';', ' ; '))
        except ValueError:
            words = literal.split()
        risky = sorted({posixpath.basename(w).lower() for w in words}
                       & EXEC_CAPABLE_PROGRAMS)
        if risky:
            warnings.append(
                "The template runs " + ', '.join(risky) + ", which can run other programs or "
                "read/write arbitrary files depending on its arguments. Make sure no parameter "
                "can turn into such an argument (put parameters after `--` where possible).")
    return warnings


# ---------------------------------------------------------------------------
# Parameter definitions
# ---------------------------------------------------------------------------

def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def validate_parameter_definitions(definitions):
    """Return a list of errors for a list of parameter definitions."""
    if not isinstance(definitions, list):
        return ['Parameters must be a JSON list (use [] for none).']
    errors = []
    seen = set()
    for index, d in enumerate(definitions, 1):
        where = f"Parameter {index}"
        if not isinstance(d, dict):
            errors.append(f"{where} must be a JSON object.")
            continue
        name = d.get('name')
        if not isinstance(name, str) or not NAME_RE.match(name):
            errors.append(f"{where}: name must be lowercase letters, digits and _ (max 32), "
                          "starting with a letter.")
            continue
        where = f"Parameter '{name}'"
        if name in seen:
            errors.append(f"{where} is defined twice.")
        seen.add(name)
        ptype = d.get('type')
        if ptype not in PARAM_TYPES:
            errors.append(f"{where}: type must be one of {', '.join(PARAM_TYPES)}.")
            continue
        unknown = set(d) - _ALLOWED_KEYS[ptype]
        if unknown:
            errors.append(f"{where}: unknown keys {', '.join(sorted(unknown))}.")
        if 'description' in d and not isinstance(d['description'], str):
            errors.append(f"{where}: description must be text.")
        if ptype == 'enum':
            values = d.get('values')
            if (not isinstance(values, list) or not values or len(values) > 100
                    or not all(isinstance(v, str) and v and len(v) <= 128 and not _CONTROL_RE.search(v)
                               for v in values)):
                errors.append(f"{where}: values must be a list of 1-100 non-empty strings "
                              "(max 128 characters, no control characters).")
            elif len(set(values)) != len(values):
                errors.append(f"{where}: values contain duplicates.")
        elif ptype == 'int':
            if not _is_int(d.get('min')) or not _is_int(d.get('max')) or d['min'] > d['max']:
                errors.append(f"{where}: min and max must be whole numbers with min <= max.")
        elif ptype == 'path':
            prefixes = d.get('allowed_prefixes')
            if (not isinstance(prefixes, list) or not prefixes or not all(
                    isinstance(p, str) and p.startswith('/') and p.endswith('/')
                    and posixpath.normpath(p) + '/' in (p, '//') and not _CONTROL_RE.search(p)
                    for p in prefixes)):
                errors.append(f"{where}: allowed_prefixes must be a list of absolute, normalised "
                              "folder paths ending with '/', e.g. [\"/var/log/\"].")
            if 'name_pattern' in d:
                try:
                    if not isinstance(d['name_pattern'], str) or not d['name_pattern']:
                        raise re.error('missing')
                    re.compile(d['name_pattern'])
                except re.error:
                    errors.append(f"{where}: name_pattern must be a valid regular expression.")
        elif ptype == 'text':
            max_length = d.get('max_length', 65536)
            if not _is_int(max_length) or not 1 <= max_length <= MAX_TEXT_BYTES:
                errors.append(f"{where}: max_length must be between 1 and {MAX_TEXT_BYTES}.")
            if 'check' in d and d['check'] != 'compose':
                errors.append(f"{where}: check must be \"compose\" (or left out).")
            elif d.get('check') == 'compose' and sum(
                    1 for x in definitions if isinstance(x, dict) and x.get('type') == 'path') != 1:
                errors.append(f"{where}: check \"compose\" needs exactly one path parameter "
                              "(the compose file being replaced).")
        elif ptype == 'pattern':
            regex = d.get('regex')
            try:
                if not isinstance(regex, str) or not regex:
                    raise re.error('missing')
                re.compile(regex)
            except re.error:
                errors.append(f"{where}: regex must be a valid regular expression.")
            max_length = d.get('max_length', 128)
            if not _is_int(max_length) or not 1 <= max_length <= 256:
                errors.append(f"{where}: max_length must be between 1 and 256.")
        if 'default' in d and not any(e.startswith(where) for e in errors):
            try:
                _check_value(d, d['default'])
            except ArgumentError as e:
                errors.append(f"{where}: default is invalid ({e}).")
    return errors


def _check_value(d, value):
    """Validate one value against its definition; returns the normalised value."""
    ptype = d['type']
    if ptype == 'enum':
        if not isinstance(value, str) or value not in d['values']:
            raise ArgumentError(f"must be one of: {', '.join(d['values'])}")
        return value
    if ptype == 'int':
        if isinstance(value, str) and re.fullmatch(r'-?\d{1,12}', value.strip()):
            value = int(value.strip())
        if not _is_int(value):
            raise ArgumentError('must be a whole number')
        if not d['min'] <= value <= d['max']:
            raise ArgumentError(f"must be between {d['min']} and {d['max']}")
        return value
    if ptype == 'text':
        if not isinstance(value, str):
            raise ArgumentError('must be a string')
        limit = d.get('max_length', 65536)
        if len(value.encode('utf-8')) > limit:
            raise ArgumentError(f'must be at most {limit} bytes')
        if '\x00' in value:
            raise ArgumentError('must not contain NUL characters')
        return value
    if not isinstance(value, str) or not value:
        raise ArgumentError('must be a non-empty string')
    if len(value) > _MAX_VALUE_CHARS or _CONTROL_RE.search(value):
        raise ArgumentError('is too long or contains control characters')
    if ptype == 'path':
        if not value.startswith('/') or posixpath.normpath(value) != value:
            raise ArgumentError("must be an absolute, normalised path (no '..', '//' or trailing '/')")
        check_path_rules(d, value)
        return value
    # pattern
    if len(value) > d.get('max_length', 128):
        raise ArgumentError(f"must be at most {d.get('max_length', 128)} characters")
    if value.startswith('-'):
        raise ArgumentError("must not start with '-'")
    if not re.fullmatch(d['regex'], value):
        raise ArgumentError(f"must match the pattern {d['regex']}")
    return value


def check_path_rules(d, path):
    """Allowed folders and file-name pattern of a path parameter (also used on the resolved path)."""
    if not any(path.startswith(p) or path + '/' == p for p in d['allowed_prefixes']):
        raise ArgumentError(f"must be under {', '.join(d['allowed_prefixes'])}")
    if d.get('name_pattern') and not re.fullmatch(d['name_pattern'], posixpath.basename(path)):
        raise ArgumentError(f"file name must match {d['name_pattern']}")


def stdin_parameter(definitions):
    """The text parameter sent on stdin, or None."""
    for d in definitions:
        if d.get('type') == 'text':
            return d
    return None


def validate_arguments(definitions, arguments):
    """Validate agent-supplied arguments; returns {name: value}. Raises ArgumentError."""
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise ArgumentError('parameters must be an object')
    known = {d['name'] for d in definitions}
    unknown = sorted(set(arguments) - known)
    if unknown:
        raise ArgumentError(f"unknown parameter: {', '.join(map(str, unknown))}")
    values = {}
    for d in definitions:
        name = d['name']
        if name in arguments:
            value = arguments[name]
        elif 'default' in d:
            value = d['default']
        else:
            raise ArgumentError(f"missing parameter: {name}")
        try:
            values[name] = _check_value(d, value)
        except ArgumentError as e:
            raise ArgumentError(f"invalid parameter {name}: {e}") from None
    return values


# ---------------------------------------------------------------------------
# Whole action definitions
# ---------------------------------------------------------------------------

def parse_parameters_json(text):
    """Parse the parameters field; returns (definitions, errors)."""
    if text is None or not str(text).strip():
        return [], []
    try:
        definitions = json.loads(text)
    except ValueError as e:
        return [], [f"Parameters are not valid JSON: {e}"]
    return definitions, validate_parameter_definitions(definitions)


def sample_values(definitions):
    """Plausible values for a preview of the rendered command."""
    values = {}
    for d in definitions:
        if 'default' in d:
            values[d['name']] = d['default']
        elif d['type'] == 'enum':
            values[d['name']] = d['values'][0]
        elif d['type'] == 'int':
            values[d['name']] = d['min']
        elif d['type'] == 'path':
            values[d['name']] = d['allowed_prefixes'][0] + 'example'
        elif d['type'] == 'text':
            values[d['name']] = 'example content'
        else:
            values[d['name']] = 'example'
    return values


def validate_action(name, template, definitions):
    """Validate an action before saving. Returns (errors, warnings, preview_command)."""
    errors = []
    if not isinstance(name, str) or not ACTION_NAME_RE.match(name):
        errors.append('Name must be 2-64 lowercase letters, digits or _, starting with a letter.')
    param_errors = validate_parameter_definitions(definitions)
    errors.extend(param_errors)
    segments, template_errors = parse_template(template)
    errors.extend(template_errors)
    if param_errors or template_errors:
        return errors, [], None
    used = [value for kind, value in segments if kind == 'param']
    text_params = [d['name'] for d in definitions if d['type'] == 'text']
    declared = [d['name'] for d in definitions if d['type'] != 'text']
    if len(text_params) > 1:
        errors.append('Only one text parameter is allowed (it is sent on stdin).')
    for name_ in sorted(set(used) & set(text_params)):
        errors.append(f"Text parameter '{name_}' cannot appear in the template: it is sent on "
                      "stdin (read it with e.g. cat > file).")
    for missing in sorted(set(used) - set(declared) - set(text_params)):
        errors.append(f"The template uses {{{missing}}}, which is not a declared parameter.")
    for unused in sorted(set(declared) - set(used)):
        errors.append(f"Parameter '{unused}' is declared but not used in the template.")
    if errors:
        return errors, [], None
    preview = render_command(template, sample_values(definitions))
    ok, reason = sanitize_command(preview, enforce_restrictions=False)
    if not ok:
        errors.append(f"The command is blocked by the always-blocked list: {reason}")
    return errors, template_warnings(template, definitions), preview


# ---------------------------------------------------------------------------
# Deny policy matching (commands and paths)
# ---------------------------------------------------------------------------

_SHELL_KEYWORDS = {'if', 'then', 'else', 'elif', 'fi', 'do', 'done', 'while', 'until', 'esac',
                   '!', '{', '}', 'time'}


_SHELL_NAMES = {'sh', 'bash', 'dash', 'zsh', 'ksh', 'ash'}


def command_programs(command):
    """Names of the programs a command line runs (best effort: simple commands, $(...) and sh -c)."""
    return [argv[0] for argv in command_argvs(command)]


def command_argvs(command, _depth=0):
    """Every simple command as argv, with the program name stripped of its folder (best effort)."""
    tokens, _ = _tokenize(command.replace('\n', ' ; '))
    programs = []
    for argv in _split_simple_commands(tokens):
        argv = [t for t in argv if t != '$']
        while argv and argv[0] in _SHELL_KEYWORDS:
            argv = argv[1:]
        if argv and argv[0] in ('for', 'case', 'select'):  # loop/case headers run nothing
            continue
        argv, _ = _strip_prefixes(argv)
        if argv and not argv[0].startswith('$'):
            program = posixpath.basename(argv[0])
            programs.append([program] + argv[1:])
            if program in _SHELL_NAMES and '-c' in argv[1:-1] and _depth < 3:
                programs.extend(command_argvs(argv[argv.index('-c', 1) + 1], _depth + 1))
    return programs


def command_paths(command):
    """Absolute paths written literally in a command line (also in --opt=/path)."""
    tokens, _ = _tokenize(command.replace('\n', ' ; '))
    paths = []
    for tok in tokens:
        for part in (tok, tok.split('=', 1)[1] if '=' in tok else ''):
            if part.startswith('/') and not part.startswith('//'):
                paths.append(posixpath.normpath(part))
    return paths


def program_denied(argv, patterns):
    """The first deny rule matching a simple command, or None.

    A rule is a program name, optionally followed by leading arguments, each an
    fnmatch pattern: "reboot", "mkfs*", "docker system prune", "systemctl stop ssh*".
    """
    if isinstance(argv, str):
        argv = [argv]
    for pattern in patterns:
        words = pattern.split()
        if words and len(argv) >= len(words) and all(
                fnmatch.fnmatchcase(a, w) for a, w in zip(argv, words)):
            return pattern
    return None


def path_denied(path, patterns):
    """The first deny pattern matching a path, or None.

    A pattern ending with '/' is a folder: the folder and everything under it.
    Patterns may use * (e.g. /home/*/.ssh/).
    """
    path = posixpath.normpath(path)
    for pattern in patterns:
        if pattern.endswith('/'):
            folder = pattern.rstrip('/') or '/'
            if fnmatch.fnmatchcase(path, folder) or fnmatch.fnmatchcase(path, pattern + '*'):
                return pattern
        elif fnmatch.fnmatchcase(path, pattern):
            return pattern
    return None


def validate_policy_value(kind, value):
    """Error message for a deny-policy entry, or None."""
    if not isinstance(value, str) or not value.strip() or len(value) > 255 or _CONTROL_RE.search(value):
        return 'Enter a value (max 255 characters).'
    if kind == 'command':
        if '/' in value.split()[0]:
            return ("A command is a program name, optionally with its first arguments, e.g. "
                    "reboot, mkfs* or docker system prune (no folder in the program name).")
    elif kind == 'path':
        if not value.startswith(('/', '*')):
            return ('A path must be absolute, e.g. /etc/shadow, /root/ (a folder ends with /) '
                    'or */.env (any file named .env).')
    else:
        return 'Unknown rule type.'
    return None


def check_command_policy(command, denied_programs, denied_paths):
    """Reason the command is refused by the deny policy, or None."""
    for argv in command_argvs(command):
        pattern = program_denied(argv, denied_programs)
        if pattern:
            return f"command '{pattern}' is denied by policy"
    for path in command_paths(command):
        pattern = path_denied(path, denied_paths)
        if pattern:
            return f"path {path} is denied by policy ({pattern})"
    return None


def render_command(template, values):
    """Build the command line, quoting every value. The template must be valid."""
    segments, errors = parse_template(template)
    if errors:
        raise ValueError('; '.join(errors))
    parts = []
    for kind, value in segments:
        parts.append(shlex.quote(str(values[value])) if kind == 'param' else value)
    return ''.join(parts)


def wrap_sudo(command, with_password):
    """Run the whole command line as root through `sudo sh -c`, password on stdin if needed."""
    prefix = "sudo -k -S -p ''" if with_password else "sudo -n"
    return f"{prefix} sh -c {shlex.quote(command)}"


# ---------------------------------------------------------------------------
# Starter actions and default deny policy (created on first start; actions disabled)
# ---------------------------------------------------------------------------

_CONTAINER = {'name': 'container', 'type': 'pattern', 'regex': '[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',
              'max_length': 128, 'description': 'Container name or ID (from docker_containers)'}
_COMPOSE_FILE = {'name': 'file', 'type': 'path',
                 'allowed_prefixes': ['/opt/', '/srv/', '/home/', '/var/www/', '/docker/'],
                 'name_pattern': r'(docker-)?compose(\.[A-Za-z0-9_-]+)?\.ya?ml',
                 'description': 'Full path of a compose file (from compose_projects), e.g. /opt/app/compose.yaml'}

# df as a normal user exits 1 on Docker hosts (overlay mounts are root-only): skip those
# filesystems (GNU df) or filter them out (BusyBox df, which has no -x)
_DISK = ("df -hP -x tmpfs -x devtmpfs -x overlay -x squashfs 2>/dev/null "
         "|| df -hP 2>/dev/null | grep -vE '^(overlay|tmpfs|shm|devtmpfs) '")

STARTER_ACTIONS = [
    # Server health
    dict(name='server_health', title='Check server health', category='Server health',
         description='One-shot health report: uptime and load, memory, disk usage, top processes '
                     'by CPU and failed systemd services. Start here when checking a server.',
         command_template='echo "== uptime and load"; uptime; echo "== memory (MB)"; free -m; '
                          'echo "== disk"; ' + _DISK + '; '
                          'echo "== top processes by CPU"; '
                          '{{ ps -eo pid,user,pcpu,pmem,etime,comm --sort=-pcpu 2>/dev/null || ps; }} | head -n 11; '
                          'echo "== failed services"; '
                          'systemctl --failed --no-pager --no-legend 2>/dev/null || echo "(systemd not available)"'),
    dict(name='disk_usage', title='Disk usage', command_template=_DISK, category='Server health',
         description='Disk space per mounted filesystem, without container and memory filesystems.'),
    dict(name='memory_usage', title='Memory usage', command_template='free -m', category='Server health',
         description='Memory and swap usage in MB (free -m).'),
    dict(name='uptime_load', title='Uptime and load', command_template='uptime', category='Server health',
         description='How long the server has been up, and its load average.'),
    dict(name='os_release', title='Operating system', command_template='cat /etc/os-release',
         category='Server health', description='Distribution name and version.'),
    dict(name='listening_ports', title='Listening ports', command_template='ss -tuln', category='Server health',
         description='TCP and UDP ports the server listens on.'),
    dict(name='recent_logins', title='Recent logins', command_template='last -n 20', category='Server health',
         description='The 20 most recent logins.'),
    # Services
    dict(name='running_services', title='Running services', category='Services',
         command_template='systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null '
                          '|| rc-status --servicelist 2>/dev/null || service --status-all 2>/dev/null',
         description='Services that are running (systemd, OpenRC or SysV).'),
    dict(name='failed_units', title='Failed services', command_template='systemctl --failed --no-pager',
         category='Services', description='systemd units that are in a failed state.'),
    dict(name='service_status', title='Service status', category='Services',
         command_template='systemctl status --no-pager -- {service}',
         description='systemd status and last log lines of one service from a fixed list.',
         parameters=[{'name': 'service', 'type': 'enum',
                      'values': ['nginx', 'apache2', 'httpd', 'postgresql', 'mysql', 'mariadb',
                                 'redis-server', 'docker', 'ssh', 'sshd', 'cron'],
                      'description': 'Service name'}]),
    dict(name='service_restart', title='Restart a service', category='Services', risk='write', use_sudo=True,
         command_template='systemctl restart -- {service} && systemctl is-active -- {service}',
         description='Restart one service from a fixed list, then print whether it is active.',
         parameters=[{'name': 'service', 'type': 'enum',
                      'values': ['nginx', 'apache2', 'httpd', 'php-fpm', 'redis-server', 'docker', 'cron'],
                      'description': 'Service name'}]),
    # Logs
    dict(name='tail_log', title='Tail a log file', command_template='tail -n {lines} -- {file}',
         category='Logs', description='The last lines of a log file under /var/log/.', use_sudo=True,
         parameters=[{'name': 'lines', 'type': 'int', 'min': 1, 'max': 500, 'default': 100,
                      'description': 'Number of lines'},
                     {'name': 'file', 'type': 'path', 'allowed_prefixes': ['/var/log/'],
                      'description': 'Log file path, e.g. /var/log/syslog'}]),
    # Docker
    dict(name='docker_containers', title='Docker containers', category='Docker', use_sudo=True,
         command_template="docker ps -a --format 'table {{{{.Names}}}}\\t{{{{.Image}}}}\\t{{{{.Status}}}}\\t{{{{.RunningFor}}}}'",
         description='All containers with image, status (up/exited, health) and how long ago they were created.'),
    dict(name='docker_health', title='Docker health', category='Docker', use_sudo=True,
         command_template="ids=$(docker ps -aq); if [ -z \"$ids\" ]; then echo 'no containers'; else "
                          "docker inspect --format '{{{{.Name}}}} state={{{{.State.Status}}}} "
                          "health={{{{if .State.Health}}}}{{{{.State.Health.Status}}}}{{{{else}}}}none{{{{end}}}} "
                          "restarts={{{{.RestartCount}}}} exit_code={{{{.State.ExitCode}}}} "
                          "started={{{{.State.StartedAt}}}}' $ids; fi",
         description='Per container: state, health check result, restart count, exit code and start time. '
                     'Look for health=unhealthy, high restart counts and non-zero exit codes.'),
    dict(name='docker_stats', title='Docker resource usage', category='Docker', use_sudo=True,
         command_template="docker stats --no-stream --format 'table {{{{.Name}}}}\\t{{{{.CPUPerc}}}}\\t{{{{.MemUsage}}}}\\t{{{{.MemPerc}}}}'",
         description='CPU and memory usage of running containers (one sample).'),
    dict(name='docker_logs', title='Container logs', category='Docker', use_sudo=True,
         command_template='docker logs --tail {lines} --timestamps -- {container}',
         description='The last log lines of one container (stdout and stderr).',
         parameters=[{'name': 'lines', 'type': 'int', 'min': 1, 'max': 1000, 'default': 100,
                      'description': 'Number of lines'}, _CONTAINER]),
    dict(name='docker_log_errors', title='Errors in container logs', category='Docker', use_sudo=True,
         command_template="docker logs --tail {lines} -- {container} 2>&1 "
                          "| grep -iE 'error|fatal|panic|exception|fail|refused|timeout' | tail -n 50",
         description='Error-looking lines (error, fatal, panic, exception, fail, refused, timeout) in the '
                     'last log lines of one container: a quick check whether it is responsive.',
         parameters=[{'name': 'lines', 'type': 'int', 'min': 1, 'max': 5000, 'default': 500,
                      'description': 'Number of log lines to search'}, _CONTAINER]),
    dict(name='docker_restart', title='Restart a container', category='Docker', risk='write', use_sudo=True,
         command_template="docker restart -- {container} && docker ps -a --filter name={container} "
                          "--format '{{{{.Names}}}}: {{{{.Status}}}}'",
         description='Restart one container and show its new status.', parameters=[_CONTAINER]),
    dict(name='docker_restart_failed', title='Restart failed containers', category='Docker', risk='write',
         use_sudo=True,
         command_template="ids=$(docker ps -q --filter health=unhealthy; docker ps -aq --filter status=exited "
                          "| while read -r id; do [ \"$(docker inspect --format '{{{{.State.ExitCode}}}}' \"$id\")\" != 0 ] "
                          "&& echo \"$id\"; done); if [ -z \"$ids\" ]; then echo 'nothing to restart'; else "
                          "docker restart $ids; fi",
         description='Restart every container that is unhealthy or exited with a non-zero exit code. '
                     'Containers stopped cleanly (exit code 0) are left alone.'),
    # Docker Compose
    dict(name='compose_projects', title='Compose projects', category='Docker Compose', use_sudo=True,
         command_template='docker compose ls --all',
         description='Docker Compose projects on the server, their status and compose file paths.'),
    dict(name='compose_read', title='Read a compose file', category='Docker Compose', use_sudo=True,
         command_template='cat -- {file}', parameters=[_COMPOSE_FILE],
         description='Show a compose file. Read it before changing it with compose_write.'),
    dict(name='compose_validate', title='Validate a compose file', category='Docker Compose', use_sudo=True,
         command_template='docker compose -f {file} config --quiet && echo valid', parameters=[_COMPOSE_FILE],
         description='Check a compose file for errors without changing anything.'),
    dict(name='compose_write', title='Edit a compose file', category='Docker Compose', risk='write',
         use_sudo=True,
         command_template='f={file}; d=$(dirname -- "$f"); t=$(mktemp) || exit 1; trap \'rm -f -- "$t"\' EXIT; '
                          'cat > "$t" && docker compose --project-directory "$d" -f "$t" config --quiet '
                          '&& b="$f.bak-$(date +%Y%m%d%H%M%S)" && cp -p -- "$f" "$b" && cat -- "$t" > "$f" '
                          '&& echo "saved $f (previous version: $b)"',
         parameters=[_COMPOSE_FILE,
                     {'name': 'content', 'type': 'text', 'max_length': 262144, 'check': 'compose',
                      'description': 'The complete new content of the compose file'}],
         description='Replace a compose file with new content. Edits that add host access (privileged, '
                     'capabilities, host namespaces, devices, bind mounts or files outside the project '
                     'folder) are refused unless the file already had them. The new content is validated with '
                     'docker compose config first and nothing changes if it is invalid; the previous '
                     'version is kept next to it as <file>.bak-<timestamp>. Does not restart anything: '
                     'run compose_apply afterwards.'),
    dict(name='compose_apply', title='Apply a compose file', category='Docker Compose', risk='write',
         use_sudo=True, timeout_seconds=300,
         command_template='docker compose -f {file} up -d && docker compose -f {file} ps',
         parameters=[_COMPOSE_FILE],
         description='Create or update the containers of a compose project (docker compose up -d), '
                     'then show their status.'),
]

PHASE1_STARTER_NAMES = ('disk_usage', 'memory_usage', 'uptime_load', 'os_release', 'listening_ports',
                        'service_status', 'failed_units', 'tail_log', 'recent_logins')

DEFAULT_POLICY = {
    'command': [
        ('mkfs*', 'Format filesystems'), ('mke2fs', 'Format filesystems'), ('dd', 'Raw disk writes'),
        ('shred', 'Destroy files'), ('wipefs', 'Wipe disks'), ('fdisk', 'Partitioning'),
        ('sfdisk', 'Partitioning'), ('parted', 'Partitioning'),
        ('iptables', 'Firewall'), ('ip6tables', 'Firewall'), ('nft', 'Firewall'), ('ufw', 'Firewall'),
        ('firewall-cmd', 'Firewall'),
        ('useradd', 'User accounts'), ('userdel', 'User accounts'), ('usermod', 'User accounts'),
        ('groupdel', 'User accounts'), ('passwd', 'Passwords'), ('chpasswd', 'Passwords'),
        ('visudo', 'sudo rules'), ('crontab', 'Scheduled jobs'), ('chattr', 'File attributes'),
        ('shutdown', 'Power'), ('reboot', 'Power'), ('poweroff', 'Power'), ('halt', 'Power'),
        ('init', 'Power'), ('telinit', 'Power'),
        ('docker system prune', 'Deletes containers, images and networks'),
        ('docker volume rm', 'Deletes data'), ('docker volume prune', 'Deletes data'),
        ('docker rm', 'Deletes containers'), ('docker rmi', 'Deletes images'),
        ('docker image prune', 'Deletes images'), ('docker compose down', 'Stops and removes a project'),
        ('systemctl disable', 'Disables services'), ('systemctl mask', 'Disables services'),
        ('systemctl stop ssh*', 'Locks out SSH access'),
    ],
    'path': [
        ('/etc/shadow', 'Password hashes'), ('/etc/gshadow', 'Password hashes'),
        ('/etc/sudoers', 'sudo rules'), ('/etc/sudoers.d/', 'sudo rules'), ('/etc/ssh/', 'SSH server keys'),
        ('/root/', "root's home"), ('/home/*/.ssh/', 'SSH keys'), ('/boot/', 'Boot files'),
        ('/etc/ssl/private/', 'TLS private keys'), ('/var/lib/docker/', 'Docker internal data'),
        ('/dev/sd*', 'Raw disks'), ('/dev/nvme*', 'Raw disks'), ('*/.env', 'Secrets in .env files'),
    ],
}
