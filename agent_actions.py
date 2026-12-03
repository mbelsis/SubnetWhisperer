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
import json
import posixpath
import re
import shlex

from security_utils import sanitize_command

PARAM_TYPES = ('enum', 'int', 'path', 'pattern')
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
    'path': {'name', 'type', 'description', 'allowed_prefixes', 'default'},
    'pattern': {'name', 'type', 'description', 'regex', 'max_length', 'default'},
}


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
            if (before and not before.isspace()) or (after and not after.isspace()):
                errors.append(f"Parameter {{{name}}} must be a separate word, with a space (or the "
                              "start/end of the template) on both sides.")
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
    if not isinstance(value, str) or not value:
        raise ArgumentError('must be a non-empty string')
    if len(value) > _MAX_VALUE_CHARS or _CONTROL_RE.search(value):
        raise ArgumentError('is too long or contains control characters')
    if ptype == 'path':
        if not value.startswith('/') or posixpath.normpath(value) != value:
            raise ArgumentError("must be an absolute, normalised path (no '..', '//' or trailing '/')")
        if not any(value.startswith(p) or value + '/' == p for p in d['allowed_prefixes']):
            raise ArgumentError(f"must be under {', '.join(d['allowed_prefixes'])}")
        return value
    # pattern
    if len(value) > d.get('max_length', 128):
        raise ArgumentError(f"must be at most {d.get('max_length', 128)} characters")
    if value.startswith('-'):
        raise ArgumentError("must not start with '-'")
    if not re.fullmatch(d['regex'], value):
        raise ArgumentError(f"must match the pattern {d['regex']}")
    return value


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
    declared = [d['name'] for d in definitions]
    for missing in sorted(set(used) - set(declared)):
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
# Starter actions (read-only, created disabled on first start)
# ---------------------------------------------------------------------------

STARTER_ACTIONS = [
    dict(name='disk_usage', title='Disk usage', command_template='df -h',
         description='Disk space per mounted filesystem (df -h).'),
    dict(name='memory_usage', title='Memory usage', command_template='free -m',
         description='Memory and swap usage in MB (free -m).'),
    dict(name='uptime_load', title='Uptime and load', command_template='uptime',
         description='How long the server has been up, and its load average.'),
    dict(name='os_release', title='Operating system', command_template='cat /etc/os-release',
         description='Distribution name and version.'),
    dict(name='listening_ports', title='Listening ports', command_template='ss -tuln',
         description='TCP and UDP ports the server listens on.'),
    dict(name='service_status', title='Service status',
         command_template='systemctl status --no-pager -- {service}',
         description='systemd status of one service from a fixed list.',
         parameters=[{'name': 'service', 'type': 'enum',
                      'values': ['nginx', 'apache2', 'httpd', 'postgresql', 'mysql', 'mariadb',
                                 'redis-server', 'docker', 'ssh', 'sshd', 'cron'],
                      'description': 'Service name'}]),
    dict(name='failed_units', title='Failed services', command_template='systemctl --failed --no-pager',
         description='systemd units that are in a failed state.'),
    dict(name='tail_log', title='Tail a log file', command_template='tail -n {lines} -- {file}',
         description='The last lines of a log file under /var/log/.', use_sudo=True,
         parameters=[{'name': 'lines', 'type': 'int', 'min': 1, 'max': 500, 'default': 100,
                      'description': 'Number of lines'},
                     {'name': 'file', 'type': 'path', 'allowed_prefixes': ['/var/log/'],
                      'description': 'Log file path, e.g. /var/log/syslog'}]),
    dict(name='recent_logins', title='Recent logins', command_template='last -n 20',
         description='The 20 most recent logins.'),
]
