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
# read: only looks. write: changes things. critical: a change that can cut a server off or stop
# what runs on it (isolating it, killing a process, locking an account): a few hosts per call.
RISKS = ('read', 'write', 'critical')
CHANGE_RISKS = ('write', 'critical')
# Longest command template an admin can save (the longest starter, agent_set_manager, is about 7000)
MAX_TEMPLATE_LENGTH = 8000
TEXT_CHECKS = ('compose', 'nginx', 'certificate', 'certificate_chain', 'banner')
# Text checks done on the server against the file being replaced (need one path parameter)
_FILE_TEXT_CHECKS = ('compose', 'nginx')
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
    # allow_empty: the empty string is a valid value (an optional setting)
    # allowed: the values an administrator accepts on top of the format, as a list of patterns
    # with * (e.g. ["10.0.0.53", "*.corp.example"]). A value with several items separated by
    # spaces or commas is accepted when every item matches. Use it for anything servers will
    # trust: DNS and time servers, package mirrors, proxies, log targets, URLs to request.
    'pattern': {'name', 'type', 'description', 'regex', 'max_length', 'default', 'allow_empty', 'allowed'},
    # Free text, e.g. a file's new content. Only ever sent on stdin, never on the command line.
    # check "compose": refuse new content that adds host access (see compose_guard.py)
    # check "nginx": refuse new nginx directives that reach outside the web server (nginx_guard.py)
    # check "certificate": exactly one PEM certificate, nothing else (no private keys)
    # check "certificate_chain": 1 to 10 PEM certificates (server certificate first), nothing else
    # check "banner": printable text only (no terminal escape or other control characters)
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
            if 'check' in d and d['check'] not in TEXT_CHECKS:
                errors.append(f"{where}: check must be one of {', '.join(TEXT_CHECKS)} (or left out).")
            elif d.get('check') in _FILE_TEXT_CHECKS and sum(
                    1 for x in definitions if isinstance(x, dict) and x.get('type') == 'path') != 1:
                errors.append(f"{where}: check \"{d['check']}\" needs exactly one path parameter "
                              "(the file being replaced).")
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
            if 'allow_empty' in d and not isinstance(d['allow_empty'], bool):
                errors.append(f"{where}: allow_empty must be true or false.")
            if 'allowed' in d and (
                    not isinstance(d['allowed'], list) or not d['allowed'] or len(d['allowed']) > 200
                    or not all(isinstance(v, str) and v and len(v) <= 256 and not _CONTROL_RE.search(v)
                               for v in d['allowed'])):
                errors.append(f"{where}: allowed must be a list of 1-200 values or patterns with * "
                              "(max 256 characters each).")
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
        if d.get('check') == 'certificate':
            check_certificate_text(value)
        elif d.get('check') == 'certificate_chain':
            check_certificate_text(value, max_count=10)
        elif d.get('check') == 'banner' and _BANNER_BAD_RE.search(value):
            raise ArgumentError('must be plain text: no escape or other control characters')
        return value
    if ptype == 'pattern' and d.get('allow_empty') and value == '':
        return value
    if not isinstance(value, str) or not value:
        raise ArgumentError('must be a non-empty string')
    if len(value) > _MAX_VALUE_CHARS or _CONTROL_RE.search(value):
        raise ArgumentError('is too long or contains control characters')
    if ptype == 'path':
        if not value.startswith('/') or value.startswith('//') or posixpath.normpath(value) != value:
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
    if d.get('allowed') and not value_allowed(value, d['allowed']):
        raise ArgumentError("is not one of the values an administrator allows: " + ', '.join(d['allowed'][:20]))
    return value


_PEM_BLOCK_RE = re.compile(r'-----BEGIN ([A-Z0-9 ]+)-----\s*([A-Za-z0-9+/=\s]+?)-----END \1-----')


_BANNER_BAD_RE = re.compile(r'[\x00-\x08\x0b-\x1f\x7f\x80-\x9f]')


def check_certificate_text(text, max_count=1):
    """PEM certificates only (exactly one, or 1 to max_count): no private key, nothing else."""
    blocks = list(_PEM_BLOCK_RE.finditer(text))
    rest = _PEM_BLOCK_RE.sub('', text)
    if not 1 <= len(blocks) <= max_count or rest.strip():
        what = 'exactly one PEM certificate' if max_count == 1 else f'1 to {max_count} PEM certificates'
        raise ArgumentError(f'must be {what} (-----BEGIN CERTIFICATE----- ...), with nothing else')
    for block in blocks:
        if block.group(1) != 'CERTIFICATE':
            raise ArgumentError(f'must contain certificates only, not {block.group(1).lower()}')
        try:
            from cryptography import x509
            x509.load_pem_x509_certificate(block.group(0).encode('ascii'))
        except Exception:
            raise ArgumentError('contains an invalid certificate') from None


def value_allowed(value, patterns):
    """The whole value matches an allowed pattern, or each of its items (split on spaces and commas) does."""
    def one(item):
        return any(fnmatch.fnmatchcase(item, p) for p in patterns)
    if one(value):
        return True
    items = [i for i in re.split(r'[ ,]+', value) if i]
    return len(items) > 1 and all(one(i) for i in items)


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
    if len(template or '') > MAX_TEMPLATE_LENGTH:
        return errors + [f'The command template is {len(template)} characters; the limit is '
                         f'{MAX_TEMPLATE_LENGTH}.'], [], None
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


def _matching_paren(text, start):
    """Index of the ')' closing the '(' at text[start - 1], skipping quoted text; len(text) if none."""
    depth, i, quote = 1, start, None
    while i < len(text):
        c = text[i]
        if quote:
            if c == '\\' and quote == '"':
                i += 1
            elif c == quote:
                quote = None
        elif c == '\\':
            i += 1
        elif c in '\'"':
            quote = c
        elif c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return len(text)


def command_substitutions(command):
    """Bodies of $(...) and `...` that the shell runs, also inside double quotes.

    The tokenizer drops quote types, so "$(cmd)" (runs) and '$(cmd)' (literal) look
    the same after it; this scans the raw text instead. Unbalanced text counts to the
    end, so a mistake makes the check stricter, not weaker.
    """
    bodies, i, in_double = [], 0, False
    while i < len(command):
        c = command[i]
        if c == '\\':
            i += 2
            continue
        if c == "'" and not in_double:
            end = command.find("'", i + 1)
            i = len(command) if end < 0 else end + 1
            continue
        if c == '"':
            in_double = not in_double
        elif command.startswith('$((', i):
            end = _matching_paren(command, i + 3)
            i = _matching_paren(command, end + 1) + 1 if end < len(command) else end
            continue
        elif command.startswith('$(', i):
            end = _matching_paren(command, i + 2)
            bodies.append(command[i + 2:end])
            i = end + 1
            continue
        elif c == '`':
            end = command.find('`', i + 1)
            end = len(command) if end < 0 else end
            bodies.append(command[i + 1:end])
            i = end + 1
            continue
        i += 1
    return bodies


def command_argvs(command, _depth=0):
    """Every simple command as argv, with the program name stripped of its folder (best effort)."""
    tokens, _ = _tokenize(command.replace('\n', ' ; '))
    programs = []
    if _depth < 4:
        for body in command_substitutions(command):
            programs.extend(command_argvs(body, _depth + 1))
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
            if program in _SHELL_NAMES and _depth < 3:
                # -c, also bundled with other options (bash -lc '...')
                for i, arg in enumerate(argv[1:-1], start=1):
                    if arg.startswith('-') and not arg.startswith('--') and 'c' in arg[1:]:
                        programs.extend(command_argvs(argv[i + 1], _depth + 1))
                        break
    return programs


def command_paths(command, _depth=0):
    """Absolute paths written literally in a command line (also in --opt=/path and in $(...))."""
    tokens, _ = _tokenize(command.replace('\n', ' ; '))
    paths = []
    if _depth < 4:
        for body in command_substitutions(command):
            paths.extend(command_paths(body, _depth + 1))
    for tok in tokens:
        for part in (tok, tok.split('=', 1)[1] if '=' in tok else ''):
            if part.startswith('/'):
                # POSIX keeps a leading '//' in normpath, but the kernel reads it as '/'
                paths.append('/' + posixpath.normpath(part).lstrip('/'))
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
    if path.startswith('//'):
        path = '/' + path.lstrip('/')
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


def check_command_policy(command, denied_programs, denied_paths, exempt_paths=()):
    """Reason the command is refused by the deny policy, or None.

    exempt_paths: path patterns the action is explicitly allowed to use (read actions
    only, set by an admin); a written path matching one of them is not checked.
    """
    for argv in command_argvs(command):
        pattern = program_denied(argv, denied_programs)
        if pattern:
            return f"command '{pattern}' is denied by policy"
    for path in command_paths(command):
        pattern = path_denied(path, denied_paths)
        if pattern and not path_denied(path, exempt_paths):
            return f"path {path} is denied by policy ({pattern})"
    return None


MAX_EXEMPTIONS = 30


def validate_exemptions(paths, risk):
    """Errors for an action's policy exemptions (a list of path patterns)."""
    if not paths:
        return []
    if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
        return ['Policy exemptions must be a list of paths.']
    errors = []
    if risk != 'read':
        errors.append('Only read actions can have policy exemptions.')
    if len(paths) > MAX_EXEMPTIONS:
        errors.append(f'At most {MAX_EXEMPTIONS} policy exemptions.')
    for path in paths:
        if path in ('/', '/*', '*', '/**') or path.startswith('*'):
            errors.append(f'Exemption {path}: too broad; name the files or folders the action reads.')
            continue
        error = validate_policy_value('path', path)
        if error:
            errors.append(f'Exemption {path}: {error}')
    return errors


def render_command(template, values):
    """Build the command line, quoting every value. The template must be valid."""
    segments, errors = parse_template(template)
    if errors:
        raise ValueError('; '.join(errors))
    parts = []
    for kind, value in segments:
        parts.append(shlex.quote(str(values[value])) if kind == 'param' else value)
    return ''.join(parts)


PATH_CHANGED_EXIT = 97
PATH_CHANGED_MARK = 'sw-path-changed'


def guard_command(command, timeout, resolved_paths=(), shell='sh'):
    """The command as it is sent to a host, with two protections around it.

    resolved_paths: (path as given, where it pointed when it was checked). The check and the
    command are separate SSH requests, so someone on the host could re-point a link in
    between; the command refuses to start when a path no longer resolves to what was checked.
    That leaves a window of a few milliseconds instead of a network round trip.

    timeout: the host stops the command itself (timeout(1), when it has one). Without it a
    command that outlives our deadline keeps running after we hang up, and a change counted
    as failed would still complete.

    shell: what runs the command inside (sh under sudo, as before; the login shell otherwise).
    """
    checks = ''.join(
        f'[ "$(readlink -f -- {shlex.quote(given)})" = {shlex.quote(real)} ] || '
        f'{{ echo {shlex.quote(PATH_CHANGED_MARK + ": " + given)} >&2; exit {PATH_CHANGED_EXIT}; }}; '
        for given, real in resolved_paths)
    return ('t=$(command -v timeout) && "$t" -k 1 2 true 2>/dev/null && '
            f'set -- "$t" -k 5 {int(timeout)} || set --; exec "$@" {shell} -c {shlex.quote(checks + command)}')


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


# ---------------------------------------------------------------------------
# Security audit starter actions (read-only, run as root)
#
# Each script is one line (newlines are refused in commands) built from the
# fragments below. Lines of output start with OK, WARN, FAIL or INFO so that
# people and agents can scan them; "== title" lines start a section.
# Templates use {{ }} for literal braces (awk programs, ${var%%x}).
# Commands and paths the default deny policy forbids are avoided on purpose:
# /etc/shadow is read through `getent shadow` and only user names are printed,
# never hashes; sshd settings come from `sshd -T` instead of /etc/ssh/;
# firewall rules come from iptables-save instead of iptables/nft/ufw.
# ---------------------------------------------------------------------------

def _script(*parts):
    return ' '.join(p.strip() for p in parts)


_LOGIN_SHELL_AWK = "awk -F: '$7 !~ /(nologin|false|sync|shutdown|halt)$/ {{print $1}}'"

_SEC_USERS = _script(
    'echo "== accounts with a login shell (user uid home shell)";',
    "getent passwd | awk -F: '$7 !~ /(nologin|false|sync|shutdown|halt)$/ {{print $1, $3, $6, $7}}';",
    'echo "== UID 0 accounts";',
    "getent passwd | awk -F: '$3 == 0 && $1 != \"root\" {{print \"FAIL UID 0 account:\", $1; n++}} "
    "END {{if (!n) print \"OK only root has UID 0\"}}';",
    'echo "== admin groups";',
    'for g in sudo wheel admin; do getent group "$g"; done;',
    'echo "== passwords (user names only, never hashes)";',
    's=$(getent shadow 2>/dev/null);',
    'if [ -z "$s" ]; then echo "INFO password status not available (getent shadow not supported)";',
    "else printf '%s\\n' \"$s\" | awk -F: '$2 == \"\" {{print \"FAIL empty password for user\", $1; f++}} "
    "$2 ~ /^[!*]/ {{l++}} END {{if (!f) print \"OK no account with an empty password\"; "
    "print \"INFO accounts locked or without password login:\", l+0}}'; fi;",
    'echo "== last logins";',
    'if command -v lastlog >/dev/null 2>&1; then lastlog | grep -v "Never logged in" | head -n 30;',
    'else last -n 20 2>/dev/null || echo "INFO no login records"; fi',
)

_SEC_PASSWORD_POLICY = _script(
    'echo "== login.defs";',
    "grep -E '^[[:space:]]*(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_MIN_LEN|PASS_WARN_AGE|ENCRYPT_METHOD|UMASK)[[:space:]]' "
    '/etc/login.defs 2>/dev/null || echo "INFO /etc/login.defs not found";',
    "m=$(awk '$1 == \"PASS_MAX_DAYS\" {{print $2}}' /etc/login.defs 2>/dev/null);",
    'if [ -z "$m" ] || [ "$m" -gt 365 ] 2>/dev/null; then echo "WARN passwords do not expire within a year (PASS_MAX_DAYS ${{m:-unset}})";',
    'else echo "OK PASS_MAX_DAYS $m"; fi;',
    'echo "== password quality";',
    "q=$(grep -hvE '^[[:space:]]*(#|$)' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf 2>/dev/null);",
    'if [ -n "$q" ]; then echo "$q"; else echo "WARN no pwquality settings"; fi;',
    'echo "== PAM modules for quality, history and lockout";',
    "p=$(grep -hE '^[^#]*pam_(faillock|tally2|pwquality|cracklib|pwhistory|passwdqc)' /etc/pam.d/* 2>/dev/null | sort -u);",
    'if [ -n "$p" ]; then echo "$p"; else echo "WARN no lockout or password quality module in PAM"; fi;',
    "if ! printf '%s' \"$p\" | grep -qE 'pam_(faillock|tally2)'; then echo \"WARN no lockout after failed logins (pam_faillock)\"; fi;",
    'echo "== password expiry per login user";',
    'if command -v chage >/dev/null 2>&1; then',
    'for u in $(getent passwd | ' + _LOGIN_SHELL_AWK + '); do',
    "printf '%s: ' \"$u\"; chage -l \"$u\" 2>/dev/null | grep -E 'Password expires|Maximum number' | tr -s ' \\t' ' ' | tr '\\n' ';'; echo; done;",
    'else echo "INFO chage not available"; fi',
)

_SEC_AUDITD = _script(
    'if ! command -v auditctl >/dev/null 2>&1; then echo "FAIL auditd is not installed (auditctl not found)"; exit 0; fi;',
    'echo "== service";',
    'systemctl is-active auditd 2>/dev/null || rc-service auditd status 2>/dev/null || echo "INFO service state unknown";',
    'echo "== status";',
    'auditctl -s 2>&1;',
    "if auditctl -s 2>/dev/null | grep -qE '^enabled 0'; then echo \"FAIL auditing is disabled (enabled 0)\"; fi;",
    'r=$(auditctl -l 2>/dev/null | grep -v "^No rules");',
    "n=$(printf '%s\\n' \"$r\" | grep -c .);",
    'if [ "$n" -eq 0 ]; then echo "FAIL no audit rules loaded"; else echo "OK $n audit rules loaded"; fi;',
    'echo "== recommended rules";',
    'for k in passwd group shadow gshadow sudoers; do',
    "if printf '%s\\n' \"$r\" | grep -q -- \"/etc/$k\"; then echo \"OK rule for /etc/$k\"; else echo \"WARN no rule for /etc/$k\"; fi; done;",
    "printf '%s\\n' \"$r\" | grep -qE 'adjtimex|settimeofday|clock_settime' && echo 'OK time changes audited' || echo 'WARN time changes not audited';",
    "printf '%s\\n' \"$r\" | grep -qE 'lastlog|faillog|faillock|wtmp' && echo 'OK logins audited' || echo 'WARN logins not audited';",
    "printf '%s\\n' \"$r\" | grep -qE 'execve' && echo 'INFO program executions are audited' || echo 'INFO program executions are not audited';",
    'echo "== rules (first 60)";',
    "printf '%s\\n' \"$r\" | head -n 60",
)

_SEC_LOGGING = _script(
    'echo "== log daemons";',
    "d=$(ps -A -o comm= 2>/dev/null | grep -xE 'rsyslogd|syslog-ng|syslogd|systemd-journal|systemd-journald' | sort -u);",
    'if [ -n "$d" ]; then echo "OK running: $(echo $d)"; else echo "FAIL no syslog or journald process running"; fi;',
    'echo "== forwarding to a remote log server";',
    "f=$(grep -hsE '^[^#]*(@@?[^[:space:]]|omfwd|omrelp|target=)' /etc/rsyslog.conf /etc/rsyslog.d/*.conf;",
    "grep -hsE '^[^#]*(network|tcp|udp|syslog)[[:space:]]*\\(' /etc/syslog-ng/syslog-ng.conf /etc/syslog-ng/conf.d/*.conf;",
    "ps -A -o args= 2>/dev/null | grep -E '[s]yslogd .*-R');",
    'u=$(systemctl is-active systemd-journal-upload 2>/dev/null);',
    'if [ -n "$f" ]; then echo "OK forwarding configured:"; echo "$f";',
    'elif [ "$u" = active ]; then echo "OK systemd-journal-upload is active";',
    'else echo "WARN logs are not forwarded to a remote server"; fi;',
    'echo "== journald";',
    "grep -hsE '^[^#]*(Storage|ForwardToSyslog|SystemMaxUse|MaxRetentionSec)=' /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf;",
    'if [ -d /var/log/journal ]; then echo "INFO journal is persistent"; else echo "INFO journal is not stored on disk (/var/log/journal missing)"; fi;',
    'echo "== rotation";',
    'if command -v logrotate >/dev/null 2>&1 || [ -f /etc/logrotate.conf ]; then echo "OK logrotate present"; else echo "WARN logrotate not found"; fi',
)

_RISKY_PORTS = '21|23|69|111|161|162|512|513|514|2049|6000|6001'
_SEC_INSECURE = _script(
    'echo "== risky ports listening";',
    'l=$(ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null);',
    "r=$(printf '%s\\n' \"$l\" | grep -E '[:.](" + _RISKY_PORTS + ")[[:space:]]');",
    'if [ -n "$r" ]; then echo "WARN listening on a risky port (21 ftp, 23 telnet, 69 tftp, 111 rpcbind, 161 snmp, 512-514 r-services or syslog, 2049 nfs, 6000 X11):"; echo "$r";',
    'else echo "OK none of the ports ' + _RISKY_PORTS.replace('|', ',') + ' is listening"; fi;',
    'echo "== insecure services and processes";',
    'n=0; for s in telnet.socket inetutils-telnetd vsftpd proftpd pure-ftpd tftpd-hpa tftp.socket rsh.socket rlogin.socket rexec.socket xinetd inetd rpcbind nfs-server snmpd ypserv; do',
    'if [ "$(systemctl is-active "$s" 2>/dev/null)" = active ]; then echo "WARN service running: $s"; n=$((n+1)); fi; done;',
    "p=$(ps -A -o comm= 2>/dev/null | grep -xE 'in.telnetd|telnetd|vsftpd|proftpd|pure-ftpd|in.tftpd|tftpd|xinetd|inetd|rpcbind|snmpd|ypserv|rshd|rlogind' | sort -u);",
    'if [ -n "$p" ]; then for x in $p; do echo "WARN process running: $x"; done; elif [ "$n" -eq 0 ]; then echo "OK no telnet, ftp, tftp, r-services, rpcbind, snmp or NIS running"; fi;',
    'echo "== insecure packages installed";',
    "k='telnetd|inetutils-telnetd|telnet-server|telnet|vsftpd|proftpd|proftpd-basic|pure-ftpd|ftp|tftpd-hpa|tftp-server|rsh-server|rsh-client|rsh|xinetd|ypserv|nis';",
    'if command -v dpkg-query >/dev/null 2>&1; then i=$(dpkg-query -W -f \'${{Package}} ${{Status}}\\n\' 2>/dev/null | awk \'/ installed$/ {{print $1}}\' | grep -xE "$k");',
    'elif command -v rpm >/dev/null 2>&1; then i=$(rpm -qa --qf \'%{{NAME}}\\n\' 2>/dev/null | grep -xE "$k");',
    'elif command -v apk >/dev/null 2>&1; then i=$(apk info 2>/dev/null | grep -xE "$k"); fi;',
    'if [ -n "$i" ]; then for x in $i; do echo "WARN package installed: $x"; done; else echo "OK none of the insecure packages is installed"; fi',
)

_SEC_SSH = _script(
    'c=$(sshd -T 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null);',
    'if [ -z "$c" ]; then echo "INFO sshd -T gave no output (sshd not installed, or its configuration has errors)"; exit 0; fi;',
    'echo "== effective sshd settings (Match blocks not applied)";',
    "printf '%s\\n' \"$c\" | awk '"
    '$1 == "permitrootlogin" {{print (($2 == "no") ? "OK" : (($2 ~ /prohibit-password|without-password|forced-commands-only/) ? "WARN" : "FAIL")), "PermitRootLogin", $2}}; '
    '$1 == "passwordauthentication" {{print (($2 == "no") ? "OK" : "WARN"), "PasswordAuthentication", $2}}; '
    '$1 == "kbdinteractiveauthentication" {{print (($2 == "no") ? "OK" : "INFO"), "KbdInteractiveAuthentication", $2}}; '
    '$1 == "permitemptypasswords" {{print (($2 == "no") ? "OK" : "FAIL"), "PermitEmptyPasswords", $2}}; '
    '$1 == "pubkeyauthentication" {{print (($2 == "yes") ? "OK" : "WARN"), "PubkeyAuthentication", $2}}; '
    '$1 == "maxauthtries" {{print (($2 + 0 <= 4) ? "OK" : "WARN"), "MaxAuthTries", $2}}; '
    '$1 == "x11forwarding" {{print (($2 == "no") ? "OK" : "WARN"), "X11Forwarding", $2}}; '
    '$1 == "permituserenvironment" {{print (($2 == "no") ? "OK" : "WARN"), "PermitUserEnvironment", $2}}; '
    '$1 == "hostbasedauthentication" {{print (($2 == "no") ? "OK" : "WARN"), "HostbasedAuthentication", $2}}; '
    '$1 == "ignorerhosts" {{print (($2 == "yes") ? "OK" : "WARN"), "IgnoreRhosts", $2}}; '
    '$1 == "logingracetime" {{print (($2 + 0 <= 60) ? "OK" : "WARN"), "LoginGraceTime", $2}}; '
    '$1 == "clientaliveinterval" {{print (($2 + 0 > 0) ? "OK" : "INFO"), "ClientAliveInterval", $2}}; '
    '$1 == "ciphers" {{print (($2 ~ /cbc|arcfour|3des/) ? "WARN" : "OK"), "Ciphers", $2}}; '
    '$1 == "macs" {{print (($2 ~ /md5|-96|hmac-sha1(,|$)|umac-64(,|$)/) ? "WARN" : "OK"), "MACs", $2}}; '
    '$1 == "kexalgorithms" {{print (($2 ~ /group1-sha1|group14-sha1|group-exchange-sha1/) ? "WARN" : "OK"), "KexAlgorithms", $2}}; '
    '$1 ~ /^(allowusers|allowgroups|denyusers|denygroups|port|listenaddress)$/ {{print "INFO", $0}}'
    "'",
)

_SEC_FIREWALL = _script(
    'echo "== firewall services";',
    'a=""; for s in firewalld ufw nftables netfilter-persistent iptables; do',
    'st=$(systemctl is-active "$s" 2>/dev/null); if [ "$st" = active ]; then echo "INFO $s: active"; a="$a $s"; fi; done;',
    'echo "== rules (iptables-save; nftables rules are not listed: the default deny policy forbids nft)";',
    'if command -v iptables-save >/dev/null 2>&1; then',
    "r=$(iptables-save 2>/dev/null); printf '%s\\n' \"$r\" | awk '/^\\*/ {{t = $1}} "
    '/^:/ && t == "*filter" {{print "INFO chain", substr($1, 2), "policy", $2; if ($1 == ":INPUT") p = $2}} '
    '/^-A/ {{n++}} END {{print "INFO iptables rules:", n + 0; '
    'if (n == 0 && p != "DROP") print "FAIL no filtering: no rules and INPUT policy", (p == "" ? "ACCEPT" : p); '
    "else print \"OK packet filtering rules are loaded\"}}';",
    'if command -v ip6tables-save >/dev/null 2>&1; then echo "INFO ip6tables rules: $(ip6tables-save 2>/dev/null | grep -c \'^-A\')"; fi;',
    'elif [ -n "$a" ]; then echo "INFO iptables-save not available; active:$a";',
    'else echo "FAIL no firewall service active and iptables-save not available"; fi',
)

_SEC_UPDATES = _script(
    'echo "== pending updates (from the package lists as last refreshed; nothing is refreshed or installed)";',
    'if command -v apt >/dev/null 2>&1; then',
    "u=$(apt list --upgradable 2>/dev/null | grep -v '^Listing'); s=$(printf '%s\\n' \"$u\" | grep -i -- '-security');",
    "echo \"INFO upgradable packages: $(printf '%s\\n' \"$u\" | grep -c .)\";",
    "if [ -n \"$s\" ]; then echo \"WARN security updates: $(printf '%s\\n' \"$s\" | grep -c .)\"; printf '%s\\n' \"$s\" | head -n 40;",
    'else echo "OK no pending security updates"; fi;',
    'elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then',
    'm=$(command -v dnf || command -v yum); s=$($m -q updateinfo list --security 2>/dev/null);',
    "if [ -n \"$s\" ]; then echo \"WARN security updates: $(printf '%s\\n' \"$s\" | grep -c .)\"; printf '%s\\n' \"$s\" | head -n 40; else echo \"OK no pending security updates\"; fi;",
    'elif command -v zypper >/dev/null 2>&1; then zypper -q list-patches --category security 2>/dev/null | head -n 40;',
    "elif command -v apk >/dev/null 2>&1; then u=$(apk version -l '<' 2>/dev/null | tail -n +2);",
    "if [ -n \"$u\" ]; then echo \"WARN upgradable packages: $(printf '%s\\n' \"$u\" | grep -c .)\"; printf '%s\\n' \"$u\" | head -n 40; else echo \"OK all packages up to date\"; fi;",
    'else echo "INFO no supported package manager found"; fi;',
    'echo "== reboot";',
    'if [ -f /var/run/reboot-required ]; then echo "WARN reboot required"; cat /var/run/reboot-required.pkgs 2>/dev/null | head -n 20;',
    'elif command -v needs-restarting >/dev/null 2>&1 && ! needs-restarting -r >/dev/null 2>&1; then echo "WARN reboot required (needs-restarting)";',
    'else echo "OK no reboot flagged"; fi;',
    'echo "INFO running kernel $(uname -r)"',
)

_USUAL_SUID = ('/(usr/)?s?bin/(su|sudo|sudoedit|passwd|chsh|chfn|newgrp|gpasswd|mount|umount|pkexec|crontab|at|chage|'
               'expiry|wall|write|bsd-write|ssh-agent|fusermount3?|ping6?|traceroute6?(\\.iputils)?|dotlockfile|'
               'unix_chkpwd|pam_timestamp_check|mount\\.nfs|mount\\.cifs|userhelper|busybox|bbsuid|Xorg|staprun|'
               'newuidmap|newgidmap|mlocate|plocate|ssh-keysign|postdrop|postqueue|utempter|sg)|'
               '/usr/lib(exec)?/.*(ssh-keysign|dbus-daemon-launch-helper|polkit-agent-helper-1|snap-confine|'
               'Xorg\\.wrap|dmcrypt-get-device|utempter)')
_SEC_SUID = _script(
    'echo "== SUID/SGID files outside the usual list (root filesystem only)";',
    "s=$(find / -xdev -type f \\( -perm -4000 -o -perm -2000 \\) 2>/dev/null | grep -vxE '" + _USUAL_SUID + "' | sort);",
    "if [ -n \"$s\" ]; then echo \"WARN unusual SUID/SGID files: $(printf '%s\\n' \"$s\" | grep -c .)\"; printf '%s\\n' \"$s\" | head -n 100;",
    'else echo "OK only the usual SUID/SGID files"; fi;',
    'echo "== world-writable folders without the sticky bit";',
    "w=$(find / -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null | head -n 50);",
    'if [ -n "$w" ]; then echo "WARN world-writable folders without sticky bit:"; echo "$w"; else echo "OK none"; fi;',
    'echo "== world-writable files";',
    "f=$(find / -xdev -type f -perm -0002 2>/dev/null | head -n 50);",
    'if [ -n "$f" ]; then echo "WARN world-writable files:"; echo "$f"; else echo "OK none"; fi;',
    'echo "== files without an owner";',
    "o=$(find / -xdev \\( -nouser -o -nogroup \\) 2>/dev/null | head -n 50);",
    'if [ -n "$o" ]; then echo "WARN files without a known owner or group:"; echo "$o"; else echo "OK none"; fi',
)

_SEC_MAC = _script(
    'if command -v getenforce >/dev/null 2>&1; then m=$(getenforce 2>/dev/null);',
    'if [ "$m" = Enforcing ]; then echo "OK SELinux enforcing"; elif [ "$m" = Permissive ]; then echo "WARN SELinux permissive (logs only)"; else echo "WARN SELinux $m"; fi;',
    'sestatus 2>/dev/null | head -n 12;',
    'elif [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ]; then echo "OK AppArmor enabled";',
    "aa-status 2>/dev/null | grep -E 'profiles are (loaded|in enforce mode|in complain mode)|processes (are unconfined|have profiles)' || true;",
    'else echo "WARN no mandatory access control (neither SELinux nor AppArmor is active)"; fi',
)

_SEC_KERNEL = _script(
    'echo "== kernel hardening settings (recommended values after =)";',
    'for k in kernel.randomize_va_space=2 kernel.kptr_restrict=1,2 kernel.dmesg_restrict=1 kernel.yama.ptrace_scope=1,2,3',
    'fs.protected_hardlinks=1 fs.protected_symlinks=1 fs.suid_dumpable=0 net.ipv4.tcp_syncookies=1',
    'net.ipv4.conf.all.rp_filter=1,2 net.ipv4.conf.all.accept_redirects=0 net.ipv4.conf.all.send_redirects=0',
    'net.ipv4.conf.all.accept_source_route=0 net.ipv4.conf.all.log_martians=1 net.ipv4.icmp_echo_ignore_broadcasts=1',
    'net.ipv6.conf.all.accept_redirects=0 net.ipv4.ip_forward=0; do',
    'key=${{k%%=*}}; want=${{k#*=}}; v=$(sysctl -n "$key" 2>/dev/null);',
    'if [ -z "$v" ]; then echo "INFO $key not available";',
    "elif printf ',%s,' \"$want\" | grep -q \",$v,\"; then echo \"OK $key = $v\";",
    'elif [ "$key" = net.ipv4.ip_forward ]; then echo "INFO $key = $v (normal on Docker hosts and routers)";',
    'else echo "WARN $key = $v (recommended: $want)"; fi; done',
)

_SEC_FAILED_LOGINS = _script(
    'h={hours};',
    'if command -v journalctl >/dev/null 2>&1 && journalctl -q -n 1 >/dev/null 2>&1; then',
    'src="journal, last $h hours"; l=$(journalctl -q --no-pager --since "-${{h}}h" -t sshd -t sshd-session 2>/dev/null);',
    'else src=""; for f in /var/log/auth.log /var/log/secure /var/log/messages; do if [ -r "$f" ]; then src="$f, last 20000 lines"; l=$(tail -n 20000 "$f" | grep -E "sshd"); break; fi; done; fi;',
    'if [ -z "$src" ]; then echo "INFO no SSH log found (no journal, auth.log, secure or messages)"; exit 0; fi;',
    'echo "== source: $src";',
    "f=$(printf '%s\\n' \"$l\" | grep -E 'Failed password|Failed publickey|Invalid user|authentication failure|maximum authentication attempts');",
    "n=$(printf '%s\\n' \"$f\" | grep -c .); a=$(printf '%s\\n' \"$l\" | grep -cE 'Accepted (password|publickey|keyboard-interactive)');",
    'if [ "$n" -gt 100 ]; then echo "WARN failed SSH logins: $n"; else echo "INFO failed SSH logins: $n"; fi;',
    'echo "INFO successful SSH logins: $a";',
    'echo "== top source addresses of failures";',
    "printf '%s\\n' \"$f\" | grep -oE 'from [0-9a-fA-F:.]+' | awk '{{print $2}}' | sort | uniq -c | sort -rn | head -n 10;",
    'echo "== top user names tried";',
    "printf '%s\\n' \"$f\" | sed -nE 's/.*(Invalid user|Failed [a-z]+ for( invalid user)?) ([^ ]+) from.*/\\3/p' | sort | uniq -c | sort -rn | head -n 10;",
    'echo "== successful logins (latest 10)";',
    "printf '%s\\n' \"$l\" | grep -E 'Accepted (password|publickey|keyboard-interactive)' | tail -n 10;",
    'echo "== current sessions";',
    'who 2>/dev/null || echo "INFO who not available"',
)

_SEC_CRON = _script(
    'echo "== system crontab and cron.d (comments removed)";',
    "grep -HvE '^[[:space:]]*(#|$)' /etc/crontab /etc/cron.d/* 2>/dev/null || echo \"INFO none\";",
    'echo "== cron folders";',
    'ls -l /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/periodic 2>/dev/null;',
    'echo "== user crontabs";',
    'n=0; for f in /var/spool/cron/crontabs/* /var/spool/cron/*; do [ -f "$f" ] || continue; n=$((n+1));',
    "echo \"-- $f\"; grep -vE '^[[:space:]]*(#|$)' \"$f\"; done;",
    '[ "$n" -eq 0 ] && echo "INFO no user crontabs";',
    'echo "== cron files changed in the last 7 days";',
    'c=$(find /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron -type f -mtime -7 2>/dev/null);',
    'if [ -n "$c" ]; then echo "WARN recently changed:"; echo "$c"; else echo "OK none"; fi;',
    'echo "== systemd timers";',
    'systemctl list-timers --all --no-pager 2>/dev/null | head -n 30 || echo "INFO systemd not available"',
)

# One call: the most important check of each area, then a count of findings.
_SEC_AUDIT = _script(
    'o=$(',
    "getent passwd | awk -F: '$3 == 0 && $1 != \"root\" {{print \"FAIL users: UID 0 account\", $1; n++}} END {{if (!n) print \"OK users: only root has UID 0\"}}';",
    's=$(getent shadow 2>/dev/null); if [ -n "$s" ]; then',
    "printf '%s\\n' \"$s\" | awk -F: '$2 == \"\" {{print \"FAIL users: empty password for user\", $1; f++}} END {{if (!f) print \"OK users: no empty passwords\"}}';",
    'else echo "INFO users: password status not available"; fi;',
    'if command -v auditctl >/dev/null 2>&1; then',
    'r=$(auditctl -l 2>/dev/null | grep -vc "^No rules"); if [ "$r" -gt 0 ]; then echo "OK auditd: $r rules"; else echo "FAIL auditd: no rules loaded"; fi;',
    'else echo "FAIL auditd: not installed"; fi;',
    "ps -A -o comm= 2>/dev/null | grep -qxE 'rsyslogd|syslog-ng|syslogd|systemd-journal|systemd-journald' && echo 'OK logging: log daemon running' || echo 'FAIL logging: no log daemon running';",
    "if grep -hsqE '^[^#]*(@@?[^[:space:]]|omfwd|omrelp|target=)' /etc/rsyslog.conf /etc/rsyslog.d/*.conf || grep -hsqE '^[^#]*(network|tcp|udp)[[:space:]]*\\(' /etc/syslog-ng/syslog-ng.conf /etc/syslog-ng/conf.d/*.conf || ps -A -o args= 2>/dev/null | grep -qE '[s]yslogd .*-R' || [ \"$(systemctl is-active systemd-journal-upload 2>/dev/null)\" = active ];",
    "then echo 'OK logging: forwarded to a remote server'; else echo 'WARN logging: not forwarded'; fi;",
    "p=$({{ ss -tuln 2>/dev/null || netstat -tuln 2>/dev/null; }} | grep -oE '[:.](21|23|69|111|512|513|2049)[[:space:]]' | tr -d ' :.' | sort -u | tr '\\n' ' ');",
    'if [ -n "$p" ]; then echo "WARN services: risky ports listening: $p"; else echo "OK services: no telnet, ftp, tftp, rpcbind, r-services or nfs ports"; fi;',
    "c=$(sshd -T 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null); if [ -n \"$c\" ]; then printf '%s\\n' \"$c\" | awk '",
    '$1 == "permitrootlogin" {{print (($2 == "no") ? "OK" : "WARN"), "ssh: PermitRootLogin", $2}}; '
    '$1 == "passwordauthentication" {{print (($2 == "no") ? "OK" : "WARN"), "ssh: PasswordAuthentication", $2}}; '
    '$1 == "permitemptypasswords" {{print (($2 == "no") ? "OK" : "FAIL"), "ssh: PermitEmptyPasswords", $2}}' "'; "
    'else echo "INFO ssh: sshd -T not available"; fi;',
    'if command -v iptables-save >/dev/null 2>&1 && [ "$(iptables-save 2>/dev/null | grep -c \'^-A\')" -gt 0 ]; then echo "OK firewall: rules loaded";',
    'elif [ "$(systemctl is-active firewalld 2>/dev/null)" = active ] || [ "$(systemctl is-active ufw 2>/dev/null)" = active ] || [ "$(systemctl is-active nftables 2>/dev/null)" = active ]; then echo "OK firewall: service active";',
    'else echo "FAIL firewall: no rules and no firewall service"; fi;',
    'if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null)" = Enforcing ] || [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ]; then echo "OK mac: SELinux or AppArmor active"; else echo "WARN mac: no SELinux or AppArmor"; fi;',
    'if [ -f /var/run/reboot-required ]; then echo "WARN updates: reboot required"; else echo "OK updates: no reboot flagged"; fi;',
    'v=$(sysctl -n kernel.randomize_va_space 2>/dev/null); if [ "$v" = 2 ]; then echo "OK kernel: full ASLR"; else echo "WARN kernel: randomize_va_space=${{v:-unknown}}"; fi;',
    'if command -v mdatp >/dev/null 2>&1; then if [ "$(mdatp health --field healthy 2>/dev/null)" = true ] && '
    '[ "$(mdatp health --field real_time_protection_enabled 2>/dev/null | head -n 1 | cut -d" " -f1)" = true ]; '
    'then echo "OK defender: healthy, real-time protection on (details: security_defender)"; '
    'else echo "FAIL defender: not healthy or real-time protection off (details: security_defender)"; fi; fi',
    ');',
    "printf '%s\\n' \"$o\";",
    "echo \"== summary: $(printf '%s\\n' \"$o\" | grep -c '^FAIL') FAIL, $(printf '%s\\n' \"$o\" | grep -c '^WARN') WARN, $(printf '%s\\n' \"$o\" | grep -c '^OK') OK\"",
)

_AUDIT_NOTE = ' Read-only; runs as root. Lines start with OK, WARN, FAIL or INFO.'

SECURITY_ACTIONS = [
    dict(name='security_audit', title='Security audit summary', category='Security audit', use_sudo=True,
         timeout_seconds=90, command_template=_SEC_AUDIT,
         description='Quick security check of one server in one call: UID 0 accounts, empty passwords, auditd '
                     'rules, logging and forwarding, risky listening ports, SSH root and password login, '
                     'firewall, SELinux/AppArmor, pending reboot, ASLR; ends with a count of FAIL/WARN/OK. '
                     'Start here, then use the other security_* actions for details.' + _AUDIT_NOTE),
    dict(name='security_users', title='Local users and accounts', category='Security audit', use_sudo=True,
         command_template=_SEC_USERS,
         description='Accounts with a login shell, extra UID 0 accounts, sudo/wheel/admin group members, '
                     'accounts with an empty password, locked accounts, last logins. Password status is read '
                     'with getent shadow and only user names are printed, never password hashes.' + _AUDIT_NOTE),
    dict(name='security_password_policy', title='Password policy', category='Security audit', use_sudo=True,
         command_template=_SEC_PASSWORD_POLICY,
         description='Password ageing (login.defs), quality rules (pwquality), PAM lockout and history modules, '
                     'and password expiry of each user with a login shell.' + _AUDIT_NOTE),
    dict(name='security_auditd', title='Audit daemon (auditd)', category='Security audit', use_sudo=True,
         command_template=_SEC_AUDITD,
         description='Whether auditd is installed, running and enabled, how many rules are loaded, whether '
                     'changes to passwd/group/shadow/sudoers, time changes and logins are audited, and the '
                     'first 60 rules.' + _AUDIT_NOTE),
    dict(name='security_logging', title='Logging and log forwarding', category='Security audit', use_sudo=True,
         command_template=_SEC_LOGGING,
         description='Which log daemons run (rsyslog, syslog-ng, syslogd, journald), whether logs are forwarded '
                     'to a remote server and where to, journald storage settings, and log rotation.' + _AUDIT_NOTE),
    dict(name='security_insecure_services', title='Insecure services', category='Security audit', use_sudo=True,
         command_template=_SEC_INSECURE,
         description='Telnet, FTP, TFTP, rsh/rlogin/rexec, rpcbind/NFS, SNMP, NIS and X11: listening ports, '
                     'running services and processes, and installed packages.' + _AUDIT_NOTE),
    dict(name='security_ssh', title='SSH server settings', category='Security audit', use_sudo=True,
         command_template=_SEC_SSH,
         description='Effective sshd settings from sshd -T, checked against common hardening advice: root login, '
                     'password and empty-password login, MaxAuthTries, X11 forwarding, weak ciphers, MACs and key '
                     'exchange. Match blocks are not applied.' + _AUDIT_NOTE),
    dict(name='security_firewall', title='Firewall status', category='Security audit', use_sudo=True,
         command_template=_SEC_FIREWALL,
         description='Active firewall services (firewalld, ufw, nftables, iptables), chain policies and rule '
                     'counts from iptables-save. Rules managed only by nft are not listed, because the default '
                     'deny policy forbids the nft command.' + _AUDIT_NOTE),
    dict(name='security_updates', title='Pending security updates', category='Security audit', use_sudo=True,
         timeout_seconds=120, command_template=_SEC_UPDATES,
         description='Pending updates and security updates (apt, dnf/yum, zypper, apk) from the package lists as '
                     'they were last refreshed (nothing is refreshed or installed), and whether a reboot is '
                     'required.' + _AUDIT_NOTE),
    dict(name='security_suid_files', title='SUID and world-writable files', category='Security audit',
         use_sudo=True, timeout_seconds=180, command_template=_SEC_SUID,
         description='SUID/SGID programs outside the usual list, world-writable folders without the sticky bit, '
                     'world-writable files and files without an owner, on the root filesystem only. Can take '
                     'a minute on large disks.' + _AUDIT_NOTE),
    dict(name='security_mac', title='SELinux / AppArmor', category='Security audit', use_sudo=True,
         command_template=_SEC_MAC,
         description='Whether SELinux (and its mode) or AppArmor (and its profiles) is active.' + _AUDIT_NOTE),
    dict(name='security_kernel', title='Kernel hardening settings', category='Security audit', use_sudo=True,
         command_template=_SEC_KERNEL,
         description='Security-related sysctl values (ASLR, kernel pointer and dmesg restrictions, ptrace, '
                     'protected links, core dumps of SUID programs, SYN cookies, redirects, source routing, '
                     'reverse path filtering, IP forwarding) against recommended values.' + _AUDIT_NOTE),
    dict(name='security_failed_logins', title='Failed and successful SSH logins', category='Security audit',
         use_sudo=True, command_template=_SEC_FAILED_LOGINS,
         parameters=[{'name': 'hours', 'type': 'int', 'min': 1, 'max': 720, 'default': 24,
                      'description': 'How far back to look in the journal (hours)'}],
         description='Failed SSH logins with the top source addresses and user names tried, successful logins and '
                     'current sessions, from the journal or auth.log/secure/messages.' + _AUDIT_NOTE),
    dict(name='security_cron', title='Scheduled jobs (cron and timers)', category='Security audit', use_sudo=True,
         command_template=_SEC_CRON,
         description='System crontab and cron.d entries, cron folders, every user crontab, cron files changed in '
                     'the last 7 days and systemd timers. Reads the cron files directly (the crontab command is '
                     'denied by the default policy). Commands in crontabs can contain secrets: output is masked '
                     'like all output, but review who gets this action.' + _AUDIT_NOTE),
]

from ir_actions import IR_ACTIONS  # noqa: E402 (incident investigation, separate module)
from ops_actions import OPS_ACTIONS  # noqa: E402 (NGINX, agents, Defender, fleet configuration)
from checks_actions import CHECK_ACTIONS  # noqa: E402 (troubleshooting, hardening, more investigation)
from apps_actions import APP_ACTIONS  # noqa: E402 (Docker Swarm, Java, Python)

from more_actions import MORE_ACTIONS  # noqa: E402 (more troubleshooting, audits, investigation, containment)

STARTER_ACTIONS = (STARTER_ACTIONS + SECURITY_ACTIONS + IR_ACTIONS + OPS_ACTIONS + CHECK_ACTIONS + APP_ACTIONS
                   + MORE_ACTIONS)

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
