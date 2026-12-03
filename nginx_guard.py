"""
Safety check for nginx configuration files written by agents.

The nginx master process runs as root, and some directives reach outside the web
server: loading modules, running embedded code, writing log or temporary files
anywhere on disk (a log written to /etc/cron.d/ is a root cron job), serving
system folders over HTTP, or forwarding requests to the Docker socket. Before an
agent's new file replaces the current one, every such setting is listed and the
edit is refused if it adds one that the current file does not already have.
`nginx -t` on the server checks everything else.

Pure module (no database, no network) so it can be tested exhaustively.
"""
import posixpath
import re


class NginxError(ValueError):
    """The content cannot be read as an nginx configuration."""


_SENSITIVE_ROOTS = ('/etc', '/root', '/home', '/proc', '/sys', '/boot', '/dev', '/var/lib', '/var/log',
                    '/run', '/var/run', '/var/spool', '/var/backups', '/var/mail', '/usr/lib', '/lib')
_LOG_OK = ('off', 'stderr', '/dev/null', '/dev/stderr', '/dev/stdout')
_RUNTIME_PREFIXES = ('/var/lib/nginx/', '/var/cache/nginx/', '/run/', '/var/run/', '/tmp/nginx')
_SOCKET_RE = re.compile(r'unix:.*(docker|containerd|podman|crio|cri-o|kubelet|libvirt|snapd)', re.I)
_PASS_DIRECTIVES = ('proxy_pass', 'fastcgi_pass', 'uwsgi_pass', 'scgi_pass', 'grpc_pass', 'memcached_pass')


def _tokens(text):
    """Words, quoted strings and the characters { } ; with comments removed."""
    tokens, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
        elif c == '#':
            while i < n and text[i] != '\n':
                i += 1
        elif c in '{};':
            tokens.append(c)
            i += 1
        elif c in '"\'':
            j = i + 1
            buf = []
            while j < n and text[j] != c:
                if text[j] == '\\' and j + 1 < n:
                    j += 1
                buf.append(text[j])
                j += 1
            if j >= n:
                raise NginxError('unterminated quoted string')
            tokens.append(''.join(buf))
            i = j + 1
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in '{};':
                if text[j] == '\\' and j + 1 < n:
                    j += 1
                j += 1
            tokens.append(text[i:j])
            i = j
    return tokens


def directives(text):
    """(context path, name, args) for every directive. Raises NginxError on unbalanced blocks."""
    out, stack, current = [], [], []
    for tok in _tokens(text or ''):
        if tok == ';':
            if current:
                out.append(('/'.join(stack), current[0], current[1:]))
            current = []
        elif tok == '{':
            if not current:
                raise NginxError("'{' without a directive name")
            out.append(('/'.join(stack), current[0], current[1:]))
            stack.append(current[0])
            current = []
        elif tok == '}':
            if current:
                raise NginxError(f"missing ';' after {current[0]}")
            if not stack:
                raise NginxError("unexpected '}'")
            stack.pop()
        else:
            current.append(tok)
    if current:
        raise NginxError(f"missing ';' after {current[0]}")
    if stack:
        raise NginxError("missing '}'")
    return out


def _sensitive(path):
    norm = posixpath.normpath(path)
    return norm == '/' or any(norm == p or norm.startswith(p + '/') for p in _SENSITIVE_ROOTS)


# Directives that run embedded code. Their block bodies are Lua/Perl/JS, not nginx
# syntax, so they are found with a scan before parsing.
_CODE_DIRECTIVE_RE = re.compile(r'(?:^|[{;])\s*((?:[a-z_]*lua[a-z_]*|perl[a-z_]*|js_[a-z_]+))(?=[\s{;])', re.M)


def risky_features(text):
    """Settings that reach outside the web server, as short descriptions."""
    uncommented = '\n'.join(line.split('#', 1)[0] for line in (text or '').splitlines())
    found = {f'{m} (runs code inside nginx)' for m in _CODE_DIRECTIVE_RE.findall(uncommented)}
    try:
        parsed = directives(text)
    except NginxError:
        if found:
            return found
        raise
    for context, name, args in parsed:
        first = args[0] if args else ''
        if name == 'load_module':
            found.add(f'load_module {first}')
        elif name == 'user' and first in ('root', '0'):
            found.add('user root')
        elif name.startswith(('perl', 'js_')) or 'lua' in name:
            found.add(f'{name} (runs code inside nginx)')
        elif name == 'include':
            norm = posixpath.normpath(first) if first.startswith('/') else first
            if first.startswith('/') and not norm.startswith('/etc/nginx/'):
                found.add(f'include {first} (outside /etc/nginx/)')
            elif '..' in first.split('/') or '$' in first:
                found.add(f'include {first}')
        elif name in ('access_log', 'error_log'):
            if first in _LOG_OK or first.startswith(('syslog:', 'memory:')):
                continue
            norm = posixpath.normpath(first) if first.startswith('/') else ''
            if '$' in first or not norm.startswith('/var/log/'):
                found.add(f'{name} {first} (logs must stay under /var/log/)')
        elif name.endswith('_temp_path') or name in ('pid', 'working_directory', 'lock_file'):
            norm = posixpath.normpath(first) if first.startswith('/') else ''
            if not norm or '$' in first or not (norm + '/').startswith(_RUNTIME_PREFIXES):
                found.add(f'{name} {first}')
        elif name in ('root', 'alias'):
            if first.startswith('$'):
                found.add(f'{name} {first} (folder from a variable)')
            elif first.startswith('/'):
                base = first.split('$', 1)[0]
                if _sensitive(base.rstrip('/') or '/'):
                    found.add(f'{name} {first} (serves a system folder)')
        elif name in _PASS_DIRECTIVES or (name == 'server' and context.endswith('upstream')):
            if _SOCKET_RE.search(first):
                found.add(f'{name} {first} (container or system socket)')
    return found


def new_risky_features(current_text, new_text):
    """Risky settings in new_text that current_text does not have (sorted). Raises NginxError."""
    try:
        current = risky_features(current_text)
    except NginxError:
        current = set()  # an unreadable current file grants nothing
    return sorted(risky_features(new_text) - current)
