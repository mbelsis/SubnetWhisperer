"""Getting root on a host: the privilege method of a credential set.

  sudo   sudo -n (passwordless) or sudo -S with the password on stdin (the default)
  dzdo   Centrify DirectAuthorize; same pattern as sudo
  doas   doas -n: passwordless rules only (doas reads a password from a terminal only)
  su     su root -c with the ROOT password, typed into a pseudo-terminal because su does not read
         the password from stdin. The password is sent once, after su's prompt, and never
         logged; output of the command comes back with stderr merged (one terminal).
  none   never: actions that need root are refused; scans run their 'sudo' lines as the user

The stored "sudo password" of a credential set is the method's password (the root password
for su). All calls go through ssh_utils (run_command, check_sudo) so tests can fake them.
"""
import re
import shlex
import time

METHODS = ('sudo', 'dzdo', 'doas', 'su', 'none')
LABELS = {
    'sudo': 'sudo',
    'dzdo': 'dzdo (Centrify)',
    'doas': 'doas (passwordless rules only)',
    'su': 'su with the root password',
    'none': 'none: no root access',
}
PASSWORD_LABELS = {'sudo': 'Sudo password', 'dzdo': 'dzdo password', 'su': 'Root password'}
NO_ROOT = "this host's credentials have no root access (privilege method: none)"

_SUDO_LIKE = {'sudo': ('sudo -n', "sudo -k -S -p ''"), 'dzdo': ('dzdo -n', "dzdo -k -S -p ''")}
# su prompts: English is forced with LC_ALL=C; a few translations in case su ignores it
_PROMPT_RE = re.compile(r'(?i)(password|passwort|mot de passe|contrase(n|ñ)a|wachtwoord|senha)[^\n:]*:\s*$')
_SU_FAILED_RE = re.compile(r'(?i)authentication failure|incorrect password|sorry|permission denied')
SU_PROMPT_TIMEOUT = 15


def normalize(method):
    return method if method in METHODS else 'sudo'


class Root:
    """How to run commands as root on one open SSH connection."""

    def __init__(self, client, method, password=None):
        self.client = client
        self.method = normalize(method)
        self.password = password or None
        self.checked = False
        self.available = False
        self.needs_password = False
        self.reason = None

    # -- checking -------------------------------------------------------------

    def check(self, timeout=None):
        """Find out whether root works. Returns True/False; self.reason says why not."""
        import ssh_utils
        timeout = timeout or ssh_utils.SSH_INFO_COMMAND_TIMEOUT
        self.checked = True
        if self.method == 'none':
            self.available, self.reason = False, NO_ROOT
        elif self.method == 'sudo':
            self.available, self.needs_password = ssh_utils.check_sudo(self.client, self.password)
        elif self.method == 'dzdo':
            if ssh_utils.run_command(self.client, 'dzdo -n true', timeout=timeout)['exit_status'] == 0:
                self.available, self.needs_password = True, False
            elif self.password:
                res = ssh_utils.run_command(self.client, f"{_SUDO_LIKE['dzdo'][1]} true", timeout=timeout,
                                            stdin_data=self.password + "\n")
                self.available, self.needs_password = res['exit_status'] == 0, True
        elif self.method == 'doas':
            self.available = ssh_utils.run_command(self.client, 'doas -n true', timeout=timeout)['exit_status'] == 0
        elif self.method == 'su':
            if not self.password:
                self.reason = 'su needs the root password, and this credential set has none'
            else:
                res = run_su(self.client, 'true', self.password, timeout)
                self.available = res['exit_status'] == 0
                if not self.available:
                    self.reason = res.get('error') or 'su failed'
        if not self.available and not self.reason:
            self.reason = {'sudo': 'sudo is not available for this account (or the sudo password is wrong)',
                           'dzdo': 'dzdo is not available for this account (or the password is wrong)',
                           'doas': 'doas has no passwordless rule for this account (doas -n failed)'
                           }.get(self.method, 'root access failed')
        return self.available

    # -- running ----------------------------------------------------------------

    def wrap(self, command):
        """The command line as it runs (for display; the su form shows no password)."""
        quoted = shlex.quote(command)
        if self.method in _SUDO_LIKE:
            return f"{_SUDO_LIKE[self.method][1 if self.needs_password else 0]} sh -c {quoted}"
        if self.method == 'doas':
            return f"doas -n sh -c {quoted}"
        if self.method == 'su':
            return f"su root -c {quoted}"
        return command

    def run(self, command, stdin_text=None, timeout=None, max_bytes=None):
        """Run `command` as root. Returns the run_command result dict."""
        import ssh_utils
        if not self.checked:
            self.check()
        if not self.available:
            raise PermissionError(self.reason or NO_ROOT)
        if self.method == 'su':
            if stdin_text:
                command = _with_stdin_file(self.client, command, stdin_text)
            return run_su(self.client, command, self.password, timeout or ssh_utils.SSH_COMMAND_TIMEOUT, max_bytes)
        stdin = (self.password + "\n" if self.method in _SUDO_LIKE and self.needs_password else '') + (stdin_text or '')
        return ssh_utils.run_command(self.client, self.wrap(command), timeout=timeout, stdin_data=stdin or None,
                                     max_bytes=max_bytes)


def _with_stdin_file(client, command, stdin_text):
    """su has no free stdin (the terminal carries the password): put the input in a private
    temporary file of the login user, and let the root command read it from there."""
    import ssh_utils
    res = ssh_utils.run_command(client, 'umask 077; f=$(mktemp) && cat > "$f" && printf %s "$f"',
                                stdin_data=stdin_text)
    path = res['stdout'].strip()
    if res['exit_status'] != 0 or not path.startswith('/'):
        raise RuntimeError('could not pass the input to su (mktemp failed)')
    quoted = shlex.quote(path)
    return f"sh -c {shlex.quote(command)} < {quoted}; rc=$?; rm -f -- {quoted}; exit $rc"


def run_su(client, command, password, timeout, max_bytes=None):
    """Run `command` as root with su and the root password, through a pseudo-terminal."""
    import ssh_utils
    max_bytes = max_bytes or ssh_utils.MAX_OUTPUT_BYTES
    transport = client.get_transport()
    if transport is None or not transport.is_active():
        raise ssh_utils.paramiko.SSHException("SSH transport is not available")
    chan = transport.open_session(timeout=ssh_utils.SSH_CONNECT_TIMEOUT)
    result = {'exit_status': -1, 'stdout': '', 'stderr': '', 'timed_out': False}
    try:
        chan.get_pty(term='dumb', width=1000, height=50)
        chan.exec_command(f"LC_ALL=C LANG=C su root -c {shlex.quote(command)}")
        start = time.monotonic()
        buf, sent_at, truncated = bytearray(), None, False
        while True:
            if chan.recv_ready():
                data = chan.recv(65536)
                room = max_bytes - len(buf)
                buf.extend(data[:max(room, 0)])
                truncated = truncated or len(data) > max(room, 0)
            elif chan.exit_status_ready():
                break
            else:
                time.sleep(0.02)
            if sent_at is None:
                if _PROMPT_RE.search(buf[-200:].decode('utf-8', 'replace')):
                    chan.sendall((password + "\n").encode('utf-8'))
                    sent_at = len(buf)
                elif time.monotonic() - start > SU_PROMPT_TIMEOUT or chan.exit_status_ready():
                    result['error'] = 'su did not ask for the root password (is su installed and allowed?)'
                    return result
            if time.monotonic() - start > timeout:
                result['timed_out'] = True
                result['stderr'] = f'[timed out after {timeout} seconds]'
                return result
        while chan.recv_ready():
            buf.extend(chan.recv(65536)[:max(max_bytes - len(buf), 0)])
        status = chan.recv_exit_status()
        text = bytes(buf[sent_at:]).decode('utf-8', 'replace').replace('\r\n', '\n').lstrip('\n')
        if truncated:
            text += f"\n[output truncated at {max_bytes} bytes]"
        result.update(exit_status=status, stdout=text)
        if status != 0 and _SU_FAILED_RE.search(text[:300]) and len(text) < 300:
            result['error'] = 'su refused the root password'
        return result
    finally:
        chan.close()
