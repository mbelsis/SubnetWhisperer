"""
Safety check for compose files written by agents.

Running a compose file is running code as root: one `privileged: true` or a bind
mount of `/` gives a container full control of the host. A command deny list
cannot see that, so before an agent's new compose file replaces the current one
we list every setting that reaches outside the container and refuse the edit if
it adds any that the current file does not already have. Settings already in the
file stay allowed, so existing deployments keep working.

Pure module (no database, no network) so it can be tested exhaustively.
"""
import posixpath

import yaml

# Host namespace settings that break container isolation when set to "host"
_HOST_MODES = ('pid', 'ipc', 'userns_mode', 'uts', 'network_mode', 'cgroup')


class ComposeError(ValueError):
    """The content is not a usable compose file."""


def _load(text):
    try:
        data = yaml.safe_load(text) if text and text.strip() else {}
    except yaml.YAMLError as e:
        raise ComposeError(f'not valid YAML: {e}') from None
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ComposeError('a compose file must be a mapping (services: ...)')
    return data


def _local_path_ok(path):
    """A path that stays inside the project folder: relative, no '..', no variables, no ~."""
    if not isinstance(path, str) or not path:
        return False
    if path.startswith(('/', '~', '$')) or '$' in path or '\\' in path:
        return False
    normalized = posixpath.normpath(path)
    return normalized != '..' and not normalized.startswith('../')


def _bind_source(volume):
    """Host source of a service volume, or None for named volumes and anonymous volumes."""
    if isinstance(volume, str):
        parts = volume.split(':')
        if len(parts) == 1:
            return None  # anonymous volume ("/data")
        source = parts[0]
        # a named volume has no '/', '.', '~' or '$'
        if not source.startswith(('/', '.', '~', '$')) and '/' not in source and '$' not in source:
            return None
        return source
    if isinstance(volume, dict):
        if volume.get('type', 'volume') == 'bind' or (
                volume.get('type') is None and str(volume.get('source', '')).startswith(('/', '.', '~', '$'))):
            return str(volume.get('source', ''))
        return None
    return str(volume)


def risky_features(text):
    """The set of settings in a compose file that reach outside its containers."""
    data = _load(text)
    found = set()

    def check_file(kind, path):
        if path is not None and not _local_path_ok(str(path)):
            found.add(f"{kind}: {path}")

    for key in ('include', 'extends'):
        if data.get(key):
            found.add(f"top-level {key}")

    services = data.get('services') or {}
    if not isinstance(services, dict):
        raise ComposeError('services must be a mapping')
    for name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        where = f"service {name}"
        if svc.get('privileged') in (True, 'true', 'True'):
            found.add(f"{where}: privileged")
        for cap in svc.get('cap_add') or []:
            found.add(f"{where}: cap_add {cap}")
        for mode in _HOST_MODES:
            value = str(svc.get(mode, ''))
            if value == 'host' or value.startswith(('container:', 'service:')) and mode != 'network_mode':
                found.add(f"{where}: {mode} {value}")
        for device in svc.get('devices') or []:
            found.add(f"{where}: device {device}")
        for opt in svc.get('security_opt') or []:
            found.add(f"{where}: security_opt {opt}")
        if svc.get('cgroup_parent'):
            found.add(f"{where}: cgroup_parent")
        if svc.get('extends'):
            found.add(f"{where}: extends")
        for volume in svc.get('volumes') or []:
            source = _bind_source(volume)
            if source is not None and not _local_path_ok(source):
                found.add(f"{where}: bind mount {source}")
        for vol_from in svc.get('volumes_from') or []:
            found.add(f"{where}: volumes_from {vol_from}")
        env_files = svc.get('env_file')
        if isinstance(env_files, (str, dict)):
            env_files = [env_files]
        for env_file in env_files or []:
            check_file(f"{where}: env_file", env_file.get('path') if isinstance(env_file, dict) else env_file)
        build = svc.get('build')
        if isinstance(build, str):
            check_file(f"{where}: build context", build)
        elif isinstance(build, dict):
            check_file(f"{where}: build context", build.get('context', '.'))
            if build.get('dockerfile') is not None:
                check_file(f"{where}: dockerfile", build.get('dockerfile'))
            if build.get('additional_contexts'):
                found.add(f"{where}: build additional_contexts")

    for section in ('configs', 'secrets'):
        for name, item in (data.get(section) or {}).items():
            if isinstance(item, dict) and item.get('file') is not None:
                check_file(f"{section} {name} file", item['file'])
            if isinstance(item, dict) and item.get('environment'):
                found.add(f"{section} {name}: from environment {item['environment']}")
    for name, volume in (data.get('volumes') or {}).items():
        if isinstance(volume, dict) and isinstance(volume.get('driver_opts'), dict):
            device = volume['driver_opts'].get('device')
            if device is not None:
                found.add(f"volume {name}: driver_opts device {device}")
    return found


def new_risky_features(current_text, new_text):
    """Risky settings in new_text that current_text does not have (sorted). Raises ComposeError."""
    try:
        current = risky_features(current_text)
    except ComposeError:
        current = set()  # an unreadable current file grants nothing
    return sorted(risky_features(new_text) - current)
