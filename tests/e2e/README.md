# End-to-end test: agent access

`run.sh` builds a small lab with Docker Compose, configures agent access through the web UI
(admin, credentials, hosts, groups, actions, grants, deny policy) and then acts as an AI agent
over MCP: about 330 checks covering the built-in actions, bulk runs, the deny policy, the
investigation analysis, the protections for changes (staged rollout, verification, kill switch,
one change per host), containment, refusals and logging. It runs in CI on every push and pull request
(`.github/workflows/tests.yml`).

```bash
uv sync                      # the test uses the project's dependencies (mcp, httpx2, cryptography)
tests/e2e/run.sh             # about 20 minutes; prints "N/N checks passed"
KEEP=1 tests/e2e/run.sh      # keep the lab running afterwards
```

Needs Docker with Compose v2, and free local ports 5088, 8788, 18088, 18089, 13128 and the
network 172.30.98.0/24. Results and logs go to `tests/e2e/run/` (ignored by git).

## The lab

| Host | Address | What it is for |
|---|---|---|
| web, mcp | .5, .6 | the app under test, built from this repository |
| target | .10 | Alpine; a log with a fake secret and a prompt injection |
| dind | .11 | Docker host with healthy, unhealthy and crashed containers |
| debian, deb2, deb3, deb4 | .12 to .15 | Debian 12: nginx, rsyslog, chrony, a fake Wazuh agent and Microsoft Defender; **deb3 carries planted, harmless signs of a break-in** for the investigation tests |
| db | .18 | Debian 12 with PostgreSQL, MariaDB and Redis, for the database health checks |
| rocky | .16 | Rocky Linux 9: dnf, Apache with mod_ssl, a local package mirror |
| centos7 | .17 | CentOS 7: classic yum |
| squid | | forward proxy, used by the VM tests |

Nothing in the lab is real: the "attacker" key, the Wazuh agent and Defender are fakes, and the
mirrors `old-mirror.invalid` do not exist on purpose. Certificates and private keys are created
when each container starts; none are stored in the repository. The app's admin password,
encryption key and session secret are generated for every run (`tests/e2e/.env`, ignored by
git). The lab hosts' `ops` user has a fixed lab-only password, written in the Dockerfiles.

## Optional: Ubuntu 24.04 and Rocky 9 VMs

Real systemd, systemd-resolved, NetworkManager, chrony and **SELinux enforcing** cannot be tested
in containers. With VirtualBox and Vagrant:

```bash
cd tests/e2e/vms && vagrant up            # once; about 10 minutes
E2E_VMS=1 tests/e2e/run.sh                # adds about 55 checks on the VMs
```

The lab containers reach the VMs' forwarded SSH ports through the Docker host
(`host.docker.internal` on Docker Desktop; set `E2E_VM_HOST` to the address otherwise), and the
VMs reach the lab's mirrors and proxy through VirtualBox NAT (`10.0.2.2`). The test puts the VMs
back to their starting state at the end, so it can be repeated. Stop them with `vagrant halt`.

## Adding checks

`e2e_agents.py` is one script, in the order an admin and an agent would work. Use `one(host,
action, params)` and `bulk(action, params, hosts)` to run actions through MCP, `sh_in(service,
cmd)` to prepare or inspect a lab container directly, and `check(name, ok, detail)` to record a
result. Leave a lab host as you found it when a later check depends on it.
