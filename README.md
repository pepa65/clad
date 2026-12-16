# clad 0.4.1
**Declarative server configuration management — faster than Ansible, smarter than scripts**

* __Plan before applying, rollback when breaking, know when drifting__
* Repo: https://github.com/pepa65/clad
* Resurrection of: https://github.com/Grundlab/clad (no longer accessible)
* Crate [clad](https://crates.io/crates/clad) was yanked, this repo is published on crates.io as `clad_`
* Website: [clad.sh](https://clad.sh)
* Docs: [clad.sh/docs](https://clad.sh/docs)
* License:
  - [Business Source License 1.1](LICENSE): Free for production use
  - BUSL-1.1 Additional Use Grant: You may make production use of the Licensed Work, provided such use does not include offering the Licensed Work to third parties as a hosted or managed service, where the service provides users with access to any substantial set of the features or functionality of the Licensed Work.
  - Converts to `Apache-2.0` on 2031-04-06.
  - Only restriction: you cannot offer Clad as a hosted/managed service.

## Examples
`clad plan`:
```
Plan: 4 change(s):

  Host: web-1
    Role: base
      + Install nginx
      + Create dir: /opt/app
    Role: app
      + Write: /etc/app/config.yml
      ~ Restart: nginx
```

`clad apply`:
```
Applying to: web-1 (4 changes)
  [1/4] Install nginx ... changed
  [2/4] Create dir: /opt/app ... changed
  [3/4] Write: /etc/app/config.yml ... changed
  [4/4] Restart: nginx ... ok

Apply complete.
```

`clad drift`:
```
OK No drift detected - all hosts match declared state.
```

## Why Clad?
| | Ansible | Terraform | Clad |
|---|---|---|---|
| Plan before apply | `--check` (limited) | `terraform plan` | `clad plan` with saved plans |
| Automatic rollback | No | Partial (tainted) | Full LIFO rollback |
| Drift detection | No | `terraform plan` | `clad drift` |
| State tracking | Stateless | State file | SHA-256 hash comparison |
| Speed | Python + SSH fork per task | Provider-dependent | Rust + async SSH + batched commands |
| Dependencies | Python, pip, venv | Go binary | Single binary, zero deps |
| Import existing | N/A | `terraform import` | `clad import` (Ansible + Salt) |

## Quick Start
1. **Create state file** (`clad.yml`)
```yaml
hosts:
  web:
    address: "203.0.113.10"
    user: deploy
    roles:
      - base
      - app

roles:
  base:
    packages: [nginx, curl, jq]
    dirs:
      /opt/app: { owner: "deploy:deploy" }
      /opt/app/config: { owner: "deploy:deploy" }
    services:
      nginx: started

  app:
    templates:
      /etc/nginx/sites-enabled/app.conf:
        src: templates/app.nginx.tera
        notify: nginx
    files:
      /opt/app/config/settings.yml:
        content: |
          port: 8080
          log_level: info
        owner: "deploy:deploy"
```
2. **Preview changes**
```bash
clad plan
```
3. **Apply**
```bash
clad apply
```
4. **Check for drift later**
```bash
clad drift
```

## Shapes
Shapes eliminate repetition. Define a pattern once, use it for every service:
```yaml
shapes:
  rust_svc:
    binary: "/opt/bin/{{ name }}"
    user: app
    after: [postgresql]
    state: started

roles:
  services:
    services:
      api-gateway:  { shape: rust_svc, port: 3020, env_suffix: gateway }
      user-service: { shape: rust_svc, port: 3021, env_suffix: users }
      billing:      { shape: rust_svc, port: 3022, env_suffix: billing }
```

Three services, three lines. Each gets a binary deploy, systemd unit, and service management.

## Import from Ansible or Salt
Migrate without rewriting:
```bash
# Ansible
clad import ./ansible-playbooks/
# Salt
clad import ./salt-states/

# Output:
#   clad-state/clad.yml      - converted config
#   clad-state/roles/         - one file per role
#   clad-state/MIGRATION.md   - what converted, what needs manual review
```

Clad auto-detects the source format, converts tasks to native Clad actions, and generates a migration report listing what needs attention.

## Commands
| Command | Description |
|---------|-------------|
| `clad plan` | Show what would change (no SSH mutations) |
| `clad plan --out plan.json` | Save plan for later apply |
| `clad apply` | Apply changes to all hosts |
| `clad apply --plan-file plan.json` | Apply from saved plan |
| `clad drift` | Detect configuration drift (read-only) |
| `clad check` | Validate config syntax and types |
| `clad version` | Print the version (same as `clad --version`) |
| `clad status` | Show host uptime, memory, disk, service states |
| `clad import <path>` | Import Ansible or SaltStack configs |

### Filters
```bash
clad --host web-1 plan        # Single host
clad --role base apply        # Single role
clad --tag deploy plan        # By tag
clad --task "nginx" drift     # By task name
```

## Features
- **Plan/Apply** - Terraform-style workflow for server configuration
- **Automatic rollback** - LIFO rollback on any task failure
- **Drift detection** - Compare declared state against actual servers
- **Parallel execution** - Multiple hosts applied simultaneously
- **Batched SSH** - Package, service, and file checks in minimal round-trips
- **Shapes** - Reusable service patterns (define once, apply many)
- **Ansible import** - Convert playbooks with 22 module mappings
- **Salt import** - Convert .sls states with 20 function mappings
- **Vault decryption** - Native Ansible Vault support
- **Saved plans** - JSON plan files for review and CI/CD
- **Audit log** - Structured JSONL at `.clad/audit.jsonl`
- **Lock files** - Prevent concurrent applies to the same host
- **SSH retry** - Exponential backoff on connection failures
- **Tag filtering** - Scope operations to tagged resources
- **Graceful shutdown** - Ctrl+C triggers rollback, not corruption

## Supported Actions
| Action | Plan Check | Apply |
|--------|-----------|-------|
| Package install/remove | `dpkg -s` | `apt-get install/remove` |
| Service start/stop/enable | `systemctl is-active/is-enabled` | `systemctl start/stop/enable` |
| File write (static) | SHA-256 hash compare | Upload + mv |
| File write (template) | Render + SHA-256 | Render + upload |
| File write (inline) | SHA-256 hash compare | Upload content |
| Directory create/remove | `test -d` | `mkdir -p` / `rm -rf` |
| User create/remove | `id -u` | `useradd` / `userdel` |
| Group create | `getent group` | `groupadd` |
| Binary deploy | SHA-256 hash compare | Upload + `chmod 755` + `.prev` backup |
| Systemd unit | SHA-256 + `daemon-reload` | Write unit + reload |
| Env file | Content diff | Write sorted key=value |
| Line in file | `grep -qF` | `tee -a` or `sed` |
| Cron job | `crontab -l \| grep` | `crontab` add/remove |
| Sysctl | `sysctl -n` compare | `sysctl -w` + persist |
| Apt repo | `test -f sources.list.d/` | Write repo + `apt-get update` |
| Git clone | `test -d .git` | `git clone --depth 1` |
| Archive extract | `test -d dest` | `tar xzf` / `unzip` |
| Command (with guard) | `unless` condition | `sudo cmd` |
| Wait for port/command | `ss -tln` / command check | Poll with timeout |
| Firewall rule | `nft list` grep | `nft add rule` |

## Configuration Reference
```yaml
# clad.yml

hosts:
  hostname:
    address: "1.2.3.4"       # SSH address
    user: deploy              # SSH user (default: current user)
    port: 22                  # SSH port (default: 22)
    ssh_key: ~/.ssh/id_ed25519  # Key path (default: ~/.ssh/id_ed25519)
    roles: [base, app]        # Roles to apply

vars:
  key: value                  # Global variables (available in templates)

vars_files:
  - secrets.yml               # Load variables from file

shapes:
  name:
    binary: "/path/{{ name }}" # Binary source pattern
    user: app                  # Service user
    after: [dep1, dep2]        # systemd After= dependencies
    state: started             # Service desired state
    unit_template: tpl.tera    # Custom unit template (optional)

roles:
  role_name:
    tags: [deploy]             # Tags for filtering
    depends_on: [other_role]   # Role ordering

    packages: [nginx, curl]    # Or: { nginx: present, old-pkg: absent }
    users:
      app: { system: true, shell: /bin/bash, home: /opt/app }
    groups: [docker]
    dirs:
      /opt/app: { owner: "app:app", mode: "0755" }
    files:
      /etc/config: { src: files/config, mode: "0644" }
    templates:
      /etc/nginx/app.conf: { src: templates/app.tera, notify: nginx }
    env_files:
      /etc/app/runtime.env: { vars: { KEY: value }, owner: "app:app" }
    binaries:
      /opt/bin/app: { src: ./target/release/app, notify: app }
    services:
      nginx: started
      app: { shape: my_shape, port: 8080 }
    crons:
      cleanup: { job: "find /tmp -mtime +7 -delete", hour: "3" }
    sysctl:
      net.core.somaxconn: "4096"
    tasks:                     # Escape hatch for anything not covered above
      - name: Custom step
        module: command
        cmd: echo hello
```

## Usage
```
clad 0.4.1 - Declarative server configuration management — plan, apply, rollback
Usage: clad [OPTIONS] <COMMAND>
Commands:
  version  Print the installed version
  plan     Show what would change without applying
  apply    Apply changes to hosts
  check    Validate config file (syntax + type safety)
  status   Show current state of a host
  drift    Detect drift — compare declared state against actual server state
  import   Import from Ansible or SaltStack and convert to Clad format
  login    Authenticate CLI with clad.sh control plane
  push     Push last apply/plan result to clad.sh audit log
  help     Print this message or the help of the given subcommand(s)

Options:
  -c, --config <CONFIG>
          Path to the state file (default: clad.yml) [default: clad.yml]
      --dry-run
          Only show what would change, don't apply
      --host <HOST>
          Limit to specific host
      --role <ROLE>
          Limit to specific role
  -t, --task <TASK>
          Limit to specific task by name
      --tag <TAG>
          Limit to tasks with this tag
      --vault-password-file <VAULT_PASSWORD_FILE>
          Path to vault password file (for ansible-vault encrypted vars)
  -h, --help
          Print help
  -V, --version
          Print version
```
