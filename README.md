# KESTREL + FORANG

Self-hosted offensive-security stack combining two engines behind one domain:

| Layer | Engine | Port (loopback) | Public path |
|---|---|---|---|
| Stealth / pentest | **Kestrel** | `8787` | `/` |
| C2 / post-exploitation | **Forang** (`F0ran9/forang`) | `8789` | `/c2/` |
| Bridge | **artex-bridge** (`artex_bridge.py`) | `8799` | internal only |
| Portal | static page | — | `/portal/` |
| Database | PostgreSQL 16 | `5432` | internal only |

```
browser ──▶ nginx :80 ──┬── /        ──▶ Kestrel 127.0.0.1:8787
                        ├── /c2/     ──▶ static export (Forang UI)
                        ├── /c2/api/ ──▶ Forang 127.0.0.1:8789
                        └── /portal/ ──▶ /var/www/artex-portal

artex-bridge ── poll Kestrel DB ──▶ POST /api/bridge/handoff ──▶ Forang (PAUSED task)
             └─ mirrors footholds, findings and LLM profiles
```

## What this stack adds

Neither upstream project ships the integration:

- **Paused handoff**: every Kestrel foothold is converted into a Forang task that is
  created **paused**. The operator must press *Resume*; nothing executes automatically.
- **Single sign-on**: logging into Kestrel creates the C2 session with the same password.
- **Unified entry point**: nginx routes `/`, `/c2/` and `/portal/` from one origin, so
  localStorage/cookies are shared and cross-app links work.
- **English UI** for the Forang frontend (upstream is Chinese).
- **Cross-app navigation**: Kestrel sidebar links straight to the C2 console.
- **LLM mirroring**: Kestrel's LLM profiles are the source of truth and are synced
  into Forang (Ollama profiles are mapped to the OpenAI-compatible endpoint).

Kestrel itself is a separate stealth engine (not derived from ARTEX). The
Forang fork adds a full C2 layer on top of the ARTEX codebase
(`webshell_targets`, `c2_graph_*`, `carrier_*`, `batch_campaigns`, `pocs`,
AntSword/Behinder/Godzilla-compatible endpoints, ...).

## Requirements

- Ubuntu **24.04 LTS**, `x86_64`
- root (or `sudo`)
- ~1.2 GB free disk
- No Go/Node toolchain needed: the binaries are static, stripped `linux/amd64`
  builds and the web UI is shipped as a static export.

## Install

```bash
git clone https://github.com/brunoalex55/KESTREL-FORANG.git
cd KESTREL-FORANG
sudo ./install.sh
```

The installer is **idempotent**. Re-running it upgrades binaries, web assets and
configs while preserving the database, `jwt.key` and existing secrets.

Options:

```bash
sudo ./install.sh --check          # validate files, arch, disk; change nothing
sudo ./install.sh --reset-conf     # regenerate DB passwords + bridge token
sudo ARTEX_ADMIN_PASSWORD='...' ./install.sh
```

### What it does

1. Installs `postgresql`, `nginx`, `python3`, `python3-psycopg2`,
   `python3-cryptography`, `python3-bcrypt`.
2. Creates `/opt/artex/{bin,config,data,bridge}`, `/var/www/artex-portal`.
3. Generates and stores secrets:
   - `config/kestrel.json`, `config/forang.json` — DB credentials (mode 0644);
   - `config/bridge.env` — DB DSNs + handoff token (mode 0600);
   - `bin/jwt.key` — 32-byte signing/encryption key shared by both engines (0600).
4. Creates PostgreSQL roles and databases `kestrel` and `forang`
   (the engines create their own schema on first start).
5. Installs binaries and unpacks the Forang web export to
   `/opt/artex/forang/web/out` (`/c2` is a symlink to it).
6. Installs and starts the three systemd units.
7. Seeds the admin password **only when both databases are uninitialized**
   (shared by Kestrel and Forang) and writes it to
   `/opt/artex/config/admin-password.txt` (0600).
8. Installs the nginx site and the portal, then runs health checks.

## First access

Open `http://<server-ip>/` and log in with username `KESTREL` + the password
printed by the installer. The same password works for the C2 engine
(`FORANG` at `/c2/`) and on the portal (`/portal/`).

If the installer found an already-initialized instance, it does **not** touch
the password; the existing one is kept.

To change it later, change it in **both** UIs (Kestrel menu and C2 account
menu) so the single sign-on keeps working.

## Operations

```bash
systemctl status kestrel forang artex-bridge nginx
journalctl -u forang -n 100 --no-pager
systemctl restart kestrel forang artex-bridge

# bridge stats (loopback only)
curl -s http://127.0.0.1:8799/
```

### Verify the paused-handoff gate

```bash
# 1. bridge created a task
sudo -u postgres psql -d forang -c \
  "select id,status,paused,first_run_at from tasks order by id desc limit 5"

# expected: status=created, paused=t, first_run_at=NULL until Resume is pressed
```

### Backup

```bash
sudo -u postgres pg_dump -Fc kestrel > kestrel.dump
sudo -u postgres pg_dump -Fc forang  > forang.dump
sudo tar -czf artex-state.tgz /opt/artex/config /opt/artex/bin/jwt.key /opt/artex/data
```

### Restore

```bash
sudo systemctl stop kestrel forang artex-bridge
sudo -u postgres createdb -O kestrel kestrel   # if missing
sudo -u postgres pg_restore -d kestrel --clean --if-exists kestrel.dump
sudo -u postgres pg_restore -d forang  --clean --if-exists forang.dump
sudo tar -xzf artex-state.tgz -C /
sudo ./install.sh            # rewrites config/units, preserves data
```

`jwt.key` must be restored together with the databases: it encrypts the
foothold secrets and credentials stored there. Without it, imported sessions
cannot be decrypted.

### Upgrade

```bash
cd KESTREL-FORANG && git pull
sudo ./install.sh
```

## Layout

```
install.sh                     installer (this is the only entry point)
artifacts/kestrel              static binary, amd64
artifacts/forang               static binary, amd64
artifacts/forang-web.tar.gz    static web export for /c2
artifacts/skills.tar.gz        agent skills for both engines
bridge/artex_bridge.py         handoff / mirror daemon
configs/nginx/artex.conf       reverse proxy + /c2 static
configs/systemd/*.service      three units
configs/portal/index.html      landing page with single-password login
src/forang-src.tar.gz          full Forang source tree (this exact build)
src/kestrel-src.tar.gz         full Kestrel source tree (this exact build)
patches/                       changes vs. upstream (see MANIFEST.txt)
CHECKSUMS.txt                  sha256 of artifacts (verified by install.sh)
```

## Source code

The repository ships the **complete source trees** used to build both binaries:

```bash
tar -xzf src/forang-src.tar.gz     # -> forang/  (Go + next.js + webui dist)
tar -xzf src/kestrel-src.tar.gz    # -> kestrel/ (Go + next.js + webui dist)
```

They are working-tree snapshots: `node_modules/`, `.next/`, `web/out/` and
`.git` are omitted because they are generated. Everything needed for a rebuild
is present, including `server/webui/dist` (embedded with `go:embed`) and the
build scripts. `web/src.zh.bak/` (Forang) is the pre-translation copy kept for
reference.

For provenance, the same delta is also stored as diffs against the upstream
commits:

```bash
git clone https://github.com/F0ran9/forang.git && cd forang
git checkout 10a8269f32b7cb63c40e5e38562057b75643c352
git apply --binary /path/to/patches/forang.patch
cp -r /path/to/patches/forang-untracked/. .
```

Use `git apply --binary`: one file (`web/src/components/exploration-graph.tsx`)
contains NUL bytes and is treated as binary by Git.

Rebuild on any machine (not on the server):

```bash
# Forang (Go 1.26+). The snapshot already has server/webui/dist, so Node is
# only needed when you want to rebuild the frontend as well.
ARTEX_SKIP_FRONTEND=1 ./build.sh

# Kestrel (Go 1.26+)
KESTREL_SKIP_FRONTEND=1 ./build.sh

# full rebuild including the frontend (Node 20+): omit SKIP_FRONTEND
```

`MANIFEST.txt` records the upstream commits and the sha256 of both snapshots.

## Security notes

- PostgreSQL, both engines and the bridge listen on **127.0.0.1 only**.
  Only nginx is public.
- There is **no TLS** in this setup. Put the host behind a VPN, or terminate
  TLS in front of it (Caddy/Traefik/Cloudflare Tunnel). Do not expose port 80
  to the open internet if you can avoid it.
- The bridge token (`bridge.env`) authenticates the handoff endpoint, and the
  endpoint additionally requires a loopback source address.
- Forang's consent record is enforced at login; the portal/SSO flow shows it
  on first use.
- This is offensive security tooling. Use it only against systems you are
  explicitly authorized to test.

## Provenance

| Component | Upstream | Commit |
|---|---|---|
| Forang | `F0ran9/forang` | `10a8269f32b7cb63c40e5e38562057b75643c352` |
| Kestrel | `blackfoxxx/kestrel` | `5db847385d05569532ac91d237e6a206f56e9540` |

Local changes are stored as unified diffs plus untracked files under
`patches/`; `MANIFEST.txt` lists the exact counts and the files involved.
