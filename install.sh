#!/usr/bin/env bash
# =============================================================================
#  KESTREL + FORANG (ARTEX stack) — automated installer
#  Target: Ubuntu 24.04 LTS x86_64 (fresh server or in-place upgrade)
# =============================================================================
#
#  Installs and wires up:
#    PostgreSQL 16          databases `kestrel` and `forang`
#    Kestrel  127.0.0.1:8787  stealth engine + embedded web UI (served at /)
#    Forang   127.0.0.1:8789  C2 engine / API (static UI served at /c2/)
#    bridge   127.0.0.1:8799  Kestrel -> Forang handoff (creates PAUSED tasks)
#    nginx    :80             /  -> Kestrel, /c2/ -> Forang, /portal/ -> portal
#
#  Usage:
#    sudo ./install.sh                 # install / upgrade, keep existing config
#    sudo ./install.sh --check         # validate prerequisites only
#    sudo ./install.sh --reset-conf    # regenerate DB passwords + bridge token
#    sudo ARTEX_ADMIN_PASSWORD=... ./install.sh
#
#  Notes:
#    * Idempotent: re-running upgrades binaries/configs and preserves data.
#    * Every install generates fresh DB passwords and a fresh bridge token.
#    * On a fresh database the admin password is generated automatically and
#      stored in /opt/artex/config/admin-password.txt (mode 0600).
#    * The admin password is shared between Kestrel and Forang (single sign-on).
#
#  Requirements: Ubuntu 24.04 x86_64, root, >= 1.2 GB free disk.
# =============================================================================
set -Eeuo pipefail

trap 'printf "\033[1;31m[artex] failed at line %s: %s\033[0m\n" "$LINENO" "$BASH_COMMAND" >&2' ERR

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARTEX_ROOT="/opt/artex"
BIN_DIR="$ARTEX_ROOT/bin"
CONF_DIR="$ARTEX_ROOT/config"
DATA_DIR="$ARTEX_ROOT/data"
BRIDGE_DIR="$ARTEX_ROOT/bridge"
PORTAL_DIR="/var/www/artex-portal"
JWT_KEY="$BIN_DIR/jwt.key"
KESTREL_PORT=8787
FORANG_PORT=8789

RESET_CONF=0
CHECK_ONLY=0
ADMIN_PASSWORD="${ARTEX_ADMIN_PASSWORD:-}"

for arg in "$@"; do
  case "$arg" in
    --reset-conf) RESET_CONF=1 ;;
    --check)      CHECK_ONLY=1 ;;
    -h|--help)    sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

log()  { printf '\033[1;36m[artex]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[artex]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[artex]\033[0m %s\n' "$*" >&2; exit 1; }

# -----------------------------------------------------------------------------
# 0. Prerequisites
# -----------------------------------------------------------------------------
[ "$(id -u)" -eq 0 ] || die "run as root: sudo ./install.sh"

if [ -r /etc/os-release ]; then
  . /etc/os-release
  [ "${ID:-}" = "ubuntu" ] || warn "detected distro: ${ID:-?} (target: Ubuntu)"
  [ "${VERSION_ID:-}" = "24.04" ] || warn "detected version: ${VERSION_ID:-?} (target: 24.04)"
else
  warn "/etc/os-release not found"
fi

[ "$(uname -m)" = "x86_64" ] || die "architecture $(uname -m) is not supported (artifacts are amd64)"

for f in \
  "$REPO_DIR/artifacts/kestrel" \
  "$REPO_DIR/artifacts/forang" \
  "$REPO_DIR/artifacts/forang-web.tar.gz" \
  "$REPO_DIR/artifacts/skills.tar.gz" \
  "$REPO_DIR/bridge/artex_bridge.py" \
  "$REPO_DIR/configs/nginx/artex.conf" \
  "$REPO_DIR/configs/systemd/kestrel.service" \
  "$REPO_DIR/configs/systemd/forang.service" \
  "$REPO_DIR/configs/systemd/artex-bridge.service" \
  "$REPO_DIR/configs/portal/index.html"
do
  [ -f "$f" ] || die "missing package file: $f"
done

if [ -f "$REPO_DIR/CHECKSUMS.txt" ]; then
  ( cd "$REPO_DIR" && sha256sum -c --quiet CHECKSUMS.txt ) || die "artifact checksum mismatch"
fi

FREE_MB=$(df -Pm / | awk 'NR==2 {print $4}')
[ "$FREE_MB" -ge 1200 ] || die "not enough disk: ${FREE_MB}MB free, need 1200MB"

if [ -n "$ADMIN_PASSWORD" ] && [ "${#ADMIN_PASSWORD}" -lt 8 ]; then
  die "ARTEX_ADMIN_PASSWORD must be at least 8 characters"
fi

if [ "$CHECK_ONLY" -eq 1 ]; then
  log "prerequisites OK (Ubuntu ${VERSION_ID:-?}, $(uname -m), ${FREE_MB}MB free)"
  exit 0
fi

# -----------------------------------------------------------------------------
# 1. Packages
# -----------------------------------------------------------------------------
log "installing packages (postgresql, nginx, python runtime)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y >/dev/null
apt-get install -y --no-install-recommends \
  postgresql postgresql-contrib nginx \
  python3 python3-psycopg2 python3-cryptography python3-bcrypt \
  curl ca-certificates openssl tar >/dev/null

systemctl enable --now postgresql >/dev/null 2>&1 || true
systemctl enable --now nginx >/dev/null 2>&1 || true

for _ in $(seq 1 30); do
  pg_isready -q && break
  sleep 1
done
pg_isready -q || die "PostgreSQL did not start"

# -----------------------------------------------------------------------------
# 2. Filesystem layout
# -----------------------------------------------------------------------------
log "creating layout under $ARTEX_ROOT"
install -d -m 0755 "$ARTEX_ROOT" "$BIN_DIR" "$CONF_DIR" "$BRIDGE_DIR"
install -d -m 0755 "$DATA_DIR" "$DATA_DIR/kestrel" "$DATA_DIR/forang"
install -d -m 0755 "$ARTEX_ROOT/forang/web" "$ARTEX_ROOT/kestrel" "$ARTEX_ROOT/forang"
install -d -m 0755 "$PORTAL_DIR"

# -----------------------------------------------------------------------------
# 3. Secrets
#    Existing values are reused unless --reset-conf is given.
# -----------------------------------------------------------------------------
gen_hex() { openssl rand -hex "${1:-24}"; }

KESTREL_DB_PASS=""
FORANG_DB_PASS=""
BRIDGE_TOKEN=""

if [ "$RESET_CONF" -eq 0 ] \
   && [ -f "$CONF_DIR/bridge.env" ] \
   && [ -f "$CONF_DIR/kestrel.json" ] \
   && [ -f "$CONF_DIR/forang.json" ]; then
  log "reusing existing configuration (use --reset-conf to regenerate secrets)"
  KESTREL_DB_PASS="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["database"]["password"])' "$CONF_DIR/kestrel.json")"
  FORANG_DB_PASS="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["database"]["password"])' "$CONF_DIR/forang.json")"
  BRIDGE_TOKEN="$(sed -n 's/^ARTEX_BRIDGE_TOKEN=//p' "$CONF_DIR/bridge.env" | tr -d '\r\n')"
fi

[ -n "$KESTREL_DB_PASS" ] || KESTREL_DB_PASS="$(gen_hex 16)"
[ -n "$FORANG_DB_PASS" ]  || FORANG_DB_PASS="$(gen_hex 16)"
[ -n "$BRIDGE_TOKEN" ]    || BRIDGE_TOKEN="$(gen_hex 32)"

# One signing key shared by both engines. It is created here, before any
# service starts, to avoid the kestrel/forang race that would otherwise leave
# the two processes with different in-memory keys.
if [ ! -s "$JWT_KEY" ]; then
  log "generating JWT signing key"
  openssl rand -out "$JWT_KEY" 32
fi
chmod 0600 "$JWT_KEY"

# -----------------------------------------------------------------------------
# 4. PostgreSQL: roles, databases, extensions
# -----------------------------------------------------------------------------
log "configuring PostgreSQL"
psql_admin() { sudo -u postgres psql -v ON_ERROR_STOP=1 -qAt -d "$1" -c "$2"; }

sudo -u postgres psql -v ON_ERROR_STOP=1 -q -d postgres <<SQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'kestrel') THEN
    CREATE ROLE kestrel LOGIN SUPERUSER PASSWORD '$KESTREL_DB_PASS';
  ELSE
    ALTER ROLE kestrel WITH LOGIN SUPERUSER PASSWORD '$KESTREL_DB_PASS';
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'forang') THEN
    CREATE ROLE forang LOGIN SUPERUSER PASSWORD '$FORANG_DB_PASS';
  ELSE
    ALTER ROLE forang WITH LOGIN SUPERUSER PASSWORD '$FORANG_DB_PASS';
  END IF;
END
\$\$;
SQL

for db in kestrel forang; do
  if ! psql_admin postgres "SELECT 1 FROM pg_database WHERE datname = '$db'" | grep -qx 1; then
    sudo -u postgres createdb -O "$db" "$db"
  fi
  psql_admin "$db" "CREATE EXTENSION IF NOT EXISTS pg_trgm" >/dev/null 2>&1
  psql_admin "$db" "CREATE EXTENSION IF NOT EXISTS pgcrypto" >/dev/null 2>&1
done

# -----------------------------------------------------------------------------
# 5. Binaries and static assets
# -----------------------------------------------------------------------------
log "installing binaries"
install -m 0755 "$REPO_DIR/artifacts/kestrel" "$BIN_DIR/kestrel"
install -m 0755 "$REPO_DIR/artifacts/forang" "$BIN_DIR/forang"

log "installing Forang web UI (/c2) and skills"
rm -rf "$ARTEX_ROOT/forang/web/out"
tar -xzf "$REPO_DIR/artifacts/forang-web.tar.gz" -C "$ARTEX_ROOT/forang/web"
ln -sfn out "$ARTEX_ROOT/forang/web/c2"
tar -xzf "$REPO_DIR/artifacts/skills.tar.gz" -C "$ARTEX_ROOT"

install -m 0644 "$REPO_DIR/bridge/artex_bridge.py" "$BRIDGE_DIR/artex_bridge.py"

# -----------------------------------------------------------------------------
# 6. Engine configuration
# -----------------------------------------------------------------------------
log "writing engine configuration"
cat > "$CONF_DIR/kestrel.json" <<EOF
{
  "database": {
    "host": "127.0.0.1",
    "port": 5432,
    "user": "kestrel",
    "password": "$KESTREL_DB_PASS",
    "dbname": "kestrel",
    "sslmode": "disable"
  },
  "skill_dir": "$ARTEX_ROOT/kestrel/skills"
}
EOF

cat > "$CONF_DIR/forang.json" <<EOF
{
  "database": {
    "host": "127.0.0.1",
    "port": 5432,
    "user": "forang",
    "password": "$FORANG_DB_PASS",
    "dbname": "forang",
    "sslmode": "disable"
  },
  "skill_dir": "$ARTEX_ROOT/forang/skills"
}
EOF

cat > "$CONF_DIR/bridge.env" <<EOF
ARTEX_BRIDGE_TOKEN=$BRIDGE_TOKEN
FORANG_BRIDGE_URL=http://127.0.0.1:$FORANG_PORT/api/bridge/handoff
KESTREL_DSN=postgresql://kestrel:$KESTREL_DB_PASS@127.0.0.1:5432/kestrel
FORANG_DSN=postgresql://forang:$FORANG_DB_PASS@127.0.0.1:5432/forang
EOF
chmod 0600 "$CONF_DIR/bridge.env"
chmod 0644 "$CONF_DIR/kestrel.json" "$CONF_DIR/forang.json"

# -----------------------------------------------------------------------------
# 7. systemd units
# -----------------------------------------------------------------------------
log "installing systemd services"
install -m 0644 "$REPO_DIR/configs/systemd/kestrel.service"      /etc/systemd/system/kestrel.service
install -m 0644 "$REPO_DIR/configs/systemd/forang.service"       /etc/systemd/system/forang.service
install -m 0644 "$REPO_DIR/configs/systemd/artex-bridge.service" /etc/systemd/system/artex-bridge.service
systemctl daemon-reload

# -----------------------------------------------------------------------------
# 8. Start engines, wait for schema, seed the admin password
# -----------------------------------------------------------------------------
log "starting engines"
systemctl enable kestrel forang >/dev/null 2>&1 || true
systemctl restart kestrel forang

ready=0
for _ in $(seq 1 60); do
  k=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$KESTREL_PORT/api/auth/status" || true)
  f=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$FORANG_PORT/api/auth/status" || true)
  kt=$(psql_admin kestrel "SELECT COALESCE(to_regclass('public.settings')::text,'')" 2>/dev/null || true)
  ft=$(psql_admin forang "SELECT COALESCE(to_regclass('public.settings')::text,'')" 2>/dev/null || true)
  if [ "$k" = "200" ] && [ "$f" = "200" ] && [ -n "$kt" ] && [ -n "$ft" ]; then
    ready=1
    break
  fi
  sleep 1
done
[ "$ready" -eq 1 ] || die "engines did not become ready (journalctl -u kestrel -u forang -n 80)"

systemctl is-active --quiet kestrel || die "kestrel is not running"
systemctl is-active --quiet forang  || die "forang is not running"

K_HASH="$(psql_admin kestrel "SELECT COALESCE((SELECT value FROM settings WHERE key = 'auth.password_hash'), '')")"
F_HASH="$(psql_admin forang "SELECT COALESCE((SELECT value FROM settings WHERE key = 'auth.password_hash'), '')")"

ADMIN_FILE="$CONF_DIR/admin-password.txt"
if [ -z "$K_HASH" ] && [ -z "$F_HASH" ]; then
  if [ -z "$ADMIN_PASSWORD" ] && [ -s "$ADMIN_FILE" ]; then
    ADMIN_PASSWORD="$(tr -d '\r\n' < "$ADMIN_FILE")"
  fi
  if [ -z "$ADMIN_PASSWORD" ]; then
    ADMIN_PASSWORD="$(gen_hex 12)"
  fi
  HASH="$(python3 -c 'import bcrypt,sys;print(bcrypt.hashpw(sys.argv[1].encode(), bcrypt.gensalt(rounds=10)).decode())' "$ADMIN_PASSWORD")"
  psql_admin kestrel "INSERT INTO settings(key,value) VALUES ('auth.password_hash','$HASH') ON CONFLICT (key) DO NOTHING" >/dev/null
  psql_admin forang  "INSERT INTO settings(key,value) VALUES ('auth.password_hash','$HASH') ON CONFLICT (key) DO NOTHING" >/dev/null
  printf '%s\n' "$ADMIN_PASSWORD" > "$ADMIN_FILE"
  chmod 0600 "$ADMIN_FILE"
  log "admin password initialized for both engines"
elif [ -n "$K_HASH" ] && [ -n "$F_HASH" ]; then
  log "admin password already set - left unchanged"
else
  warn "admin password is set in only one engine; open the other UI and set the SAME password"
fi

# -----------------------------------------------------------------------------
# 9. Bridge (Kestrel -> Forang handoff)
# -----------------------------------------------------------------------------
log "starting artex-bridge"
systemctl enable artex-bridge >/dev/null 2>&1 || true
systemctl restart artex-bridge

# -----------------------------------------------------------------------------
# 10. nginx + portal
# -----------------------------------------------------------------------------
log "configuring nginx and portal"
install -m 0644 "$REPO_DIR/configs/nginx/artex.conf" /etc/nginx/sites-available/artex
ln -sfn /etc/nginx/sites-available/artex /etc/nginx/sites-enabled/artex
rm -f /etc/nginx/sites-enabled/default
install -m 0644 "$REPO_DIR/configs/portal/index.html" "$PORTAL_DIR/index.html"
if ! NGINX_OUT="$(nginx -t 2>&1)"; then
  printf '%s\n' "$NGINX_OUT" >&2
  die "nginx configuration is invalid"
fi
systemctl reload nginx

# -----------------------------------------------------------------------------
# 11. Final checks
# -----------------------------------------------------------------------------
sleep 2
systemctl is-active --quiet artex-bridge || die "artex-bridge is not running (journalctl -u artex-bridge -n 60)"

fail=0
for path in / /c2/ /portal/; do
  code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1$path" || true)
  case "$path:$code" in
    /:200|/:302|/c2/:200|/c2/:301|/portal/:200|/portal/:301) ;;
    *) warn "health check $path -> $code"; fail=1 ;;
  esac
done
[ "$fail" -eq 0 ] || die "nginx routes are not healthy (journalctl -u nginx)"

IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
IP="${IP:-127.0.0.1}"

log "installation complete"
echo
echo "  Kestrel (stealth) : http://$IP/           (127.0.0.1:$KESTREL_PORT)"
echo "  Forang  (C2)      : http://$IP/c2/        (127.0.0.1:$FORANG_PORT)"
echo "  Portal            : http://$IP/portal/"
echo
if [ -f "$ADMIN_FILE" ]; then
  echo "  Admin password    : $(cat "$ADMIN_FILE")"
  echo "                      stored in $ADMIN_FILE (mode 0600)"
else
  echo "  Admin password    : unchanged (set previously)"
fi
echo "  Handoff token     : $CONF_DIR/bridge.env (mode 0600)"
echo "  Data              : $DATA_DIR"
echo
echo "  The admin password above works on BOTH engines (single sign-on)."
echo "  If you change it, change it in BOTH UIs to keep the login shared."
echo
