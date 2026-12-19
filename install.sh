#!/usr/bin/env bash
# Installs or updates Vodia MCP on Ubuntu or Debian.
#   curl -fsSL https://raw.githubusercontent.com/rebelking/vodia-mcp/main/install.sh | sudo bash
# Options: --domain mcp.example.com  --email you@example.com  --yes (never ask)
#          --skip-dns-check  --ref BRANCH_OR_TAG  --source FOLDER_OR_TGZ
set -Eeuo pipefail

main() {
  REPO="rebelking/vodia-mcp"; REF="main"; SOURCE=""; DOMAIN=""; EMAIL=""; YES=0; SKIP_DNS=0
  APP=/opt/vodia-mcp; ENV_FILE=/etc/vodia-mcp.env; DATA=/var/lib/vodia-mcp; SITE=/etc/caddy/conf.d/vodia-mcp.caddy
  while (( $# )); do
    case "$1" in
      --domain) DOMAIN="${2:-}"; shift 2;;
      --email) EMAIL="${2:-}"; shift 2;;
      --ref) REF="${2:-}"; shift 2;;
      --source) SOURCE="${2:-}"; shift 2;;
      --yes) YES=1; shift;;
      --skip-dns-check) SKIP_DNS=1; shift;;
      *) echo "Unknown option: $1" >&2; exit 2;;
    esac
  done
  [[ ${EUID} -eq 0 ]] || { echo "Run this with sudo." >&2; exit 1; }
  umask 022; export DEBIAN_FRONTEND=noninteractive
  TMP="$(mktemp -d)"; SWAPPED=0; OLD=""; STEP=0
  trap finish EXIT

  UPDATE=0; [[ -f "$ENV_FILE" && -f "$APP/http.js" ]] && UPDATE=1
  echo
  if (( UPDATE )); then echo "Vodia MCP update"; else echo "Vodia MCP installer"; fi
  check_system
  questions
  step "Check the web address and ports"; check_network
  step "Install Node.js and Caddy"; install_packages
  step "Get Vodia MCP"; get_code
  step "Save settings"; write_settings
  step "Install and start"; swap_code; write_services; start_services
  step "Set up HTTPS"; write_site; check_site
  SWAPPED=0
  finished
}

finish() {
  local rc=$?; trap - EXIT
  if (( SWAPPED && rc != 0 )) && [[ -n "$OLD" && -d "$OLD" ]]; then
    echo "Something went wrong. Putting the previous version back..." >&2
    mv "$APP" "$TMP/failed" && mv "$OLD" "$APP"
    systemctl restart vodia-mcp 2>/dev/null || true
    systemctl try-restart vodia-admin-connections 2>/dev/null || true
    echo "The previous version is running again." >&2
  elif (( rc != 0 )); then
    echo "It is safe to fix the problem and run the installer again." >&2
  fi
  rm -rf "$TMP"; exit "$rc"
}
fail() { echo >&2; echo "STOPPED: $*" >&2; exit 1; }
step() { STEP=$((STEP + 1)); echo; echo "[$STEP/6] $1"; }
ok() { echo "  OK  $*"; }
run() { "$@" </dev/null >"$TMP/log" 2>&1 || { tail -n 15 "$TMP/log" >&2; fail "this command failed: $*"; }; }
has() { command -v "$1" >/dev/null 2>&1; }
ask() { # ask VARIABLE "Question"
  local answer=""
  (( YES )) && fail "$2 is needed. Add it as an option."
  { : </dev/tty; } 2>/dev/null || fail "there is no keyboard to ask on. Use --domain and --email."
  while [[ -z "$answer" ]]; do read -r -p "  $2: " answer </dev/tty; done
  printf -v "$1" '%s' "$answer"
}
confirm() { local answer; (( YES )) && return 0; { : </dev/tty; } 2>/dev/null || return 1; read -r -p "  $1 [Y/n] " answer </dev/tty; [[ ! "$answer" =~ ^[Nn] ]]; }
setting() { [[ -f "$ENV_FILE" ]] && sed -nE "s/^$1=[\"']?([^\"']*)[\"']?[[:space:]]*\$/\1/p" "$ENV_FILE" | tail -n 1 || true; }

check_system() {
  . /etc/os-release
  case "${ID:-}:${VERSION_ID:-0}" in
    ubuntu:2[2-9].*|debian:1[2-9]) ;;
    *) fail "this needs Ubuntu 22.04 or newer, or Debian 12 or newer. This server has ${PRETTY_NAME:-something else}.";;
  esac
  case "$(dpkg --print-architecture)" in amd64|arm64) ;; *) fail "this needs a 64-bit Intel, AMD or ARM server.";; esac
  [[ -d /run/systemd/system ]] || fail "this server does not run systemd."
  (( $(df -Pm /opt | awk 'NR==2{print $4}') > 700 )) || fail "at least 700 MB of free disk space is needed."
}

questions() {
  if (( UPDATE )); then
    local base; base="$(setting PUBLIC_BASE_URL)"; DOMAIN="${base#https://}"; DOMAIN="${DOMAIN%%[:/]*}"
    [[ -n "$DOMAIN" ]] || fail "PUBLIC_BASE_URL is missing from $ENV_FILE."
    echo "  Updating $DOMAIN. Accounts, the PBX login and connected apps are kept."
    return
  fi
  if [[ -z "$DOMAIN" || -z "$EMAIL" ]]; then
    echo
    echo "  Before you start, point a web address at this server (a DNS A record)"
    echo "  and open ports 80 and 443 in your cloud firewall."
    echo
  fi
  [[ -n "$DOMAIN" ]] || ask DOMAIN "Web address, for example mcp.example.com"
  DOMAIN="${DOMAIN,,}"; DOMAIN="${DOMAIN#https://}"; DOMAIN="${DOMAIN#http://}"; DOMAIN="${DOMAIN%%/*}"
  [[ "$DOMAIN" =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$ ]] || fail "\"$DOMAIN\" is not a valid web address. Use a name like mcp.example.com, not an IP address."
  [[ -n "$EMAIL" ]] || ask EMAIL "Your email, for the first administrator"
  [[ "$EMAIL" =~ ^[^[:space:]@\"\'\`\$\\]+@[^[:space:]@\"\'\`\$\\]+\.[^[:space:]@\"\'\`\$\\]+$ ]] || fail "\"$EMAIL\" is not a valid email address."
}

check_network() {
  local who="" port
  for port in 80 443; do
    who="$(ss -Hltnp "sport = :$port" 2>/dev/null | grep -oE '\(\("[^"]+' | cut -c4- | sort -u | paste -sd, - || true)"
    [[ -z "$who" || "$who" == caddy ]] || fail "port $port is already used by $who. Vodia MCP needs ports 80 and 443. Use a server without another web server on it."
  done
  ok "ports 80 and 443 are free"
  if has ufw && ufw status 2>/dev/null | grep -q "^Status: active"; then
    if ! ufw status | grep -qE '^(443|80,443)/tcp +ALLOW|^443 +ALLOW'; then
      confirm "The firewall on this server (ufw) is on. Open ports 80 and 443?" || fail "open ports 80 and 443, then run this again."
      run ufw allow 80/tcp; run ufw allow 443/tcp; ok "opened ports 80 and 443 in ufw"
    fi
  fi
  (( UPDATE || SKIP_DNS )) && { ok "web address check skipped"; return; }
  local mine="" found site
  for site in https://checkip.amazonaws.com https://api.ipify.org https://ifconfig.me/ip; do
    mine="$(fetch "$site" 2>/dev/null | tr -d '[:space:]' || true)"; [[ "$mine" =~ ^[0-9]+(\.[0-9]+){3}$ ]] && break; mine=""
  done
  while :; do
    found="$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk '{print $1}' | sort -u | paste -sd' ' - || true)"
    if [[ -n "$mine" && " $found " == *" $mine "* ]]; then ok "$DOMAIN points to this server ($mine)"; return; fi
    echo
    if [[ -z "$found" ]]; then echo "  $DOMAIN does not point anywhere yet."; else echo "  $DOMAIN points to $found, but this server is ${mine:-unknown}."; fi
    echo "  At the company that manages your domain, add this record:"
    echo "      Type: A     Name: $DOMAIN     Value: ${mine:-the public IP address of this server}"
    if (( YES )) || ! { : </dev/tty; } 2>/dev/null; then fail "the web address is not ready. Fix the record, or use --skip-dns-check if a proxy such as Cloudflare is in front."; fi
    local answer; read -r -p "  Press Enter to check again, or type skip if a proxy is in front: " answer </dev/tty
    [[ "$answer" == skip ]] && return
  done
}
# curl is not on every minimal server yet
fetch() { if has curl; then curl -fsSL -m 10 "$1"; else wget -qO- -T 10 "$1"; fi; }

node_ok() { has node && node -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit(a>22||(a===22&&b>=13)?0:1)' 2>/dev/null; }
install_packages() {
  run apt-get update
  run apt-get install -y ca-certificates curl gpg tar openssl util-linux iproute2
  install -d -m 0755 /usr/share/keyrings
  if ! node_ok; then
    if curl -fsSL -m 30 https://deb.nodesource.com/gpgkey/nodesource.gpg.key </dev/null 2>/dev/null | gpg --dearmor --yes -o /usr/share/keyrings/nodesource.gpg 2>/dev/null; then
      echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" > /etc/apt/sources.list.d/nodesource.list
      chmod a+r /usr/share/keyrings/nodesource.gpg
      run apt-get update; run apt-get install -y nodejs
    fi
    node_ok || fail "Node.js 22.13 or newer could not be installed. Check that this server can reach deb.nodesource.com."
  fi
  has npm || fail "npm is missing. Install it, then run this again."
  ok "Node.js $(node -v)"
  if ! has caddy; then
    if curl -fsSL -m 30 https://dl.cloudsmith.io/public/caddy/stable/gpg.key </dev/null 2>/dev/null | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg 2>/dev/null; then
      echo "deb [signed-by=/usr/share/keyrings/caddy-stable-archive-keyring.gpg] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main" > /etc/apt/sources.list.d/caddy-stable.list
      chmod a+r /usr/share/keyrings/caddy-stable-archive-keyring.gpg
      run apt-get update; run apt-get install -y caddy
    else
      caddy_from_github
    fi
  fi
  ok "Caddy $(caddy version | awk '{print $1}')"
}
# Used only when Caddy's own package server cannot be reached.
caddy_from_github() {
  local v=2.10.2 file; file="caddy_${v}_linux_$(dpkg --print-architecture).deb"
  run curl -fsSL -m 120 -o "$TMP/$file" "https://github.com/caddyserver/caddy/releases/download/v$v/$file"
  run curl -fsSL -m 60 -o "$TMP/sums" "https://github.com/caddyserver/caddy/releases/download/v$v/caddy_${v}_checksums.txt"
  (cd "$TMP" && grep -E "  $file\$" sums | sha512sum -c --status -) || fail "the Caddy download did not match its checksum."
  run apt-get install -y "$TMP/$file"
}

get_code() {
  NEW="$TMP/new"; mkdir "$NEW"
  if [[ -n "$SOURCE" && -d "$SOURCE" ]]; then tar -C "$SOURCE" --exclude=.git --exclude=node_modules -cf - . | tar -C "$NEW" --no-same-owner -xf -
  elif [[ -n "$SOURCE" ]]; then run tar -C "$NEW" --no-same-owner --strip-components=1 -xzf "$SOURCE"
  else
    run curl -fsSL -m 120 -o "$TMP/code.tgz" "https://codeload.github.com/$REPO/tar.gz/$REF"
    run tar -C "$NEW" --no-same-owner --strip-components=1 -xzf "$TMP/code.tgz"
  fi
  VERSION="$(sed -nE 's/.*CONNECTOR_VERSION = "([0-9.]+)".*/\1/p' "$NEW/version.js" 2>/dev/null || true)"
  [[ -n "$VERSION" && -f "$NEW/http.js" && -f "$NEW/package-lock.json" ]] || fail "the download is not a Vodia MCP release."
  run env HOME="$TMP" npm --prefix "$NEW" ci --omit=dev --ignore-scripts --no-audit --no-fund
  [[ ! -f "$NEW/marketplace-v76/package-lock.json" ]] || run env HOME="$TMP" npm --prefix "$NEW/marketplace-v76" ci --omit=dev --ignore-scripts --no-audit --no-fund
  local f; for f in http.js index.js auth.js setup-v1.js signin-v1.js admin-connections-api-v1.js; do run node --check "$NEW/$f"; done
  # Extra files an older test server may still use.
  if (( UPDATE )); then
    for f in control-center-api-v1.js control-center-v2; do [[ ! -e "$APP/$f" || -e "$NEW/$f" ]] || cp -a "$APP/$f" "$NEW/$f"; done
  fi
  # So a person can tell which branch is running (the version number alone stays the same between test branches).
  # The commit, from the folder name inside GitHub's download (repo-<commit>/), so the setup page can tell when GitHub has a newer one.
  local sha=""; [[ -z "$SOURCE" ]] && sha="$( (tar -tzf "$TMP/code.tgz" 2>/dev/null || true) | sed -nE '1s#^[^/]*-([0-9a-f]{7,40})/.*#\1#p' | cut -c1-7)"
  printf '%s %s%s\n' "$(printf '%s' "${SOURCE:+local}${SOURCE:-$REF}" | tr -c 'A-Za-z0-9._-' '_')" "$(date -u +%Y-%m-%dT%H:%MZ)" "${sha:+ $sha}" > "$NEW/build.txt"
  chown -R root:root "$NEW"; chmod -R u=rwX,go=rX "$NEW"
  ok "version $VERSION ($(cut -d' ' -f1 "$NEW/build.txt"))"
}

write_settings() {
  getent passwd vodiamcp >/dev/null || run useradd --system --home-dir "$APP" --no-create-home --shell /usr/sbin/nologin vodiamcp
  install -d -o vodiamcp -g vodiamcp -m 0700 "$DATA"
  if [[ ! -f "$ENV_FILE" ]]; then
    (umask 077; cat > "$TMP/env" <<EOF
# Vodia MCP settings. The PBX login is not here: connect it at https://$DOMAIN/setup
PUBLIC_BASE_URL="https://$DOMAIN"
SESSION_SECRET="$(openssl rand -hex 32)"
ADMIN_TOKEN="$(openssl rand -hex 32)"
# Used only between the two services on this server. Refused from the internet.
MCP_BEARER_TOKEN="$(openssl rand -hex 32)"
DB_PATH="$DATA/auth.db"
VODIA_LEARNING_STORE="$DATA/learned-operations.json"
VODIA_AUDIT_LOG="/var/log/vodia-mcp/audit.jsonl"
HOST="127.0.0.1"
PORT="3100"
NODE_ENV="production"
# What administrators may change. Every change still needs a plan and a confirmation.
VODIA_ADMIN_PROFILE="full"
VODIA_ENABLE_ELEVATED_WRITES="true"
# Deleting things on the PBX, and system-wide changes such as licenses and certificates.
VODIA_ENABLE_DESTRUCTIVE="false"
VODIA_ENABLE_CRITICAL_WRITES="false"
EOF
)
    install -o root -g root -m 0600 "$TMP/env" "$ENV_FILE"; ok "new settings in $ENV_FILE"
  else ok "kept the settings in $ENV_FILE"; fi
  if [[ ! -s "$DATA/admin-connections.key" ]]; then
    openssl rand -hex 24 > "$TMP/key"; install -o vodiamcp -g vodiamcp -m 0600 "$TMP/key" "$DATA/admin-connections.key"
  fi
}

swap_code() {
  if (( UPDATE )); then
    backup_data
    OLD="/opt/.vodia-mcp-previous"; rm -rf "$OLD"
    mv "$APP" "$OLD"; SWAPPED=1
  elif [[ -e "$APP" ]]; then mv "$APP" "$APP.unfinished.$(date +%s)"; fi
  mv "$NEW" "$APP"
  install -o root -g root -m 0755 "$APP/bin/vodia-mcp" /usr/local/bin/vodia-mcp
  install -o root -g root -m 0755 "$APP/bin/vodia-mcp-auth" /usr/local/bin/vodia-mcp-auth
  install -o root -g root -m 0755 "$APP/bin/vodia-mcp-update" /usr/local/bin/vodia-mcp-update
}
backup_data() {
  local to; to="/var/backups/vodia-mcp/$(date -u +%Y%m%d-%H%M%S)"; install -d -m 0700 /var/backups/vodia-mcp "$to"
  cp -a "$ENV_FILE" "$to/"
  node --disable-warning=ExperimentalWarning -e 'const {DatabaseSync}=require("node:sqlite");const d=new DatabaseSync(process.argv[1]);d.prepare("VACUUM INTO ?").run(process.argv[2]);d.close()' "$(setting DB_PATH)" "$to/auth.db"
  find "$DATA" -maxdepth 1 -type f \( -name '*.enc' -o -name '*.key' -o -name '*.json' \) -exec cp -a {} "$to/" \;
  chmod -R go= "$to"; ok "backup in $to"
}

write_services() {
  if (( UPDATE )) && [[ -f /etc/systemd/system/vodia-mcp.service ]] && ! grep -q "Vodia MCP installer" /etc/systemd/system/vodia-mcp.service; then
    ok "kept this server's own service files"; return
  fi
  local common="User=vodiamcp
Group=vodiamcp
WorkingDirectory=$APP
EnvironmentFile=$ENV_FILE
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectHome=true
ProtectSystem=strict
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
StateDirectory=vodia-mcp
StateDirectoryMode=0700
LogsDirectory=vodia-mcp
UMask=0077"
  cat > /etc/systemd/system/vodia-mcp.service <<EOF
# Written by the Vodia MCP installer
[Unit]
Description=Vodia MCP
After=network-online.target
Wants=network-online.target

[Service]
Environment=NODE_OPTIONS=--import=$APP/provider-runtime-bridge-v1.js
ExecStart=/usr/bin/env node $APP/http.js
$common

[Install]
WantedBy=multi-user.target
EOF
  cat > /etc/systemd/system/vodia-admin-connections.service <<EOF
# Written by the Vodia MCP installer
[Unit]
Description=Vodia MCP connections page
After=vodia-mcp.service

[Service]
ExecStart=/usr/bin/env node $APP/admin-connections-api-v1.js
$common

[Install]
WantedBy=multi-user.target
EOF
  cat > /etc/systemd/system/vodia-provider-connections.path <<EOF
# Written by the Vodia MCP installer
[Unit]
Description=Restart Vodia MCP when the saved PBX login changes

[Path]
PathChanged=$DATA/provider-connections.enc
Unit=vodia-provider-connections-reload.service

[Install]
WantedBy=multi-user.target
EOF
  cat > /etc/systemd/system/vodia-provider-connections-reload.service <<'EOF'
# Written by the Vodia MCP installer
[Unit]
Description=Restart Vodia MCP after the saved PBX login changes

[Service]
Type=oneshot
ExecStart=/usr/bin/env systemctl try-restart vodia-mcp.service
EOF
  # Updates from the setup page: the page only leaves a request file; this runs the installer.
  cat > /etc/systemd/system/vodia-mcp-update.path <<EOF
# Written by the Vodia MCP installer
[Unit]
Description=Install a Vodia MCP update asked for on the setup page

[Path]
PathExists=$DATA/update-request.json
Unit=vodia-mcp-update.service

[Install]
WantedBy=multi-user.target
EOF
  cat > /etc/systemd/system/vodia-mcp-update.service <<'EOF'
# Written by the Vodia MCP installer
[Unit]
Description=Install a Vodia MCP update asked for on the setup page

[Service]
Type=oneshot
TimeoutStartSec=20min
ExecStart=/usr/local/bin/vodia-mcp-update
EOF
}
start_services() {
  run systemctl daemon-reload
  run systemctl enable vodia-mcp vodia-admin-connections vodia-provider-connections.path
  [[ ! -f /etc/systemd/system/vodia-mcp-update.path ]] || run systemctl enable --now vodia-mcp-update.path
  run systemctl restart vodia-mcp; run systemctl restart vodia-admin-connections vodia-provider-connections.path
  local i
  for i in {1..40}; do
    if curl -fsS -m 3 http://127.0.0.1:3100/health 2>/dev/null | grep -qF "\"$VERSION\""; then ok "version $VERSION is running"; return; fi
    sleep 1
  done
  journalctl -u vodia-mcp -n 15 --no-pager >&2 || true
  fail "Vodia MCP did not start."
}

write_site() {
  install -d -m 0755 /etc/caddy/conf.d; touch /etc/caddy/Caddyfile
  local had="" main_copy="$TMP/Caddyfile"; cp -a /etc/caddy/Caddyfile "$main_copy"
  if grep -rlF --include=Caddyfile --include='*.caddy' "$DOMAIN" /etc/caddy 2>/dev/null | grep -qvxF "$SITE"; then ok "kept the Caddy setup you already have for $DOMAIN"; return; fi
  if [[ -f "$SITE" ]]; then
    if ! grep -q "Vodia MCP installer" "$SITE"; then ok "kept the Caddy setup you already have for $DOMAIN"; return; fi
    cp -a "$SITE" "$TMP/site"; had=1
  fi
  cat > "$SITE" <<EOF
# Written by the Vodia MCP installer
$DOMAIN {
	encode zstd gzip
	header {
		Strict-Transport-Security "max-age=31536000"
		X-Content-Type-Options "nosniff"
		X-Frame-Options "DENY"
		Referrer-Policy "no-referrer"
	}
	handle /admin-connections-api/* {
		reverse_proxy 127.0.0.1:3112
	}
	redir /admin-connections /admin-connections/
	handle_path /admin-connections/* {
		root * $APP/admin-connections
		file_server
	}
	handle {
		# Wait through a short restart instead of answering with an error.
		reverse_proxy 127.0.0.1:3100 {
			request_buffers 2MiB
			lb_try_duration 15s
			lb_try_interval 250ms
			transport http {
				keepalive off
			}
		}
	}
}
EOF
  grep -qF 'import /etc/caddy/conf.d/*.caddy' /etc/caddy/Caddyfile || printf '\nimport /etc/caddy/conf.d/*.caddy\n' >> /etc/caddy/Caddyfile
  if ! caddy validate --adapter caddyfile --config /etc/caddy/Caddyfile >"$TMP/log" 2>&1; then
    cat "$main_copy" > /etc/caddy/Caddyfile; if [[ -n "$had" ]]; then cat "$TMP/site" > "$SITE"; else rm -f "$SITE"; fi
    tail -n 5 "$TMP/log" >&2; fail "Caddy did not accept the new site. Its old setup was put back."
  fi
  run systemctl enable caddy
  if systemctl is-active --quiet caddy; then run systemctl reload caddy; else run systemctl restart caddy; fi
}
answer() { curl -s -m 15 --noproxy '*' -o /dev/null -w '%{http_code}' "$@" 2>/dev/null || true; }
check_site() {
  local i got="" base="https://$DOMAIN" here=(--resolve "$DOMAIN:443:127.0.0.1"); HTTPS_READY=0
  echo "  Getting a certificate for $DOMAIN. This can take a minute..."
  for i in {1..45}; do : "$i"
    if [[ "$(answer "${here[@]}" "$base/setup")" == 200 ]]; then HTTPS_READY=1; break; fi
    sleep 2
  done
  if (( ! HTTPS_READY )); then
    (( UPDATE )) && fail "$base does not answer after the update."
    echo "  The certificate is not ready yet. The usual reasons:"
    echo "    - ports 80 and 443 are closed in your cloud firewall (AWS: security group)"
    echo "    - the DNS record is new and needs more time"
    echo "  Caddy keeps trying by itself. Check with: sudo vodia-mcp status"
    here+=(-k)
    [[ "$(answer "${here[@]}" "$base/setup")" == 200 ]] || return 0
  else ok "$base has a valid certificate"; fi
  # The address AI apps use. 401 means "sign in first", which is correct.
  got="$(answer "${here[@]}" -X POST -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"ping"}' "$base/mcp")"
  [[ "$got" == 401 ]] || fail "$base/mcp answered $got instead of 401, so AI apps could not connect."
  ok "$base/mcp is ready for AI apps"
}

finished() {
  echo
  if (( UPDATE )); then
    rm -rf "$OLD"; echo "Done. Vodia MCP $VERSION is running at https://$DOMAIN/setup"; echo; return
  fi
  local link; link="$(/usr/local/bin/vodia-mcp setup-link "$EMAIL" --only-link)" || fail "the setup link could not be made. Run: sudo vodia-mcp setup-link $EMAIL"
  echo "Vodia MCP $VERSION is installed."
  echo
  echo "Open this link to choose your password and connect your PBX:"
  echo
  echo "    $link"
  echo
  echo "It works once, for 24 hours. Keep it private."
  echo "For a new one, run: sudo vodia-mcp setup-link $EMAIL"
  echo
}

main "$@"
