#!/usr/bin/env bash
# Homeguard installer. Run from the admin account, next to homeguard.py:
#   sudo bash install.sh             install or update
#   sudo bash install.sh uninstall   remove everything
set -euo pipefail

LIB=/usr/local/lib/homeguard
UNITS=/etc/systemd/system
say() { printf '\n== %s\n' "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run this with sudo"

# Run a command as the limited account
as_kid() { runuser -u "$KID" -- env HOME="$KID_HOME" "$@"; }

if [ "${1:-}" = uninstall ]; then
  KID=$(python3 -c 'import json;print(json.load(open("/etc/homeguard/config.json"))["user"])' 2>/dev/null || true)
  systemctl disable --now homeguard homeguard-proxy homeguard-firewall 2>/dev/null || true
  nft delete table inet homeguard 2>/dev/null || true
  if [ -n "$KID" ]; then
    KID_HOME=$(getent passwd "$KID" | cut -d: -f6)
    chage -E -1 "$KID"
    as_kid rm -f "$KID_HOME/.config/environment.d/homeguard.conf"
    as_kid dbus-run-session -- gsettings set org.gnome.system.proxy mode none || true
  fi
  command -v tailscale >/dev/null && tailscale serve reset || true
  rm -rf "$LIB" /etc/homeguard /var/lib/homeguard /var/lib/homeguard-proxy
  rm -f /usr/local/sbin/homeguard /usr/share/applications/homeguard-ask.desktop \
        "$UNITS"/homeguard.service "$UNITS"/homeguard-proxy.service "$UNITS"/homeguard-firewall.service
  userdel homeguard-proxy 2>/dev/null || true
  systemctl daemon-reload
  say "Homeguard removed. Tailscale was left installed."
  exit 0
fi

SRC=$(cd "$(dirname "$0")" && pwd)
[ -f "$SRC/homeguard.py" ] || die "homeguard.py must be in the same folder as install.sh"

say "Which account is the limited one?"
awk -F: '$3>=1000 && $3<60000 {print "  " $1}' /etc/passwd
KID=${1:-}
[ -n "$KID" ] || read -rp "Account name: " KID
id "$KID" >/dev/null 2>&1 || die "no account called '$KID'"
[ "$(id -u "$KID")" -ge 1000 ] || die "'$KID' is a system account"
[ "$KID" != "${SUDO_USER:-}" ] || die "that is the account you are using now. Pick the limited one"
for g in sudo admin adm wheel lxd docker libvirt disk; do
  if id -nG "$KID" | tr ' ' '\n' | grep -qx "$g"; then
    die "'$KID' is in the '$g' group, which gives admin-level access. Fix with: sudo gpasswd -d $KID $g   then log him out and rerun"
  fi
done
KID_HOME=$(getent passwd "$KID" | cut -d: -f6)

say "Installing packages"
apt-get update -q
apt-get install -y -q python3 nftables libnotify-bin curl dbus-daemon libglib2.0-bin

say "Installing the agent"
id homeguard-proxy >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin homeguard-proxy
install -d -m 755 "$LIB" /etc/homeguard
install -d -m 700 /var/lib/homeguard
install -m 755 "$SRC/homeguard.py" "$LIB/homeguard.py"
cat > /usr/local/sbin/homeguard <<EOF
#!/bin/sh
exec /usr/bin/python3 -I $LIB/homeguard.py "\$@"
EOF
chmod 755 /usr/local/sbin/homeguard
/usr/local/sbin/homeguard init "$KID"

cat > "$UNITS/homeguard-firewall.service" <<EOF
[Unit]
Description=Homeguard firewall
DefaultDependencies=no
After=local-fs.target nftables.service
Before=network-pre.target display-manager.service
Wants=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/homeguard firewall
[Install]
WantedBy=multi-user.target
EOF

cat > "$UNITS/homeguard-proxy.service" <<EOF
[Unit]
Description=Homeguard website filter
After=network.target
StartLimitIntervalSec=0
[Service]
User=homeguard-proxy
StateDirectory=homeguard-proxy
ExecStart=/usr/local/sbin/homeguard proxy
Restart=always
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
[Install]
WantedBy=multi-user.target
EOF

cat > "$UNITS/homeguard.service" <<EOF
[Unit]
Description=Homeguard agent and control panel
After=homeguard-firewall.service systemd-logind.service
StartLimitIntervalSec=0
[Service]
ExecStart=/usr/local/sbin/homeguard agent
Restart=always
RestartSec=2
[Install]
WantedBy=multi-user.target
EOF

cat > /usr/share/applications/homeguard-ask.desktop <<EOF
[Desktop Entry]
Type=Application
Name=Ask for a website
Exec=xdg-open http://127.0.0.1:3128/
Icon=web-browser
Categories=Network;
EOF

systemctl daemon-reload
systemctl enable homeguard-firewall homeguard-proxy homeguard
systemctl restart homeguard-firewall homeguard-proxy homeguard

say "Pointing $KID's apps at the filter"
as_kid mkdir -p "$KID_HOME/.config/environment.d"
as_kid tee "$KID_HOME/.config/environment.d/homeguard.conf" >/dev/null <<EOF
http_proxy=http://127.0.0.1:3128
https_proxy=http://127.0.0.1:3128
no_proxy=localhost,127.0.0.1
EOF
as_kid dbus-run-session -- sh -c '
  gsettings set org.gnome.system.proxy.http host 127.0.0.1
  gsettings set org.gnome.system.proxy.http port 3128
  gsettings set org.gnome.system.proxy.https host 127.0.0.1
  gsettings set org.gnome.system.proxy.https port 3128
  gsettings set org.gnome.system.proxy mode manual' \
  || echo "Could not set his proxy. In his Settings > Network > Proxy, choose Manual, 127.0.0.1 port 3128 for HTTP and HTTPS."

say "Remote access with Tailscale"
if ! command -v tailscale >/dev/null; then
  read -rp "Tailscale is missing. Download and run its official installer? [y/N] " yn
  if [[ $yn =~ ^[Yy] ]]; then
    curl -fsSL https://tailscale.com/install.sh -o /tmp/tailscale-install.sh
    sh /tmp/tailscale-install.sh
    rm -f /tmp/tailscale-install.sh
  fi
fi
if command -v tailscale >/dev/null; then
  echo "If a link appears, open it and sign in with YOUR Tailscale account."
  tailscale up --ssh || echo "Tailscale sign-in did not finish. Later: sudo tailscale up --ssh"
  tailscale serve --bg 8787 || echo "Later: sudo tailscale serve --bg 8787"
  tailscale serve status || true
else
  echo "Skipped. The panel only works on this PC until Tailscale is set up."
fi

say "Done"
/usr/local/sbin/homeguard status
echo "Panel on this PC: http://127.0.0.1:8787 (from the admin account)"
echo "Restart the PC now so everything starts cleanly."
