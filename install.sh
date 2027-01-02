#!/bin/sh
# Installe Multitool sous Debian / Ubuntu : ajoute le dépôt APT signé puis installe le paquet.
#   curl -fsSL https://lecyonm.github.io/multitool/install.sh | sudo sh
set -eu

BASE="${MULTITOOL_APT_URL:-https://lecyonm.github.io/multitool}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Lancez ce script avec sudo : curl -fsSL $BASE/install.sh | sudo sh" >&2
  exit 1
fi
command -v apt-get >/dev/null 2>&1 || { echo "Ce script est réservé aux systèmes qui utilisent APT (Debian, Ubuntu…)." >&2; exit 1; }
[ "$(dpkg --print-architecture)" = "amd64" ] || { echo "Seule l'architecture amd64 (PC 64 bits) est proposée pour l'instant." >&2; exit 1; }

install -d -m 0755 /etc/apt/keyrings
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
curl -fsSL "$BASE/key.gpg" -o "$tmp"
install -m 0644 "$tmp" /etc/apt/keyrings/multitool.gpg
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/multitool.gpg] $BASE stable main" > /etc/apt/sources.list.d/multitool.list

apt-get update
apt-get install -y multitool
echo "Multitool est installé. Les prochaines mises à jour arrivent avec « sudo apt update && sudo apt upgrade »."
