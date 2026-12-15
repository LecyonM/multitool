#!/usr/bin/env bash
# Construit un dépôt APT signé à partir de paquets .deb.
#   scripts/build-apt-repo.sh <dossier des .deb> <dossier de sortie> <empreinte de la clé GPG>
# La clé privée doit déjà être importée dans le trousseau GPG (sans mot de passe).
# Aucun outil en plus de dpkg-dev et gpg : le fichier Release est écrit ici.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)

debs=${1:?dossier des .deb}
out=${2:?dossier de sortie}
case $out in /*) ;; *) out="$PWD/$out" ;; esac
key=${3:?empreinte de la clé GPG}
dist=stable
arch=amd64

ls "$debs"/*.deb >/dev/null 2>&1 || { echo "Aucun .deb dans $debs" >&2; exit 1; }

rm -rf "$out"
mkdir -p "$out/pool/main" "$out/dists/$dist/main/binary-$arch"
cp "$debs"/*.deb "$out/pool/main/"

(
  cd "$out"
  dpkg-scanpackages --multiversion --arch "$arch" pool/main /dev/null > "dists/$dist/main/binary-$arch/Packages" 2>/dev/null
  gzip -9kf "dists/$dist/main/binary-$arch/Packages"
)

cd "$out/dists/$dist"
{
  echo "Origin: Multitool"
  echo "Label: Multitool"
  echo "Suite: $dist"
  echo "Codename: $dist"
  echo "Architectures: $arch"
  echo "Components: main"
  echo "Date: $(LC_ALL=C date -u '+%a, %d %b %Y %H:%M:%S UTC')"
  echo "SHA256:"
  for f in main/binary-$arch/Packages main/binary-$arch/Packages.gz; do
    printf ' %s %16d %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$(stat -c %s "$f")" "$f"
  done
} > Release

gpg --batch --yes --pinentry-mode loopback -u "$key" --clearsign -o InRelease Release
gpg --batch --yes --pinentry-mode loopback -u "$key" --armor --detach-sign -o Release.gpg Release

cd ../..
gpg --export "$key" > key.gpg                # forme binaire, pour `signed-by=`
gpg --armor --export "$key" > key.asc        # forme texte
cp "$here/../docs/apt/install.sh" install.sh
echo "Dépôt APT prêt dans $out :"
find . -type f | sort
