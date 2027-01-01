#!/usr/bin/env bash
# Builds the ISO an organization boots its machine from, signed with the Urupema's keys. It
# carries the installer of the Talos it leaves on the disk, signed with them too, so that no
# machine needs a registry or a credential to install.
#
#   ENROLL_URL=https://... KEYS=/dev/shm/<dir> image/build.sh <output directory>
#
# KEYS holds uki-signing-key.pem, uki-signing-cert.pem and pcr-signing-key.pem, as
# `talosctl gen secureboot uki` and `talosctl gen secureboot pcr` write them. They are read
# from memory only, and the containers that read them have no network. It takes Docker, Go,
# talosctl (scripts/install-talosctl.sh), and port 5000 of this machine. The version of Talos
# is that of its Go module in go.mod.
#
# Besides the ISO, the output has what the server must know of it: release.json, with the
# installer's digest, the PCR 11 values and the ISO's version, size and SHA-256, and
# signer.pem, the certificate it is signed with.
#
# Whoever builds the same commit with the same ENROLL_URL gets the same ISO, but for the
# signatures and the keys: `bigorna compare` checks it. So everything that goes in is held by
# its digest, and nothing takes the time or the versions of this machine.
set -euo pipefail
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1767225600
unset GOFLAGS GOEXPERIMENT GOAMD64 GOFIPS140

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(dirname "$here")
out=${1:?usage: ENROLL_URL=... KEYS=... build.sh <output directory>}
: "${ENROLL_URL:?the https URL the machine asks for its code}" "${KEYS:?the directory of the signing keys, in /dev/shm}"
[[ $ENROLL_URL =~ ^https://[A-Za-z0-9./:_-]+$ ]] || { echo "ENROLL_URL must be an https URL" >&2; exit 1; }
KEYS=$(realpath "$KEYS")
[[ $KEYS == /dev/shm/* ]] || { echo "KEYS must be in /dev/shm" >&2; exit 1; }
for file in uki-signing-key.pem uki-signing-cert.pem pcr-signing-key.pem; do
  [[ -s $KEYS/$file ]] || { echo "$KEYS/$file is missing" >&2; exit 1; }
done

talos=$(go -C "$root" list -m -f '{{.Version}}' github.com/siderolabs/talos/pkg/machinery)
# Of the same version of Talos: change the three together.
images_of=v1.14.7
imager=ghcr.io/siderolabs/imager@sha256:e95c8bdb8e581fd56fb78284dc44f0bf477329980626ac444d12eb43bedc7bc7
base=ghcr.io/siderolabs/installer-base@sha256:7638f77573d8aff95d99190c5850e54f0c01de75d37e755e65ba73920130aec2
registry_image=registry@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586
[[ $talos == "$images_of" ]] || { echo "go.mod has Talos $talos, and the images here are of $images_of" >&2; exit 1; }
[[ $(talosctl version --client --short) == *"$talos"* ]] || { echo "talosctl is not $talos" >&2; exit 1; }
GOTOOLCHAIN=go$(go -C "$root" list -m -f '{{.GoVersion}}')
export GOTOOLCHAIN
# Docker may compress an image again on its way through it, which changes its digest: crane
# moves it as it is.
crane() { go run github.com/google/go-containerregistry/cmd/crane@v0.22.1 "$@"; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out" "$work/in/base"
out=$(realpath "$out")

# An extension is a program and its service, as the root filesystem Talos overlays:
# node-enroll goes in the ISO alone, and node-link in the Talos it installs.
extension() { # <name>
  local tree=$work/$1
  mkdir -p "$tree/rootfs/usr/local/etc/containers" "$tree/rootfs/usr/local/lib/containers/$1/etc/ssl/certs"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go -C "$root" build -trimpath -buildvcs=false \
    -ldflags="-s -w -X main.isoVersion=$(cat "$here/VERSION") -X main.talosVersion=$talos" \
    -o "$tree/rootfs/usr/local/lib/containers/$1/$1" "./cmd/$1"
  cp "$here/$1/manifest.yaml" "$tree/manifest.yaml"
  sed "s|@ENROLL_URL@|$ENROLL_URL|" "$here/$1/$1.yaml" >"$tree/rootfs/usr/local/etc/containers/$1.yaml"
  tar -C "$tree" --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf "$work/in/$1.tar" manifest.yaml rootfs
}
extension node-enroll
extension node-link

docker pull -q --platform linux/amd64 "$imager" >/dev/null
crane pull --platform linux/amd64 --format oci --annotate-ref "$base" "$work/in/base"

profile() { # <kind>
  cat <<YAML
arch: amd64
platform: metal
secureboot: true
version: $talos
customization:
  embeddedMachineConfiguration: |
$(sed 's/^/    /' "$here/node-enroll/network.yaml")
YAML
  # Talos's own dashboard would cover the code.
  [[ $1 == iso ]] && printf '  extraKernelArgs: [talos.dashboard.disabled=1]\n'
  cat <<YAML
input:
  kernel: {path: /usr/install/amd64/vmlinuz}
  initramfs: {path: /usr/install/amd64/initramfs.xz}
  sdStub: {path: /usr/install/amd64/systemd-stub.efi}
  sdBoot: {path: /usr/install/amd64/systemd-boot.efi}
  baseInstaller: {imageRef: $base, ociPath: /in/base}
  secureboot:
    # Microsoft's certificates too: a video card's firmware is signed with them, and without
    # them the machine may show nothing, not even the code. Another system they sign may boot,
    # and neither passes the proof nor opens the disk (docs/como-funciona.md).
    includeWellKnownCerts: true
    secureBootSigner: {keyPath: /secureboot/uki-signing-key.pem, certPath: /secureboot/uki-signing-cert.pem}
    pcrSigner: {keyPath: /secureboot/pcr-signing-key.pem}
YAML
  if [[ $1 == iso ]]; then
    printf '  systemExtensions: [{tarballPath: /in/node-enroll.tar}]\n  imageCache: {ociPath: /in/cache}\n'
  else
    printf '  systemExtensions: [{tarballPath: /in/node-link.tar}]\n'
  fi
  printf 'output: {kind: %s, outFormat: raw}\n' "$1"
}
build() { # <kind> <output directory>
  profile "$1" | docker run --rm -i --network none -e SOURCE_DATE_EPOCH \
    -v "$KEYS:/secureboot:ro" -v "$work/in:/in:ro" -v "$2:/out" "$imager" -
}

# The installer goes in the ISO as Talos's image cache, under this name. The cache is not
# measured: what is installed is held by the digest, which comes in the configuration.
installer=127.0.0.1:5000/installer
mkdir "$work/installer"
build installer "$work/installer"
registry=$(docker run -d --rm -p 127.0.0.1:5000:5000 "$registry_image")
trap 'docker rm -f "$registry" >/dev/null; rm -rf "$work"' EXIT
for _ in {1..30}; do curl -fs http://127.0.0.1:5000/v2/ >/dev/null && break; sleep 1; done
crane push --insecure "$work/installer/installer-amd64-secureboot.tar" "$installer:$talos" >/dev/null
digest=$(crane digest --insecure "$installer:$talos")
[[ $digest == sha256:* ]] || { echo "the installer has no digest" >&2; exit 1; }
talosctl image cache-create --insecure --cosign-signatures=false --images "$installer@$digest" --image-cache-path "$work/in/cache" >/dev/null
build iso "$out"

iso=$out/metal-amd64-secureboot.iso
uki=$work/uki
mkdir "$uki"
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$out:/out:ro" -v "$uki:/uki" --entrypoint xorriso "$imager" \
  -osirrox on -indev /out/metal-amd64-secureboot.iso -extract /EFI/Linux /uki 2>/dev/null
chmod -R u+rwX "$uki"
measured=$(go -C "$root" run ./cmd/bigorna measure "$(ls "$uki"/*.efi)")
cp "$KEYS/uki-signing-cert.pem" "$out/signer.pem"
jq -n --arg installer "$installer@$digest" --argjson images "$measured" --arg version "$talos" \
  --argjson size "$(stat -c %s "$iso")" --arg sha256 "$(sha256sum "$iso" | cut -d' ' -f1)" \
  '{installer: $installer, images: $images, iso: {version: $version, sizeBytes: $size, sha256: $sha256}}' >"$out/release.json"
cat "$out/release.json"
