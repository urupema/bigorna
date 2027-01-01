# Bigorna

The ISO that turns a machine into a node of the [Forja](https://forja.institutourupema.com.br),
in its organization's own cluster. It is [Talos](https://www.talos.dev) with a program of
ours, `node-enroll`, which Talos starts before anything is installed. This repository has
everything of ours that runs on the machine, and what checks its proof.

**In testing.** The Urupema's signing keys are still to be made, and no official ISO exists.

## What happens on the machine

1. The machine boots the ISO and shows a code. Nothing is installed or wiped yet.
2. Its owner types the code in the Forja, checks the machine and picks a disk.
3. The machine proves by its TPM that it booted this ISO, with Secure Boot on.
4. Only then it gets its configuration, encrypted to that TPM. Talos wipes the disk picked,
   and no other, installs itself and restarts.
5. The installed machine opens one HTTPS connection to its organization's cluster
   (`node-link`), and accepts none from the network it is on.

It takes a TPM 2.0, firmware that measures the boot into its SHA-256 PCRs, Secure Boot, and a
wired network.

![The screen of the ISO, with the code, a QR code of the Forja's address and three steps](docs/screen.png)

## What is here

| Path | What it is |
|---|---|
| [`cmd/node-enroll`](cmd/node-enroll) | The program of the ISO: the code, the disks, the proof, and the configuration applied |
| [`cmd/node-link`](cmd/node-link), [`link`](link) | The one connection between an installed machine and its cluster, and its other end |
| [`machine/machine.yaml`](machine/machine.yaml) | The Talos configuration a machine gets: what it runs and what it lets in |
| [`verify`](verify) | What decides whether a proof holds |
| [`image`](image) | `build.sh`, which builds the ISO and the Talos it installs, and what goes in them |
| [`cmd/bigorna`](cmd/bigorna), [`compare`](compare) | `bigorna compare`, which [checks an official ISO](#check-an-official-iso), and `bigorna measure`, the PCR 11 values of an image |

The server that answers the machine, the clusters and the signing keys are not here.

## The calls

Every call is a JSON `POST` over HTTPS, under the `ENROLL_URL` the ISO is built with.
Redirects are refused, so what the machine sends stays at that address.

| Call | The machine sends | The server answers |
|---|---|---|
| `/codes` | Manufacturer, model, serial number, UUID, and each disk's model, size, serial number and WWID | `id`, a secret of this boot, and `code`, for the screen |
| `/challenge`, repeated | `id` | `nonce`, once the owner has typed the code and picked the disk; empty before |
| `/proof` | `id` and the TPM's quote over the nonce, with the firmware's event log | A random activation challenge sealed to the TPM, in the same envelope as a configuration |
| `/activation` | `id` and the decrypted challenge in `activation` (hex) | The configuration in AES-256-GCM, with `id` as the associated data, and its key sealed to that TPM |

A `4xx` ends the code, with the reason in `detail`, in Portuguese, for the screen; the
machine then asks for a new one. After any other failure it repeats the call.

## What the proof holds

- **The machine has a physical TPM**: its endorsement key has a certificate of a TPM
  manufacturer.
- **It booted this ISO.** The boot stub measures into PCR 11 every part of the image, our
  program and the embedded configuration included, so the value is computed from the image
  alone (`bigorna measure`). The image has two boot entries, and only the main one is
  accepted.
- **Secure Boot was on**, and everything booted is signed by the Urupema's key.
- **It answers this challenge.** The server takes each nonce once.

**What it does not hold.** All but the TPM and the challenge rests on the firmware measuring
the boot into the SHA-256 PCRs 0-7. Some firmware leaves them alone
([CVE-2021-42299](https://google.github.io/security-research/pocs/bios/tpm-carte-blanche/writeup.html)),
and another system started there can extend them itself and give the proof of a genuine boot.
The server cannot tell the two apart. The ISO refuses such a machine before it shows a code,
which protects an owner who boots it, but not from whoever boots something else on purpose.

## Why it is this way

- **Our own program.** Talos's own enrollment sends no disks, so nobody could pick one, and
  it downloads the configuration as soon as the code is accepted, before any proof.
- **The disk goes by its serial number or WWID.** `nvme0n1` can be another disk on the next
  boot. A disk with neither is not offered, nor is the USB stick.
- **The image closes every port.** Without a configuration, Talos accepts one from anyone on
  the machine's network, on port 50000. The embedded configuration
  ([`image/node-enroll/network.yaml`](image/node-enroll/network.yaml)) blocks it.
- **The installer goes in the ISO**, as Talos's image cache, so that a machine needs no
  registry to install. The cache is not measured: the configuration names the installer by
  its digest.
- **The machine also takes Microsoft's certificates.** The firmware of most video cards is
  signed with them, and without them the screen may show nothing. Another system Microsoft
  signed may then boot on the machine, and it gets nothing: the proof refuses it, and the
  disk opens only to a boot the Urupema signed (PCRs 7 and 11).
- **"Reset system disk" stays in the ISO's boot menu.** Talos's image builder always adds it.
  Whoever is at the machine can wipe its disk anyway, and a machine booted from it is refused.

## Check an official ISO

Anyone can check that an official ISO is what this repository builds, without the Urupema's
keys: build your own from the same commit, signed with keys you make, and compare the two.
It takes Linux on amd64, Docker, Go, talosctl of the version of Talos in [`go.mod`](go.mod),
and port 5000 free.

```sh
keys=$(scripts/throwaway-keys.sh)
ENROLL_URL=https://forja.institutourupema.com.br/enroll KEYS=$keys image/build.sh mine
go run ./cmd/bigorna compare --signer signer.pem official.iso mine/metal-amd64-secureboot.iso
```

`signer.pem` is the Urupema's certificate. Take it from where the Urupema publishes it, not
from whoever gave you the ISO.

It reads the two ISOs by itself, both file systems of each, and follows the installer inside
them down to each file. Everything must be equal, but for:

- **the signatures**, which must be the signer's over each program;
- **the signer's certificate**, where the ISO enrolls it; the others must be the same;
- **the key of the PCR signatures**, one in the whole ISO, and what it signs.

A file that only one of them has, or bytes that belong to no file, fail too.

**What it does not tell:**

- That this code is safe: that is for whoever reads it.
- What is inside Talos. Its images come as their makers publish them, held by their digests
  in [`image/build.sh`](image/build.sh).
- What is in the spare fields of the file systems, such as dates and permissions, and of the
  signatures. Nothing that runs is there.

## Build and test

```sh
go test ./...
```

Everything the build takes is held by a version or a digest. To change the version of
Talos, change it in `go.mod` with the digests of its images in `image/build.sh`.

The tests of the TPM run against a software one, [swtpm](https://github.com/stefanberger/swtpm),
when `NODE_ENROLL_SWTPM` names it; [the CI](.github/workflows/test.yml) shows how. It also
builds the ISO on two machines, with keys made for each and thrown away, and compares them.

The screens are drawn with the characters of Linux's text console, which are made for each of
them ([`cmd/node-enroll/console.go`](cmd/node-enroll/console.go)). The logo and the letters
come from [the brand](https://urupema.github.io/marca/), by
[`art/make.py`](cmd/node-enroll/art/make.py).

To build the ISO, [`image/build.sh`](image/build.sh) says what it takes, and
[`image/VERSION`](image/VERSION) is the version the screen shows. Besides the ISO, it
writes `release.json` and `signer.pem`, what a server must know of it.

## License

[Apache-2.0](LICENSE), for the code of this repository. It gives no right to the names and
marks of the Instituto Urupema, such as the logo on the screen, nor to its signing keys.

The letters on the screen are of JetBrains Mono, under the
[SIL Open Font License](cmd/node-enroll/art/OFL-JetBrainsMono.txt).

The ISO also carries what is not ours, under its own licenses: Talos (MPL-2.0), and what
Talos brings, Linux (GPL-2.0) among it.
