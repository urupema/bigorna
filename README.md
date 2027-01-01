# Bigorna

The ISO that turns a machine into a node of the [Forja](https://forja.institutourupema.com.br),
in its organization's own cluster. It is [Talos](https://www.talos.dev) with a program of
ours, `node-enroll`, which Talos starts before anything is installed. This repository has
everything of ours that runs on the machine, and what checks its proof.

> **Vai conectar uma máquina ao Forja?** Comece pelos
> [requisitos e pelo teste do TPM](docs/requisitos.md), em português. O teste leva poucos
> minutos, não apaga nada e evita descobrir só no fim que a máquina não serve.

**In testing.** The Urupema's signing keys are still to be made, and no official ISO exists.
The test ISOs in the releases are for the Forja's own tests, and no physical machine has
finished an installation yet.

## Documentation

| To | Read |
|---|---|
| Know whether a machine will do, and prepare it | [Requisitos](docs/requisitos.md) (in Portuguese) |
| Connect it, follow it and remove it | [The Forja's guide](https://forja.institutourupema.com.br/docs/guias/nos/) (in Portuguese) |
| Know what the machine sends, and what its proof holds | [How it works](docs/how-it-works.md) |
| Check that an official ISO is this code | [Check an official ISO](docs/check-the-iso.md) |
| Change the code or build an ISO | [Build and test](docs/build.md) |

## What happens on the machine

1. The machine boots the ISO and shows a code. Nothing is installed or wiped yet.
2. Its owner types the code in the Forja, checks the machine and picks a disk.
3. The machine proves by its TPM that it booted this ISO, with Secure Boot on.
4. Only then it gets its configuration, encrypted to that TPM. Talos wipes the disk picked,
   and no other, installs itself and restarts.
5. The installed machine opens one HTTPS connection to its organization's cluster
   (`node-link`), and accepts none from the network it is on.

Not every machine will do: see [what it takes](docs/requisitos.md).

![The screen of the ISO, with the code, a QR code of the Forja's address and three steps](docs/screen.png)

## What is here

| Path | What it is |
|---|---|
| [`cmd/node-enroll`](cmd/node-enroll) | The program of the ISO: the code, the disks, the proof, and the configuration applied |
| [`cmd/node-link`](cmd/node-link), [`link`](link) | The one connection between an installed machine and its cluster, and its other end |
| [`machine/machine.yaml`](machine/machine.yaml) | The Talos configuration a machine gets: what it runs and what it lets in |
| [`verify`](verify) | What decides whether a proof holds |
| [`image`](image) | `build.sh`, which builds the ISO and the Talos it installs, and what goes in them |
| [`cmd/bigorna`](cmd/bigorna), [`compare`](compare) | `bigorna compare`, which [checks an official ISO](docs/check-the-iso.md), and `bigorna measure`, the PCR 11 values of an image |

The server that answers the machine, the clusters and the signing keys are not here.

## License

[Apache-2.0](LICENSE), for the code of this repository. It gives no right to the names and
marks of the Instituto Urupema, such as the logo on the screen, nor to its signing keys.

The letters on the screen are of JetBrains Mono, under the
[SIL Open Font License](cmd/node-enroll/art/OFL-JetBrainsMono.txt).

The ISO also carries what is not ours, under its own licenses: Talos (MPL-2.0), and what
Talos brings, Linux (GPL-2.0) among it.
