# Check an official ISO

Anyone can check that an official ISO is what this repository builds, without the Urupema's
keys: build your own from the same commit, signed with keys you make, and compare the two.
It takes Linux on amd64, Docker, Go, talosctl of the version of Talos in [`go.mod`](../go.mod),
and port 5000 free.

```sh
keys=$(scripts/throwaway-keys.sh)
ENROLL_URL=https://forja.institutourupema.com.br/enroll KEYS=$keys image/build.sh mine
go run ./cmd/bigorna compare --signer signer.pem official.iso mine/metal-amd64-secureboot.iso
```

`signer.pem` is the Urupema's certificate. Take it from where the Urupema publishes it, not
from whoever gave you the ISO.

## What it compares

It reads the two ISOs by itself, both file systems of each, and follows the installer inside
them down to each file. Everything must be equal, but for:

- **the signatures**, which must be the signer's over each program;
- **the signer's certificate**, where the ISO enrolls it; the others must be the same;
- **the key of the PCR signatures**, one in the whole ISO, and what it signs.

A file that only one of them has, or bytes that belong to no file, fail too.

## What it does not tell

- That this code is safe: that is for whoever reads it.
- What is inside Talos. Its images come as their makers publish them, held by their digests
  in [`image/build.sh`](../image/build.sh).
- What is in the spare fields of the file systems, such as dates and permissions, and of the
  signatures. Nothing that runs is there.
