# Build and test

## Test

```sh
go test ./...
```

Everything the build takes is held by a version or a digest. To change the version of
Talos, change it in `go.mod` with the digests of its images in `image/build.sh`.

The tests of the TPM run against a software one, [swtpm](https://github.com/stefanberger/swtpm),
when `NODE_ENROLL_SWTPM` names it; [the CI](../.github/workflows/test.yml) shows how. It also
builds the ISO on two machines, with keys made for each and thrown away, and compares them.

## Build the ISO

To build the ISO, [`image/build.sh`](../image/build.sh) says what it takes, and
[`image/VERSION`](../image/VERSION) is the version the screen shows. Besides the ISO, it
writes `release.json` and `signer.pem`, what a server must know of it.

An ISO for a test with a real machine comes from the workflow
[`build-test-iso`](../.github/workflows/build-test-iso.yml), run by hand on `main`. It signs
with keys thrown away at the end of the run, and publishes a prerelease. A machine
installed from it is never updated, only installed again.

## The screens

The screens are drawn with the characters of Linux's text console, which are made for each of
them ([`cmd/node-enroll/console.go`](../cmd/node-enroll/console.go)). The logo and the letters
come from [the brand](https://urupema.github.io/marca/), by
[`art/make.py`](../cmd/node-enroll/art/make.py).
