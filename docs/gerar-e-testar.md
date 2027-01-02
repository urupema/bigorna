# Gerar e testar

## Testar

```sh
go test ./...
```

Os testes do TPM rodam com um TPM em software, o
[swtpm](https://github.com/stefanberger/swtpm). Os de `verify` iniciam um, se ele estiver
instalado. Os de `cmd/node-enroll` usam o que `NODE_ENROLL_SWTPM` indica;
[o CI](../.github/workflows/test.yml) mostra como. O CI também gera a ISO em duas
máquinas, com chaves criadas para cada uma e descartadas, e compara as duas.

## Gerar a ISO

O próprio [`image/build.sh`](../image/build.sh) diz do que precisa, e
[`image/VERSION`](../image/VERSION) é a versão que aparece na tela. Além da ISO, ele grava
`release.json` e `signer.pem`, o que um servidor precisa saber dela.

Tudo o que entra na ISO está fixado por uma versão ou um digest. Para mudar a versão do
Talos, mude-a no `go.mod` junto com os digests das imagens dele em `image/build.sh`.

A ISO para um teste com máquina real sai do workflow
[`build-test-iso`](../.github/workflows/build-test-iso.yml), iniciado à mão na `main`. Ele
assina com chaves descartadas no fim da execução e publica uma pré-release. Uma máquina
instalada com ela nunca é atualizada, só instalada de novo.

## As telas

As telas são desenhadas com os caracteres do console de texto do Linux, criados para cada
uma delas ([`cmd/node-enroll/console.go`](../cmd/node-enroll/console.go)). O logo e as
letras vêm [da marca](https://urupema.github.io/marca/), pelo
[`art/make.py`](../cmd/node-enroll/art/make.py).
