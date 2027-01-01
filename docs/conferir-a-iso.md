# Conferir uma ISO oficial

Qualquer pessoa pode conferir se uma ISO oficial é o que este repositório gera, sem as
chaves da Urupema: gere a sua a partir do mesmo commit, assinada com chaves que você criar,
e compare as duas. É preciso ter Linux em amd64, Docker, Go, o talosctl da mesma versão do
Talos que está no [`go.mod`](../go.mod) e a porta 5000 livre.

```sh
keys=$(scripts/throwaway-keys.sh)
ENROLL_URL=https://forja.institutourupema.com.br/enroll KEYS=$keys image/build.sh minha
go run ./cmd/bigorna compare --signer signer.pem oficial.iso minha/metal-amd64-secureboot.iso
```

`signer.pem` é o certificado da Urupema. Pegue-o onde a Urupema o publica, não com quem lhe
deu a ISO.

## O que ele compara

O programa lê as duas ISOs por conta própria, com os dois sistemas de arquivos de cada uma,
e segue o instalador que está dentro delas até cada arquivo. Tudo precisa ser igual, menos:

- **as assinaturas**, que precisam ser as do dono do certificado sobre cada programa;
- **o certificado de quem assina**, onde a ISO o cadastra; os outros precisam ser os mesmos;
- **a chave das assinaturas de PCR**, uma só na ISO inteira, e o que ela assina.

Um arquivo que só exista em uma delas, ou bytes que não pertençam a nenhum arquivo, também
reprovam a ISO.

## O que ele não diz

- Se este código é seguro: isso cabe a quem o lê.
- O que há dentro do Talos. As imagens dele vêm como os autores as publicam, fixadas pelos
  digests em [`image/build.sh`](../image/build.sh).
- O que há nos campos livres dos sistemas de arquivos, como datas e permissões, e das
  assinaturas. Nada que é executado fica ali.
