# Bigorna

A ISO que transforma uma máquina em nó do [Forja](https://forja.institutourupema.com.br), no
cluster da organização dona dela. É o [Talos](https://www.talos.dev) com um programa nosso,
o `node-enroll`, que o Talos inicia antes de qualquer instalação. Este repositório tem tudo
o que é nosso e roda na máquina, e o que confere a prova que ela dá.

> **Vai conectar uma máquina?** Comece pelos
> [requisitos e pelo teste do TPM](docs/requisitos.md). O teste leva poucos minutos, não
> apaga nada e evita descobrir só no fim que a máquina não serve.

**Em teste.** As chaves de assinatura da Urupema ainda não foram criadas, e não existe ISO
oficial. As ISOs de teste nas releases são para os testes do próprio Forja, e nenhuma
máquina física concluiu uma instalação até agora.

## Documentação

| Para | Leia |
|---|---|
| Saber se a máquina serve e prepará-la | [Requisitos](docs/requisitos.md) |
| Conectar, acompanhar e remover a máquina | [Guia do Forja](https://forja.institutourupema.com.br/docs/guias/nos/) |
| Saber o que a máquina envia e o que a prova garante | [Como funciona](docs/como-funciona.md) |
| Conferir se uma ISO oficial saiu deste código | [Conferir uma ISO oficial](docs/conferir-a-iso.md) |
| Mudar o código ou gerar uma ISO | [Gerar e testar](docs/gerar-e-testar.md) |

## O que acontece na máquina

1. A máquina liga pela ISO e mostra um código. Nada foi instalado nem apagado ainda.
2. A pessoa digita o código no Forja, confere a máquina e escolhe um disco.
3. A máquina prova, pelo TPM, que ligou com esta ISO e com o Secure Boot ativado.
4. Só então ela recebe a configuração, cifrada para aquele TPM. O Talos apaga o disco
   escolhido, e nenhum outro, instala-se nele e reinicia.
5. A máquina instalada abre uma única conexão HTTPS com o cluster da organização
   (`node-link`) e não aceita nenhuma conexão vinda da rede em que está.

![A tela da ISO, com o código, um QR code do endereço do Forja e três passos](docs/screen.png)

## O que há aqui

| Caminho | O que é |
|---|---|
| [`cmd/node-enroll`](cmd/node-enroll) | O programa da ISO: o código, os discos, a prova e a aplicação da configuração |
| [`cmd/node-link`](cmd/node-link), [`link`](link) | A única conexão entre a máquina instalada e o cluster dela, e a outra ponta dessa conexão |
| [`machine/machine.yaml`](machine/machine.yaml) | A configuração do Talos que a máquina recebe: o que ela roda e o que deixa entrar |
| [`verify`](verify) | O que decide se uma prova vale |
| [`image`](image) | O `build.sh`, que gera a ISO e o Talos que ela instala, e o que vai dentro deles |
| [`cmd/bigorna`](cmd/bigorna), [`compare`](compare) | O `bigorna compare`, que [confere uma ISO oficial](docs/conferir-a-iso.md), e o `bigorna measure`, que dá os valores do PCR 11 de uma imagem |

O servidor que responde à máquina, os clusters e as chaves de assinatura não estão aqui.

O código, os comentários e os commits são em inglês; a documentação, em português.

## Licença

[Apache-2.0](LICENSE), para o código deste repositório. Ela não dá direito aos nomes e
marcas do Instituto Urupema, como o logo que aparece na tela, nem às chaves de assinatura
dele.

As letras da tela são da JetBrains Mono, sob a
[SIL Open Font License](cmd/node-enroll/art/OFL-JetBrainsMono.txt).

A ISO também leva o que não é nosso, sob as licenças de cada um: o Talos (MPL-2.0) e o que
ele traz, como o Linux (GPL-2.0).
