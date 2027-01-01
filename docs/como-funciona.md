# Como funciona

O que a máquina e o servidor dizem um ao outro, o que a prova garante e por que a ISO é
assim. Os passos, como a pessoa os vê, estão no [README](../README.md#o-que-acontece-na-máquina).

## As chamadas

Toda chamada é um `POST` com JSON, por HTTPS, a partir do `ENROLL_URL` com que a ISO foi
gerada. Redirecionamentos são recusados, para que o que a máquina envia não saia desse
endereço.

| Chamada | A máquina envia | O servidor responde |
|---|---|---|
| `/codes` | Fabricante, modelo, número de série e UUID, e o modelo, o tamanho, o número de série e o WWID de cada disco | `id`, um segredo deste boot, e `code`, para a tela |
| `/challenge`, repetida | `id` | `nonce`, depois que a pessoa digitou o código e escolheu o disco; vazio antes disso |
| `/proof` | `id` e a citação (quote) do TPM sobre o nonce, com o registro de eventos do firmware | Um desafio de ativação aleatório, selado para o TPM, no mesmo envelope de uma configuração |
| `/activation` | `id` e o desafio decifrado, em `activation` (hexadecimal) | A configuração em AES-256-GCM, com o `id` como dado associado, e a chave dela selada para aquele TPM |

Um `4xx` encerra o código, com o motivo em `detail`, em português, para a tela; a máquina
então pede outro. Depois de qualquer outra falha, ela repete a chamada.

## O que a prova garante

- **A máquina tem um TPM físico**: a chave de endosso dele tem um certificado de um
  fabricante de TPM.
- **Ela ligou com esta ISO.** O stub de boot mede no PCR 11 cada parte da imagem, incluindo
  o nosso programa e a configuração embutida, e por isso o valor pode ser calculado só com a
  imagem (`bigorna measure`). A imagem tem duas entradas de boot, e só a principal é aceita.
- **O Secure Boot estava ativado**, e tudo o que iniciou está assinado pela chave da Urupema.
- **Ela responde a este desafio.** O servidor aceita cada nonce uma única vez.

### O que a prova não garante

Fora o TPM físico e a resposta ao desafio, tudo depende de o firmware medir o boot nos PCRs
0-7 em SHA-256. Alguns firmwares não fazem isso
([CVE-2021-42299](https://google.github.io/security-research/pocs/bios/tpm-carte-blanche/writeup.html)),
e outro sistema que inicie numa máquina dessas pode preencher os PCRs por conta própria e dar
a prova de um boot legítimo. O servidor não consegue diferenciar os dois casos.

A ISO recusa essa máquina antes de mostrar o código. Isso protege quem liga a máquina pela
ISO, mas não impede quem, de propósito, liga outro sistema.

## Por que é assim

- **Um programa nosso.** O cadastro do próprio Talos não envia os discos, e ninguém poderia
  escolher um. Além disso, ele baixa a configuração assim que o código é aceito, antes de
  qualquer prova.
- **O disco é identificado pelo número de série ou pelo WWID.** `nvme0n1` pode ser outro
  disco no próximo boot. Um disco sem nenhum dos dois não é oferecido, nem o pendrive.
- **A imagem fecha todas as portas.** Sem configuração, o Talos aceita uma de qualquer
  pessoa na rede da máquina, pela porta 50000. A configuração embutida
  ([`image/node-enroll/network.yaml`](../image/node-enroll/network.yaml)) bloqueia isso.
- **O instalador vai dentro da ISO**, no cache de imagens do Talos, para que a máquina não
  precise de um registro de imagens para instalar. O cache não é medido: a configuração diz
  qual é o instalador pelo digest dele.
- **A máquina também aceita os certificados da Microsoft.** O firmware da maioria das placas
  de vídeo é assinado com eles, e sem eles a tela pode não mostrar nada. Com isso, outro
  sistema assinado pela Microsoft pode iniciar na máquina, mas não consegue nada: a prova o
  recusa, e o disco só abre para um boot assinado pela Urupema (PCRs 7 e 11).
- **A opção "Reset system disk" continua no menu de boot da ISO.** O gerador de imagens do
  Talos sempre a inclui. Quem está diante da máquina pode apagar o disco de qualquer forma,
  e uma máquina que ligou por essa opção é recusada.
- **SHA-1 não é aceito.** É possível criar dois arquivos diferentes com o mesmo SHA-1, e o
  Talos vincula o disco aos PCRs em SHA-256. Uma máquina cujo firmware só mede o boot em
  SHA-1 não pode ser nó, nem com os PCRs em SHA-256 ligados
  ([como descobrir antes de instalar](requisitos.md#teste-o-tpm-antes)).
