# Requisitos para usar a ISO do Forja

Confira esta página **antes** de gravar o pendrive. O passo a passo para conectar a máquina
está no [guia do Forja](https://forja.institutourupema.com.br/docs/guias/nos/).

> **A instalação apaga o disco escolhido inteiro**, com o sistema e os arquivos que estão
> nele. Copie antes o que quiser guardar. Os outros discos não são apagados.

## O que a máquina precisa ter

| Requisito | Detalhe |
|---|---|
| **Máquina física, de 64 bits** | Processador Intel ou AMD (x86-64). Máquina virtual é recusada, e ARM não funciona |
| **TPM 2.0 do fabricante** | Pode ser um chip ou parte do processador, com nomes como Intel PTT e AMD fTPM. TPM 1.2 não serve |
| **Boot registrado em SHA-256 e em SHA-1** | Ter TPM 2.0 não garante isso: [teste antes](#teste-o-tpm-antes) |
| **Secure Boot que aceite chaves novas** | A BIOS (UEFI) precisa deixar apagar as chaves atuais, o chamado Setup Mode |
| **Internet por cabo** | A ISO não usa Wi-Fi. A rede precisa dar o endereço sozinha (DHCP) |
| **Um disco que possa ser apagado** | Ele precisa informar um número de série ou WWID, senão não aparece na lista |

A rede precisa deixar a máquina abrir conexões HTTPS (porta 443) para
`forja.institutourupema.com.br`. Não é preciso abrir nenhuma porta de entrada. Uma rede de
empresa que troca os certificados para inspecionar o tráfego impede a conexão.

Para instalar, você também precisa de:

- um pendrive de 1 GB ou mais, que será apagado;
- monitor e teclado ligados à máquina;
- acesso ao Forja em outro aparelho, para digitar o código.

Ainda não medimos o mínimo de memória, de processador e de tamanho de disco.

### O que ainda não funciona

- **Placa de vídeo NVIDIA para processamento:** a ISO ainda não traz o driver dela.
- **Mais de um disco:** só o disco escolhido na instalação é usado.

## Teste o TPM antes

O Forja precisa do registro do boot em dois padrões, SHA-256 e SHA-1, para saber que a
máquina ligou com a ISO certa e com o Secure Boot ativado. Algumas máquinas têm TPM 2.0, mas
a BIOS registra o boot só em SHA-1, o mais antigo. Outras vêm com o SHA-1 desligado. Se faltar
um dos dois, a máquina é recusada.

O teste não muda nada na máquina:

1. Ligue a máquina num Linux. Se ela não tiver, use um pendrive do Ubuntu, na opção de
   **experimentar sem instalar**.
2. Abra o terminal e rode:

   ```sh
   cat /sys/class/tpm/tpm0/tpm_version_major
   grep . /sys/class/tpm/tpm0/pcr-sha256/{0,1,2,3,4,5,6,7}
   grep . /sys/class/tpm/tpm0/pcr-sha1/{0,1,2,3,4,5,6,7}
   ```

3. Compare o resultado:

| O que apareceu | O que significa |
|---|---|
| `2`, 8 códigos em `pcr-sha256` e 8 em `pcr-sha1`, **nenhum só com zeros** | A máquina passou neste teste. Confira os outros requisitos |
| `2` e 16 códigos, **algum só com zeros** | O padrão está ligado, mas a BIOS não registra o boot inteiro nele. **A máquina não serve**, a não ser que uma atualização da BIOS corrija isso |
| `2` e um erro em `pcr-sha256` | O SHA-256 está desligado. Veja [abaixo](#o-sha-256-está-desligado) |
| `2` e um erro em `pcr-sha1` | O SHA-1 está desligado. Ligue-o do [mesmo jeito](#o-sha-256-está-desligado) |
| `1` | O TPM é 1.2. Veja se a BIOS permite mudar para 2.0. Se não, a máquina não serve |
| Erro também no primeiro comando | O Linux não achou um TPM. Ative-o na BIOS e repita |

### O SHA-256 está desligado

1. Procure na BIOS, na parte de segurança ou de TPM, uma opção como **SHA-256** ou
   **PCR Bank**, e ligue.
2. Se não houver, atualize a BIOS pelo site do fabricante e procure de novo.
3. Repita o teste. **Não basta a pasta `pcr-sha256` aparecer:** os 8 códigos precisam estar
   preenchidos.

Para o SHA-1, os passos são os mesmos, com a pasta `pcr-sha1`. Os dois precisam ficar ligados
ao mesmo tempo: se a BIOS só deixa escolher um, a máquina não serve.

Se nada disso resolver, use outra máquina. Não recomendamos modificar a BIOS: isso pode
inutilizar a máquina.

### Máquinas que já testamos

| Máquina | BIOS | Resultado |
|---|---|---|
| Dell Inspiron 7580 (Intel PTT) | 1.18.0 | **Não serve.** O SHA-256 vem desligado e a BIOS não tem opção para ligar. Mesmo ligado por outro meio, só o primeiro dos 8 códigos é preenchido |

Ainda não temos uma máquina física que tenha concluído a instalação. Há
[relatos públicos](https://github.com/CachyOS/CachyOS-Settings/issues/323) de outros
notebooks sem SHA-256, então faça o teste mesmo em modelos conhecidos.

## Prepare a BIOS

Os nomes mudam com o fabricante. Se um dos discos tiver Windows com BitLocker, guarde antes
a chave de recuperação: mudar o Secure Boot pode fazer o Windows pedi-la.

1. **Ative o TPM.** Procure por TPM, PTT, fTPM ou Security Device.
2. **Apague as chaves do Secure Boot**, para ele entrar em **Setup Mode**. Procure por
   "Delete All Keys", "Clear Secure Boot Keys" ou "Reset to Setup Mode". Em alguns modelos,
   é preciso ativar antes o modo personalizado ("Custom Mode").
3. **Ligue pelo pendrive e escolha "Enroll Secure Boot keys".** A máquina grava as chaves
   da ISO e reinicia.
4. **Confira na BIOS se o Secure Boot está ativado**, e ligue pelo pendrive de novo. Agora
   aparece o código para digitar no Forja.

Cada ISO **de teste** tem as próprias chaves. Ao trocar de ISO, repita os passos 2 a 4.
Atualizar a BIOS ou voltar aos padrões dela também pode apagar as chaves.

Se desistir, use na BIOS a opção de restaurar as chaves de fábrica do Secure Boot.

## Se algo der errado

Até a tela dizer **"Máquina comprovada"**, nada foi instalado e nenhum disco foi apagado.

| O que acontece | O que fazer |
|---|---|
| A máquina ignora o pendrive e abre outro sistema ou o assistente do fabricante | As chaves da ISO podem não estar gravadas. Repita a [preparação da BIOS](#prepare-a-bios) |
| "a máquina não tem um TPM 2.0 ligado" | Ative o TPM na BIOS |
| "o TPM desta máquina está sem SHA-256" | Veja [o SHA-256 está desligado](#o-sha-256-está-desligado) |
| "o TPM desta máquina está sem SHA-1" | Ligue o SHA-1, [do mesmo jeito que o SHA-256](#o-sha-256-está-desligado), e deixe os dois ligados |
| "a BIOS desta máquina não registra o boot inteiro em SHA-256", ou em SHA-1 | Atualize a BIOS e repita o [teste](#teste-o-tpm-antes). Se não resolver, use outra máquina |
| "Falando com o Forja" não some | Confira o cabo de rede, a internet e se a rede libera o endereço do Forja |
| "nenhum disco foi encontrado além do pendrive" | Confira se a BIOS mostra o disco. Um disco sem número de série nem WWID não serve |
| O código aparece, mas o Forja recusa a máquina | Veja o motivo no [guia do Forja](https://forja.institutourupema.com.br/docs/guias/nos/#acompanhar). Se for a prova do TPM, faça o [teste do TPM](#teste-o-tpm-antes) |

Para relatar um problema, abra uma
[issue](https://github.com/urupema/bigorna/issues) com o modelo da máquina, a versão da BIOS
e a mensagem da tela. Não publique o código da tela nem o número de série.
