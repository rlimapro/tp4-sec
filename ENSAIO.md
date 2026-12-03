# Ensaio da demonstração (TP4 §7)

Roteiro dos 9 testes da apresentação, na ordem em que as coisas acontecem
numa conexão: TLS, depois autenticação, depois E2E. Cada teste diz o que
prova, qual ataque simula, como rodar, o que observar e por que funciona.

Pré-requisito: o sistema já roda com os arquivos da seção 4 do
[COMO-USAR.md](COMO-USAR.md) (Google, Let's Encrypt, hosts).

## Antes de começar

Todos os comandos rodam na raiz do repositório, com o venv ativo em cada
terminal. Para encurtar, **`CLIENTE`** significa:

```sh
python -m client.client --host tp4-mensageria-sec-26.duckdns.org
```

O **terminal 1, servidor**, fica aberto o tempo todo (o teste 9 pede para
reiniciá-lo). Deixe-o visível: em quase todos os testes, a "prova" aparece
nos logs dele.

```sh
python -m server.handshake_server --show-relay
```

Quando o servidor recusa alguém, o log dele mostra
`WARNING autenticação rejeitada (<motivo>): peer=(…)`.

---

## Teste 1 — Usuário anônimo é rejeitado

**O que prova.** Ninguém chega ao protocolo do TP3 sem se identificar pelo
Google. No TP3, qualquer programa que soubesse montar um `HELLO` entrava.

**Ataque simulado.** Um cliente ignora o pedido de identificação e tenta
pular direto para o handshake do TP3.

**Como rodar** (terminal 2). O navegador **não** abre: esse cliente nem tenta
logar.

```sh
CLIENTE --auth-attack anonymous
```

**O que observar.** No cliente:

```text
✓  TLS estabelecido · TLSv1.3 · TLS_AES_256_GCM_SHA384 (256 bits)
⚠  Enviando HELLO do TP3 sem ID Token
✗  Servidor recusou a conexão · autenticação exigida: envie o ID Token antes do HELLO
```

No servidor, o mesmo motivo no `WARNING autenticação rejeitada`.

**Por que funciona.** Depois do túnel TLS, o servidor envia `AUTH_CHALLENGE`
e só aceita como próxima mensagem um `AUTH` com o ID Token. Qualquer outro
frame recebe `AUTH_FAIL`, a conexão é fechada e nenhuma sessão é criada.
Código: `server/auth.py`, `Authenticator.authenticate`.

**Ponto para a fala.** O TLS funcionou: o túnel foi montado. O TLS protege o
canal, mas não diz quem é o usuário; isso é papel do OIDC.

**Bloco:** 3.

---

## Teste 2 — Token forjado é rejeitado

**O que prova.** O servidor não confia no *conteúdo* do token, e sim na
**assinatura do Google**. Qualquer um escreve um JWT; só o Google o assina
com a chave privada dele.

**Ataque simulado.** O atacante monta um ID Token "perfeito": `iss` do
Google, `aud` do nosso app, `admin@example.com` com `email_verified: true` e
até o `nonce` correto da conexão. Mas assina com uma chave RSA gerada por ele.

**Como rodar** (terminal 2):

```sh
CLIENTE --auth-attack forged
```

**O que observar.**

```text
⚠  Enviando ID Token forjado (assinado por outra chave)
✗  Servidor recusou a conexão · chave de assinatura desconhecida (kid fora do JWKS)
```

**Por que funciona.** O cabeçalho do JWT traz um `kid` (identificador da
chave). O servidor baixa o JWKS, a lista de chaves públicas do Google, e
procura esse `kid`; o do atacante não está lá. Se ele copiasse um `kid` real,
a verificação RS256 da assinatura falharia, porque ele não tem a chave
privada (esse caso está em `tests/test_oidc.py`). Código: `common/oidc.py`,
`GoogleIdTokenVerifier.verify`, etapa 1.

**Bloco:** 3.

---

## Teste 3 — Token legítimo reaproveitado é rejeitado (anti-replay)

**O que prova.** Mesmo um token **verdadeiro** (assinado pelo Google, dentro
da validade, para o nosso app) só serve para a conexão em que foi pedido.
Quem rouba um token não consegue usá-lo.

**Ataque simulado.** Alguém captura o ID Token de um usuário (de um log, de
outra máquina) e tenta se conectar com ele.

**Como rodar** (terminal 2). O navegador **abre**: faça o login normalmente.

```sh
CLIENTE --auth-attack reuse
```

O cliente autentica uma 1ª conexão, fecha, abre uma 2ª e reapresenta **o
mesmo token**.

**O que observar.**

```text
✓  1ª conexão autenticada como <seu e-mail>
⚠  Abrindo nova conexão e reapresentando o MESMO ID Token
✗  Servidor recusou a conexão · nonce não confere (token de outra sessão/replay)
```

**Por que funciona.** A cada conexão, o servidor sorteia um `nonce` e o envia
no `AUTH_CHALLENGE`. O cliente loga no Google com esse nonce, e o Google o
grava dentro do token assinado. Na 2ª conexão o servidor sorteou outro nonce,
então o token antigo carrega o nonce errado. Assinatura, `aud` e `exp` estão
corretos; só o nonce denuncia o replay. Código: `common/oidc.py` (etapa 5) e
`server/auth.py` (`new_nonce()`).

**Ponto para a fala.** É a mesma ideia do `seq_no` contra replay de mensagens
do TP3, aplicada à credencial.

**Blocos:** 2 e 3.

---

## Teste 4 — Servidor com nome errado é rejeitado (TLS)

**O que prova.** Não basta o servidor ter *um* certificado válido do Let's
Encrypt: ele precisa ser válido **para o nome que o cliente pediu**. Isso
impede que alguém com certificado legítimo para o domínio *dele* se passe
pelo nosso servidor.

**Ataque simulado.** O cliente é desviado (DNS falso, Wi-Fi malicioso) para
um servidor cujo certificado não é de `tp4-mensageria-sec-26.duckdns.org`.
Para simular, conectamos ao nosso servidor dizendo que esperamos outro nome.

**Como rodar** (terminal 2):

```sh
python -m client.client --host 127.0.0.1 --server-name outro.example
```

**O que observar.**

```text
ERROR TLS recusado: certificado/hostname inválido (Hostname mismatch, certificate is not valid for 'outro.example'.)
```

O navegador **não** abre: o cliente desiste antes do login, então o token
nunca chega a um servidor não confiável.

**Por que funciona.** No handshake TLS, o cliente monta a cadeia
(`folha → YE2 → Root YE → ISRG Root X2`, raiz instalada no sistema) e compara
o nome pedido com o *subjectAltName* do certificado. Código: `common/tls.py`,
`client_ssl_context` (`check_hostname=True`, `CERT_REQUIRED`).

**Contraprova.** O mesmo IP com o nome correto conecta normalmente:

```sh
python -m client.client --host 127.0.0.1 --server-name tp4-mensageria-sec-26.duckdns.org
```

**Bloco:** 1.

---

## Teste 5 — O TLS esconde os metadados da rede

**O que prova.** Quem está no caminho (Wi-Fi, provedor) não vê mais o que via
no TP3: `client_id`, chaves públicas, e-mails, ID Token, tipo e tamanho de
cada frame do protocolo.

**Ataque simulado.** Um espião passivo que copia todos os bytes entre cliente
e servidor.

**Como rodar** (3 terminais, além do servidor):

```sh
# terminal 2: espião na porta 9000, repassando ao servidor real
python scripts/sniff_proxy.py --listen 9000 --target tp4-mensageria-sec-26.duckdns.org:8766

# terminal 3: um usuário passando pelo espião
python -m client.client --host 127.0.0.1 --port 9000 --server-name tp4-mensageria-sec-26.duckdns.org

# terminal 4: outro usuário, conexão direta
CLIENTE
```

Depois troquem mensagens com `/to`.

**O que observar** no terminal do espião (os tamanhos variam):

```text
C→S   517 B  [handshake]  16 03 01 …
S→C  2xxx B  [handshake]  16 03 03 …
C→S    xx B  [application_data]  17 03 03 …
```

Só registros TLS. Os bytes depois de `17 03 03` são cifrados; em lugar nenhum
aparece `HELLO`, e-mail, token ou a mensagem.

**Por que funciona.** Tudo o que o protocolo envia (AUTH, HELLO, PEER_INFO,
E2E) vira `application_data` cifrado com AEAD. O espião também não consegue
se passar pelo servidor: com um certificado próprio, cairia no teste 4.
Código: `scripts/sniff_proxy.py`.

**Contraste com o TP3** (opcional; precisa do repositório do TP3). Pare o
servidor do TP4 e, com o servidor do TP3 rodando na porta 8766:

```sh
# na pasta do TP3
python -m server.handshake_server
# na pasta do TP4
python scripts/sniff_proxy.py --listen 9001 --target 127.0.0.1:8766
# na pasta do TP3
python -m client.client --port 9001
```

No TP3, a primeira linha mostra o frame `HELLO` aberto: o tamanho
`00 00 00 31`, o tipo `01` e logo depois os bytes do `client_id`.

**Seja honesto na fala.** O TLS 1.3 ainda deixa visíveis IPs, horários,
tamanho dos registros TLS e o **nome do servidor (SNI)**, que vai em claro no
primeiro pacote; no Wireshark (filtro `tcp.port == 8766`) dá para ver
`tp4-mensageria-sec-26.duckdns.org`. O que some é tudo o que é do **nosso
protocolo**.

**Bloco:** 1.

---

## Teste 6 — O servidor repassa mas não consegue ler (E2E)

**O que prova.** Mesmo autenticando todos e terminando o TLS, o servidor
continua sem ler as mensagens, como no TP3.

**Como rodar.** Com o servidor em `--show-relay` e dois usuários logados com
**contas diferentes**, um deles digita:

```text
/to <email do outro> segredo da dupla
```

**O que observar** no servidor:

```text
relay E2E: de=<remetente> para=<destinatário> tamanho=84 ciphertext=<24 dígitos hex>… (servidor não tem a chave)
```

O tamanho é 52 bytes de cabeçalho + o texto (16 bytes aqui) + 16 de tag;
o trecho de ciphertext muda a cada mensagem.

**Por que funciona.** O TLS termina no servidor, então ele vê o frame E2E,
mas o conteúdo foi cifrado com `A2B`, derivada por ECDH entre os dois
clientes. O servidor nunca tem essa chave. São duas camadas: o TLS protege
cada trecho cliente↔servidor; o E2E protege de ponta a ponta.

**Bloco:** 4.

---

## Teste 7 — Bitflip e replay (ataques do TP3 continuam barrados)

**O que prova.** As proteções do TP3 continuam valendo: a tag do AES-GCM
detecta alteração e o `seq_no` detecta repetição.

**Ataque simulado.** O próprio cliente de demonstração faz o papel do
atacante: altera ou duplica os frames antes de enviar.

**Bitflip** (remetente "atacante" e destinatário normal, contas diferentes):

```sh
# terminal 2
CLIENTE --attack bitflip
# terminal 3
CLIENTE
```

O remetente digita `/to <email do outro> teste`. Observe:
- no remetente: `↗  Enviada para <email> · #0 · bitflip`;
- no destinatário: `⚠  Mensagem rejeitada · autenticação inválida` (a
  mensagem não aparece).

Em seguida, o destinatário manda uma mensagem de volta: ela chega
normalmente, ou seja, a conexão sobreviveu à rejeição.

**Replay.** Feche o remetente (`/exit`) e abra de novo com
`CLIENTE --attack replay`. Ele envia `/to <email do outro> oi`. No
destinatário:
- `│  <email do remetente>  ›  oi` (1ª cópia aceita);
- `⚠  Mensagem rejeitada · replay detectado` (2ª cópia, idêntica, recusada).

**Por que funciona.**
- *Bitflip:* a tag GCM de 16 bytes autentica o texto cifrado, o nonce e o AAD
  (IDs e `seq_no`). Mudar 1 bit invalida a tag, e o frame é descartado
  **sem** avançar o `seq_recv`.
- *Replay:* o destinatário guarda o último `seq_no` aceito de cada peer e
  recusa números menores ou iguais. A cópia tem tag válida, mas número
  repetido.

Código: `common/e2e.py`, `receive_e2e`.

**Bloco:** 4.

---

## Teste 8 — Comparação de fingerprints (limitação contra MITM entre peers)

**O que prova.** Mostra a limitação que continua existindo e como os
usuários se defendem dela. O OIDC prova ao **servidor** quem é cada usuário,
mas cada cliente recebe a chave pública do outro **pelo servidor**. Um
servidor malicioso poderia trocá-la pela dele.

**Como rodar.** Com dois usuários conectados:
- no usuário A: `/whoami` mostra `… · meu fingerprint <X> · …`;
- no usuário B: `/peers` mostra `●  <email de A> · <id> · fingerprint <X>`.

**O que observar.** Os dois valores **têm que ser iguais**. Na apresentação,
um lê em voz alta e o outro confere: é a verificação por canal externo (voz,
presencial). Se forem diferentes, alguém no meio trocou a chave.

**Por que funciona.** O fingerprint é `SHA256(pk)[:8]`, um resumo da chave
pública. Como a chave é efêmera, o valor muda a cada conexão; a conferência
vale para aquela sessão.

**Bloco:** 4.

---

## Teste 9 — Políticas de autorização

**O que prova.** A diferença entre **autenticação** (o Google confirma *quem*
você é) e **autorização** (o servidor decide *se você pode entrar*). As
regras são aplicadas **depois** que o token passou em todas as validações.
Não é preciso nenhuma conta institucional: dá para demonstrar tudo com
Gmails.

Para cada variante, pare o servidor (Ctrl-C) e reinicie com a opção indicada.

**a) Domínio permitido entra:**

```sh
python -m server.handshake_server --show-relay --allowed-domains gmail.com
```

As contas Gmail logam normalmente.

**b) Domínio fora da lista é recusado:**

```sh
python -m server.handshake_server --show-relay --allowed-domains ufc.br
```

Com `CLIENTE`, o login no Google **funciona** (o token é válido), mas em
seguida o cliente mostra:

```text
ERROR autenticação recusada pelo servidor: domínio gmail.com não autorizado
```

**c) Recusa seletiva por e-mail** (uma conta entra, a outra não):

```sh
python -m server.handshake_server --show-relay --blocked-emails <gmail-da-conta-a-bloquear>
```

Troque `<gmail-da-conta-a-bloquear>` pelo e-mail de uma das contas de teste.

A conta bloqueada recebe
`ERROR autenticação recusada pelo servidor: usuário bloqueado pela política do servidor`;
a outra entra normalmente.

**d) Limite de sessões por usuário** (servidor padrão: até 2 por conta). Abra
3 clientes com a **mesma** conta. O 3º recebe
`ERROR autenticação recusada pelo servidor: limite de conexões simultâneas por usuário atingido`.
Feche um dos dois e tente de novo: agora entra, porque a vaga foi liberada.

**Por que funciona.** `AuthPolicy.check` (domínios e bloqueios) e o contador
de sessões por `sub` do `Authenticator`, em `server/auth.py`, rodam depois da
validação completa do ID Token.

**Bloco:** 3.

---

## Resumo: teste × requisito × bloco

| Teste | Requisito do enunciado | Bloco |
|---|---|---|
| 1. Anônimo | §7 "usuário não autenticado é rejeitado" | 3 |
| 2. Token forjado | §3.2 assinatura via JWKS | 3 |
| 3. Token reutilizado | §3.2 nonce | 2 e 3 |
| 4. Hostname errado | §2.2 / §6.1 verificação de hostname | 1 |
| 5. Espião | §7 "TLS protege metadados" | 1 |
| 6. `--show-relay` | §7 "servidor não consegue decifrar" | 4 |
| 7. Bitflip/replay | §4.3 anti-replay e integridade mantidos | 4 |
| 8. Fingerprints | Limitação herdada do TP3 | 4 |
| 9. Políticas | §3.4 autorização | 3 |
