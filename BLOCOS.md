# Blocos para a apresentação do TP4

O conteúdo está dividido em **quatro blocos consecutivos**, na ordem em que as
coisas acontecem numa conexão: primeiro o túnel TLS, depois o login no Google,
depois a validação no servidor e, por fim, o TP3 rodando dentro de tudo isso.
A união dos blocos cobre os quatro critérios de avaliação.

| Bloco | Tema | Critério (peso) |
|---|---|---|
| 1 | TLS 1.3 no canal cliente-servidor | TLS (25%) |
| 2 | Login no cliente: OAuth 2.0 / OIDC com Authorization Code + PKCE | OAuth/OIDC (35%), parte 1 |
| 3 | Servidor: validação do ID Token e autorização | OAuth/OIDC (35%), parte 2 |
| 4 | Integração com o TP3 | Integração (25%) |

A **demonstração (15%) não é um bloco à parte**: cada bloco termina com as
demos do que acabou de ser explicado (os números são os testes do
[ENSAIO.md](ENSAIO.md)). Assim, quem explica também demonstra, e o peso da
demo fica dividido entre as duas pessoas.

## Divisão da dupla

**Pessoa 1: blocos 1 e 3** e **Pessoa 2: blocos 2 e 4** (igual ao TP3). Cada
pessoa fala em dois momentos, a apresentação segue o fluxo sem interrupção e
as duas tratam de OIDC, que é o critério de maior peso. A Pessoa 1 fica com os
lados de "infraestrutura/servidor" (TLS e validação) e a Pessoa 2 com os lados
de "cliente/protocolo" (login e integração com o TP3 que vocês já conhecem).

### Balanceamento

| | Pessoa 1 (blocos 1 + 3) | Pessoa 2 (blocos 2 + 4) |
|---|---|---|
| Rubrica coberta | TLS 25% + OIDC servidor ≈ 18% + demos ≈ 7% = **≈ 50%** | OIDC cliente ≈ 17% + integração 25% + demos ≈ 8% = **≈ 50%** |
| Conceitos novos | PKI/cadeia X.509, ACME, hostname/SNI, handshake TLS 1.3, AEAD; JWKS/`kid`, RS256, 6 claims, nonce anti-replay, autenticação × autorização, políticas | Papéis OAuth/OIDC, Code + PKCE, loopback, `state`, escopos, estrutura do JWT; ordem dos eventos, camadas sobrepostas, revisão do TP3, limitação MITM |
| Arquivos principais | `common/tls.py`, `scripts/sniff_proxy.py`, `common/oidc.py` (`verify`), `server/auth.py` | `client/google_login.py`, `client/client.py`, `common/protocol.py`, `server/handshake_server.py` (trechos do TP3) |
| Demos ao vivo | 4 (hostname), 5 (espião); 1 (anônimo), 2 (forjado), 9 (políticas) | Login Google dos dois clientes; 3 (token reutilizado); 6 (`--show-relay`), 7 (bitflip/replay), 8 (fingerprints) |
| Tempo de fala sugerido | 1: ~5 min · 3: ~5 min | 2: ~5 min · 4: ~5 min |

**Por que assim.** Na versão anterior, o bloco 4 juntava integração, revisão
do TP3 e a demonstração inteira (≈ 40% da nota para um bloco só). Levar cada
demo para o bloco do seu tema equilibra a nota (≈ 50% × 50%) e o tempo de
fala, e cada pessoa demonstra exatamente o que explicou, o que facilita
responder às perguntas do professor. A Pessoa 1 tem mais conceitos
"teóricos" (PKI, JWKS); a Pessoa 2 tem mais código, porque já conhece o
cliente e o protocolo do TP3.

**A história continua com Alice e Bruno.** No TP3 o porteiro (servidor)
provava a identidade dele, mas qualquer pessoa podia chegar dizendo "sou um
UUID qualquer", e quem estivesse na rede via quem chegava. No TP4 a portaria
fica dentro de um corredor blindado (TLS), e na entrada há um crachá emitido
pelo Google (ID Token), conferido pelo porteiro antes de qualquer coisa.

**O que faltava no TP3 e o TP4 acrescenta (enunciado §1).** O TP3 já tinha
confidencialidade e integridade E2E, autenticidade do servidor, sigilo
perfeito e anti-replay. Faltavam duas coisas, e cada uma virou uma camada:

| Lacuna do TP3 | Consequência | Camada do TP4 | Blocos |
|---|---|---|---|
| Canal TCP em claro | Quem escutava a rede via `client_id`, `pk_C`, tipos e tamanhos dos frames, quem estava conectado e quando | TLS 1.3 com certificado Let's Encrypt | 1 |
| Usuário anônimo | `client_id` era um UUID qualquer escolhido pelo cliente; não havia identidade real, controle de acesso nem auditoria | Login Google (OIDC) validado pelo servidor + políticas | 2 e 3 |

O E2E do TP3 não mudou; ele passa a rodar dentro dessas duas camadas (bloco 4).

**Preparação comum (antes de começar):** servidor no ar
(`python -m server.handshake_server --show-relay`), dois terminais de cliente
abertos e o terminal do proxy espião pronto. Comandos completos no
[COMO-USAR.md](COMO-USAR.md) e no [ENSAIO.md](ENSAIO.md).

---

## Bloco 1 — TLS 1.3 no canal cliente-servidor (Pessoa 1)

### Na história

Antes de Alice dizer qualquer coisa, ela entra num corredor blindado até o
servidor. Ela confere que o corredor leva mesmo a
`tp4-mensageria-sec-26.duckdns.org` porque o certificado foi emitido por uma
AC em que o sistema dela já confia (Let's Encrypt) e porque o nome confere.
Quem observa a rede só vê registros TLS; não vê mais quem é Alice, sua chave
pública nem os frames do protocolo.

### Antes (TP3) × agora (TP4)

| Aspecto | TP3 | TP4 |
|---|---|---|
| Canal cliente↔servidor | TCP em claro (HELLO, SERVER_HELLO e framing legíveis) | Todo o protocolo dentro de TLS 1.3 |
| Metadados na rede | `client_id`, `pk_C`, tipos e tamanhos dos frames visíveis | Ocultos; sobram IPs, SNI, horários e tamanho dos registros TLS |
| Autenticação do servidor | Só o certificado RSA autoassinado, pinado (cópia distribuída manualmente) | Certificado Let's Encrypt validado pela cadeia de ACs do sistema e pelo hostname; o pin do TP3 continua por cima |
| Distribuição de confiança | Copiar `server.crt` para cada cliente | Nenhuma: a raiz ISRG Root X2 já vem no sistema |
| Atacante ativo no caminho | Via e podia mexer nos bytes (a assinatura e o GCM só detectavam a adulteração depois) | Barrado já no handshake TLS; qualquer alteração derruba a conexão |

### O que contempla

- **Motivação (TP4 §1.1):** no TP3, `HELLO` (`client_id`, `pk_C`),
  `SERVER_HELLO` e o framing viajavam em claro. Não quebrava o E2E, mas
  expunha quem estava conectado, quando, o tamanho das mensagens e as chaves
  públicas efêmeras.
- **Certificado Let's Encrypt:** obtido com certbot (desafio DNS-01 via
  DuckDNS; a alternativa é `--standalone`/HTTP-01). O servidor usa
  `fullchain.pem` (folha + intermediários) e `privkey.pem`. No nosso
  certificado (`tp4-mensageria-sec-26.duckdns.org`, chave ECDSA, válido até
  03/03/2027), o cliente verifica a cadeia
  `folha → YE2 → Root YE → ISRG Root X2`, e a ISRG Root X2 já está na lista
  de ACs do sistema. Sem autoassinatura e sem *pin* para o TLS.
- **Verificação de hostname:** `check_hostname=True` compara o nome pedido
  (`server_hostname`, também enviado como SNI) com o *subjectAltName* do
  certificado.
- **TLS 1.3 obrigatório:** `minimum_version = maximum_version = TLSv1_3`.
  Um cliente que só fala TLS 1.2 é recusado com `UNSUPPORTED_PROTOCOL`.
- **Cipher suites:** todas as suítes de TLS 1.3 são AEAD (`TLS_AES_128_GCM_SHA256`,
  `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`). O Python não
  permite restringir a lista de TLS 1.3; na prática é negociada
  `TLS_AES_256_GCM_SHA384` (AES-GCM, como o enunciado recomenda), e o cliente
  mostra a suíte negociada.
- **Defesa em profundidade:** a assinatura RSA-PSS do TP3 com certificado
  pinado continua. São duas chaves independentes: a do TLS (Let's Encrypt) e
  a RSA que assina o handshake do TP3.

### Criptografia e conceitos

- **PKI e cadeia de confiança X.509:** folha → intermediários → raiz confiável;
  a AC só emite depois do desafio ACME (HTTP-01 ou DNS-01) que prova controle
  do domínio.
- **Handshake TLS 1.3:** ECDHE (X25519/P-256) para o segredo; assinatura do
  servidor no `CertificateVerify` prova a posse da chave do certificado;
  HKDF deriva as chaves de tráfego; *forward secrecy* sempre (TLS 1.3 removeu
  a troca RSA estática).
- **AEAD no registro TLS:** confidencialidade e integridade do transporte,
  incluindo os frames do TP3.
- **MITM no transporte:** um proxy que apresente o próprio certificado falha
  na cadeia ou no hostname; um proxy passivo só vê bytes cifrados.
- `OP_NO_TICKET`: sem retomada de sessão; cada conexão faz handshake completo.

### Código para mostrar

- `common/tls.py`: `server_ssl_context`, `client_ssl_context`, `describe_tls`.
- `server/handshake_server.py`: `serve` (`asyncio.start_server(..., ssl=tls_context)`).
- `client/client.py`: `open_tls_connection` (`ssl=`, `server_hostname=`).
- `scripts/sniff_proxy.py` e `scripts/gen_dev_tls.py` (AC local só para testes).
- Testes: `tests/test_tls.py` (TLS 1.3 negociado, hostname errado, AC não
  confiável, TLS 1.2 recusado, espião sem metadados).

### Demonstração deste bloco

- **Teste 4 (hostname errado):** `--host 127.0.0.1 --server-name outro.example`
  é recusado antes de qualquer login; com o nome certo, conecta.
- **Teste 5 (espião):** o proxy mostra só `[handshake]`/`[application_data]`.
  Se der tempo, o contraste com o TP3, em que o `HELLO` aparece em claro.

### O que você precisa saber para apresentar

- Por que o TP3 já era seguro (E2E) e mesmo assim precisava de TLS? O que
  vazava?
- Como o cliente decide que o certificado é confiável? Explique a cadeia
  `folha → YE2 → Root YE → ISRG Root X2` e onde fica a raiz.
- O que é o desafio ACME DNS-01 e por que ele dispensa servidor público?
- Qual a diferença entre validar a cadeia e validar o hostname? Qual ataque
  cada um impede?
- O que o TLS **não** esconde? (IPs, horários, tamanho dos registros, nome do
  servidor no SNI.)
- Por que só TLS 1.3? O que ele removeu em relação ao 1.2 (RSA estático,
  suítes não-AEAD)? Como ele garante *forward secrecy*?
- Por que manter a assinatura RSA do TP3 se já existe TLS? Qual a diferença
  entre as duas chaves?
- Por que não dá para escolher a suíte TLS 1.3 no Python, e por que isso não é
  um problema?

### Como estudar

1. Leia `common/tls.py` inteiro (curto) e depois `open_tls_connection` em
   `client/client.py` e `serve` em `server/handshake_server.py`.
2. Rode `python -m pytest tests/test_tls.py -v` e leia cada teste: cada um é
   uma pergunta acima com resposta executável.
3. Leia `scripts/sniff_proxy.py` e execute os testes 4 e 5 do ENSAIO.md.
4. Inspecione o próprio certificado:
   `openssl x509 -in certs/tls/fullchain.pem -noout -subject -issuer -dates -ext subjectAltName`.
5. Referências: RFC 8446 (TLS 1.3), seções 1 e 2 (visão geral do
   handshake); Let's Encrypt, página "Chain of Trust"
   (<https://letsencrypt.org/certificates/>) e "Challenge Types"
   (<https://letsencrypt.org/docs/challenge-types/>).

### Transição para o bloco 2

O corredor está blindado e Alice sabe que do outro lado está o servidor
certo. Mas o servidor ainda não sabe **quem é Alice**. O primeiro frame dentro
do túnel é o servidor pedindo um crachá: o `AUTH_CHALLENGE` com um nonce. O
próximo bloco mostra como Alice obtém esse crachá do Google.

---

## Bloco 2 — Login no cliente: OAuth 2.0 / OIDC com Authorization Code + PKCE (Pessoa 2)

### Na história

Alice recebe do servidor um número de desafio (nonce). Ela vai ao balcão do
Google (o navegador), prova quem é com a senha dela, que **nunca** passa pelo
nosso sistema, e volta com um crachá assinado pelo Google onde está escrito o
`sub`, o e-mail, o nome e o mesmo nonce. Esse crachá é o ID Token.

### Antes (TP3) × agora (TP4)

| Aspecto | TP3 | TP4 |
|---|---|---|
| Identidade do usuário | Nenhuma: só um UUID aleatório | Conta Google: `sub`, e-mail verificado e nome, num ID Token assinado |
| Quem escolhe o `client_id` | O próprio cliente | O servidor, depois da autenticação (`AUTH_OK`) |
| Senha | Não havia | Digitada só no Google; o nosso sistema nunca a vê |
| Primeira mensagem do cliente | `HELLO` | `AUTH(id_token)`, em resposta ao `AUTH_CHALLENGE` |
| Proteções do login | — | PKCE (código interceptado é inútil), `state` (CSRF), `nonce` vindo do servidor (token preso à conexão) |
| O que o cliente guarda | Chaves efêmeras e tabela de peers | O mesmo, mais `auth = {id_token, email, google_sub}` |

### O que contempla

- **Papéis do OAuth/OIDC:** usuário (Alice), cliente (nosso app de terminal),
  provedor de identidade (Google), e quem consome a identidade (servidor de
  mensageria). OAuth 2.0 trata de **autorização**; OIDC acrescenta a
  **autenticação** com o ID Token (JWT).
- **Registro do app** no Google Cloud como "App para computador", em modo
  "Testando" com usuários de teste; `client_id` do Google (identifica o app,
  vira `aud` do token) ≠ `client_id` do protocolo (UUIDv4 da sessão).
- **Fluxo Authorization Code + PKCE (RFC 7636) com redirect em loopback
  (RFC 8252):**
  1. `code_verifier` aleatório e `code_challenge = BASE64URL(SHA256(verifier))`;
  2. `state` aleatório (anti-CSRF) e `nonce` vindo do servidor;
  3. servidor HTTP temporário em `127.0.0.1:<porta aleatória>`;
  4. navegador abre `accounts.google.com/o/oauth2/v2/auth` com
     `response_type=code`, `scope=openid email profile`,
     `code_challenge_method=S256`, `state`, `nonce` (a URL só é impressa no
     terminal se o navegador não abrir ou com `--no-browser`);
  5. o Google redireciona com `code` e `state`; o cliente confere o `state`;
  6. `POST oauth2.googleapis.com/token` (HTTPS) com `code` + `code_verifier`;
     o Google só entrega tokens se `SHA256(verifier)` bater com o
     `challenge` da etapa 4.
- **Por que PKCE:** um app instalado não guarda segredo; outro programa na
  máquina poderia capturar o `code` no redirect. Sem o `code_verifier`
  (que nunca saiu do processo), o código não vale nada. O `client_secret`
  exigido pelo Google para apps Desktop não é confidencial.
- **Escopos:** `openid` (ID Token e `sub`), `email` (`email`,
  `email_verified`), `profile` (`name`, `picture`).
- **Estrutura do ID Token:** `header.payload.assinatura` em base64url;
  header tem `alg=RS256` e `kid`; payload tem `iss`, `aud`, `sub`, `email`,
  `email_verified`, `name`, `iat`, `exp`, `nonce`.
- O cliente confere o `nonce` do token, envia `AUTH(id_token)` e guarda
  `auth = {id_token, email, google_sub}` (TP4 §5.2, `ClientAuth`). Os
  `access_token`/`refresh_token` são descartados: não precisamos chamar APIs
  do Google.
- **Prazo:** o cliente desiste do login em 240 s, antes dos 300 s
  (`--auth-timeout`) do servidor, com mensagem clara.

### Criptografia e conceitos

- **SHA-256 no PKCE (S256):** compromisso com o verifier; o método `plain`
  não é usado.
- **Valores aleatórios criptográficos:** `secrets.token_urlsafe` para
  verifier, `state` e nonce.
- **JWT / JWS:** o ID Token é assinado (RS256 = RSASSA-PKCS1-v1_5 + SHA-256)
  pelo Google; o conteúdo é legível por qualquer um, mas só o Google consegue
  produzir a assinatura.
- **CSRF no redirect** (`state`) × **replay de token** (`nonce`): proteções
  diferentes para ataques diferentes.

### Código para mostrar

- `client/google_login.py`: `GoogleOAuthConfig.load`,
  `build_authorization_url`, `_RedirectCatcher`, `_exchange_code`,
  `google_login`, `LOGIN_TIMEOUT`.
- `common/oidc.py`: `make_pkce_pair`, `new_nonce`, `unverified_claims`,
  constantes dos endpoints e escopos.
- `client/client.py`: `authenticate_client`, `ClientAuth`,
  `make_token_provider`, comando `/whoami`.
- Testes: `tests/test_auth.py::GoogleLoginFlowTests` (parâmetros da URL,
  `challenge == SHA256(verifier)`, verifier nunca aparece na URL, `state`
  adulterado é rejeitado) e `tests/test_oidc.py::PkceTests`.

### Demonstração deste bloco

- **Login ao vivo:** inicie os dois clientes, cada um com uma conta Google;
  mostre a tela do Google e a linha `Autenticado pelo Google como …`. Em
  `/whoami`, mostre `sub` e a validade do token.
- **Teste 3 (token reutilizado):** `--auth-attack reuse`. O token é legítimo,
  mas tem o nonce de outra conexão. Aqui você mostra o efeito; quem explica o
  porquê da recusa é o bloco 3.

### O que você precisa saber para apresentar

- Qual a diferença entre OAuth 2.0 e OpenID Connect? O que o ID Token traz que
  o access token não traz?
- Por que Authorization Code + PKCE e não o fluxo implícito?
- Por que PKCE se o Google já exige `client_secret`? Por que esse segredo não
  é secreto num app de terminal?
- Para que servem `state` e `nonce`, e por que não são a mesma coisa?
- Por que o nonce vem do **servidor** neste projeto e não do cliente?
- Por que o redirect vai para `127.0.0.1` e o que é o tipo "App para
  computador"?
- O que significa cada escopo (`openid`, `email`, `profile`)?
- A senha da Alice passa pelo nosso sistema? Quem a vê?
- Como se lê um JWT? Por que qualquer um lê o conteúdo, mas só o Google assina?
- O que acontece com o app em modo "Testando" para uma conta fora da lista?

### Como estudar

1. Leia o docstring de `client/google_login.py` (os 5 passos do fluxo) e
   depois `google_login` de cima a baixo, ligando cada linha a um passo.
2. Leia `make_pkce_pair` e `new_nonce` em `common/oidc.py`.
3. Leia `authenticate_client` e `make_token_provider` em `client/client.py`.
4. Rode `python -m pytest tests/test_auth.py -k GoogleLoginFlow -v` e
   `python -m pytest tests/test_oidc.py -k Pkce -v`.
5. Faça um login real e decodifique o payload do seu ID Token (por exemplo
   com `unverified_claims` num terminal Python) para ver header e claims.
   Execute o teste 3 do ENSAIO.md.
6. Referências: RFC 7636 (PKCE), seções 1 e 4; RFC 8252 (apps nativos),
   seção 7.3 (loopback); documentação do Google "OpenID Connect"
   (<https://developers.google.com/identity/openid-connect/openid-connect>).

### Transição para o bloco 3

Alice tem o crachá e o entrega no frame `AUTH`. Mas o cliente pode ser um
atacante: o servidor **não pode confiar** no que recebeu só porque parece um
JWT do Google. O próximo bloco mostra cada verificação que o servidor faz
antes de deixar Alice entrar.

---

## Bloco 3 — Servidor: validação do ID Token e autorização (Pessoa 1)

### Na história

O porteiro recebe o crachá. Ele confere o selo do Google com a chave pública
que o próprio Google publica, a validade, se foi emitido para o nosso prédio,
se tem o número de desafio que ele mesmo entregou a Alice há pouco e se o
e-mail foi verificado. Depois consulta o regulamento do prédio (domínios
permitidos, bloqueios, quantas portas cada pessoa pode ocupar). Só então dá a
Alice um número de sessão (`client_id`) e registra quem ela é. O crachá tem
validade: quando ele vence, o porteiro acompanha Alice até a saída.

### Antes (TP3) × agora (TP4)

| Aspecto | TP3 | TP4 |
|---|---|---|
| Quem pode entrar | Qualquer programa que falasse o protocolo | Só quem apresenta um ID Token válido (assinatura via JWKS, `iss`, `aud`, `exp`, `iat`, `nonce`, `email_verified`) |
| Tabela `sessions` | `writer`, `public_key`, `salt`, contadores | O mesmo, mais `google_sub`, `email` e `name` |
| Controle de acesso | Só o limite global `--max-connections` | Domínios permitidos, e-mails bloqueados, sessões por usuário |
| Anti-replay | Das mensagens (`seq_no`) | Também da credencial (nonce novo por conexão) |
| Reconexão com o mesmo `client_id` | Substituía a sessão antiga: quem soubesse o ID de outro podia derrubá-lo | O servidor atribui o ID; um ID repetido é recusado |
| Duração da sessão | Até desconectar | Até desconectar ou até o `exp` do ID Token |
| Logs | `client_id` e eventos | Mais e-mail e `sub` para auditoria; nunca o token |

### O que contempla

- **Troca de mensagens** (`server/auth.py`, antes do HELLO):
  `AUTH_CHALLENGE(nonce)` → `AUTH(id_token)` → `AUTH_OK(client_id | {sub,
  email, name})` ou `AUTH_FAIL(motivo)` e fechamento.
- **Validação completa (TP4 §3.2 / §6.2)** em `GoogleIdTokenVerifier.verify`:
  1. **Assinatura** com a chave do **JWKS** do Google
     (`googleapis.com/oauth2/v3/certs`) escolhida pelo `kid`; somente `RS256`
     é aceito, o que bloqueia `alg=none` e confusão HS256/RS256;
  2. **`exp`** (expirado é recusado) e **`iat`** (não pode estar no futuro e
     o token não pode ter mais de 10 minutos), com folga de relógio de 60 s;
  3. **`iss`** ∈ {`accounts.google.com`, `https://accounts.google.com`};
  4. **`aud`** = `client_id` do nosso app no Google (um token emitido para
     outro app não serve aqui);
  5. **`nonce`** = o desafio desta conexão (comparação em tempo constante);
  6. **`email_verified`** verdadeiro antes de confiar no e-mail.
- **Por que o nonce vem do servidor:** ele amarra o token a esta conexão. Um
  token válido capturado ou reutilizado de outra sessão falha
  (`--auth-attack reuse`).
- **Associação identidade ↔ sessão (TP4 §3.3):** o servidor gera o
  `client_id = uuid4()` e registra `google_sub`, `email` e `name` em
  `sessions` (TP4 §5.1). O `google_sub` é o identificador estável do usuário.
- **Autorização (TP4 §3.4):** `AuthPolicy` com `--allowed-domains`,
  `--blocked-emails` e `--max-sessions-per-user` (cota por `sub`, liberada no
  `finally` da conexão).
- **Sessão limitada ao `exp`:** o servidor encerra a sessão quando o ID Token
  vence, avisando com `ERROR` "Sessão expirada" pelo canal administrativo.
- **Robustez:** `--auth-timeout` (300 s) para quem não envia token; tamanho
  máximo do token; busca do JWKS em *thread* (`asyncio.to_thread`) para não
  travar os outros clientes; JWKS com cache (o Google faz rotação de chaves).
- **Logs:** e-mail, `sub`, `client_id` e motivo da rejeição; nunca o ID Token.

### Criptografia e conceitos

- **Verificação de assinatura RSA (RS256)** com chave pública distribuída por
  JWKS (JSON Web Key Set) e selecionada por `kid`.
- **Autenticação × autorização:** o token prova *quem* é; a política decide
  *se pode*.
- **Anti-replay de credencial** com nonce de uso único por conexão; janela de
  validade com `exp`/`iat`.
- **Comparação em tempo constante** (`hmac.compare_digest`) para o nonce.

### Código para mostrar

- `common/oidc.py`: `GoogleIdTokenVerifier.verify`, `IdTokenError`,
  `GoogleIdentity`, `GOOGLE_ISSUERS`, `GOOGLE_JWKS_URL`.
- `server/auth.py`: `Authenticator.authenticate`, `release`, `AuthPolicy.check`,
  `AuthenticatedUser`.
- `server/handshake_server.py`: `handle_handshake_client` (autenticar antes do
  handshake, encerrar a sessão no `exp`, liberar a cota no `finally`),
  `establish_admin_session` (campos novos de `sessions`), `main` (argumentos
  de política).
- Testes: `tests/test_oidc.py` (cada claim e cada falha: assinatura, `kid`,
  `alg=none`, HS256, `exp`, `aud`, `iss`, `iat`, nonce, `email_verified`) e
  `tests/test_auth.py::ServerAuthenticationTests` (anônimo, forjado, token
  reutilizado, domínios/bloqueio, cota por usuário, expiração da sessão,
  timeout).

### Demonstração deste bloco

- **Teste 1 (anônimo):** `--auth-attack anonymous`. O TLS sobe, mas sem ID
  Token não há sessão.
- **Teste 2 (forjado):** `--auth-attack forged`. Claims "perfeitas", mas a
  chave não é do Google.
- **Teste 9 (políticas):** reinicie com `--blocked-emails <uma das contas>`;
  uma conta entra e a outra é recusada **depois** de um login válido no
  Google. Opcional: `--allowed-domains gmail.com` × `--allowed-domains ufc.br`,
  e a 3ª sessão da mesma conta.
- Retome o teste 3 do bloco 2 e explique qual linha recusou o token
  (etapa 5, nonce).

### O que você precisa saber para apresentar

- Por que o servidor valida o token se o cliente já o recebeu do Google por
  HTTPS?
- O que é o JWKS, por que a chave é escolhida pelo `kid` e o que acontece
  quando o Google troca de chave?
- O que é o ataque `alg=none` e a confusão HS256/RS256? Como o código impede?
- Qual ataque cada claim impede: `iss`, `aud`, `exp`, `iat`, `nonce`,
  `email_verified`?
- Por que identificar o usuário pelo `sub` e não pelo e-mail?
- Por que o servidor gera o `client_id` em vez de aceitar o do cliente?
- Diferença entre autenticação e autorização, com exemplo do próprio sistema.
- O que acontece quando o token expira no meio da sessão?
- Por que comparar o nonce com `hmac.compare_digest`?
- O que vai e o que não vai para os logs, e por quê?

### Como estudar

1. Leia `GoogleIdTokenVerifier.verify` em `common/oidc.py` com a lista de 6
   etapas do docstring ao lado; para cada `raise IdTokenError`, identifique o
   ataque que ele barra.
2. Leia `server/auth.py` inteiro (`Authenticator.authenticate`, `AuthPolicy`)
   e o trecho de `handle_handshake_client` que chama `authenticate`, encerra
   no `exp` e chama `release`.
3. Rode `python -m pytest tests/test_oidc.py -v` e
   `python -m pytest tests/test_auth.py -k ServerAuthentication -v`; leia o
   `FakeGoogle` em `tests/helpers.py` para entender como o Google é simulado.
4. Rode `python scripts/demo.py` (a cena 2 mostra todas as recusas em
   sequência) e depois os testes 1, 2 e 9 do ENSAIO.md com o Google real.
5. Referências: OpenID Connect Core 1.0, seção 3.1.3.7 ("ID Token
   Validation") (<https://openid.net/specs/openid-connect-core-1_0.html>);
   Google "Validating an ID token"
   (<https://developers.google.com/identity/openid-connect/openid-connect#validatinganidtoken>).

### Transição para o bloco 4

Alice está autenticada e tem um `client_id` atribuído. A partir daqui, o que
acontece é exatamente o TP3, só que dentro do túnel TLS e com identidades
reais. O último bloco mostra essa integração.

---

## Bloco 4 — Integração com o TP3 (Pessoa 2)

### Na história

Com o crachá conferido, Alice faz o mesmo ritual do TP3: `HELLO` com o
`client_id` que recebeu, o servidor prova a identidade com a assinatura RSA,
o interfone administrativo é montado e, quando Bruno chega, cada um recebe a
chave pública **e o e-mail** do outro. Alice escreve `/to bruno@… oi`; o
servidor continua sem conseguir abrir o envelope.

### Antes (TP3) × agora (TP4)

| Aspecto | TP3 | TP4 |
|---|---|---|
| `HELLO` | `client_id` escolhido pelo cliente | `client_id` do `AUTH_OK`, conferido pelo servidor |
| `PEER_INFO` | ID, chave pública e salt do peer | O mesmo, mais o e-mail verificado do peer |
| Enviar mensagem | `/to <id ou prefixo>` | `/to <email>` (ou ID) |
| Fingerprints | Só os dos peers | Também o próprio, em `/whoami`, para a comparação por voz |
| E2E (X25519, HKDF, AES-128-GCM, nonce, `seq_no`, AAD) | — | **Inalterado** |
| O servidor lê o conteúdo? | Não | Continua não (`--show-relay` mostra só ciphertext) |
| MITM entre peers | Limitação: o servidor poderia trocar a chave de um peer | Continua; a defesa segue sendo comparar fingerprints |

### O que contempla

- **Ordem dos eventos (TP4 §4.1):** TLS → `AUTH_CHALLENGE`/`AUTH`/`AUTH_OK` →
  `HELLO`/`SERVER_HELLO` → `REGISTERED`/`PEER_INFO` → ECDH + HKDF → E2E.
- **O que mudou no TP3:** o `HELLO` precisa trazer o `client_id` atribuído
  no `AUTH_OK` (senão o servidor rejeita, e ninguém registra sessão com o ID
  de outro usuário); um `client_id` já registrado é recusado (a
  "substituição de sessão" do TP3 deixou de existir); `PEER_INFO` leva o
  e-mail verificado do peer; o cliente aceita `/to <email>`, mostra `/peers`
  e, em `/whoami`, o próprio fingerprint.
- **O que NÃO mudou (TP4 §4.3):** X25519, assinatura RSA-PSS do transcript,
  canal administrativo C2S/S2C, salt do par, HKDF `A2B`/`B2A`, AES-128-GCM,
  `nonce = IV_base || seq_no`, AAD, anti-replay e o relay opaco.
- **Camadas de proteção sobrepostas:** TLS (transporte, hop a hop) ⊃ canal
  administrativo do TP3 (cliente↔servidor) ⊃ E2E (cliente↔cliente). O TLS
  termina no servidor; o E2E não. Por isso o servidor vê quem fala com quem,
  mas não o conteúdo.
- **Reconexão:** novo login, novo nonce, novo `client_id`, novas chaves
  efêmeras e novo salt; os peers recebem `PEER_LEFT` e depois `PEER_INFO`.
- **Limitação que continua:** o servidor ainda poderia trocar a chave pública
  de um peer (MITM entre peers); comparar fingerprints (`/whoami` × `/peers`)
  por canal confiável continua sendo a defesa. O OIDC autentica o usuário
  **para o servidor**, não um usuário para o outro.

### Criptografia e conceitos

- **Defesa em profundidade:** a falha de uma camada não abre as outras (ex.:
  mesmo com TLS comprometido, o conteúdo continua E2E; mesmo com o servidor
  comprometido, ele não tem `A2B`/`B2A`).
- **Revisão rápida do TP3:** ECDHE X25519 + HKDF-SHA256 + AES-128-GCM com
  AAD, nonce único por direção e `seq_no` monotônico.

### Código para mostrar

- `server/handshake_server.py`: `perform_server_handshake` (checagem do
  `expected_client_id`), `register_session` (recusa de ID repetido e
  `PEER_INFO` com e-mail), `relay_e2e_frame` (`--show-relay`).
- `client/client.py`: `connect_and_handshake` (TLS → auth → handshake),
  `apply_peer_event`, `resolve_peer_prefix` (por e-mail), `_run_cli`
  (`/to`, `/peers`, `/whoami`).
- `common/protocol.py`: tipos `AUTH_*`, `encode_peer_info`/`decode_peer_info`,
  `encode_auth_ok`/`decode_auth_ok`.
- `common/peer.py`, `common/e2e.py`, `common/admin.py`: herdados do TP3.
- `scripts/demo.py`: cena 3 (integração e ataques), útil como plano B se a
  rede cair.
- Testes: `tests/test_rendezvous.py` (três usuários, e-mails, reconexão, ID
  repetido, logs sem token), `test_handshake.py` (HELLO com ID não atribuído),
  `test_e2e.py`, `test_attacks.py`, `test_admin.py`, `test_framing.py`.

### Demonstração deste bloco

- **Troca E2E:** `/peers` e `/to <email do outro> …` entre os dois clientes.
- **Teste 6 (`--show-relay`):** o log do servidor mostra só tamanho e
  `ciphertext=…`.
- **Teste 7 (bitflip/replay):** os ataques do TP3 continuam barrados e a
  conexão sobrevive.
- **Teste 8 (fingerprints):** um lê o `/whoami`, o outro confere no `/peers`.

### O que você precisa saber para apresentar

- Qual é a ordem completa dos eventos de uma conexão e onde cada camada
  começa?
- O que mudou e o que não mudou no protocolo do TP3? Por que o `HELLO` precisa
  do `client_id` atribuído?
- Por que o servidor, mesmo terminando o TLS e conhecendo o e-mail de todos,
  não lê as mensagens?
- O que o servidor ainda sabe (metadados que o TLS não esconde dele)?
- Revisão do TP3: como `A2B`/`B2A` são derivadas, como o nonce E2E é
  montado, o que o AAD cobre, por que o bitflip e o replay são recusados.
- Por que o OIDC não resolve o MITM entre peers? Para que serve o fingerprint
  e por que ele muda a cada conexão?
- O que acontece numa reconexão?

### Como estudar

1. Releia o seu material do TP3 (`ROTEIRO.md` e `MINHA-PARTE.md` do tp3) só
   para relembrar ECDH/HKDF/AES-GCM; o código desses módulos não mudou.
2. Leia `connect_and_handshake` em `client/client.py` e a sequência de
   chamadas de `handle_handshake_client` no servidor: é a "ordem dos eventos"
   em código.
3. Compare `encode_peer_info` com a versão do TP3 (os 64 primeiros bytes são
   iguais) e leia `register_session` e `relay_e2e_frame`.
4. Rode `python -m pytest tests/test_rendezvous.py tests/test_handshake.py tests/test_attacks.py -v`.
5. Execute os testes 6, 7 e 8 do ENSAIO.md e acompanhe o fluxo no
   diagramas 8 e 9 do [MERMAID.md](MERMAID.md).
6. Referências: TP4 §4 (ordem dos eventos) e o enunciado do TP3; RFC 5869
   (HKDF) se precisar revisar a derivação.

### Fechamento (Pessoa 2, ou os dois juntos)

Retomem o caminho completo de Alice: corredor blindado (TLS 1.3 com
certificado Let's Encrypt e hostname verificado) → crachá do Google (Code +
PKCE, ID Token com o nonce do servidor) → porteiro confere cada claim e a
política → handshake do TP3 assinado → chaves E2E derivadas só por Alice e
Bruno → relay opaco. O sistema agora tem identidade real, transporte
protegido e o mesmo E2E de antes.

---

## Bastidores: como a infraestrutura foi montada (se o professor perguntar)

Respostas curtas para "como vocês fizeram isso?". A Pessoa 1 responde sobre
DNS e certificado (bloco 1); a Pessoa 2, sobre o app no Google (bloco 2).
O passo a passo completo está no [COMO-USAR.md](COMO-USAR.md), cenário B.

### App no Google Cloud (Pessoa 2)

- Criamos um projeto no Google Cloud com uma conta Gmail pessoal (contas
  institucionais costumam ser impedidas de criar projetos).
- Em **Google Auth Platform** configuramos a tela de consentimento: público
  **Externo**, status **Testando**. Em teste, só os e-mails cadastrados como
  **usuários de teste** conseguem logar (até 100); os outros recebem
  `403 access_denied`. Cadastramos as contas da dupla.
- Não foi preciso verificação do Google nem ativar API: os escopos `openid`,
  `email` e `profile` não são sensíveis.
- Criamos um cliente OAuth do tipo **App para computador**, que aceita o
  redirect em loopback (`http://127.0.0.1:<porta>`) usado pelo cliente, e
  baixamos o `client_secret.json` (o segredo só aparece na criação).
- O `client_id` desse app é a `aud` que o servidor exige no ID Token. O
  `client_secret` de app desktop não é confidencial; quem protege o código de
  autorização é o PKCE.

### Domínio e DNS (Pessoa 1)

- O Let's Encrypt só emite certificado para um **nome de domínio** que você
  controla. Usamos um subdomínio gratuito do **DuckDNS**:
  `tp4-mensageria-sec-26.duckdns.org`.
- O DuckDNS tem uma API simples (um `curl` com o token) para mudar o IP do
  nome e publicar registros TXT. Usamos as duas coisas.

### Certificado Let's Encrypt (Pessoa 1)

- Pedimos o certificado com o **certbot** usando o desafio **DNS-01**
  (`certbot certonly --manual --preferred-challenges dns`). O certbot deu um
  valor aleatório; publicamos esse valor num registro TXT
  `_acme-challenge.tp4-mensageria-sec-26.duckdns.org` pela API do DuckDNS e
  conferimos com `dig`. O Let's Encrypt consultou o DNS, viu o valor e
  emitiu o certificado: isso prova que controlamos o domínio.
- Escolhemos DNS-01 porque o desafio HTTP-01 exigiria um servidor público
  com a porta 80 aberta, e o nosso roda em notebooks.
- Resultado: `fullchain.pem` (certificado + intermediários) e `privkey.pem`,
  chave ECDSA, válido por 90 dias (até 03/03/2027), cadeia
  `folha → YE2 → Root YE → ISRG Root X2`. Não automatizamos a renovação
  (com `--manual` seria preciso um script de *hook*); bastaria repetir o
  certbot.

### Por que o domínio aponta para 127.0.0.1 (Pessoa 1)

- O certificado vale para um **nome**, não para um IP. O cliente precisa
  conectar usando esse nome para que a verificação de hostname passe.
- Apontamos o nome para `127.0.0.1` no DNS público. Assim, em qualquer
  computador ele resolve para a própria máquina, onde o servidor roda na
  demonstração, sem editar `/etc/hosts`. De quebra, o nosso IP residencial
  não fica publicado.
- Para servidor e clientes em máquinas diferentes, o `/etc/hosts` do
  cliente sobrescreve o DNS com o IP local do servidor.
- Isso não enfraquece nada: quem tentasse se passar pelo servidor precisaria
  da chave privada do certificado, não só do nome.

### A chave RSA do TP3 continua (qualquer um dos dois)

- O par RSA do TP3 (`certs/server.key` e o `server.crt` pinado) é
  **independente** do certificado TLS. Ele continua assinando o handshake do
  TP3 (defesa em profundidade): mesmo que alguém obtivesse um certificado TLS
  falso, ainda precisaria da chave RSA pinada.
- Os segredos (`client_secret.json`, `certs/server.key`, `certs/tls/*`) não
  vão para o GitHub (`.gitignore`); foram passados entre a dupla por canal
  privado.
