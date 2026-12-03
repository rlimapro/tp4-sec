# TP4 — Mensageria segura E2E com TLS 1.3 + OAuth 2.0 / OIDC (Google)

**Dupla:**

- José Rian Mendes Lima — 552303
- Renan Alencar Soares — 555524

Continuação do TP3. O sistema de mensageria E2E (X25519 + HKDF-SHA256 +
AES-128-GCM, servidor só como relay, handshake assinado com RSA-PSS) **não
mudou**; o TP4 acrescenta duas camadas em volta dele:

1. **TLS 1.3** no canal cliente↔servidor, com certificado Let's Encrypt e
   verificação de cadeia e hostname no cliente (`common/tls.py`);
2. **Login Google (OIDC)** com Authorization Code + PKCE no cliente
   (`client/google_login.py`) e validação completa do ID Token no servidor
   (`common/oidc.py`, `server/auth.py`). Sem token válido, ninguém chega ao
   handshake do TP3.

| Documento | Para quê |
|---|---|
| [COMO-USAR.md](COMO-USAR.md) | Do clone à execução: requisitos, arquivos privados, Google, Let's Encrypt, comandos |
| [ENSAIO.md](ENSAIO.md) | Roteiro dos testes da demonstração, explicados passo a passo |
| [BLOCOS.md](BLOCOS.md) | Divisão da apresentação entre a dupla e o que estudar em cada bloco |
| [MERMAID.md](MERMAID.md) | Diagramas de sequência, camadas e estados |

## Requisitos

- Python **3.10+** (desenvolvido e testado no 3.13), Linux ou macOS
  (no Windows funciona, com os ajustes descritos no COMO-USAR.md);
- dependências em `requirements.txt` (`cryptography`, `PyJWT`, `prompt_toolkit`, `pytest`);
- para o sistema real: navegador, conta Google cadastrada como usuário de teste
  do app e os arquivos privados descritos abaixo. Testes e demo automatizada
  não precisam de nada disso.

## Arquivos que não estão no repositório

Por segurança, o `.gitignore` deixa de fora tudo o que é segredo. Quem clonar
o repositório precisa recebê-los por um canal privado (ou gerar os seus,
conforme o [COMO-USAR.md](COMO-USAR.md)):

| Arquivo | O que é | Quem usa |
|---|---|---|
| `client_secret.json` | Cliente OAuth do app no Google Cloud | cliente (e servidor, que lê só o `client_id`) |
| `certs/server.key` | Chave RSA que assina o handshake do TP3 (o `certs/server.crt` e a cópia pinada `client/certs/server.crt` estão no repositório) | servidor |
| `certs/tls/fullchain.pem`, `certs/tls/privkey.pem` | Certificado e chave TLS do Let's Encrypt | servidor |

Certificado em uso: `tp4-mensageria-sec-26.duckdns.org`, emitido pelo
Let's Encrypt (cadeia `YE2 → Root YE → ISRG Root X2`), válido até 03/03/2027.
O domínio aponta para `127.0.0.1` no DNS público: em qualquer computador ele
resolve para a própria máquina, então não é preciso editar o `/etc/hosts`
(exceto para rodar servidor e clientes em máquinas diferentes).

## Ordem dos eventos em cada conexão (TP4 §4.1)

```text
1. Cliente → Servidor   Conexão TCP + handshake TLS 1.3 (cadeia + hostname verificados)
2. Servidor → Cliente   AUTH_CHALLENGE(nonce)                 ┐
3. Cliente  ↔ Google    login no navegador (Code + PKCE, nonce) │ TP4: OIDC
4. Cliente → Servidor   AUTH(id_token)                         │
5. Servidor → Cliente   AUTH_OK(client_id | sub, email, name)  ┘ ou AUTH_FAIL e fecha
6. Cliente → Servidor   HELLO(client_id, pk_C)                 ┐
7. Servidor → Cliente   SERVER_HELLO(pk_S, salt, assinatura, cert)│ TP3, igual,
8. Servidor → Clientes  REGISTERED, PEER_INFO (canal administrativo)│ agora dentro
9. Clientes             ECDH + HKDF → A2B/B2A                  │ do túnel TLS
10. Cliente → … → Cliente  E2E (relay opaco)                   ┘
```

## O que foi reaproveitado do TP3 e o que mudou

| Arquivo | Situação no TP4 |
|---|---|
| `common/framing.py`, `crypto.py`, `admin.py`, `e2e.py` | **Iguais ao TP3** |
| `common/peer.py` | +campo `email` no `PeerSession` |
| `common/protocol.py` | +tipos `AUTH_*`; `PEER_INFO` leva o e-mail do peer; `encode/decode_auth_ok` |
| `server/handshake_server.py` | Mesmo fluxo do TP3; antes do HELLO chama `authenticator.authenticate`; `HELLO` precisa trazer o `client_id` atribuído; `sessions` ganha `google_sub`/`email`/`name`; servidor sobe com `ssl=`; sessão encerrada no `exp` do ID Token |
| `client/client.py` | Mesmo cliente do TP3; conexão TLS, `authenticate_client` antes do HELLO, `/to <email>`, `/peers`, `/whoami`, `--auth-attack` |
| `common/tls.py` | **Novo**: contextos TLS 1.3 de servidor e cliente |
| `common/oidc.py` | **Novo**: `GoogleIdTokenVerifier` (JWKS, iss, aud, exp, iat, nonce, email_verified) e PKCE |
| `client/google_login.py` | **Novo**: Authorization Code + PKCE com redirect em loopback |
| `server/auth.py` | **Novo**: `Authenticator` (desafio/nonce, AUTH_OK/FAIL) e `AuthPolicy` (domínios, bloqueio, sessões por usuário) |
| `scripts/gen_dev_tls.py` | **Novo**: AC local para testes/desenvolvimento |
| `scripts/sniff_proxy.py` | **Novo**: "espião" passivo que mostra o que a rede vê |

## Decisões de projeto

| # | Dúvida | Decisão |
|---|---|---|
| 1 | Quem gera o `nonce` do OIDC | **O servidor**, a cada conexão (`AUTH_CHALLENGE`). O cliente faz o login com esse nonce e o servidor exige `nonce` igual no token. Assim, um ID Token capturado (de outra conexão) não serve: anti-replay de token. |
| 2 | Quem gera o `client_id` | **O servidor**, após validar o token (TP4 §3.3), e o envia no `AUTH_OK`. O `HELLO` do TP3 continua levando `client_id + pk_C`, mas o servidor rejeita um ID diferente do atribuído, então ninguém registra sessão com o ID de outro usuário. |
| 3 | Assinatura RSA do TP3 | Mantida (defesa em profundidade). A chave RSA pinada (`certs/server.key`) é **independente** do certificado TLS do Let's Encrypt. |
| 4 | Cipher suites | Só TLS 1.3 (`minimum_version = maximum_version = TLSv1_3`). Todas as suítes TLS 1.3 são AEAD (AES-GCM ou ChaCha20-Poly1305); o Python não permite restringir a lista de TLS 1.3, e o OpenSSL costuma negociar `TLS_AES_256_GCM_SHA384`. |
| 5 | Validação do ID Token | Assinatura RS256 com a chave do JWKS do Google escolhida pelo `kid`; `exp`; `iat` (não no futuro, idade ≤ 10 min); `iss ∈ {accounts.google.com, https://accounts.google.com}`; `aud` = client_id do app; `nonce`; `email_verified` verdadeiro. Folga de relógio: 60 s. |
| 6 | Identidade do usuário | `google_sub` é o identificador estável (o e-mail pode mudar). O e-mail verificado é exibido e usado nas políticas e em `/to <email>`. |
| 7 | Autorização (TP4 §3.4) | `--allowed-domains`, `--blocked-emails`, `--max-sessions-per-user` (padrão 2). |
| 8 | `client_secret` | O Google o exige para apps "Desktop" mesmo com PKCE. Em app instalado ele não é secreto; quem protege o código de autorização é o PKCE. O servidor não precisa do segredo, só do `client_id` (audiência). |
| 9 | `PEER_INFO` | `client_id (16B) \| pk (32B) \| salt (16B) \| email (UTF-8, ≤ 254B)`. Os 64 primeiros bytes são idênticos ao TP3. |
| 10 | Tempo para login | O servidor espera o `AUTH` por até `--auth-timeout` (300 s), pois o usuário digita a senha no navegador. O cliente desiste antes (240 s), com mensagem clara, em vez de ser derrubado pelo servidor. |
| 11 | Validade da sessão | A sessão dura enquanto o ID Token for válido: no `exp` (≈ 1 h após o login), o servidor envia `ERROR` "Sessão expirada" pelo canal administrativo e encerra a conexão. Para continuar, é preciso logar de novo. |
| 12 | `client_id` repetido | Como o servidor gera um UUIDv4 novo por conexão autenticada, um ID já registrado é recusado. A "substituição de sessão" do TP3 deixou de existir. |
| 13 | Logs | Permitidos: e-mail, `sub`, `client_id`, motivos de rejeição. Proibidos (como no TP3) chaves, `Z`, salt, nonce, conteúdo, e agora também o **ID Token**. |

## Formatos de frame

Framing igual ao TP3: `len (4B BE) | type (1B) | payload`, `MAX_FRAME = 8 KB`.

```text
Novos (TP4, antes do HELLO, sempre dentro do TLS):
0x08 AUTH_CHALLENGE  servidor -> cliente   nonce (ASCII, base64url de 32 bytes)
0x09 AUTH            cliente  -> servidor  id_token (JWT ASCII, ≤ 4096 B)
0x0A AUTH_OK         servidor -> cliente   client_id (16B) | JSON {"sub","email","name"}
0x0B AUTH_FAIL       servidor -> cliente   motivo (UTF-8), depois fecha a conexão

Herdados do TP3 (inalterados, exceto PEER_INFO com e-mail):
0x01 HELLO        0x02 SERVER_HELLO   0x03 PEER_INFO   0x04 PEER_LEFT
0x05 E2E          0x06 ERROR          0x07 REGISTERED
```

## Estrutura

```text
tp4/
  client/        client.py (CLI), google_login.py (Code + PKCE), certs/server.crt (pin do TP3)
  common/        framing, protocol, crypto, admin, peer, e2e (TP3) + tls.py, oidc.py (TP4)
  server/        handshake_server.py (relay), auth.py (OIDC + política)
  scripts/       demo.py, gen_dev_tls.py, sniff_proxy.py
  tests/         66 testes (pytest), helpers.py com o "Google" simulado
  certs/         server.crt (público); server.key e tls/ ficam fora do Git
```

## Rodando rapidamente

```sh
git clone https://github.com/rlimapro/tp4-sec.git tp4 && cd tp4
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q          # 66 testes (TLS real em localhost, IdP simulado)
python scripts/demo.py       # demo automatizada: TLS, rejeições OIDC, E2E e ataques
```

Para rodar com Google e Let's Encrypt de verdade, siga o [COMO-USAR.md](COMO-USAR.md).

## Limitações

- Como no TP3, o servidor ainda poderia trocar a `pk` de um peer
  (MITM entre peers); agora ele também anuncia o e-mail, mas a ligação
  e-mail↔chave continua dependendo da confiança no servidor. Comparar os
  fingerprints por um canal confiável continua sendo a defesa: cada um lê o
  próprio em `/whoami` e confere o do outro em `/peers`.
- O TLS esconde o conteúdo e os metadados do protocolo de quem está na rede,
  mas não esconde do servidor: ele conhece quem está conectado (e-mail) e os
  tamanhos dos frames. Só o conteúdo E2E fica fora do seu alcance.
- Para quem observa a rede, o TLS 1.3 ainda deixa visíveis IPs, horários,
  tamanhos dos registros TLS e o nome do servidor (SNI, enviado em claro no
  ClientHello).
- Não há renovação silenciosa da sessão: quando o ID Token expira (≈ 1 h), o
  servidor encerra a conexão e o usuário precisa logar de novo (não usamos
  `refresh_token`).
