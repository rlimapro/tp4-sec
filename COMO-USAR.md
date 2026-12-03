# Como usar o TP4

Este guia supõe que você **acabou de clonar o repositório** e tem apenas os
arquivos versionados. Alguns arquivos são secretos e **não estão no GitHub**;
a seção 4 explica como obtê-los.

## 1. Pré-requisitos

- **Python 3.10 ou mais novo** (testado no 3.13), `git` e um navegador.
- Linux ou macOS. No Windows funciona com duas diferenças:
  - ative o venv com `.venv\Scripts\activate`;
  - se precisar do arquivo de hosts (só na variante de rede local, seção 4),
    ele fica em `C:\Windows\System32\drivers\etc\hosts` (edite como
    administrador).
- Uma **conta Gmail cadastrada como usuário de teste** no app do Google usado
  pelo projeto (seção 4).
- Internet: o cliente fala com o Google para logar e o servidor baixa as
  chaves públicas do Google (JWKS) para validar o ID Token.

## 2. Clonar e instalar

```sh
git clone https://github.com/rlimapro/tp4-sec.git tp4
cd tp4
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Todos os comandos deste guia rodam **na raiz do repositório**, com o venv
ativo. Cada terminal novo precisa ativar o venv de novo.

## 3. O que funciona sem nenhum segredo

```sh
python -m pytest -q        # 66 testes: TLS real em localhost e "Google" simulado
python scripts/demo.py     # demo automatizada: TLS, rejeições OIDC, E2E e ataques
```

Os dois geram certificados e chaves temporários e não precisam de internet,
conta Google nem domínio. Servem para conferir a instalação. O
`scripts/demo.py` usa uma AC local e um "Google" simulado: o servidor roda o
mesmo validador de ID Token, só muda a origem das chaves públicas.

## 4. Arquivos que não vêm do GitHub

O `.gitignore` exclui os arquivos secretos. Para rodar o sistema de verdade,
eles precisam existir nestes caminhos:

| Arquivo | O que é | Usado por |
|---|---|---|
| `client_secret.json` (raiz) | Credencial OAuth do app no Google | cliente (inteiro) e servidor (só o `client_id`) |
| `certs/server.key` | Chave RSA do TP3 que assina o handshake | servidor |
| `certs/tls/fullchain.pem` | Certificado TLS do Let's Encrypt + intermediários | servidor |
| `certs/tls/privkey.pem` | Chave privada do certificado TLS | servidor |

Já vêm no repositório (são públicos): `certs/server.crt` e a cópia pinada
`client/certs/server.crt`.

> O `client_id` do Google (dentro do `client_secret.json`) identifica o
> **aplicativo** e é a `aud` do ID Token. O `client_id` do protocolo é outra
> coisa: o UUIDv4 que o servidor atribui a cada sessão de mensageria.

### Cenário A — você é membro da dupla

1. Peça a quem configurou o projeto os quatro arquivos da tabela **por canal
   privado** (mensagem direta, pendrive). Nunca por repositório, issue ou
   e-mail de grupo.
2. Peça também que **cadastre o seu Gmail como usuário de teste** (Google Auth
   Platform → Público-alvo → Usuários de teste). Sem isso, o login falha com
   `403 access_denied`.
3. Se recebeu o pacote `tp4-arquivos-privados.zip`, extraia-o **na raiz do
   repositório**. Ele já contém os caminhos da tabela, e as chaves vêm com
   permissão restrita:

   ```sh
   unzip ~/Downloads/tp4-arquivos-privados.zip   # dentro da pasta do repositório
   git status --short                            # deve sair vazio: os arquivos são ignorados
   ```

   Se recebeu os arquivos soltos, coloque cada um no caminho da tabela e rode
   `chmod 600 client_secret.json certs/server.key certs/tls/privkey.pem`.

**Não é preciso editar o `/etc/hosts`.** O domínio
`tp4-mensageria-sec-26.duckdns.org` aponta para `127.0.0.1` no DNS público, ou
seja, em qualquer computador ele resolve para a própria máquina, onde o
servidor está rodando. Para conferir:

```sh
python -c "import socket; print(socket.gethostbyname('tp4-mensageria-sec-26.duckdns.org'))"   # 127.0.0.1
```

Pronto: siga para a seção 5.

#### Variante: só clientes, contra o servidor do colega na mesma rede

Você precisa **apenas** do `client_secret.json` e de estar cadastrado como
usuário de teste.

- **Na máquina do servidor:** suba o servidor com `--host 0.0.0.0` e libere a
  porta no firewall (Fedora: `sudo firewall-cmd --add-port=8766/tcp`;
  Ubuntu: `sudo ufw allow 8766/tcp`). Descubra o IP local com `ip addr`
  (ex.: `192.168.0.10`).
- **Na sua máquina:** como o DNS público responde `127.0.0.1`, sobrescreva-o
  localmente com o IP do servidor (o arquivo de hosts tem prioridade sobre o
  DNS):

  ```sh
  echo "192.168.0.10 tp4-mensageria-sec-26.duckdns.org" | sudo tee -a /etc/hosts
  ```

### Cenário B — você está montando tudo do zero

#### B.1 App no Google (OAuth 2.0 / OIDC)

1. Em <https://console.cloud.google.com/>, com um Gmail pessoal, crie um
   projeto (ex.: `tp4-mensageria`). Não é preciso ativar nenhuma API.
2. Abra **Google Auth Platform** (ou *APIs e serviços → Tela de permissão
   OAuth*) e clique em **Começar**: nome do app, e-mail de suporte, público
   **Externo** e e-mail de contato.
3. Em **Público-alvo**, mantenha o status **Testando** (não publique) e, em
   **Usuários de teste → Add users**, cadastre os Gmails que vão logar.
   Contas institucionais costumam ser bloqueadas pelo administrador da
   instituição; prefira Gmail.
4. Em **Clientes → Criar cliente**, escolha **App para computador** (*Desktop
   app*). Esse tipo aceita o redirect `http://127.0.0.1:<porta>` que o cliente
   usa, sem cadastrar URI.
5. **Baixe o JSON na própria tela de criação** (o Google não mostra o segredo
   de novo) e salve como `client_secret.json` na raiz.

O cliente precisa do JSON inteiro, porque o Google exige o `client_secret` na
troca do código mesmo com PKCE (em app instalado ele não é confidencial).

Para testar só o login, sem servidor: o navegador abre e, no aviso "O Google
não verificou este app", clique em **Continuar**.

```sh
python -c "
import asyncio
from client.google_login import GoogleOAuthConfig, google_login
from common.oidc import new_nonce, unverified_claims
t = asyncio.run(google_login(GoogleOAuthConfig.load('client_secret.json'), new_nonce()))
print({k: unverified_claims(t).get(k) for k in ('email', 'email_verified', 'iss', 'aud')})
"
```

#### B.2 Certificado TLS do Let's Encrypt (DuckDNS + desafio DNS-01)

O desafio DNS-01 prova que você controla o domínio sem expor o servidor na
internet.

1. Instale as ferramentas (Fedora: `sudo dnf install certbot bind-utils`;
   Ubuntu: `sudo apt install certbot dnsutils`).
2. Em <https://www.duckdns.org>, crie um subdomínio (ex.: `meu-tp4`) e anote
   o **token**, que é secreto.
3. Peça o certificado e **não aperte Enter** quando ele mostrar o valor TXT:

   ```sh
   sudo certbot certonly --manual --preferred-challenges dns -d meu-tp4.duckdns.org
   ```

4. Em outro terminal, publique o TXT e espere ele aparecer:

   ```sh
   curl "https://www.duckdns.org/update?domains=meu-tp4&token=SEU_TOKEN&txt=VALOR_DO_CERTBOT"
   dig +short TXT _acme-challenge.meu-tp4.duckdns.org
   ```

5. Quando o `dig` mostrar o valor, volte ao certbot e aperte Enter. Depois:

   ```sh
   mkdir -p certs/tls
   sudo cp /etc/letsencrypt/live/meu-tp4.duckdns.org/{fullchain,privkey}.pem certs/tls/
   sudo chown "$USER" certs/tls/*.pem && chmod 600 certs/tls/privkey.pem
   ```

6. Aponte o domínio para `127.0.0.1` no DuckDNS. Assim ele resolve para a
   própria máquina em qualquer computador, sem editar o `/etc/hosts`, e o seu
   IP público deixa de ficar publicado no DNS (o certificado depende do nome,
   não do IP):

   ```sh
   curl "https://www.duckdns.org/update?domains=meu-tp4&token=SEU_TOKEN&ip=127.0.0.1"
   dig +short A meu-tp4.duckdns.org   # 127.0.0.1
   ```

Nos comandos da seção 5, troque `tp4-mensageria-sec-26.duckdns.org` pelo seu
domínio. O certificado vale 90 dias; para renovar, repita o certbot. O
cliente valida a cadeia com as **ACs do próprio sistema** (que já incluem as
raízes ISRG Root X1 e X2 do Let's Encrypt), então não use `--cafile`.

#### B.3 Par RSA do TP3 (assinatura do handshake)

A chave privada original não está no GitHub. Gere um par novo e atualize a
cópia pinada pelo cliente:

```sh
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout certs/server.key -out certs/server.crt -days 365 \
  -subj "/CN=tp4-server"
cp certs/server.crt client/certs/server.crt
chmod 600 certs/server.key
```

Esse certificado é **independente** do TLS: ele só autentica a assinatura
RSA-PSS do handshake do TP3 (defesa em profundidade).

#### Alternativa só para desenvolvimento (sem domínio)

Uma AC local reproduz a estrutura do Let's Encrypt (cadeia + nome no
certificado), mas **não substitui o Let's Encrypt na entrega**:

```sh
python scripts/gen_dev_tls.py --out certs/dev-tls --name localhost --name 127.0.0.1
python -m server.handshake_server --tls-cert certs/dev-tls/fullchain.pem --tls-key certs/dev-tls/privkey.pem
python -m client.client --host localhost --cafile certs/dev-tls/dev-ca.crt
```

## 5. Executar

### Terminal 1 — servidor

```sh
python -m server.handshake_server --show-relay
```

Sem argumentos, o servidor usa `certs/tls/fullchain.pem`,
`certs/tls/privkey.pem`, `certs/server.crt`, `certs/server.key` e o
`client_id` lido de `client_secret.json`, e escuta em `127.0.0.1:8766`.

| Argumento | Padrão | Função |
|---|---|---|
| `--host` / `--port` | `127.0.0.1` / `8766` | Endereço de escuta (`0.0.0.0` para a rede local). |
| `--tls-cert` / `--tls-key` | `certs/tls/fullchain.pem` / `certs/tls/privkey.pem` | Certificado TLS (Let's Encrypt). |
| `--cert` / `--key` | `certs/server.crt` / `certs/server.key` | Par RSA do TP3 que assina o handshake. |
| `--google-credentials` | `client_secret.json` | De onde ler o `client_id` do Google (audiência do token). |
| `--google-client-id` | variável `GOOGLE_CLIENT_ID` | Alternativa ao JSON. |
| `--allowed-domains` | vazio (todos) | Domínios aceitos, separados por vírgula (ex.: `gmail.com`). |
| `--blocked-emails` | vazio | E-mails recusados mesmo com token válido. |
| `--max-sessions-per-user` | `2` | Conexões simultâneas por conta Google. |
| `--auth-timeout` | `300` | Segundos para o cliente enviar o ID Token. |
| `--max-connections` | `100` | Limite global de conexões (herdado do TP3). |
| `--show-relay` | desligado | Demo: loga tamanho e trecho do ciphertext repassado. |

### Terminais 2, 3, … — clientes (um por pessoa)

```sh
python -m client.client --host tp4-mensageria-sec-26.duckdns.org
```

O cliente conecta por TLS 1.3, abre o navegador para o login no Google
(escolha uma conta diferente em cada terminal) e faz o handshake do TP3.

| Argumento | Padrão | Função |
|---|---|---|
| `--host` / `--port` | `localhost` / `8766` | Servidor. O nome precisa constar no certificado TLS. |
| `--server-name` | igual a `--host` | Nome verificado no certificado quando `--host` é um IP ou o proxy espião. |
| `--cafile` | nenhum | **Só desenvolvimento:** AC local no lugar das ACs do sistema. Não use com Let's Encrypt. |
| `--pin` | `client/certs/server.crt` | Certificado RSA pinado do TP3. |
| `--google-credentials` | `client_secret.json` | Credencial OAuth do app. |
| `--login-hint` | nenhum | E-mail sugerido na tela do Google. |
| `--no-browser` | desligado | Não abre o navegador; imprime a URL de login para copiar (sem essa opção, a URL só aparece se o navegador não abrir). |
| `--attack` | nenhum | `bitflip` ou `replay`: adultera ou repete os frames E2E enviados. |
| `--auth-attack` | nenhum | `anonymous`, `forged` ou `reuse`: demonstra rejeições de autenticação. |

Mesmo com `--auth-attack`, o cliente precisa do `client_secret.json`.

### Comandos no chat

```text
/to <email|id_ou_prefixo> mensagem   envia E2E (ex.: /to colega@gmail.com oi)
/peers                               peers conectados: e-mail, client_id e fingerprint
/whoami                              seu e-mail, sub, "meu fingerprint" e validade do ID Token
/exit                                sai (os outros recebem PEER_LEFT)
```

Se a mesma conta estiver em duas sessões, use o prefixo do ID (de `/peers`)
em vez do e-mail. A sessão termina sozinha quando o ID Token expira (cerca de
1 h); para continuar, rode o cliente de novo.

## 6. Demonstração

O roteiro de cada teste, com o que observar e por que funciona, está em
[ENSAIO.md](ENSAIO.md).

| Teste | Comando principal |
|---|---|
| 1. Anônimo rejeitado | `--auth-attack anonymous` |
| 2. Token forjado | `--auth-attack forged` |
| 3. Token reutilizado | `--auth-attack reuse` |
| 4. Hostname errado | `--host 127.0.0.1 --server-name outro.example` |
| 5. TLS esconde metadados | `python scripts/sniff_proxy.py …` |
| 6. Servidor não decifra | servidor com `--show-relay` |
| 7. Bitflip e replay | `--attack bitflip` / `--attack replay` |
| 8. Fingerprints | `/whoami` × `/peers` |
| 9. Políticas | `--allowed-domains`, `--blocked-emails`, `--max-sessions-per-user` |

## 7. Problemas comuns

| Sintoma | Causa provável e solução |
|---|---|
| `Erro 403: access_denied` no navegador | O Gmail não está em **Usuários de teste** do app no Google. |
| `credenciais do Google não encontradas` | Falta `client_secret.json` na raiz (ou indique com `--google-credentials`). |
| `FileNotFoundError` com `certs/tls/…` ou `certs/server.key` | Faltam arquivos da seção 4. |
| `TLS recusado: … Hostname mismatch` | `--host`/`--server-name` diferente do nome no certificado. |
| `TLS recusado: … unable to get local issuer certificate` | Servidor usando `cert.pem` em vez de `fullchain.pem`, ou `--cafile` usado com certificado Let's Encrypt. |
| `TLS recusado: … certificate has expired` | O certificado atual vence em 03/03/2027; renove repetindo o certbot (B.2). |
| `conexão falhou: … Connection refused`, ou o cliente trava ao conectar | Servidor parado, domínio resolvendo para o IP errado (confira com `python -c "import socket; print(socket.gethostbyname('tp4-mensageria-sec-26.duckdns.org'))"`; uma linha antiga no hosts tem prioridade sobre o DNS), ou firewall bloqueando a porta 8766. |
| `audiência inválida (aud)` | Servidor e cliente usam `client_secret.json` de apps diferentes. |
| `ID Token antigo demais (iat)` / `ID Token emitido no futuro (iat)` | Relógio do computador errado; sincronize (NTP). |
| `não foi possível obter as chaves públicas do Google (JWKS)` | Servidor sem acesso à internet. |
| `tempo esgotado aguardando o ID Token` / `tempo esgotado aguardando o login no navegador` | Login não concluído a tempo; rode o cliente de novo. |
| `limite de conexões simultâneas por usuário atingido` | Já há 2 sessões dessa conta; feche uma ou ajuste `--max-sessions-per-user`. |
| `server certificate does not match the pinned certificate` | `client/certs/server.crt` difere de `certs/server.crt`; copie um sobre o outro (B.3). |
