# Diagramas do sistema (TP4)

Os diagramas estão organizados por tema, na ordem em que as coisas acontecem
numa conexão. A tabela abaixo indica em qual bloco da apresentação
([BLOCOS.md](BLOCOS.md)) cada um é usado. O GitHub renderiza os blocos `mermaid`
automaticamente; localmente, use a pré-visualização do VS Code (extensão
"Markdown Preview Mermaid Support") ou <https://mermaid.live>.

| Diagrama | Tema | Bloco (quem apresenta) |
|---|---|---|
| 1 | Visão geral: ordem dos eventos numa conexão | Abertura (Pessoa 1) e Bloco 4 |
| 2 | Camadas de proteção | Bloco 4 (Pessoa 2) |
| 3 | Máquina de estados de uma conexão no servidor | Bloco 3 (Pessoa 1) |
| 4 | TLS 1.3 e certificado Let's Encrypt | Bloco 1 (Pessoa 1) |
| 5 | Login no cliente (Authorization Code + PKCE) | Bloco 2 (Pessoa 2) |
| 6 | Validação do ID Token e autorização (fluxograma) | Bloco 3 (Pessoa 1) |
| 7 | Ataques à autenticação | Blocos 2 e 3 (testes 1, 2 e 3) |
| 8 | Integração com o TP3: handshake, rendezvous e E2E | Bloco 4 (Pessoa 2) |
| 9 | Ataques do TP3 dentro do TP4 | Bloco 4 (Pessoa 2) |
| 10 | Fim da sessão: saída do peer e expiração do ID Token | Blocos 3 e 4 |

## 1. Visão geral — ordem dos eventos numa conexão

```mermaid
sequenceDiagram
    autonumber
    actor A as Alice
    participant C as Cliente Alice
    participant G as Google (OIDC)
    participant S as Servidor relay
    participant B as Cliente Bruno

    rect rgb(230, 240, 255)
    Note over C,S: Camada 1 — TLS 1.3 (Let's Encrypt, hostname verificado)
    C->>S: ClientHello TLS 1.3 (SNI tp4-mensageria-sec-26.duckdns.org)
    S-->>C: ServerHello, certificado (fullchain) e CertificateVerify
    C->>C: Valida a cadeia até ISRG Root X2 e o hostname
    end

    rect rgb(235, 255, 235)
    Note over C,S: Camada 2 — OAuth 2.0 / OIDC (dentro do túnel)
    S-->>C: AUTH_CHALLENGE(nonce)
    A->>C: Login no navegador
    C->>G: Authorization Code + PKCE (scope openid email profile, nonce)
    G-->>C: ID Token (JWT assinado pelo Google)
    C->>S: AUTH(id_token)
    S->>G: Busca JWKS (chaves públicas, com cache)
    S->>S: Valida assinatura, aud, exp, iat, iss, nonce, email_verified, política e cota
    S-->>C: AUTH_OK(client_id atribuído, sub, email, name)
    end

    rect rgb(255, 245, 230)
    Note over C,B: Camada 3 — protocolo do TP3 (inalterado, dentro do TLS)
    C->>S: HELLO(client_id atribuído, pk_C)
    S-->>C: SERVER_HELLO(pk_S, salt_srv, assinatura RSA-PSS, cert pinado)
    S-->>C: REGISTERED (canal administrativo AES-GCM)
    S-->>C: PEER_INFO(ID_B, pk_B, salt_B, email_B)
    S-->>B: PEER_INFO(ID_A, pk_A, salt_A, email_A)
    C->>C: ECDH e HKDF derivam A2B e B2A
    C->>S: E2E(nonce, ID_A, ID_B, seq, ciphertext e tag)
    S->>B: Relay dos mesmos bytes (sem chave para decifrar)
    end
```

## 2. Camadas de proteção

O TLS protege cada trecho cliente↔servidor e termina no servidor; o canal
administrativo do TP3 protege as mensagens do servidor; o E2E protege o
conteúdo de ponta a ponta, e o servidor nunca tem a chave.

```mermaid
flowchart LR
    subgraph CA["Cliente Alice"]
        A1["E2E: AES-128-GCM com A2B"]
        A2["Canal admin TP3: C2S e S2C"]
        A3["ID Token do Google"]
        A4["TLS 1.3"]
    end
    subgraph SV["Servidor relay"]
        S4["TLS 1.3 (termina aqui)"]
        S3["Valida ID Token, política e cota"]
        S2["Canal admin TP3"]
        S1["Relay opaco: só lê recipient_id"]
    end
    subgraph CB["Cliente Bruno"]
        B4["TLS 1.3"]
        B1["E2E: decifra com A2B"]
    end
    G[("Google: JWKS")]
    A4 ==>|registros TLS| S4
    A3 -.->|AUTH| S3
    S2 -.->|REGISTERED, PEER_INFO, ERROR| A2
    A1 -->|ciphertext E2E| S1
    S1 -->|mesmos bytes| B4
    B4 --> B1
    G -.->|chaves públicas| S3
```

## 3. Máquina de estados de uma conexão no servidor

```mermaid
stateDiagram-v2
    [*] --> TLS: TCP aceito
    TLS --> Fechada: versão menor que TLS 1.3 ou handshake TLS falhou
    TLS --> AguardandoAuth: túnel pronto e AUTH_CHALLENGE enviado
    AguardandoAuth --> Fechada: AUTH_FAIL (sem token, token inválido, política, cota ou 300 s sem AUTH)
    AguardandoAuth --> Autenticado: AUTH_OK com client_id atribuído
    Autenticado --> Fechada: HELLO com outro client_id, client_id já registrado ou framing inválido
    Autenticado --> Registrado: HELLO, SERVER_HELLO assinado e REGISTERED
    Registrado --> Registrado: relay de E2E, envio de PEER_INFO e PEER_LEFT
    Registrado --> Fechada: desconexão ou framing inválido
    Registrado --> Fechada: exp do ID Token (ERROR Sessão expirada)
    Fechada --> [*]: remove de sessions, libera a cota e envia PEER_LEFT
```

## 4. TLS 1.3 e certificado Let's Encrypt

```mermaid
sequenceDiagram
    autonumber
    participant LE as Let's Encrypt (AC)
    participant D as DuckDNS (DNS)
    participant S as Servidor
    participant P as Espião na rede
    participant C as Cliente

    Note over LE,S: Uma vez, antes da apresentação (certbot --manual, desafio DNS-01)
    S->>LE: Pede certificado para tp4-mensageria-sec-26.duckdns.org
    LE-->>S: Desafio: publique um TXT em _acme-challenge
    S->>D: Publica o TXT
    LE->>D: Consulta o TXT
    LE-->>S: fullchain.pem (folha, YE2, Root YE assinada pela X2, X2 assinada pela X1) e privkey.pem

    Note over S,C: Cada conexão
    C->>P: ClientHello (TLS 1.3, key_share, SNI em claro)
    P->>S: repassa
    S-->>P: ServerHello, depois Certificate, CertificateVerify e Finished cifrados
    P-->>C: repassa
    C->>C: Cadeia folha, YE2, Root YE até ISRG Root X2 (raiz do sistema)
    C->>C: check_hostname: o SAN contém o nome pedido
    alt Cadeia ou hostname inválidos, ou versão menor que 1.3
        C-xS: Aborta (SSLCertVerificationError ou UNSUPPORTED_PROTOCOL)
    else Túnel estabelecido
        C->>P: application_data (AUTH, HELLO, PEER_INFO, E2E)
        P->>S: repassa
        Note over P: Vê IPs, SNI, horários e tamanhos dos registros TLS, mas nada do protocolo
    end
    Note over S,C: A assinatura RSA-PSS do TP3 continua por cima (defesa em profundidade)
```

## 5. Login no cliente (Authorization Code + PKCE)

```mermaid
sequenceDiagram
    autonumber
    actor A as Alice
    participant C as Cliente (terminal)
    participant L as Listener 127.0.0.1 porta aleatória
    participant N as Navegador
    participant G as Google
    participant S as Servidor

    S-->>C: AUTH_CHALLENGE(nonce)
    C->>C: code_verifier aleatório e code_challenge = BASE64URL(SHA256(verifier))
    C->>C: state aleatório (anti-CSRF)
    C->>L: Abre o listener HTTP temporário
    C->>N: Abre accounts.google.com/o/oauth2/v2/auth
    Note right of C: response_type=code, scope, code_challenge com S256, state, nonce, redirect_uri
    N->>G: Requisição de autorização
    A->>G: Escolhe a conta e digita a senha (nunca passa pelo nosso sistema)
    G-->>N: Redireciona para 127.0.0.1 com code e state
    N->>L: GET com code e state
    L-->>N: Página Login concluído
    C->>C: Confere o state
    C->>G: POST /token (HTTPS) com code, code_verifier, client_id e client_secret
    G->>G: Confere SHA256(code_verifier) igual ao code_challenge
    G-->>C: id_token (access_token descartado)
    C->>C: Confere o nonce do token e guarda auth (id_token, email, google_sub)
    C->>S: AUTH(id_token)
    Note over C,S: O cliente desiste do login em 240 s, antes dos 300 s do servidor
```

## 6. Validação do ID Token e autorização (ordem real do código)

As etapas seguem `GoogleIdTokenVerifier.verify` (`common/oidc.py`) e depois
`Authenticator.authenticate` (`server/auth.py`). Qualquer "não" termina em
`AUTH_FAIL` com o motivo, e a conexão é fechada.

```mermaid
flowchart TD
    R["Frame recebido após o AUTH_CHALLENGE"] --> T{"É AUTH e chegou em até 300 s?"}
    T -- não --> F["AUTH_FAIL com o motivo e fecha"]
    T -- sim --> J{"JWKS do Google acessível e kid do header presente nele?"}
    J -- não --> F
    J -- sim --> D{"jwt.decode: assinatura RS256, aud do nosso app, exp no futuro e claims obrigatórias?"}
    D -- não --> F
    D -- sim --> IAT{"iat não está no futuro e tem no máximo 10 min?"}
    IAT -- não --> F
    IAT -- sim --> ISS{"iss é accounts.google.com?"}
    ISS -- não --> F
    ISS -- sim --> NON{"nonce igual ao AUTH_CHALLENGE desta conexão?"}
    NON -- não --> F
    NON -- sim --> EV{"Tem email e email_verified é verdadeiro?"}
    EV -- não --> F
    EV -- sim --> POL{"Política: domínio permitido e e-mail não bloqueado?"}
    POL -- não --> F
    POL -- sim --> Q{"Sessões deste sub abaixo do limite?"}
    Q -- não --> F
    Q -- sim --> OK["Gera client_id = uuid4 e envia AUTH_OK"]
    OK --> SES["Após o HELLO, sessions guarda google_sub, email e name"]
```

## 7. Ataques à autenticação

```mermaid
sequenceDiagram
    autonumber
    participant M as Mallory (atacante)
    participant S as Servidor
    participant A as Cliente Alice

    S-->>M: AUTH_CHALLENGE(n1)
    M->>S: HELLO direto, sem token
    S-->>M: AUTH_FAIL autenticação exigida
    S-->>M: AUTH_CHALLENGE(n2)
    M->>S: AUTH(JWT assinado pela chave do Mallory)
    S-->>M: AUTH_FAIL chave de assinatura desconhecida
    S-->>A: AUTH_CHALLENGE(n3)
    A->>S: AUTH(token legítimo com nonce n3)
    S-->>A: AUTH_OK
    Note over M: Mallory obtém uma cópia do token da Alice
    S-->>M: AUTH_CHALLENGE(n4)
    M->>S: AUTH(token da Alice, com nonce n3)
    S-->>M: AUTH_FAIL nonce não confere
```

## 8. Integração com o TP3: handshake, rendezvous e E2E

```mermaid
sequenceDiagram
    autonumber
    actor A as Alice
    participant CA as Cliente Alice
    participant S as Servidor relay
    participant CB as Cliente Bruno
    actor B as Bruno

    Note over CA,CB: Ambos já passaram por TLS 1.3 e AUTH_OK
    CA->>S: HELLO(client_id_A atribuído, pk_A)
    S->>S: Confere o client_id com o do AUTH_OK
    S-->>CA: SERVER_HELLO assinado (RSA-PSS, cert pinado)
    CA->>CA: Verifica pin e assinatura, deriva C2S e S2C
    S-->>CA: REGISTERED (seq 0)
    CB->>S: HELLO(client_id_B, pk_B) e o mesmo handshake
    S-->>CA: PEER_INFO(ID_B, pk_B, salt_B, email do Bruno)
    S-->>CB: PEER_INFO(ID_A, pk_A, salt_A, email da Alice)
    CA->>CA: Z_AB = ECDH(sk_A, pk_B), salt do par, HKDF A2B e B2A
    CB->>CB: Z_AB = ECDH(sk_B, pk_A), mesmas chaves
    A->>CA: /to email do Bruno, oi
    CA->>S: E2E(nonce, ID_A, ID_B, seq, AES-GCM com A2B)
    Note over S: --show-relay loga tamanho e trecho do ciphertext, sem a chave
    S->>CB: Mesmos bytes
    CB->>CB: seq maior que seq_recv e tag GCM válida
    CB-->>B: Mostra oi, enviado pela Alice
    Note over A,B: Fingerprints: /whoami de um deve bater com /peers do outro
```

## 9. Ataques do TP3 dentro do TP4

```mermaid
sequenceDiagram
    autonumber
    participant CA as Cliente Alice
    participant S as Servidor relay
    participant CB as Cliente Bruno
    participant X as Cliente com framing inválido

    CA->>S: E2E com um bit da tag invertido (--attack bitflip)
    S->>CB: relay
    CB->>CB: Tag GCM inválida, descarta sem avançar seq_recv
    CA->>S: Mesmo frame E2E duas vezes (--attack replay)
    S->>CB: relay das duas cópias
    CB->>CB: Aceita a primeira e rejeita a segunda (seq repetido)
    CB->>S: Mensagem legítima seguinte
    S->>CA: relay, a conexão continua funcionando
    X->>S: Prefixo de tamanho maior que MAX_FRAME
    S-xX: Fecha só essa conexão e libera a cota
    S-->>CA: PEER_LEFT do cliente encerrado
    S-->>CB: PEER_LEFT do cliente encerrado
```

## 10. Fim da sessão: saída do peer e expiração do ID Token

```mermaid
sequenceDiagram
    autonumber
    participant CA as Cliente Alice
    participant S as Servidor relay
    participant CB as Cliente Bruno

    Note over CA,S: Saída normal
    CA->>S: /exit fecha a conexão TLS
    S->>S: Remove Alice de sessions e libera a cota do sub
    S-->>CB: PEER_LEFT(ID_A)
    CB->>CB: Apaga as chaves A2B e B2A da Alice

    Note over CB,S: Expiração (cerca de 1 h após o login)
    S->>S: Chega o exp do ID Token do Bruno
    S-->>CB: ERROR Sessão expirada (ID Token vencido), faça login novamente
    S-xCB: Fecha a conexão
    CB->>CB: Mostra Conexão encerrada pelo servidor
    Note over CB,S: Para continuar, novo login: novo nonce, client_id, chaves efêmeras e salt
```
