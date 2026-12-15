# CS50 Cybersecurity Tools — NullSec Labs

Ferramentas de segurança em **Bash puro**, feitas pra rodar no **Termux (Android, sem root)**.
Cada ferramenta nasceu de uma semana do **CS50's Introduction to Cybersecurity** (HarvardX):
o conceito do curso virou código que trabalha de verdade.

> Regra da casa: só teste sistemas seus ou com **autorização por escrito**. White hat sempre.

## Instalação (Termux)

```bash
pkg update && pkg install -y git curl openssl coreutils
git clone https://github.com/null-rd/cs50-cybersecurity-tools
cd cs50-cybersecurity-tools
bash install.sh
```

## As ferramentas

### Semana 0 — Securing Accounts
| Ferramenta | O que faz |
|---|---|
| `passcheck.sh` | Calcula a entropia de uma senha, estima o tempo de quebra em 3 cenários e gera passphrases fortes |

```bash
passcheck.sh 'Tr0ub4dor&3'
passcheck.sh --gen 5
```

### Semana 1 — Securing Data
| Ferramenta | O que faz |
|---|---|
| `hashkit.sh` | Identifica hashes, calcula MD5/SHA-256/SHA-512, verifica integridade e apaga arquivos com sobrescrita |
| `caesar.sh` | Quebra cifra de César por força bruta (nasceu na Assignment 1 — o deslocamento era 5) |

```bash
hashkit.sh id 5d41402abc4b2a76b9719d911017c592
hashkit.sh verify arquivo.zip <sha256-esperado>
hashkit.sh wipe segredo.txt
caesar.sh "Wklv lv d whvw"
```

### Semana 2 — Securing Systems
| Ferramenta | O que faz |
|---|---|
| `netcheck.sh` | Scanner de portas TCP sem root (via `/dev/tcp`), auditoria de TLS e DNS cifrado (DoH) |
| `headers.sh` | Checagem rápida de headers de segurança |

```bash
netcheck.sh ports 192.168.0.1
netcheck.sh tls github.com
netcheck.sh dns example.com
```

### Semana 3 — Securing Software
| Ferramenta | O que faz |
|---|---|
| `webaudit.sh` | Audita headers, CSP e cookies de um site e dá nota 0–100 com relatório em Markdown. Companheiro leve da [null_scan](https://github.com/null-rd/null_scan) |

```bash
webaudit.sh https://exemplo.com --md relatorio.md
```

### Semana 4 — Preserving Privacy
| Ferramenta | O que faz |
|---|---|
| `privcheck.sh` | Detecta rastreadores e domínios de terceiros, cookies e vazamento de referrer; nota de privacidade A–F |

```bash
privcheck.sh https://exemplo.com --md privacidade.md
```

## O que cada ferramenta ensina

- **passcheck** — entropia: por que comprimento vence complexidade, e por que 2FA importa.
- **hashkit** — hash rápido é pra integridade; senha pede hash lento com salt (bcrypt/Argon2). Apagar ≠ sobrescrever.
- **caesar** — espaço de chaves pequeno = segurança zero. AES-256 tem 2²⁵⁶ chaves.
- **netcheck** — cada porta aberta é uma entrada; TLS moderno e DNS cifrado fecham o vazamento.
- **webaudit** — defesa em profundidade: CSP + HSTS + flags de cookie trabalhando juntos.
- **privcheck** — minimização: cada terceiro na página recebe dados dos seus visitantes.

## Autor

**null_rd** — NullSec Labs · [null-rd.github.io](https://null-rd.github.io) · [GitHub](https://github.com/null-rd) · [LinkedIn](https://www.linkedin.com/in/null-rd) · [YouTube](https://www.youtube.com/@NullRd-v6b) · [Instagram](https://www.instagram.com/null_rdsec)

Feito durante o CS50 Cybersecurity de Harvard. Teste só com autorização e reporte vulnerabilidades de forma responsável.
