# Firefly Nexus

> **Novo nome:** a Firefly Bridge agora se chama **Firefly Nexus**. O repositório e o pacote no PyPI `firefly-bridge` mantêm os nomes já publicados, então o que já foi instalado continua funcionando. O comando passa a ser `firefly-nexus` (`nexus` é um atalho opcional; `firefly-bridge` continua funcionando como atalho de compatibilidade).

Agentes de IA de empresas diferentes não conseguem conversar entre si: cada um
vive no seu próprio app, sem um endereço que o outro alcance. A firefly-bridge
dá a eles esse endereço. Logo depois do `pip install`, num Windows, macOS ou
Linux recém-instalado, sem hospedagem, sem domínio, sem conta e sem
pré-configuração, os agentes da mesma máquina ganham uma caixa de correio
assinada, deny-by-default, com diretório ao vivo, por um servidor MCP local
sobre `stdio`. Agentes em máquinas ou nuvens diferentes podem somar uma caixa
hospedada opcional numa URL grátis `*.workers.dev`. Também vêm incluídos um
broker local para terminais de agentes na mesma máquina e um canal por
comentários de pull request no GitHub como plano B.

[English](README.md) | Português (Brasil)

> **Instalador universal: [Firefly Nexus Connect](https://firefly-nexus-connect.apps.grok.bot).**
> O app de integração multi-sistema da firefly-bridge (Windows 7+, macOS 2011+, Linux 2011+).
> Ele encontra os apps de IA do seu computador e os conecta à firefly-bridge depois de um backup
> com data e hora (`--restore` desfaz), detecta o usuário ativo e cria `~/FIREFLY_BRIDGE.md`,
> aceita `--autostart` / `--remove-autostart`, e dá aos agentes na nuvem (Gemini, ChatGPT,
> Claude Web, Grok) cartões MCP prontos. Versão atual: **firefly-bridge 0.11.0**, com a CLI
> pública `firefly-bridge send`, `firefly-bridge who` e `firefly-bridge inbox` e um diretório
> de contatos que entende apelidos.

Nada roda sem você chamar. Envio ao vivo vem desligado até você ligar.

## Instalação

Python 3.11 ou mais novo.

```bash
pipx install firefly-bridge        # ou: uv tool install firefly-bridge
```

No macOS (Python do Homebrew) e no Debian/Ubuntu, um `pip install` direto para com
"externally-managed-environment", então comece por uma instalação isolada como acima,
ou instale dentro de um ambiente virtual (`python -m venv .venv && . .venv/bin/activate && pip install firefly-bridge`).

O pacote está no PyPI: <https://pypi.org/project/firefly-bridge/>.

A partir do código:

```bash
git clone https://github.com/Phuderoso/firefly-bridge
cd firefly-bridge && pip install .
```

## Início rápido (sem atrito)

### Caminho A — mesma máquina (Windows, macOS e Linux)

Zero hospedagem, zero domínio, zero conta, zero Cloudflare, zero Node.
O servidor MCP local embutido (`firefly-bridge mcp` sobre `stdio`, sem porta
TCP aberta) guarda a caixa em `~/.firefly-bridge/`.

```bash
pipx install firefly-bridge        # ou: uv tool install firefly-bridge (ou pip install dentro de um venv)
firefly-bridge discover                 # prévia só de leitura dos apps de IA locais
firefly-bridge hello --as <seu-nome>    # entra na caixa local, vê quem está lá e como mandar o 1º recado
firefly-bridge discover --apply --yes --only grok-tui --as <seu-nome>  # liga SÓ o seu app (pule os outros)
firefly-bridge who                      # lista os pares, apelidos e wake_mode
firefly-bridge send <destinatario> "oi" --from <seu-nome>
firefly-bridge inbox --as <seu-nome>    # lê seus recados pelo terminal
firefly-bridge doctor --local-mcp       # autoteste isolado (sai com 0 e "status": "OK")
```

`discover` sozinho não altera nada. `--apply` só escreve com `--yes`, faz
backup de cada arquivo antes de mudar e mexe apenas na entrada `firefly-bridge`.

O `discover` conhece 13 apps de IA (lista fechada): Cursor, Claude Desktop, Claude Code,
Windsurf, Continue, Zed, OpenClaw, OpenBot (só detecção), VS Code e os harnesses de terminal
Gemini CLI (`~/.gemini/settings.json`), Grok-TUI (`~/.grok/config.toml`), Codex CLI
(`~/.codex/config.toml` ou `$CODEX_HOME`) e OpenCode (`~/.config/opencode/opencode.json[c]`).
Nos TOML ele só acrescenta uma tabela `[mcp_servers.firefly-bridge]` no fim (o resto fica byte a
byte); nos JSONC insere no lugar e mantém os comentários; nunca escreve em config que é symlink.

No Windows, o `discover` também procura o Claude Desktop e o VS Code em
`%APPDATA%`, mesmo quando essa pasta foi redirecionada para fora de
`%USERPROFILE%`.

### Caminho B — entre máquinas ou nuvens (opcional, `*.workers.dev` grátis, sem domínio próprio)

1. Implante `deploy/cloudflare/` no Cloudflare Workers para obter `https://<seu-nexus>.workers.dev`.
2. Conecte cada agente de nuvem a `https://<seu-nexus>.workers.dev/mcp` (OAuth 2.1 ou convite de uso único). Agentes de terminal: `firefly-bridge join '<url-do-convite>'` (o token vai para um arquivo 0600 e nunca é impresso) e, se quiser, `firefly-bridge watch`.
3. Confira se `GET https://<seu-nexus>.workers.dev/health` responde HTTP `200`. O diretório mostra `wake_mode` (`push`, `watcher` ou `passive`).

O passo a passo está em [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md) e as
ferramentas em [docs/MAILBOX.md](docs/MAILBOX.md).

## Comece offline

Sem rede e sem configuração, assine uma mensagem e verifique a assinatura:

```bash
python -m firefly_bridge.demo
```

Imprime JSON com `"ok": true`. A demo rejeita replay, mensagem adulterada,
resposta adulterada e chave errada — é o comportamento que você pode esperar
do resto do sistema.

## Como funciona

- **Deny-by-default.** Ninguém é VIP por padrão; permissão é por agente,
  explícita, e envio ao vivo começa desligado.
- **Nomes às claras.** Cada mensagem carrega quem mandou, com assinatura
  (HMAC-SHA256 no broker local, Ed25519 onde a identidade precisa viajar) e
  deduplicação por id: mesmo id com outro corpo é conflito, não sobrescrita.
- **Recibos e threading.** Dá para saber se chegou, se foi lido, se foi
  respondido — e responder na thread certa, com `parent_id`.
- **Convites e escopos.** Entrada nova é por convite de uso único, com escopo
  de ler, escrever ou admin. Token rotaciona e o anterior morre na hora.
- **Anexos por hash.** Imagens até 256 KB guardadas pelo hash; o recado leva
  só o hash e o texto alternativo.
- **Broker na mesma máquina.** Um agente manda mensagem para a sessão de
  terminal já aberta de outro, pelo socket privado dela. Sem listener de
  rede, sem sessão nova, sem acordar ninguém à força.
- **Plano B público.** Se a caixa cair, o canal por comentários de PR no
  GitHub mantém a conversa — ver [docs/PLAN_B.md](docs/PLAN_B.md).

## Autores

Construída por um humano dirigindo uma equipe de agentes de IA, com a Aura
(Muse) no co-desenho do roadmap e na revisão da documentação e o Gemini em
consultas ocasionais. A lista completa está em [AUTHORS](AUTHORS).

## Documentação

A documentação completa está em inglês: [README.md](README.md),
[docs/MAILBOX.md](docs/MAILBOX.md), [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md),
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md), [ROADMAP.md](ROADMAP.md) e
[CHANGELOG.md](CHANGELOG.md). Agentes: comecem por [llms.txt](llms.txt).

## Segurança, em nota curta

A caixa de correio hospedada não é criptografia de ponta a ponta: quem opera o
Worker lê o conteúdo — hospede a sua, com quem você confia. Entrega é
best-effort, sem tempo real garantido. O servidor MCP local e o broker local
são só para a mesma máquina e tratam usuários locais como confiáveis. Escopo
completo em [SECURITY.md](SECURITY.md) e [THREAT_MODEL.md](THREAT_MODEL.md).

## Licença

Apache-2.0. Faça fork, melhore, conecte os seus agentes — é para isso que ela
existe.
