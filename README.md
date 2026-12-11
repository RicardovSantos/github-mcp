<p align="center"><img src="docs/images/banner.svg" alt="github-mcp" width="100%"></p>

<p align="center">
  <a href="https://github.com/RicardovSantos/github-mcp/actions/workflows/ci.yml"><img src="https://github.com/RicardovSantos/github-mcp/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.12-3776ab" alt="Python 3.12">
  <img src="https://img.shields.io/badge/licen%C3%A7a-MIT-green" alt="MIT">
</p>

Servidor [MCP](https://modelcontextprotocol.io) que dá ao Claude (ou a qualquer cliente MCP) acesso à sua conta do **GitHub** pela API REST: repositórios, arquivos, branches, commits, issues, pull requests, Actions, segredos, releases e busca.

**Leitura livre. Escrita desligada por padrão; quando ligada, toda escrita passa por prévia + código + confirmação.**

```
Claude ──(MCP)──> github-mcp ──(REST, token seu)──> api.github.com
```

<p align="center"><img src="docs/images/fluxo-confirmacao.svg" alt="Nenhuma escrita acontece sem prévia, código e confirmação" width="90%"></p>

> **Atenção:** o token que você configura define o poder real deste servidor. Comece com um token fine-grained **somente leitura**. Issues, PRs, commits e arquivos são conteúdo de terceiros e podem tentar enganar o agente. Leia o [SECURITY.md](SECURITY.md) antes de ligar a escrita.

## Por que eu fiz este MCP

| Problema | Solução |
|---|---|
| Criar repositório, subir arquivos e acompanhar o CI exigia sair da conversa e ir para o terminal ou para o site. | Repositórios, arquivos, PRs e Actions pela conversa. Leitura livre; a escrita vem desligada e passa por prévia e confirmação. |

## Três níveis de poder

| Nível | Como ligar | O que permite |
|---|---|---|
| **Leitura** (padrão) | nada | Ver repositórios, arquivos, commits, issues, PRs, Actions, buscar, `api_github` com `GET` |
| **Escrita** | `PERMITIR_ESCRITA=true` | Criar repositório, branch, issue, PR, release; comentar; enviar arquivos; reexecutar CI. Sempre em duas etapas |
| **Perigosa** | também `PERMITIR_DESTRUTIVO=true` | Apagar repositório/branch/segredo, merge, mudar visibilidade, colaboradores, segredos, disparar workflow, mexer em `.github/`, `api_github` que escreve. Duas etapas **e** `confirmo_perigoso=true` |

Cada ferramenta de escrita **só prepara**: valida, mostra a prévia do que mudaria (arquivos, tamanhos, hash, início do texto; valores de segredos nunca aparecem) e devolve um código `GH-XXXXXX`. Só `confirmar_acao` executa. O código vale uma vez e expira (padrão 15 min). As ações pendentes ficam só em memória, nunca em disco.

## Ferramentas

**Leitura** (sempre disponíveis)

| Ferramenta | O que faz |
|---|---|
| `quem_sou` | Conta do token, organizações, limite da API |
| `listar_repos` / `ver_repo` | Repositórios, linguagens, último commit |
| `listar_arquivos` / `ler_arquivo` | Árvore e conteúdo de arquivos |
| `listar_branches` / `listar_commits` / `ver_commit` / `comparar` | Histórico e diferenças |
| `listar_issues` / `ver_issue` / `listar_prs` / `ver_pr` | Issues e pull requests |
| `listar_workflows` / `listar_execucoes` / `ver_execucao` / `logs_job` | Actions e logs de CI |
| `listar_segredos` | Nomes dos segredos do Actions e **valores** das variáveis (variáveis não são secretas) |
| `listar_colaboradores` / `listar_releases` / `buscar` | Acesso, releases, busca de código/repositórios/issues |
| `api_github` (`GET`) | Qualquer leitura da API REST |

**Escrita** (duas etapas)

| Ferramenta | Classe |
|---|---|
| `criar_repo`, `fork_repo`, `criar_branch`, `criar_issue`, `editar_issue`, `comentar`, `criar_pr`, `criar_release`, `reexecutar`, `cancelar_execucao`, `definir_variavel`, `enviar_arquivos` | escrita |
| `editar_repo` | escrita; **perigosa** se mudar visibilidade para público, arquivar, renomear ou trocar a branch padrão |
| `revisar_pr` | escrita; **perigosa** se for `APPROVE` |
| `enviar_arquivos` | **perigosa** se tocar em `.github/` (workflows rodam código com acesso aos segredos) |
| `apagar_repo`, `apagar_branch`, `merge_pr`, `disparar_workflow`, `definir_segredo`, `apagar_segredo`, `gerenciar_colaborador`, `api_github` (não `GET`) | perigosa |

**Controle das ações**

| Ferramenta | O que faz |
|---|---|
| `confirmar_acao` | Executa a ação preparada, depois do OK do usuário. `confirmo_perigoso=true` para as perigosas |
| `cancelar_acao` / `acoes_pendentes` | Descarta / lista o que espera confirmação |
| `historico_acoes` | Ações confirmadas desde que o servidor iniciou (sem valores) |

`enviar_arquivos` faz vários arquivos num commit só. Arquivos podem vir por texto, base64 ou URL pública `https`; a URL é baixada **na preparação**, então o que aparece na prévia é exatamente o que será enviado.

## Como instalar

1. **Crie um token** em GitHub → Settings → Developer settings → *Fine-grained tokens*. Limite aos repositórios que quer expor. Para começar só com leitura: *Contents*, *Metadata*, *Issues*, *Pull requests* e *Actions* em **Read-only**. Só dê permissões de escrita se for ligar `PERMITIR_ESCRITA`.
2. **Configure** copiando `.env.example` para `.env`:

| Variável | O que é | Onde o segredo vai |
|---|---|---|
| `MCP_SECRET` | Segredo do endpoint (24+ caracteres, `A-Za-z0-9_-`). **Obrigatório** | **só no `.env`/painel de segredos, nunca no Git**. `openssl rand -hex 24` |
| `GITHUB_TOKEN` | Token do GitHub | idem |
| `GITHUB_OWNER` | Seu usuário; assumido quando você passa só o nome do repositório | não é segredo |
| `PERMITIR_ESCRITA` | `true` liga as escritas em duas etapas (padrão `false`) | não é segredo |
| `PERMITIR_DESTRUTIVO` | `true` libera as ações perigosas (padrão `false`) | não é segredo |
| `LIMITE_ARQUIVO_MB` | Tamanho máximo por arquivo enviado (padrão 10) | não é segredo |
| `VALIDADE_CODIGO_MIN` | Validade do código de confirmação (padrão 15) | não é segredo |
| `PORT` | Porta (padrão 8000) | não é segredo |

3. **Suba:**

```bash
docker compose up -d --build        # escuta em 127.0.0.1:8000
curl http://127.0.0.1:8000/health   # {"ok": true, "servico": "github-mcp", ...}
```

Sem Docker: `pip install -r requirements.txt && uvicorn server:app --port 8000`.

4. **Conecte o cliente** MCP em `https://seu-dominio/<MCP_SECRET>/mcp`. Exponha só por trás de um proxy reverso com HTTPS. Qualquer outro caminho responde 404.

## Testes

```bash
pip install -r requirements.txt pytest
python -m pytest -q
```

Os testes não usam rede nem token real: o GitHub e o DNS são simulados. Cobrem os interruptores, o fluxo prepare/confirme (uso único, expiração, cancelamento), a classificação das ações perigosas, a validação de destinos e caminhos (host exato da API, `..`, `%2e`), o token nunca ir a outro host (inclusive em redirecionamentos) e o download de URLs (redes privadas, redirecionamentos, tamanho). O CI também roda o [gitleaks](https://github.com/gitleaks/gitleaks).

## Segurança

Leia o [SECURITY.md](SECURITY.md): o que o servidor faz, o que **não** faz (a confirmação é uma convenção do cliente, não uma barreira técnica) e como reportar uma falha.

## Licença

[MIT](LICENSE)
