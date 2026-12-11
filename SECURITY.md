# Segurança

Este servidor dá a um agente de IA acesso à sua conta do GitHub. O que ele consegue fazer é, no limite, **o que o seu token permite**. Leia antes de ligar a escrita.

## O que ele faz para reduzir risco

- **Somente leitura por padrão.** `PERMITIR_ESCRITA` e `PERMITIR_DESTRUTIVO` vêm desligados. Com a escrita desligada, as ferramentas de escrita nem preparam nada.
- **Escrita em duas etapas.** Cada ferramenta de escrita só prepara e devolve prévia + código. Só `confirmar_acao` executa. O código é de uso único, expira (padrão 15 min) e some também no cancelamento. Os interruptores são conferidos de novo na confirmação.
- **Ações perigosas com trava extra.** Apagar (repositório, branch, segredo), merge, aprovar PR, mudar visibilidade/arquivar/renomear/trocar branch padrão, colaboradores, segredos, disparar workflow, enviar arquivos em `.github/` e qualquer `api_github` que não seja `GET` exigem `PERMITIR_DESTRUTIVO=true` **e** `confirmo_perigoso=true`.
- **O token só vai para a API do GitHub.** O destino é validado pelo host **exato** (`api.github.com`), https, sem usuário/senha e porta 443; `https://api.github.com.atacante.com/...` é recusado. Redirecionamentos (por exemplo, dos logs do Actions) não carregam o token para outro host.
- **Caminhos validados.** Nome de repositório, branch, caminho, usuário e segmentos de URL rejeitam `..`, caracteres de controle, barra invertida e codificações como `%2e`/`%2f`, para um valor vindo de texto de terceiros não conseguir apontar a requisição (com o seu token) para outro endpoint da API.
- **URLs de arquivos (SSRF).** `enviar_arquivos` aceita URL, mas só `https`, de host que resolva apenas a endereços **públicos** (bloqueia loopback, redes privadas, link-local e metadados de nuvem, inclusive IPv6), sem usuário/senha, com redirecionamentos seguidos à mão (máx. 3) validando cada salto e limite de tamanho. O arquivo é baixado na **preparação**: o que você vê na prévia é o que será enviado. Base64 é estrito.
- **Prévia honesta.** Mostra caminhos, tamanhos, hash e o início do texto de cada arquivo, avisa quando mexe em workflows e **nunca mostra o valor de um segredo** (nem no histórico). Segredos do Actions são cifrados com a chave pública do repositório antes de sair do servidor.
- **Sem estado em disco.** Ações pendentes e histórico ficam só em memória; valores de segredos nunca são gravados.
- **Fail-closed.** Sem `MCP_SECRET` válido (24+ caracteres) o servidor nem sobe; só `/<segredo>/mcp` responde, o resto é 404. `GITHUB_API` precisa ser https.
- **Conteúdo do GitHub marcado como de terceiros** em toda leitura (issues, PRs, commits, arquivos).
- Container roda como usuário sem privilégios.

## Limitações honestas

- **A confirmação é uma convenção, não uma barreira técnica.** O servidor não sabe se uma pessoa leu a prévia: quem chamar `confirmar_acao` com o código certo (e a flag, se perigosa) executa. Um agente enganado por texto malicioso poderia fazer as duas chamadas. A proteção real é o **token**: use *fine-grained*, só nos repositórios necessários, **somente leitura** sempre que der, e mantenha `PERMITIR_ESCRITA=false` a menos que precise.
- **Injeção de prompt.** Issues, PRs, comentários, nomes de branch, mensagens de commit e arquivos podem conter texto feito para induzir o agente a agir. Leia a prévia (destino, arquivos, caminho) antes de aprovar e nunca aprove algo que você não pediu.
- **Leitura não é inofensiva.** `api_github` com `GET` e `listar_segredos` podem expor dados sensíveis do que o token alcançar (por exemplo, **valores de variáveis** do Actions, chaves de deploy, configurações). O conteúdo lido passa pelo modelo e pelo serviço de IA que você usa. Não dê ao token acesso a repositórios privados que você não quer expor a ele.
- **Workflows executam código.** Enviar ou alterar `.github/workflows` (ou disparar workflow) pode rodar código com acesso aos segredos do repositório. Por isso são ações perigosas, mas a prévia não analisa o conteúdo do workflow.
- **`api_github` é genérico.** Não conhece o efeito de cada rota; por isso toda escrita é classificada como perigosa e a prévia mostra método, caminho e corpo exatamente como serão enviados.
- **SSRF: janela de DNS rebinding.** O host é validado antes de cada requisição, mas o cliente HTTP resolve de novo ao conectar; um domínio de atacante que troque de IP entre as duas resoluções poderia, em teoria, passar. Se isso importa no seu cenário, bloqueie o acesso do container à rede interna no firewall.
- **Ações pendentes se perdem ao reiniciar** o servidor. O histórico também.
- **Mudanças já feitas não têm desfazer.** Apagar repositório é irreversível; o GitHub só restaura em condições limitadas.
- O segredo vai na URL, por compatibilidade com clientes que não enviam cabeçalho. Logs de proxy podem registrá-la: trate-a como senha. A comparação do caminho é feita pelo roteador, não em tempo constante.
- Sem TLS embutido e sem limite de requisições de entrada: use proxy reverso. Segredo único, sem rotação automática. A API do GitHub tem limite de requisições por token.

## Reportar uma vulnerabilidade

Abra uma *security advisory* privada em **Security → Report a vulnerability** neste repositório. Não abra issue pública com detalhes de exploração.
