import asyncio
import base64
import hashlib
import json
import os
import socket
import subprocess
import sys
import time

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import server as s  # noqa: E402

run = asyncio.run
CLIENTE_REAL = httpx.AsyncClient  # guardado antes de qualquer troca nos testes


@pytest.fixture(autouse=True)
def limpo(monkeypatch):
    s._PENDENTES.clear()
    s._HISTORICO.clear()
    s._dono_cache.clear()
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", False)
    monkeypatch.setattr(s, "PERMITIR_DESTRUTIVO", False)
    monkeypatch.setattr(s, "GITHUB_OWNER", "dono-teste")
    yield


class Api:
    """GitHub falso: guarda as chamadas e responde com o que o teste configurar."""

    def __init__(self, monkeypatch, respostas=None):
        self.chamadas = []
        self.respostas = respostas or {}
        self.padrao = {("GET", "/repos/dono-teste/r"): {"default_branch": "main"},
                       ("GET", "public-key"): {"key": base64.b64encode(os.urandom(32)).decode(), "key_id": "1"}}

        async def falso(metodo, caminho, **kw):
            self.chamadas.append((metodo, caminho, kw))
            todas = {**self.padrao, **self.respostas}
            for (m, trecho), resp in sorted(todas.items(), key=lambda kv: -len(kv[0][1])):
                if m == metodo and caminho.endswith(trecho):
                    return resp
            return {}

        monkeypatch.setattr(s, "_gh", falso)

    def escritas(self):
        return [c for c in self.chamadas if c[0] != "GET"]


def codigo_de(texto):
    assert "NADA FOI EXECUTADO" in texto, texto
    return [p for p in texto.split() if p.startswith("GH-")][0]


# ------------------------------------------------------------------ interruptores

def test_escrita_desligada_por_padrao_nao_prepara_nada(monkeypatch):
    api = Api(monkeypatch)
    r = run(s.criar_issue("repo", "titulo"))
    assert "Não preparado" in r and "PERMITIR_ESCRITA" in r
    assert not s._PENDENTES and not api.chamadas


def test_leitura_nao_exige_interruptor(monkeypatch):
    api = Api(monkeypatch, {("GET", "/user"): {"login": "dono-teste"}, ("GET", "/user/orgs"): []})
    assert "dono-teste" in run(s.quem_sou())
    assert api.chamadas and not s._PENDENTES


def test_preparar_nao_executa(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    api = Api(monkeypatch)
    r = run(s.criar_issue("repo", "bug", "texto"))
    codigo_de(r)
    assert api.escritas() == []
    assert len(s._PENDENTES) == 1


def test_confirmar_executa_uma_vez(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    api = Api(monkeypatch, {("POST", "/issues"): {"number": 7, "html_url": "https://github.com/x/y/issues/7"}})
    cod = codigo_de(run(s.criar_issue("repo", "bug")))
    run(s.confirmar_acao(cod))
    assert len(api.escritas()) == 1
    r2 = run(s.confirmar_acao(cod))
    assert "não encontrado" in r2 and len(api.escritas()) == 1  # uso único


def test_codigo_expira(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    api = Api(monkeypatch)
    cod = codigo_de(run(s.criar_issue("repo", "bug")))
    s._PENDENTES[cod]["criado"] -= s.VALIDADE_CODIGO_MIN * 60 + 5
    assert "não encontrado" in run(s.confirmar_acao(cod))
    assert api.escritas() == []


def test_cancelar_descarta(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    api = Api(monkeypatch)
    cod = codigo_de(run(s.criar_issue("repo", "bug")))
    assert "descartada" in s.cancelar_acao(cod)
    assert "não encontrado" in run(s.confirmar_acao(cod))
    assert api.escritas() == []


def test_codigo_aceito_sem_prefixo_e_minusculo(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    api = Api(monkeypatch)
    cod = codigo_de(run(s.criar_issue("repo", "bug")))
    run(s.confirmar_acao(cod[3:].lower()))
    assert len(api.escritas()) == 1


def test_limite_de_pendentes(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    Api(monkeypatch)
    for i in range(s.MAX_PENDENTES):
        codigo_de(run(s.criar_issue("repo", f"t{i}")))
    assert "demais" in run(s.criar_issue("repo", "mais um"))


def test_desligar_escrita_depois_de_preparar_bloqueia_confirmacao(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    api = Api(monkeypatch)
    cod = codigo_de(run(s.criar_issue("repo", "bug")))
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", False)
    assert "desligada" in run(s.confirmar_acao(cod))
    assert api.escritas() == []


# ------------------------------------------------------------------ ações perigosas

PERIGOSAS = [
    ("apagar_repo", dict(repo="r", nome_confirmado="r")),
    ("apagar_branch", dict(repo="r", nome_branch="x")),
    ("merge_pr", dict(repo="r", numero=1)),
    ("disparar_workflow", dict(repo="r", workflow="ci.yml")),
    ("definir_segredo", dict(repo="r", nome_segredo="TOKEN", valor="super-secreto-123")),
    ("apagar_segredo", dict(repo="r", nome_segredo="TOKEN")),
    ("gerenciar_colaborador", dict(repo="r", usuario="fulano", permissao="admin")),
    ("revisar_pr", dict(repo="r", numero=1, texto="ok", evento="APPROVE")),
    ("editar_repo", dict(repo="r", privado=False)),
    ("editar_repo", dict(repo="r", arquivado=True)),
    ("editar_repo", dict(repo="r", novo_nome="outro")),
    ("api_github", dict(metodo="DELETE", caminho="/repos/dono-teste/r")),
    ("api_github", dict(metodo="POST", caminho="/repos/dono-teste/r/hooks", corpo={})),
]


@pytest.mark.parametrize("nome,kw", PERIGOSAS)
def test_perigosa_precisa_dos_dois_interruptores(monkeypatch, nome, kw):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)  # só escrita ligada
    api = Api(monkeypatch)
    r = run(getattr(s, nome)(**kw))
    assert "Não preparado" in r and "PERMITIR_DESTRUTIVO" in r
    assert not s._PENDENTES and api.escritas() == []


@pytest.mark.parametrize("nome,kw", PERIGOSAS)
def test_perigosa_exige_flag_na_confirmacao(monkeypatch, nome, kw):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    monkeypatch.setattr(s, "PERMITIR_DESTRUTIVO", True)
    api = Api(monkeypatch, {("GET", "/user"): {"login": "dono-teste"}})
    r = run(getattr(s, nome)(**kw))
    cod = codigo_de(r)
    assert "PERIGOSA" in r
    r2 = run(s.confirmar_acao(cod))
    assert "PERIGOSA" in r2 and api.escritas() == []
    assert cod in s._PENDENTES  # o código continua valendo
    run(s.confirmar_acao(cod, confirmo_perigoso=True))
    assert api.escritas(), nome


def test_apagar_repo_confere_nome_mesmo_depois_de_confirmado(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    monkeypatch.setattr(s, "PERMITIR_DESTRUTIVO", True)
    api = Api(monkeypatch)
    cod = codigo_de(run(s.apagar_repo("repo", "outro-nome")))
    r = run(s.confirmar_acao(cod, confirmo_perigoso=True))
    assert "não bate" in r and api.escritas() == []


def test_previa_do_segredo_nao_mostra_o_valor(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    monkeypatch.setattr(s, "PERMITIR_DESTRUTIVO", True)
    Api(monkeypatch)
    r = run(s.definir_segredo("repo", "TOKEN", "super-secreto-123"))
    assert "super-secreto-123" not in r and "oculto" in r
    assert "super-secreto-123" not in s.acoes_pendentes()


def test_historico_nao_guarda_valores(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    monkeypatch.setattr(s, "PERMITIR_DESTRUTIVO", True)
    Api(monkeypatch, {("GET", "public-key"): {"key": base64.b64encode(os.urandom(32)).decode(), "key_id": "1"}})
    cod = codigo_de(run(s.definir_segredo("repo", "TOKEN", "super-secreto-123")))
    run(s.confirmar_acao(cod, confirmo_perigoso=True))
    assert "super-secreto-123" not in s.historico_acoes()
    assert "definir_segredo" in s.historico_acoes()


def test_definir_segredo_envia_valor_cifrado(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    monkeypatch.setattr(s, "PERMITIR_DESTRUTIVO", True)
    from nacl import public
    par = public.PrivateKey.generate()
    api = Api(monkeypatch, {("GET", "public-key"): {"key": base64.b64encode(bytes(par.public_key)).decode(),
                                                   "key_id": "9"}})
    cod = codigo_de(run(s.definir_segredo("repo", "TOKEN", "super-secreto-123")))
    run(s.confirmar_acao(cod, confirmo_perigoso=True))
    put = [c for c in api.chamadas if c[0] == "PUT"][0]
    corpo = put[2]["corpo"]
    assert "super-secreto-123" not in json.dumps(corpo)
    claro = public.SealedBox(par).decrypt(base64.b64decode(corpo["encrypted_value"]))
    assert claro == b"super-secreto-123"


def test_editar_repo_normal_e_so_escrita(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    Api(monkeypatch)
    r = run(s.editar_repo("repo", descricao="nova"))
    assert "PERIGOSA" not in r and "escrita" in r


def test_revisar_pr_comentario_e_escrita_comum(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    Api(monkeypatch)
    assert "PERIGOSA" not in run(s.revisar_pr("repo", 1, "texto", "COMMENT"))


# ------------------------------------------------------------------ api_github

def test_api_github_get_executa_direto(monkeypatch):
    api = Api(monkeypatch, {("GET", "/rate_limit"): {"resources": {}}})
    r = run(s.api_github("GET", "/rate_limit"))
    assert "NADA FOI EXECUTADO" not in r and api.chamadas and not s._PENDENTES


def test_api_github_get_nao_exige_escrita_ligada(monkeypatch):
    Api(monkeypatch)
    assert "Não preparado" not in run(s.api_github("GET", "/user"))


@pytest.mark.parametrize("caminho", [
    "https://api.github.com.evil.com/x",
    "https://evil.com/repos/a/b",
    "http://api.github.com/user",
    "https://api.github.com@evil.com/user",
    "https://user:pw@api.github.com/user",
    "https://api.github.com:8443/user",
    "https://api.github.com/repos/../../orgs/x",
    "/repos/a/b/../../../orgs/x",
    "/repos/a/b/%2e%2e/%2e%2e/orgs/x",
    "/user?x=1",
    "/user#frag",
    "/repos/a\\b",
])
def test_api_github_rejeita_destinos_perigosos(monkeypatch, caminho):
    """Roda o _gh de verdade com um transporte que registra qualquer saída de rede."""
    saidas = []

    def tratar(req):
        saidas.append(req)
        return httpx.Response(200, json={})

    transporte = httpx.MockTransport(tratar)
    real = CLIENTE_REAL
    monkeypatch.setattr(s.httpx, "AsyncClient", lambda **kw: real(**{**kw, "transport": transporte}))
    r = run(s.api_github("GET", caminho))
    assert r.startswith("Erro") or "inválid" in r or "suspeit" in r, r
    assert saidas == []


def test_token_nao_vai_para_outro_host_em_redirecionamento(monkeypatch):
    vistos = []

    def tratar(req):
        vistos.append((req.url.host, req.headers.get("authorization")))
        if req.url.host == "api.github.com":
            return httpx.Response(302, headers={"location": "https://logs.exemplo-blob.net/arquivo"})
        return httpx.Response(200, text="linha de log")

    real = CLIENTE_REAL
    monkeypatch.setattr(s.httpx, "AsyncClient",
                        lambda **kw: real(**{**kw, "transport": httpx.MockTransport(tratar)}))
    r = run(s._gh("GET", "/repos/a/b/actions/jobs/1/logs", texto=True))
    assert r == "linha de log"
    assert vistos[0][1] and vistos[0][1].startswith("Bearer ")
    assert vistos[1] == ("logs.exemplo-blob.net", None)


def test_token_vai_so_para_a_api(monkeypatch):
    vistos = []

    def tratar(req):
        vistos.append(req.url.host)
        return httpx.Response(200, json={"login": "x"})

    real = CLIENTE_REAL
    monkeypatch.setattr(s.httpx, "AsyncClient",
                        lambda **kw: real(**{**kw, "transport": httpx.MockTransport(tratar)}))
    run(s._gh("GET", "/user"))
    assert vistos == ["api.github.com"]


# ------------------------------------------------------------------ validação de caminhos

@pytest.mark.parametrize("entrada", ["..", "a/..", "../b", "a/../b", "dono/..", "a b", "a/b/c;", "", "dono/", "/"])
def test_repo_rejeita_travessia_e_lixo(entrada):
    with pytest.raises(s.ErroGitHub):
        run(s._repo(entrada))


def test_repo_aceita_formas_validas():
    assert run(s._repo("meu-repo")) == "dono-teste/meu-repo"
    assert run(s._repo("outro/meu.repo_1")) == "outro/meu.repo_1"
    assert run(s._repo("https://github.com/outro/repo.git")) == "outro/repo"
    assert run(s._repo("git@github.com:outro/repo.git")) == "outro/repo"


@pytest.mark.parametrize("v", ["", ".", "..", "a/../b", "../x", "a//b", "a\nb", "a\\b"])
def test_ref_rejeita(v):
    with pytest.raises(s.ErroGitHub):
        s._ref(v)


def test_ref_codifica_o_resto():
    assert s._ref("feature/x y") == "feature/x%20y"
    assert s._ref("a?b#c") == "a%3Fb%23c"


@pytest.mark.parametrize("v", ["", ".", "..", "a/b", "a\x00b"])
def test_seg_rejeita(v):
    with pytest.raises(s.ErroGitHub):
        s._seg(v)


@pytest.mark.parametrize("v", ["", "a/b", "../x", "-x", "a" * 40, "a b", "a%2f", "x@y"])
def test_usuario_rejeita(v):
    with pytest.raises(s.ErroGitHub):
        s._usuario(v)


def test_traversal_em_ferramentas_nao_chega_na_rede(monkeypatch):
    api = Api(monkeypatch)
    for chamada in (s.ler_arquivo("r", "../../../etc/passwd"), s.listar_arquivos("r", "a/../b"),
                    s.ver_commit("r", "../../orgs/x"), s.listar_repos(dono="../orgs/x")):
        assert run(chamada).startswith("Erro"), chamada
    assert api.chamadas == []


# ------------------------------------------------------------------ enviar_arquivos

def _arquivos(*itens):
    return [dict(zip(("caminho", "conteudo"), i)) for i in itens]


def test_enviar_arquivos_previa_mostra_detalhes_e_nao_envia(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    api = Api(monkeypatch)
    r = run(s.enviar_arquivos("repo", "msg", _arquivos(("a.txt", "olá mundo"))))
    assert "a.txt" in r and "sha256" in r and "olá mundo" in r and "PERIGOSA" not in r
    assert api.chamadas == [] and len(s._PENDENTES) == 1


@pytest.mark.parametrize("caminho", [".github/workflows/x.yml", ".GitHub/actions/a.yml", "/.github/x"])
def test_enviar_arquivos_em_github_vira_perigosa(monkeypatch, caminho):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    Api(monkeypatch)
    assert "PERMITIR_DESTRUTIVO" in run(s.enviar_arquivos("repo", "m", _arquivos((caminho, "x"))))
    monkeypatch.setattr(s, "PERMITIR_DESTRUTIVO", True)
    r = run(s.enviar_arquivos("repo", "m", _arquivos((caminho, "x"))))
    assert "PERIGOSA" in r and ".github/" in r


def test_apagar_em_github_tambem_e_perigosa(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    monkeypatch.setattr(s, "PERMITIR_DESTRUTIVO", True)
    Api(monkeypatch)
    assert "PERIGOSA" in run(s.enviar_arquivos("repo", "m", apagar=[".github/workflows/ci.yml"]))


def test_conteudo_base64_invalido_e_recusado_no_preparo(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    Api(monkeypatch)
    for lixo in ("isto não é base64!!", "aGVsbG8=$$$", "aGVsbG8"):
        r = run(s.enviar_arquivos("repo", "m", [{"caminho": "a.bin", "conteudo_base64": lixo}]))
        assert "Não preparado" in r and not s._PENDENTES, lixo


def test_arquivo_grande_e_recusado(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    monkeypatch.setattr(s, "LIMITE_ARQUIVO_MB", 0.001)
    Api(monkeypatch)
    r = run(s.enviar_arquivos("repo", "m", _arquivos(("a.txt", "x" * 5000))))
    assert "Não preparado" in r


def test_confirmado_envia_exatamente_o_que_a_previa_mostrou(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    api = Api(monkeypatch, {
        ("GET", "/repos/dono-teste/repo"): {"default_branch": "main", "size": 10},
        ("GET", "/git/ref/heads/main"): {"object": {"sha": "aaa"}},
        ("GET", "/git/commits/aaa"): {"tree": {"sha": "t0"}},
        ("POST", "/git/blobs"): {"sha": "b1"},
        ("POST", "/git/trees"): {"sha": "t1"},
        ("POST", "/git/commits"): {"sha": "c1" * 10},
    })
    cod = codigo_de(run(s.enviar_arquivos("repo", "msg", _arquivos(("a.txt", "conteúdo")))))
    # depois do preparo, alterar o dicionário original não muda nada: o que vale é o que foi guardado
    guardado = s._PENDENTES[cod]["kw"]["arquivos"][0]
    assert "conteudo" not in guardado and "url" not in guardado
    run(s.confirmar_acao(cod))
    blob = [c for c in api.chamadas if c[1].endswith("/git/blobs")][0][2]["corpo"]
    assert base64.b64decode(blob["content"]).decode() == "conteúdo"


# ------------------------------------------------------------------ download de URL (SSRF)

def _dns(monkeypatch, mapa):
    def falso(host, porta, **kw):
        ip = mapa.get(host)
        if ip is None:
            raise socket.gaierror("sem dns")
        familia = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(familia, socket.SOCK_STREAM, 6, "", (ip, porta))]

    monkeypatch.setattr(s.socket, "getaddrinfo", falso)


@pytest.mark.parametrize("url", [
    "http://exemplo.com/a", "ftp://exemplo.com/a", "file:///etc/passwd", "https://u:p@exemplo.com/a", "https:///x", "",
])
def test_url_com_esquema_ou_forma_invalida(monkeypatch, url):
    _dns(monkeypatch, {"exemplo.com": "93.184.216.34"})
    with pytest.raises(s.ErroGitHub):
        run(s._baixar_publico(url))


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.168.1.9", "172.16.0.1", "169.254.169.254",
                                "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1"])
def test_url_que_resolve_para_rede_nao_publica(monkeypatch, ip):
    _dns(monkeypatch, {"interno.exemplo": ip})
    with pytest.raises(s.ErroGitHub):
        run(s._baixar_publico("https://interno.exemplo/x"))


def _cliente_falso(monkeypatch, tratar):
    real = CLIENTE_REAL
    monkeypatch.setattr(s.httpx, "AsyncClient",
                        lambda **kw: real(**{**kw, "transport": httpx.MockTransport(tratar)}))


def test_baixa_arquivo_publico(monkeypatch):
    _dns(monkeypatch, {"exemplo.com": "93.184.216.34"})
    _cliente_falso(monkeypatch, lambda req: httpx.Response(200, content=b"dados"))
    assert run(s._baixar_publico("https://exemplo.com/a")) == b"dados"


def test_redirecionamento_para_rede_interna_e_bloqueado(monkeypatch):
    _dns(monkeypatch, {"exemplo.com": "93.184.216.34", "interno.exemplo": "10.0.0.1"})
    chamadas = []

    def tratar(req):
        chamadas.append(req.url.host)
        return httpx.Response(302, headers={"location": "https://interno.exemplo/segredo"})

    _cliente_falso(monkeypatch, tratar)
    with pytest.raises(s.ErroGitHub):
        run(s._baixar_publico("https://exemplo.com/a"))
    assert chamadas == ["exemplo.com"]


def test_redirecionamento_para_http_e_bloqueado(monkeypatch):
    _dns(monkeypatch, {"exemplo.com": "93.184.216.34"})
    _cliente_falso(monkeypatch, lambda req: httpx.Response(302, headers={"location": "http://exemplo.com/b"}))
    with pytest.raises(s.ErroGitHub):
        run(s._baixar_publico("https://exemplo.com/a"))


def test_redirecionamentos_demais(monkeypatch):
    _dns(monkeypatch, {"exemplo.com": "93.184.216.34"})
    n = []

    def tratar(req):
        n.append(1)
        return httpx.Response(302, headers={"location": "https://exemplo.com/b"})

    _cliente_falso(monkeypatch, tratar)
    with pytest.raises(s.ErroGitHub, match="demais"):
        run(s._baixar_publico("https://exemplo.com/a"))
    assert len(n) == s.MAX_REDIRECIONAMENTOS + 1


def test_limite_de_tamanho_por_cabecalho_e_por_corpo(monkeypatch):
    monkeypatch.setattr(s, "LIMITE_ARQUIVO_MB", 0.001)
    _dns(monkeypatch, {"exemplo.com": "93.184.216.34"})
    _cliente_falso(monkeypatch, lambda req: httpx.Response(200, content=b"x" * 5000))
    with pytest.raises(s.ErroGitHub):
        run(s._baixar_publico("https://exemplo.com/a"))

    async def corpo():
        for _ in range(10):
            yield b"x" * 500

    # cabeçalho mentindo sobre o tamanho: quem barra é a contagem dos bytes recebidos
    _cliente_falso(monkeypatch, lambda req: httpx.Response(200, headers={"content-length": "10"}, content=corpo()))
    with pytest.raises(s.ErroGitHub):
        run(s._baixar_publico("https://exemplo.com/a"))


def test_http_de_erro_na_url(monkeypatch):
    _dns(monkeypatch, {"exemplo.com": "93.184.216.34"})
    _cliente_falso(monkeypatch, lambda req: httpx.Response(404))
    with pytest.raises(s.ErroGitHub, match="404"):
        run(s._baixar_publico("https://exemplo.com/a"))


def test_url_em_enviar_arquivos_e_baixada_no_preparo(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    Api(monkeypatch)
    _dns(monkeypatch, {"exemplo.com": "93.184.216.34"})
    _cliente_falso(monkeypatch, lambda req: httpx.Response(200, content=b"PNGDATA"))
    r = run(s.enviar_arquivos("repo", "m", [{"caminho": "img.png", "url": "https://exemplo.com/i.png"}]))
    assert "img.png" in r and hashlib.sha256(b"PNGDATA").hexdigest()[:12] in r
    guardado = list(s._PENDENTES.values())[0]["kw"]["arquivos"][0]
    assert "url" not in guardado and base64.b64decode(guardado["conteudo_base64"]) == b"PNGDATA"


def test_url_interna_em_enviar_arquivos_nao_e_preparada(monkeypatch):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    Api(monkeypatch)
    _dns(monkeypatch, {"metadata": "169.254.169.254"})
    r = run(s.enviar_arquivos("repo", "m", [{"caminho": "x.txt", "url": "https://metadata/latest"}]))
    assert "Não preparado" in r and not s._PENDENTES


# ------------------------------------------------------------------ servidor HTTP

def _cliente_http():
    from starlette.testclient import TestClient
    return TestClient(s.app)


def test_health_aberto_e_sem_vazar_token():
    r = _cliente_http().get("/health")
    assert r.status_code == 200 and r.json()["servico"] == "github-mcp"
    assert s.GITHUB_TOKEN not in r.text and s.MCP_SECRET not in r.text


@pytest.mark.parametrize("caminho", ["/", "/mcp", "/errado/mcp", "/x" * 20 + "/mcp"])
def test_outros_caminhos_dao_404(caminho):
    assert _cliente_http().post(caminho, json={}).status_code == 404


def _rodar(env_extra):
    env = {k: v for k, v in os.environ.items() if k not in ("MCP_SECRET",)}
    env.update(env_extra)
    return subprocess.run([sys.executable, "-c", "import server"], cwd=os.path.dirname(os.path.dirname(__file__)),
                          env=env, capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("segredo", ["", "curto", "x" * 23, "com espaço " * 4, "com/barra" * 5])
def test_sem_segredo_forte_o_servidor_nao_sobe(segredo):
    r = _rodar({"MCP_SECRET": segredo})
    assert r.returncode != 0 and "MCP_SECRET" in (r.stderr + r.stdout)


def test_github_api_precisa_ser_https():
    r = _rodar({"MCP_SECRET": "x" * 40, "GITHUB_API": "http://api.github.com"})
    assert r.returncode != 0


def test_interruptores_vem_desligados():
    r = subprocess.run([sys.executable, "-c", "import server as s;print(s.PERMITIR_ESCRITA, s.PERMITIR_DESTRUTIVO)"],
                       cwd=os.path.dirname(os.path.dirname(__file__)), capture_output=True, text=True,
                       env={k: v for k, v in os.environ.items() if not k.startswith("PERMITIR_")})
    assert r.stdout.strip() == "False False", r.stderr


def test_toda_escrita_esta_registrada_como_acao():
    """Se alguém criar uma ferramenta de escrita sem @acao, este teste avisa."""
    esperadas = {"criar_repo", "editar_repo", "apagar_repo", "fork_repo", "enviar_arquivos", "criar_branch",
                 "apagar_branch", "criar_issue", "editar_issue", "comentar", "criar_pr", "merge_pr", "revisar_pr",
                 "reexecutar", "cancelar_execucao", "disparar_workflow", "definir_segredo", "apagar_segredo",
                 "definir_variavel", "gerenciar_colaborador", "criar_release", "api_github"}
    assert esperadas == set(s._ACOES)


def test_sem_token_a_chamada_falha_com_mensagem_clara(monkeypatch):
    monkeypatch.setattr(s, "GITHUB_TOKEN", "")
    r = run(s.quem_sou())
    assert "GITHUB_TOKEN" in r


def test_resumo_nao_vaza_token_em_erro(monkeypatch):
    resp = httpx.Response(401, json={"message": "Bad credentials"})
    assert s.GITHUB_TOKEN not in s._mensagem_erro(resp)
