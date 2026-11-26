"""O contrato da API pública (as chaves que o README e os exemplos usam).

Já aconteceu de o exemplo usar `vuln_check["vulnerabilities"]` enquanto o
módulo devolvia `vulnerable_packages`. Este teste existe para o README não
poder divergir do código sem o CI reprovar.
"""

from pathlib import Path

from guard_compliance import analyze_project

EXEMPLO = Path(__file__).resolve().parent.parent / "examples" / "sample_leaky_project"


def test_chaves_do_resultado():
    r = analyze_project(str(EXEMPLO), offline=True)

    assert isinstance(r["overall_status"], str)
    assert r["overall_status"] in {"compliant", "at-risk", "non-compliant"}
    assert isinstance(r["files_scanned"], int)
    assert isinstance(r["findings"], list)
    assert isinstance(r["recommendations"], list)
    assert isinstance(r["output"], str)


def test_chaves_do_achado():
    r = analyze_project(str(EXEMPLO), offline=True)
    achado = r["findings"][0]

    for chave in ("type", "match", "file", "line", "column",
                  "sensitivity", "regulation", "description"):
        assert chave in achado, f"chave ausente no achado: {chave}"


def test_chaves_da_verificacao_de_dependencias():
    r = analyze_project(str(EXEMPLO), offline=True)
    vuln = r["vuln_check"]

    for chave in ("vulnerable_packages", "safe_packages", "total_checked",
                  "vulnerable_count", "severity_breakdown", "sources",
                  "pip_audit_used", "summary"):
        assert chave in vuln, f"chave ausente em vuln_check: {chave}"


def test_modo_offline_nao_usa_pip_audit():
    r = analyze_project(str(EXEMPLO), offline=True)
    assert r["vuln_check"]["pip_audit_used"] is False


def test_projeto_de_exemplo_reprova():
    """O exemplo precisa continuar sendo um exemplo de verdade."""
    r = analyze_project(str(EXEMPLO), offline=True)
    assert r["overall_status"] == "non-compliant"
    tipos = {f["type"] for f in r["findings"]}
    assert {"br_cpf", "email", "br_phone", "password", "api_key"} <= tipos
