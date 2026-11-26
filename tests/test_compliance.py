"""Testes do módulo de conformidade (Guard)."""

import json

import pytest

import guard_compliance
from guard_compliance import (
    analyze_project,
    check_all_installed_vulns,
    check_package_vulnerability,
    cli_analyze,
    detect_personal_data,
    format_output,
    get_installed_packages,
    run_pip_audit,
)


SAMPLE = """
email = "maria.souza@exemplo.com.br"
cpf = "123.456.789-09"
tel = "(11) 98765-4321"
card = "4111111111111111"
ssn = "123-45-6789"
API_KEY = "sk_live_9f8e7d6c5b4a39281706"
password = "SenhaSuperSecreta123"
"""


def _types(findings):
    return {f["type"] for f in findings}


class TestDetection:
    def test_detects_core_personal_data(self):
        found = _types(detect_personal_data(SAMPLE, regulations=["lgpd", "ccpa"]))
        assert {"email", "br_cpf", "br_phone", "credit_card", "ssn"} <= found

    def test_detects_secrets_case_insensitive(self):
        found = _types(detect_personal_data(SAMPLE, regulations=["lgpd"]))
        assert "api_key" in found, "API_KEY em maiúsculas deve ser detectada"
        assert "password" in found

    def test_secret_match_excludes_quotes(self):
        findings = detect_personal_data('password = "abc12345"', regulations=["lgpd"])
        values = [f["match"] for f in findings if f["type"] == "password"]
        assert values == ["abc12345"]

    def test_no_false_positive_on_plain_prose(self):
        text = (
            "# Uso: instale o pacote e rode o exemplo\n"
            "# Retorna a lista de ferramentas disponiveis\n"
            "Total Findings: The Status Is Compliant\n"
        )
        blocking = [
            f for f in detect_personal_data(text, regulations=["lgpd"])
            if f["sensitivity"] in ("critical", "high")
        ]
        assert blocking == []

    def test_ignores_invalid_regulation(self):
        with pytest.raises(ValueError):
            analyze_project(".", regulations=["gdprr"], offline=True)


class TestDependencies:
    def test_vulnerable_version_flagged(self):
        hit = check_package_vulnerability("requests", "2.31.0")
        assert hit is not None
        assert hit["fixed_in"] == "2.32.4"

    def test_patched_version_clean(self):
        assert check_package_vulnerability("requests", "2.32.4") is None

    def test_unknown_package_clean(self):
        assert check_package_vulnerability("pacote-inexistente", "1.0.0") is None

    def test_installed_packages_readable(self):
        packages = get_installed_packages()
        assert isinstance(packages, dict)


class TestPipAuditBackend:
    """Cobertura contínua via OSV, com fallback local quando indisponível."""

    FAKE_OSV = (
        '{"dependencies": [{"name": "requests", "version": "2.31.0", "vulns": ['
        '{"id": "GHSA-9wx4-h78v-vm56", "fix_versions": ["2.32.4"], '
        '"aliases": ["CVE-2024-47081"], "description": "Leak de credenciais.\\nlinha 2"}]}, '
        '{"name": "limpo", "version": "1.0.0", "vulns": []}]}'
    )

    def test_parses_osv_payload(self, monkeypatch):
        class Proc:
            returncode = 1
            stdout = self.FAKE_OSV
            stderr = ""

        monkeypatch.setattr(guard_compliance.subprocess, "run", lambda *a, **k: Proc())
        hits = run_pip_audit()
        assert hits is not None and len(hits) == 1
        hit = hits[0]
        assert hit["package"] == "requests"
        assert hit["fixed_in"] == "2.32.4"
        assert "CVE-2024-47081" in hit["cves"]
        assert hit["source"] == "osv"
        # descrição truncada na primeira linha
        assert "\n" not in hit["description"]

    def test_returns_none_when_unavailable(self, monkeypatch):
        def boom(*a, **k):
            raise FileNotFoundError("pip-audit ausente")

        monkeypatch.setattr(guard_compliance.subprocess, "run", boom)
        assert run_pip_audit() is None

    def test_returns_none_on_root_error(self, monkeypatch):
        class Proc:
            returncode = 2
            stdout = ""
            stderr = "falha de rede"

        monkeypatch.setattr(guard_compliance.subprocess, "run", lambda *a, **k: Proc())
        assert run_pip_audit() is None

    def test_merge_prefers_local_severity(self, monkeypatch):
        monkeypatch.setattr(
            guard_compliance, "get_installed_packages", lambda: {"requests": "2.31.0"}
        )
        monkeypatch.setattr(
            guard_compliance, "run_pip_audit",
            lambda **k: [{
                "package": "requests", "installed_version": "2.31.0",
                "fixed_in": "2.32.4", "cves": ["CVE-4444-1"],
                "cve": "CVE-4444-1", "description": "x",
                "severity": "high", "severity_estimated": True, "source": "osv",
            }],
        )
        result = check_all_installed_vulns(use_pip_audit=True)
        assert result["pip_audit_used"] is True
        assert result["vulnerable_count"] == 1
        vuln = result["vulnerable_packages"][0]
        assert vuln["source"] == "local+osv"
        assert vuln["severity_estimated"] is False
        assert len(vuln["cves"]) == 2  # CVE local + CVE do OSV

    def test_offline_skips_network(self, monkeypatch):
        called = {"n": 0}

        def fake_audit(**kwargs):
            called["n"] += 1
            return []

        monkeypatch.setattr(guard_compliance, "run_pip_audit", fake_audit)
        result = check_all_installed_vulns(use_pip_audit=False)
        assert called["n"] == 0
        assert "offline" in result["sources"]

    def test_cli_offline_flag(self, tmp_path):
        (tmp_path / "ok.py").write_text("x = 1\n", encoding="utf-8")
        assert cli_analyze([str(tmp_path), "--offline", "--check"]) == 0


class TestOutputFormats:
    @pytest.fixture
    def findings(self):
        return detect_personal_data(SAMPLE, regulations=["lgpd"])

    @pytest.fixture
    def vuln(self):
        return {
            "vulnerable_packages": [],
            "total_checked": 1,
            "vulnerable_count": 0,
            "severity_breakdown": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        }

    def test_table_is_text(self, findings, vuln):
        out = format_output(findings, vuln, ["lgpd"], "non-compliant", "table")
        assert "Guard Compliance" in out
        assert "NON-COMPLIANT" in out

    def test_json_is_parseable(self, findings, vuln):
        payload = json.loads(format_output(findings, vuln, ["lgpd"], "at-risk", "json"))
        assert payload["tool"] == "guard"
        assert payload["overall_status"] == "at-risk"
        assert len(payload["findings"]) == len(findings)
        # Nenhum valor sensível em claro no JSON
        assert "SenhaSuperSecreta123" not in json.dumps(payload)

    def test_sarif_is_valid_21(self, findings, vuln):
        sarif = json.loads(format_output(findings, vuln, ["lgpd"], "at-risk", "sarif"))
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"]) == 1
        for result in sarif["runs"][0]["results"]:
            assert result["level"] in ("error", "warning", "note")
            assert result["locations"]


class TestProjectAnalysis:
    def test_analyzes_directory_and_status(self, tmp_path):
        (tmp_path / "app.py").write_text(SAMPLE, encoding="utf-8")
        result = analyze_project(str(tmp_path), regulations=["lgpd"], offline=True)
        assert result["files_scanned"] >= 1
        assert result["overall_status"] == "non-compliant"
        assert any(f["file"] == "app.py" for f in result["findings"])

    def test_clean_directory_is_compliant(self, tmp_path):
        (tmp_path / "ok.py").write_text("def somar(a, b):\n    return a + b\n", encoding="utf-8")
        result = analyze_project(str(tmp_path), regulations=["lgpd"], offline=True)
        assert result["overall_status"] == "compliant"

    def test_skips_vendor_directories(self, tmp_path):
        vendor = tmp_path / "node_modules" / "lib"
        vendor.mkdir(parents=True)
        (vendor / "x.js").write_text(SAMPLE, encoding="utf-8")
        result = analyze_project(str(tmp_path), regulations=["lgpd"], offline=True)
        assert result["findings"] == []

    def test_guardignore_allowlist(self, tmp_path):
        fixtures = tmp_path / "tests"
        fixtures.mkdir()
        (fixtures / "fixture.py").write_text(SAMPLE, encoding="utf-8")
        (tmp_path / ".guardignore").write_text("tests/\n", encoding="utf-8")
        result = analyze_project(str(tmp_path), regulations=["lgpd"], offline=True)
        assert result["findings"] == []

    def test_ignore_patterns_argument(self, tmp_path):
        (tmp_path / "app.py").write_text(SAMPLE, encoding="utf-8")
        result = analyze_project(
            str(tmp_path), regulations=["lgpd"], ignore_patterns=["*.py"], offline=True
        )
        assert result["findings"] == []


class TestCli:
    def test_check_flag_fails_on_findings(self, tmp_path, capsys):
        (tmp_path / "app.py").write_text(SAMPLE, encoding="utf-8")
        code = cli_analyze([str(tmp_path), "--check", "--offline"])
        assert code == 1

    def test_clean_project_exits_zero(self, tmp_path):
        (tmp_path / "ok.py").write_text("x = 1\n", encoding="utf-8")
        # --offline: sem isso o resultado depende do ambiente de quem roda
        assert cli_analyze([str(tmp_path), "--check", "--offline"]) == 0

    def test_missing_directory_errors(self):
        assert cli_analyze(["/caminho/que/nao/existe"]) == 2

    def test_unknown_format_errors(self, tmp_path):
        assert cli_analyze([str(tmp_path), "--format", "xml"]) == 2
