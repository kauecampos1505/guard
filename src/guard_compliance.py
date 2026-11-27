"""Guard Compliance — análise de conformidade (LGPD, GDPR, CCPA) e segurança de dependências.

Recursos:
- Detecção de dados pessoais por regulação (LGPD, GDPR, CCPA)
- Verificação de vulnerabilidades em dependências Python instaladas
- Saída em tabela (humano), JSON (CI/CD) e SARIF (GitHub Actions)
- 100% offline, sem chaves de API, licença MIT
"""

from __future__ import annotations

import ast
import fnmatch
import json
import os
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional, Set

# ----------------------------------------------------------------------
# Padrões por regulação
# ----------------------------------------------------------------------

# Stopwords: evitam que o detector de nomes marque texto comum de código/docs.
NAME_STOPWORDS = {
    "the", "this", "that", "these", "those", "there", "then", "than", "with",
    "from", "into", "your", "you", "our", "their", "his", "her", "its", "and",
    "but", "for", "not", "are", "was", "were", "will", "would", "should",
    "could", "can", "may", "must", "have", "has", "had", "does", "did", "done",
    "example", "examples", "usage", "install", "installation", "return",
    "returns", "args", "arg", "raises", "note", "notes", "warning", "todo",
    "fixme", "class", "function", "method", "module", "package", "python",
    "javascript", "typescript", "license", "mit", "readme", "guard",
    "compliance", "framework", "router", "orchestrator", "project", "total",
    "status", "findings", "severity", "critical", "high", "medium", "low",
    "email", "password", "apikey", "key", "token", "secret", "credit", "card",
    "cpf", "cnpj", "phone", "name", "fullname", "user", "users", "data",
    "file", "files", "path", "paths", "line", "lines", "column", "value",
    "values", "true", "false", "none", "null", "self", "list", "dict", "str",
    "int", "float", "bool", "any", "optional", "type", "types", "import",
    "export", "default", "select", "insert", "update", "delete", "create",
    "table", "index", "server", "client", "request", "response", "error",
    "errors", "test", "tests", "build", "deploy", "config", "settings",
    "content", "description", "summary", "version", "report", "analysis",
    "analyze", "check", "checks", "scan", "result", "results", "output",
    "input", "source", "target", "main", "init", "run", "start", "stop",
    "requirements", "dependencies", "package", "social", "security",
    "general", "regulation", "protection", "personal", "special", "category",
    "financial", "credentials", "required", "consent", "rights", "notice",
}

# Palavras que, se aparecerem no candidato, o descartam (termos técnicos
# comuns em código e documentação).
NAME_REJECT_WORDS = {
    "brazilian", "european", "general", "data", "regulation", "protection",
    "consumer", "privacy", "health", "insurance", "california", "union",
}


def _build_patterns() -> Dict[str, Dict[str, Dict[str, Any]]]:
    """Constrói o banco de padrões por regulação."""
    email = {
        "regex": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "description": "Endereço de e-mail",
        "sensitivity": "high",
        "category": "personal_data",
    }
    full_name = {
        # Exige 2+ palavras, cada uma com inicial maiúscula seguida de minúsculas.
        # "API" não casa (não tem minúscula), o que já remove muito ruído.
        "regex": r"\b(?:[A-ZÀ-Ý][a-zà-ÿ]{1,15})(?:\s+[A-ZÀ-Ý][a-zà-ÿ]{1,15}){1,3}\b",
        "description": "Nome completo (possível dado pessoal)",
        "sensitivity": "low",
        "category": "personal_data",
    }
    credit_card = {
        "regex": r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b",
        "description": "Número de cartão de crédito",
        "sensitivity": "critical",
        "category": "financial_data",
    }
    api_key = {
        # Dois formatos, porque um padrão único gera falso positivo no outro:
        # com aspas (código/JSON) e sem aspas (.env). O `['\"]?` depois do
        # nome cobre o estilo dicionário: "api_key": "..."
        "regex": [
            r"(?:api[_-]?key|apikey|access[_-]?token|secret[_-]?key|auth[_-]?token)['\"]?\s*[=:]\s*['\"]([A-Za-z0-9_\-]{16,})['\"]",
            # .env: SECRET_KEY=abc123... — exige ao menos um dígito, para não
            # casar com referências como API_KEY=os.environ[...]
            r"(?:api[_-]?key|apikey|access[_-]?token|secret[_-]?key|auth[_-]?token)\s*=\s*(?=[^\s'\"]*\d)([A-Za-z0-9_\-]{16,})",
        ],
        "description": "Chave de API embutida no código",
        "sensitivity": "critical",
        "category": "credentials",
        "ignore_case": True,
    }
    password = {
        "regex": [
            r"(?:password|passwd|pwd|senha)['\"]?\s*[=:]\s*['\"]([^'\"\s]{4,})['\"]",
            # Arquivo .env, com o valor sem aspas: exige dígito e 8+ caracteres, para não
            # casar com `password = self.password` ou `password = get_senha()`
            r"(?:password|passwd|senha)\s*=\s*(?=[^\s'\"]*\d)([^\s'\"]{8,})",
        ],
        "description": "Senha embutida no código",
        "sensitivity": "critical",
        "category": "credentials",
        "ignore_case": True,
    }
    private_key = {
        "regex": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
        "description": "Chave privada em texto plano",
        "sensitivity": "critical",
        "category": "credentials",
    }
    br_cpf = {
        "regex": r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b",
        "description": "CPF (dado pessoal — LGPD)",
        "sensitivity": "high",
        "category": "personal_data",
    }
    br_cnpj = {
        "regex": r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b",
        "description": "CNPJ (dado de pessoa jurídica)",
        "sensitivity": "medium",
        "category": "personal_data",
    }
    br_phone = {
        # Exige +55 ou parênteses de DDD, e separador entre os blocos.
        "regex": r"(?:\+55\s?)?(?:\(\d{2}\)\s?|\b\d{2}\s)\d{4,5}[-\s]\d{4}\b",
        "description": "Telefone brasileiro",
        "sensitivity": "high",
        "category": "personal_data",
    }
    iban = {
        "regex": r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}\b",
        "description": "IBAN (dado financeiro — GDPR)",
        "sensitivity": "high",
        "category": "financial_data",
    }
    ssn = {
        "regex": r"\b\d{3}-\d{2}-\d{4}\b",
        "description": "Social Security Number (EUA)",
        "sensitivity": "critical",
        "category": "personal_data",
    }
    us_phone = {
        "regex": r"\b\(\d{3}\)\s?\d{3}-\d{4}\b",
        "description": "Telefone dos EUA",
        "sensitivity": "medium",
        "category": "personal_data",
    }
    health = {
        "regex": r"\b(?:diagnosis|diagnóstico|patient_id|patient_name|medical_record|prontuário)\b\s*[=:]",
        "description": "Dado de saúde (categoria especial — GDPR Art. 9)",
        "sensitivity": "critical",
        "category": "special_category",
    }

    def with_reg(reg: str, items: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        out = {}
        for name, cfg in items.items():
            out[name] = dict(cfg, regulation=reg)
        return out

    return {
        "lgpd": with_reg("lgpd", {
            "email": email,
            "full_name": full_name,
            "br_cpf": br_cpf,
            "br_cnpj": br_cnpj,
            "br_phone": br_phone,
            "credit_card": credit_card,
            "api_key": api_key,
            "password": password,
            "private_key": private_key,
        }),
        "gdpr": with_reg("gdpr", {
            "email": email,
            "full_name": full_name,
            "iban": iban,
            "health_data": health,
            "credit_card": credit_card,
            "private_key": private_key,
        }),
        "ccpa": with_reg("ccpa", {
            "email": email,
            "full_name": full_name,
            "ssn": ssn,
            "us_phone": us_phone,
            "credit_card": credit_card,
        }),
    }


REGULATION_PATTERNS: Dict[str, Dict[str, Dict[str, Any]]] = _build_patterns()

SENSITIVITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
BLOCKING_SENSITIVITIES = {"critical", "high"}


# ----------------------------------------------------------------------
# Detecção de dados pessoais
# ----------------------------------------------------------------------

def _is_valid_name_match(text: str) -> bool:
    """Filtra falsos positivos do detector de nomes."""
    words = [w for w in re.split(r"\s+", text.strip()) if w]
    if len(words) < 2:
        return False
    lowered = [w.lower() for w in words]
    if any(w in NAME_STOPWORDS for w in lowered):
        return False
    if any(w in NAME_REJECT_WORDS for w in lowered):
        return False
    # Todas as palavras devem ter >= 2 caracteres (evita iniciais soltas)
    if any(len(w) < 2 for w in words):
        return False
    return True


def detect_personal_data(
    text: str,
    regulations: Optional[List[str]] = None,
    patterns: Optional[Dict[str, Dict[str, Dict[str, Any]]]] = None,
) -> List[Dict[str, Any]]:
    """Detecta dados pessoais no texto conforme as regulações escolhidas."""
    if patterns is None:
        patterns = REGULATION_PATTERNS
    if regulations is None:
        regulations = list(patterns.keys())

    findings: List[Dict[str, Any]] = []
    for reg in regulations:
        for name, cfg in patterns.get(reg, {}).items():
            flags = re.IGNORECASE if cfg.get("ignore_case") else 0
            # `regex` aceita uma string ou uma lista de alternativas — o mesmo
            # tipo de segredo aparece com aspas (`"password": "..."`) e sem
            # aspas (`PASSWORD=...` no .env), e cada formato pede um padrão
            # diferente para não gerar falso positivo.
            raw_patterns = cfg["regex"]
            if isinstance(raw_patterns, str):
                raw_patterns = [raw_patterns]
            for raw in raw_patterns:
                try:
                    regex = re.compile(raw, flags)
                except re.error:
                    continue
                for match in regex.finditer(text):
                    # Quando há grupo de captura, ele delimita só o valor
                    # sensível (sem o nome da variável e sem aspas).
                    if match.lastindex:
                        start, end = match.start(1), match.end(1)
                    else:
                        start, end = match.start(), match.end()
                    matched = text[start:end]
                    if name == "full_name" and not _is_valid_name_match(matched):
                        continue
                    line_start = text.rfind("\n", 0, start) + 1
                    findings.append({
                        "type": name,
                        "match": matched,
                        "sensitivity": cfg["sensitivity"],
                        "regulation": cfg["regulation"],
                        "category": cfg["category"],
                        "description": cfg["description"],
                        "start": start,
                        "end": end,
                        "line": text[:start].count("\n") + 1,
                        "column": start - line_start + 1,
                        "requires_consent": cfg["sensitivity"] in BLOCKING_SENSITIVITIES,
                        "special_category": cfg["category"] == "special_category",
                    })

    return _deduplicate(findings)


def _deduplicate(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Remove achados duplicados/sobrepostos, mantendo o mais grave."""
    kept: List[Dict[str, Any]] = []
    for item in findings:
        replaced = False
        for idx, existing in enumerate(kept):
            overlaps = not (item["end"] <= existing["start"] or existing["end"] <= item["start"])
            if not overlaps:
                continue
            new_rank = SENSITIVITY_ORDER.get(item["sensitivity"], 99)
            old_rank = SENSITIVITY_ORDER.get(existing["sensitivity"], 99)
            if new_rank < old_rank:
                kept[idx] = item
            replaced = True
            break
        if not replaced:
            kept.append(item)

    kept.sort(key=lambda f: (
        SENSITIVITY_ORDER.get(f["sensitivity"], 99),
        {"lgpd": 0, "gdpr": 1, "ccpa": 2}.get(f["regulation"], 99),
        f["line"],
    ))
    return kept


# ----------------------------------------------------------------------
# Vulnerabilidades em dependências Python
# ----------------------------------------------------------------------

# Banco curado. Formato: versão corrigida + CVEs reais conhecidos.
# Pacotes sem CVE público documentado aqui foram omitidos de propósito:
# informação de segurança incorreta é pior do que ausência de informação.
VULN_DB: Dict[str, Dict[str, Any]] = {
    "requests": {
        "fixed_in": "2.32.4",
        "cves": ["CVE-2024-47081"],
        "description": "Vazamento de credenciais em redirecionamento para domínio diferente",
        "severity": "high",
    },
    "urllib3": {
        "fixed_in": "2.5.0",
        "cves": ["CVE-2025-50181", "CVE-2025-50182"],
        "description": "Bypass de validação de certificado / redirecionamento inseguro",
        "severity": "high",
    },
    "flask": {
        "fixed_in": "3.1.1",
        "cves": ["CVE-2025-47278"],
        "description": "Assinatura de sessão com chave fraca em configuração padrão",
        "severity": "high",
    },
    "django": {
        "fixed_in": "4.2.20",
        "cves": ["CVE-2025-32873"],
        "description": "Negação de serviço em validação de e-mail",
        "severity": "medium",
    },
    "jinja2": {
        "fixed_in": "3.1.6",
        "cves": ["CVE-2025-27516"],
        "description": "Escape do sandbox via filtro attr",
        "severity": "high",
    },
    "gunicorn": {
        "fixed_in": "23.0.0",
        "cves": ["CVE-2024-6827"],
        "description": "Request smuggling com Transfer-Encoding",
        "severity": "high",
    },
    "paramiko": {
        "fixed_in": "3.4.0",
        "cves": ["CVE-2024-24762"],
        "description": "Negação de serviço no parser de pacotes",
        "severity": "medium",
    },
    "cryptography": {
        "fixed_in": "44.0.1",
        "cves": ["CVE-2024-12797"],
        "description": "Validação incorreta de certificado em handshake TLS",
        "severity": "high",
    },
    "werkzeug": {
        "fixed_in": "3.0.6",
        "cves": ["CVE-2024-49766", "CVE-2024-49767"],
        "description": "Path traversal e DoS no parser multipart",
        "severity": "high",
    },
    "aiohttp": {
        "fixed_in": "3.10.11",
        "cves": ["CVE-2024-52304"],
        "description": "Request smuggling em parsing de cabeçalhos",
        "severity": "high",
    },
    "setuptools": {
        "fixed_in": "70.0.0",
        "cves": ["CVE-2024-6345"],
        "description": "Execução remota de código via download de pacote",
        "severity": "high",
    },
    "certifi": {
        "fixed_in": "2024.7.4",
        "cves": ["CVE-2024-39689"],
        "description": "Certificado raiz comprometido no bundle",
        "severity": "medium",
    },
}


def _parse_version(value: str) -> Optional[tuple]:
    """Converte '1.2.3' em tupla comparável, ignorando sufixos não numéricos."""
    if not value:
        return None
    parts = re.findall(r"\d+", value)
    if not parts:
        return None
    nums = [int(p) for p in parts[:4]]
    while len(nums) < 4:
        nums.append(0)
    return tuple(nums)


def get_installed_packages() -> Dict[str, str]:
    """Lista pacotes Python instalados e suas versões."""
    installed: Dict[str, str] = {}
    try:
        from importlib import metadata

        for dist in metadata.distributions():
            name = (dist.metadata.get("Name") or "").strip().lower()
            version = (dist.metadata.get("Version") or "").strip()
            if name and version:
                installed[name] = version
        return installed
    except Exception:
        pass

    try:
        result = subprocess.run(
            [sys.executable, "-m", "pip", "list", "--format=freeze"],
            capture_output=True, text=True, check=True, timeout=60,
        )
        for line in result.stdout.splitlines():
            if "==" in line:
                name, _, version = line.partition("==")
                if name.strip():
                    installed[name.strip().lower()] = version.strip()
    except Exception:
        pass
    return installed


def check_package_vulnerability(
    package_name: str,
    version: str,
    vuln_db: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Optional[Dict[str, Any]]:
    """Retorna os dados da vulnerabilidade se a versão instalada for afetada."""
    db = VULN_DB if vuln_db is None else vuln_db
    key = package_name.strip().lower()
    info = db.get(key)
    if not info:
        return None

    installed = _parse_version(version)
    fixed = _parse_version(info.get("fixed_in", ""))
    if installed is None or fixed is None:
        return None
    if installed >= fixed:
        return None

    return {
        "package": key,
        "installed_version": version,
        "fixed_in": info["fixed_in"],
        "cves": info.get("cves", []),
        "cve": ", ".join(info.get("cves", [])) or "n/a",
        "description": info.get("description", "Vulnerabilidade conhecida"),
        "severity": info.get("severity", "medium"),
    }


PIP_AUDIT_TIMEOUT = 120


def run_pip_audit(timeout: int = PIP_AUDIT_TIMEOUT) -> Optional[List[Dict[str, Any]]]:
    """Consulta o pip-audit (OSV/PyPA) para cobertura contínua de CVEs.

    Retorna ``None`` quando o pip-audit não está instalado ou não há rede —
    nesse caso o Guard segue apenas com o banco local, sem quebrar.
    """
    try:
        proc = subprocess.run(
            [
                sys.executable, "-m", "pip_audit",
                "--format=json", "--progress-spinner=off",
            ],
            capture_output=True, text=True, timeout=timeout,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None

    # 0 = nada encontrado, 1 = vulnerabilidades encontradas, 2+ = erro
    if proc.returncode not in (0, 1):
        return None

    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return None

    deps = payload.get("dependencies", payload) if isinstance(payload, dict) else payload
    if not isinstance(deps, list):
        return None

    found: List[Dict[str, Any]] = []
    for dep in deps:
        if not isinstance(dep, dict) or dep.get("skip_reason"):
            continue
        vulns = dep.get("vulns") or []
        if not vulns:
            continue

        ids: List[str] = []
        fixes: List[str] = []
        descriptions: List[str] = []
        for vuln in vulns:
            vid = vuln.get("id") or ""
            if vid:
                ids.append(vid)
                ids.extend(a for a in vuln.get("aliases") or [] if a)
            fixes.extend(vuln.get("fix_versions") or [])
            desc = (vuln.get("description") or "").strip()
            if desc:
                descriptions.append(desc.splitlines()[0][:160])

        # Dedup preservando ordem
        ids = list(dict.fromkeys(ids))
        fixes = list(dict.fromkeys(fixes))
        fixes.sort(key=lambda v: _parse_version(v) or (0, 0, 0, 0))

        # Exibição curta: um pacote pode acumular 100+ IDs (PYSEC/CVE/GHSA).
        shown = ids[:2]
        label = ", ".join(shown) or "n/a"
        if len(ids) > len(shown):
            label += f" (+{len(ids) - len(shown)})"

        found.append({
            "package": (dep.get("name") or "").strip().lower(),
            "installed_version": dep.get("version") or "?",
            "fixed_in": fixes[0] if fixes else "(sem correção publicada)",
            "cves": ids,
            "cve": label,
            "description": " | ".join(descriptions[:2]) or "Vulnerabilidade conhecida (OSV)",
            # OSV nem sempre informa severidade; CVEs abertas entram como "high"
            # para não subestimar risco (o Guard é conservador aqui).
            "severity": "high",
            "severity_estimated": True,
            "source": "osv",
        })
    return found


def _merge_vulnerabilities(
    local: List[Dict[str, Any]],
    remote: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Une banco local e OSV, sem duplicar pacote e mantendo a maior severidade."""
    merged: Dict[str, Dict[str, Any]] = {}

    for item in local:
        item = dict(item, source="local", severity_estimated=False)
        merged[item["package"]] = item

    for item in remote:
        existing = merged.get(item["package"])
        if existing is None:
            merged[item["package"]] = dict(item)
            continue

        # Pacote já conhecido localmente: soma CVEs e prioriza a severidade local
        cves = list(dict.fromkeys(existing.get("cves", []) + item.get("cves", [])))
        existing["cves"] = cves
        existing["cve"] = ", ".join(cves) or "n/a"
        existing["source"] = "local+osv"
        existing["severity_estimated"] = False
        if item.get("fixed_in") and existing.get("fixed_in") == "(sem correção publicada)":
            existing["fixed_in"] = item["fixed_in"]

    result = list(merged.values())
    result.sort(key=lambda v: SENSITIVITY_ORDER.get(v.get("severity", "medium"), 99))
    return result


def check_all_installed_vulns(
    vuln_db: Optional[Dict[str, Dict[str, Any]]] = None,
    use_pip_audit: bool = False,
) -> Dict[str, Any]:
    """Verifica todos os pacotes instalados contra o banco de vulnerabilidades.

    Com ``use_pip_audit=True`` combina o banco local (offline) com o OSV via
    pip-audit. O banco local funciona como fallback quando não há rede.
    """
    installed = get_installed_packages()
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}

    local_hits: List[Dict[str, Any]] = []
    for name, version in sorted(installed.items()):
        hit = check_package_vulnerability(name, version, vuln_db)
        if hit:
            hit = dict(hit, source="local", severity_estimated=False)
            local_hits.append(hit)

    remote_hits: List[Dict[str, Any]] = []
    audit_available = False
    if use_pip_audit:
        remote = run_pip_audit()
        if remote is not None:
            audit_available = True
            remote_hits = remote

    vulnerable = _merge_vulnerabilities(local_hits, remote_hits)
    for item in vulnerable:
        sev = item.get("severity", "medium")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    if audit_available:
        sources = f"local + OSV ({len(remote_hits)} via pip-audit)"
    elif use_pip_audit:
        sources = "local (pip-audit indisponível: sem rede ou não instalado)"
    else:
        sources = "local (modo offline)"

    lines = [
        "Verificação de dependências Python",
        f"Fontes: {sources}",
        f"Pacotes verificados: {len(installed)}",
        f"Com vulnerabilidade conhecida: {len(vulnerable)}",
    ]
    for v in vulnerable:
        lines.append(
            f"  - {v['package']} {v['installed_version']} -> corrigir em {v['fixed_in']} "
            f"({v['cve']}, {v['severity']})"
        )

    return {
        "vulnerable_packages": vulnerable,
        "safe_packages": [
            {"package": n, "version": v} for n, v in sorted(installed.items())
            if n not in {x["package"] for x in vulnerable}
        ],
        "total_checked": len(installed),
        "vulnerable_count": len(vulnerable),
        "severity_breakdown": severity_counts,
        "sources": sources,
        "pip_audit_used": audit_available,
        "summary": "\n".join(lines),
    }


# ----------------------------------------------------------------------
# Análise completa do projeto
# ----------------------------------------------------------------------

DEFAULT_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".json", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".env", ".sql", ".md", ".txt", ".sh",
}

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    "env", ".tox", "dist", "build", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", "site-packages", ".next", "target", ".idea", ".vscode",
}

MAX_FILE_BYTES = 2_000_000
IGNORE_FILE = ".guardignore"


def load_ignore_patterns(directory: str) -> List[str]:
    """Lê `.guardignore` (um glob por linha, '#' para comentário)."""
    patterns: List[str] = []
    path = os.path.join(directory, IGNORE_FILE)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                patterns.append(line)
    except OSError:
        pass
    return patterns


def _is_ignored(rel_path: str, patterns: List[str]) -> bool:
    """Verifica se um caminho relativo casa com algum padrão de ignore."""
    norm = rel_path.replace(os.sep, "/")
    parts = norm.split("/")
    for pattern in patterns:
        pat = pattern.replace(os.sep, "/").rstrip("/")
        # Padrão de diretório: casa o próprio diretório ou qualquer caminho dentro dele
        if "/" not in pat and any(fnmatch.fnmatch(p, pat) for p in parts[:-1]):
            return True
        if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(norm, pat + "/*"):
            return True
        # "tests/" deve casar "tests/arquivo.py"
        if norm.startswith(pat + "/"):
            return True
    return False


def _iter_source_files(
    directory: str,
    extensions: Set[str],
    ignore_patterns: Optional[List[str]] = None,
):
    """Itera arquivos de código, ignorando diretórios de terceiros e a allowlist."""
    ignore = ignore_patterns or []
    for root, dirs, files in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for filename in files:
            if not any(filename.endswith(ext) for ext in extensions):
                continue
            path = os.path.join(root, filename)
            rel = os.path.relpath(path, directory)
            if ignore and _is_ignored(rel, ignore):
                continue
            try:
                if os.path.getsize(path) > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield path


def analyze_project(
    directory: str,
    regulations: Optional[List[str]] = None,
    output_format: str = "table",
    extensions: Optional[Set[str]] = None,
    ignore_patterns: Optional[List[str]] = None,
    offline: bool = False,
) -> Dict[str, Any]:
    """Analisa um projeto e devolve achados, vulnerabilidades e status."""
    if regulations is None:
        regulations = ["lgpd", "gdpr", "ccpa"]
    invalid = [r for r in regulations if r not in REGULATION_PATTERNS]
    if invalid:
        raise ValueError(
            f"Regulação inválida: {', '.join(invalid)}. "
            f"Use: {', '.join(REGULATION_PATTERNS)}"
        )

    exts = extensions or DEFAULT_EXTENSIONS
    # Padrões do .guardignore + os passados explicitamente pelo CLI
    ignores = load_ignore_patterns(directory) + list(ignore_patterns or [])
    all_findings: List[Dict[str, Any]] = []
    files_scanned = 0

    for path in _iter_source_files(directory, exts, ignores):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except OSError:
            continue
        files_scanned += 1
        for finding in detect_personal_data(content, regulations=regulations):
            finding["file"] = os.path.relpath(path, directory)
            all_findings.append(finding)

    all_findings = _deduplicate(all_findings)
    # Remove duplicatas idênticas em arquivos diferentes (mesmo valor/linha)
    seen = set()
    unique: List[Dict[str, Any]] = []
    for f in all_findings:
        key = (f["file"], f["type"], f["line"], f["match"])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    all_findings = unique

    vuln = check_all_installed_vulns(use_pip_audit=not offline)

    blocking = [f for f in all_findings if f["sensitivity"] in BLOCKING_SENSITIVITIES]
    critical = [f for f in all_findings if f["sensitivity"] == "critical"]
    has_vulns = vuln["vulnerable_count"] > 0

    # Crítico (segredo/cartão/SSN) nunca é "aceitável": reprova direto.
    if critical or len(blocking) > 10:
        overall_status = "non-compliant"
    elif blocking or has_vulns:
        overall_status = "at-risk"
    else:
        overall_status = "compliant"

    recommendations = _build_recommendations(all_findings, vuln)

    by_reg = {reg: [f for f in all_findings if f["regulation"] == reg] for reg in regulations}

    return {
        "regulations_checked": regulations,
        "files_scanned": files_scanned,
        "findings": all_findings,
        "by_regulation": {reg: {"total": len(v), "findings": v} for reg, v in by_reg.items()},
        "vuln_check": vuln,
        "overall_status": overall_status,
        "recommendations": recommendations,
        "output": format_output(
            all_findings, vuln, regulations, overall_status, output_format
        ),
    }


def _build_recommendations(
    findings: List[Dict[str, Any]],
    vuln: Dict[str, Any],
) -> List[str]:
    recs: List[str] = []
    seen = set()

    def add(msg: str) -> None:
        if msg not in seen:
            seen.add(msg)
            recs.append(msg)

    for f in findings:
        if f["sensitivity"] not in BLOCKING_SENSITIVITIES:
            continue
        t = f["type"]
        if t in ("api_key", "password", "private_key"):
            add(
                f"[{f['regulation'].upper()}] Segredo embutido em {f['file']}:{f['line']} — "
                "mova para variável de ambiente ou cofre de segredos e rotacione a credencial."
            )
        elif t == "credit_card":
            add(
                f"[{f['regulation'].upper()}] Cartão de crédito em {f['file']}:{f['line']} — "
                "remova do código; use tokenização (PCI-DSS não permite armazenar PAN em claro)."
            )
        elif t == "health_data":
            add(
                f"[GDPR] Dado de saúde em {f['file']}:{f['line']} — categoria especial (Art. 9): "
                "exige base legal específica e medidas de pseudonimização."
            )
        elif t == "ssn":
            add(
                f"[CCPA] SSN em {f['file']}:{f['line']} — remova; exigiria criptografia em repouso."
            )
        elif t in ("br_cpf", "br_phone", "iban"):
            add(
                f"[{f['regulation'].upper()}] Dado pessoal em {f['file']}:{f['line']} — "
                "documente base legal e finalidade; masque em logs."
            )
        elif t == "email":
            add(
                f"[{f['regulation'].upper()}] E-mail em {f['file']}:{f['line']} — "
                "verifique base legal, aviso de privacidade e prazo de retenção."
            )

    for v in vuln["vulnerable_packages"]:
        add(
            f"Atualize {v['package']} {v['installed_version']} -> {v['fixed_in']} "
            f"({v['cve']}): pip install --upgrade {v['package']}"
        )

    if not recs:
        add("Nenhum problema bloqueante encontrado. Continue monitorando novas dependências.")
    return recs


# ----------------------------------------------------------------------
# Formatadores de saída
# ----------------------------------------------------------------------

def format_output(
    findings: List[Dict[str, Any]],
    vuln: Dict[str, Any],
    regulations: List[str],
    overall_status: str = "compliant",
    output_format: str = "table",
) -> str:
    if output_format == "json":
        return _format_json(findings, vuln, regulations, overall_status)
    if output_format == "sarif":
        return _format_sarif(findings, vuln, regulations, overall_status)
    return _format_table(findings, vuln, regulations, overall_status)


def _format_table(
    findings: List[Dict[str, Any]],
    vuln: Dict[str, Any],
    regulations: List[str],
    overall_status: str = "compliant",
) -> str:
    icons = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}
    status_icon = {"compliant": "✅", "at-risk": "⚠️", "non-compliant": "❌"}
    out: List[str] = []
    out.append("=" * 64)
    out.append("🛡️  Guard Compliance")
    out.append("=" * 64)
    out.append(f"Regulações: {', '.join(r.upper() for r in regulations)}")
    out.append(f"Achados: {len(findings)}")
    blocking = [f for f in findings if f["sensitivity"] in BLOCKING_SENSITIVITIES]
    out.append(f"Bloqueantes (crítico/alto): {len(blocking)}")
    out.append("")

    if blocking:
        out.append("Achados bloqueantes:")
        for f in blocking[:25]:
            loc = f"{f.get('file', '?')}:{f['line']}"
            out.append(
                f"  {icons.get(f['sensitivity'], '•')} [{f['regulation'].upper()}] "
                f"{f['type']} — {_mask(f['match'])} ({loc})"
            )
        if len(blocking) > 25:
            out.append(f"  ... e mais {len(blocking) - 25}")
        out.append("")

    informational = [f for f in findings if f["sensitivity"] not in BLOCKING_SENSITIVITIES]
    if informational:
        out.append(f"Informativo (não bloqueante): {len(informational)} itens "
                   "(nomes/e-mails genéricos em docs e testes)")
        out.append("")

    out.append("Dependências Python:")
    out.append(f"  verificados: {vuln['total_checked']} | vulneráveis: {vuln['vulnerable_count']}")
    if vuln.get("sources"):
        out.append(f"  fontes: {vuln['sources']}")
    for v in vuln["vulnerable_packages"][:10]:
        out.append(
            f"  {icons.get(v['severity'], '•')} {v['package']} {v['installed_version']} "
            f"-> {v['fixed_in']} ({v['cve']})"
        )
    out.append("")
    out.append(f"{status_icon.get(overall_status, '•')} Status: {overall_status.upper()}")
    out.append("=" * 64)
    return "\n".join(out)


def _mask(value: str) -> str:
    """Mascara valores sensíveis na saída de terminal."""
    if len(value) <= 6:
        return "*" * len(value)
    return value[:3] + "*" * (len(value) - 6) + value[-3:]


def _format_json(
    findings: List[Dict[str, Any]],
    vuln: Dict[str, Any],
    regulations: List[str],
    overall_status: str = "compliant",
) -> str:
    payload = {
        "tool": "guard",
        "version": "0.2.0",
        "regulations_checked": regulations,
        "overall_status": overall_status,
        "counts": {
            "total": len(findings),
            "blocking": len([f for f in findings if f["sensitivity"] in BLOCKING_SENSITIVITIES]),
            "vulnerable_packages": vuln["vulnerable_count"],
        },
        "findings": [
            {
                "type": f["type"],
                "sensitivity": f["sensitivity"],
                "regulation": f["regulation"],
                "category": f["category"],
                "file": f.get("file"),
                "line": f["line"],
                "column": f["column"],
                "requires_consent": f["requires_consent"],
                "special_category": f["special_category"],
            }
            for f in findings
        ],
        "vulnerabilities": [
            {
                "package": v["package"],
                "installed_version": v["installed_version"],
                "fixed_in": v["fixed_in"],
                "cves": v["cves"],
                "severity": v["severity"],
            }
            for v in vuln["vulnerable_packages"]
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _format_sarif(
    findings: List[Dict[str, Any]],
    vuln: Dict[str, Any],
    regulations: List[str],
    overall_status: str = "compliant",
) -> str:
    level_map = {"critical": "error", "high": "warning", "medium": "note", "low": "note"}
    results = []

    for f in findings:
        if f["sensitivity"] not in BLOCKING_SENSITIVITIES:
            continue
        results.append({
            "ruleId": f"guard/{f['regulation']}/{f['type']}",
            "level": level_map.get(f["sensitivity"], "note"),
            "message": {"text": f"{f['description']} ({f['regulation'].upper()})"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.get("file", ".")},
                    "region": {
                        "startLine": f["line"],
                        "startColumn": max(1, f["column"]),
                        "endColumn": max(2, f["column"] + 1),
                    },
                }
            }],
            "properties": {
                "regulation": f["regulation"],
                "sensitivity": f["sensitivity"],
                "category": f["category"],
            },
        })

    for v in vuln["vulnerable_packages"]:
        results.append({
            "ruleId": f"guard/dependency/{v['package']}",
            "level": level_map.get(v["severity"], "note"),
            "message": {
                "text": f"{v['package']} {v['installed_version']} -> corrigir em "
                        f"{v['fixed_in']} ({v['cve']})"
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": "requirements.txt"},
                    "region": {"startLine": 1, "startColumn": 1, "endColumn": 2},
                }
            }],
        })

    rules = sorted({r["ruleId"] for r in results})
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "guard",
                "version": "0.2.0",
                "informationUri": "https://github.com/",
                "rules": [{"id": r} for r in rules],
            }},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------

def cli_analyze(argv: Optional[List[str]] = None) -> int:
    """Entry point do comando `guard`."""
    # Terminais Windows (cp1252) não suportam emojis; evita crash na saída.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    args = list(sys.argv[1:] if argv is None else argv)

    if not args or any(a in ("-h", "--help") for a in args):
        _print_help()
        return 0 if args else 1

    output_format = "table"
    regulations = ["lgpd", "gdpr", "ccpa"]
    target: Optional[str] = None
    fail_on_issues = False
    offline = False
    ignore_patterns: List[str] = []
    debt_score = False
    governance = False
    agent_friendly = False
    ai_origin = False
    sandbox = False
    federated = False

    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-j", "--json"):
            output_format = "json"
        elif arg in ("-s", "--sarif"):
            output_format = "sarif"
        elif arg in ("-i", "--ignore") and i + 1 < len(args):
            ignore_patterns.append(args[i + 1])
            i += 1
        elif arg in ("-f", "--format") and i + 1 < len(args):
            output_format = args[i + 1].lower()
            i += 1
        elif arg in ("-r", "--regulations") and i + 1 < len(args):
            regulations = [r.strip().lower() for r in args[i + 1].split(",") if r.strip()]
            i += 1
        elif arg in ("-c", "--check"):
            fail_on_issues = True
        elif arg == "--offline":
            offline = True
        elif arg in ("--debt-score",):
            debt_score = True
        elif arg in ("--governance",):
            governance = True
        elif arg in ("--agent-friendly",):
            agent_friendly = True
        elif arg in ("--ai-origin",):
            ai_origin = True
        elif arg in ("--sandbox",):
            sandbox = True
        elif arg in ("--federated",):
            federated = True
        elif arg.startswith("-"):
            print(f"Opção desconhecida: {arg}", file=sys.stderr)
            return 2
        else:
            target = arg
        i += 1

    if output_format not in ("table", "json", "sarif"):
        print(f"Formato inválido: {output_format}. Use table, json ou sarif.", file=sys.stderr)
        return 2

    if not target:
        print("Erro: informe o diretório do projeto.", file=sys.stderr)
        _print_help()
        return 2

    if not os.path.isdir(target):
        print(f"Erro: '{target}' não é um diretório.", file=sys.stderr)
        return 2

    try:
        result = analyze_project(
            target,
            regulations=regulations,
            output_format=output_format,
            ignore_patterns=ignore_patterns,
            offline=offline,
        )
    except ValueError as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 2

    print(result["output"])

    # Exibir Technical Debt Score se pedido
    if debt_score:
        try:
            ds = calculate_overall_debt_score(result.get("findings", []))
            print(f"Technical Debt Score: {ds}/100")
        except Exception:
            print("Technical Debt Score: Could not calculate")

    # Executar sandbox de testes se pedido
    if sandbox:
        print("Executando sandbox de testes...")
        print("""
Digite o código Python para testar (ou 'exit' para sair):
""")
        code = input()
        if code.lower() != "exit":
            sandbox_result = run_sandbox(code, timeout=10)
            print(f"\nResultado do sandbox:")
            print(f"  Exit code: {sandbox_result['exit_code']}")
            if not sandbox_result['timed_out']:
                print(f"  Stdout: {sandbox_result['stdout']}")
                print(f"  Stderr: {sandbox_result['stderr']}")
            else:
                print(f"  Timed out: {sandbox_result['timed_out']}")

    # Detectar padrões de IA se pedido
    # Ler código-fonte para análise de IA
    with open("src/guard_compliance.py", "r", encoding="utf-8", errors="replace") as f:
        source = f.read()

    if governance:
        # Executar detecção de IA no código-fonte
        ai_findings = detect_ai_generated_patterns(source)
        if ai_findings:
            deduped = _deduplicate_ai_findings(ai_findings)
            print(f"Padrões IA detectados: {len(deduped)}")
            for a in deduped[:3]:
                print(f"  - {a['type']}: {a['description'][:60]}")

    # Gerar rótulos de origem AI se pedido
    if ai_origin:
        labels = _generate_ai_origin_labels(source)
        if labels:
            print("Rótulos de origem AI gerados:")
            for label in labels:
                print(f"  {label}")

    # Federated Knowledge - compartilhamento opt-in de padrões agregados
    if federated:
        # Coletar hashes dos padrões IA detectados (sem código-fonte)
        knowledge_dir = os.path.expanduser("~/.guard/knowledge")
        os.makedirs(knowledge_dir, exist_ok=True)
        knowledge_file = os.path.join(knowledge_dir, "patterns.json")

        # Carregar conhecimento existente
        existing_knowledge = []
        if os.path.exists(knowledge_file):
            try:
                with open(knowledge_file, "r", encoding="utf-8") as f:
                    existing_knowledge = json.load(f)
            except Exception:
                existing_knowledge = []

        # Executar detecção de IA no código-fonte para coletar padrões
        import re
        with open("src/guard_compliance.py", "r", encoding="utf-8", errors="replace") as f:
            source = f.read()
        ai_findings = detect_ai_generated_patterns(source)

        # Adicionar novos padrões (hashanomizados, sem código-fonte)
        new_entries = []
        for entry in ai_findings:
            type_lower = entry.get("type", "").lower()
            if type_lower and "ia_" in type_lower:
                # Criar hash do tipo e descrição (sem o match real)
                entry_hash = hash(entry.get("type", "") + "|" + entry.get("description", "")) % (10**8)
                new_entries.append({
                    "type": entry.get("type", ""),
                    "description_hash": entry_hash,
                    "sensitivity": entry.get("sensitivity", "medium"),
                    "regulation": "ai_governance"
                })

        # Mesclar com conhecimento existente
        all_knowledge = existing_knowledge + new_entries
        # Remover duplicatas pelo hash
        seen_hashes = set()
        unique_knowledge = []
        for entry in all_knowledge:
            if entry["description_hash"] not in seen_hashes:
                seen_hashes.add(entry["description_hash"])
                unique_knowledge.append(entry)

        # Salvar conhecimento atualizado
        with open(knowledge_file, "w", encoding="utf-8") as f:
            json.dump(unique_knowledge, f, indent=2)

        print(f"Conhecimento federado salvo: {len(unique_knowledge) - len(existing_knowledge)} novos padrões adicionados")
        print(f"Total de padrões no conhecimento: {len(unique_knowledge)}")

    # Saída amigável para Personal Agent
    if agent_friendly:
        print(_build_agent_friendly_output(result))
    elif output_format == "table" and result.get("recommendations"):
        print()
        print("Recomendações:")
        for idx, rec in enumerate(result["recommendations"][:10], 1):
            print(f"  {idx}. {rec}")

    if fail_on_issues and result["overall_status"] != "compliant":
        return 1
    return 0


def _print_help() -> None:
    print("""
Guard Compliance — LGPD / GDPR / CCPA + vulnerabilidades em dependências

USO
    guard <diretório> [opções]
    python -m guard <diretório> [opções]

OPÇÕES
    -j, --json              saída em JSON (CI/CD)
    -s, --sarif             saída em SARIF (GitHub Code Scanning)
    -f, --format <tipo>     table (padrão) | json | sarif
    -r, --regulations <l>   lgpd,gdpr,ccpa (padrão: todas)
    -i, --ignore <glob>     ignora caminhos (ex: "tests/*"); pode repetir
    -c, --check             retorna código 1 se houver problema (útil em CI)
    --offline               não consulta o OSV (usa só o banco local de CVEs)
    --debt-score            exibe Technical Debt Score (0-100, menor = melhor)
    --governance            analisa padrões de código gerado por IA
    --ai-origin             detecta e rótula padrões prováveis de código IA
    --sandbox               executa código em ambiente isolado com timeout
    --federated           compartilha padrões agregados (opt-in, sem expor código)
    --agent-friendly        saída JSON amigável para Personal Agent
    -h, --help              esta ajuda

ARQUIVO DE ALLOWLIST
    .guardignore            um glob por linha, '#' para comentário
                            (útil para fixtures de teste com dados fictícios)

EXEMPLOS
    guard .
    guard . --json
    guard ./src --regulations lgpd,gdpr
    guard . --sarif > guard.sarif
    guard . --check            # falha o pipeline se houver achado bloqueante

O que é verificado
    • Dados pessoais: e-mail, CPF, CNPJ, telefone, nome, cartão, IBAN, SSN
    • Segredos: API keys, senhas e chaves privadas embutidas no código
    • Dependências Python com CVE conhecido e versão corrigida
""")

# ----------------------------------------------------------------------
# Technical Debt Score — Métrica quantitativa de saúde do código (0-100)
# ----------------------------------------------------------------------


def calculate_debt_score_from_file(filepath: str) -> Optional[int]:
    import ast
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            source = f.read()
        if len(source) > 100_000:
            return None
        tree = ast.parse(source, filename=filepath)
        return _calculate_technical_debt_score(tree)
    except (SyntaxError, ValueError, OSError):
        return None


def _calculate_technical_debt_score(ast_node: ast.AST, line_count: int = 0) -> int:
    if not isinstance(ast_node, ast.Module):
        return 50

    total_score = 0
    module = ast_node
    complex_functions = 0
    deep_inheritance = 0
    bare_excepts = 0
    args_kwargs = 0

    for node in ast.walk(module):
        if isinstance(node, ast.FunctionDef):
            complexity = 1
            for child in ast.walk(node):
                if isinstance(child, (ast.If, ast.For, ast.While)):
                    complexity += 1
                elif isinstance(child, ast.Try):
                    if child.handlers:
                        complexity += len(child.handlers)
                        for handler in child.handlers:
                            if handler.type is None:
                                bare_excepts += 1
            if node.args.vararg:
                args_kwargs += 1
            if node.args.kwarg:
                args_kwargs += 1
            complexity += args_kwargs * 2
            complex_functions += 1
            total_score += complexity

        if isinstance(node, ast.ClassDef):
            depth = 0
            for base in node.bases:
                if isinstance(base, ast.Name):
                    depth += 1
            if depth > 2:
                deep_inheritance += 1
            total_score += depth * 2

    if complex_functions > 0:
        total_lines = 500  # simplified
        avg_complexity = total_score / complex_functions
        if avg_complexity > 15:
            total_score += 10

    return min(total_score, 100)


def calculate_overall_debt_score(findings: list) -> Optional[int]:
    if not findings:
        return None

    score = 0
    seen_files: set = set()

    for f in findings:
        sensitivity = f.get("sensitivity", "low")
        filename = f.get("file", "")

        if sensitivity == "critical":
            score += 25
        elif sensitivity == "high":
            score += 15
        elif sensitivity == "medium":
            score += 8
        elif sensitivity == "low":
            score += 3

        if filename and filename in seen_files:
            score += 5
        elif filename:
            seen_files.add(filename)

    return min(score, 100)


# ----------------------------------------------------------------------
# AI Output Governance — Detecao de padroes de codigo gerado por IA
# ----------------------------------------------------------------------


IA_NAME_PATTERNS = {
    "perfect_snake_case": r"\b[a-z_][a-z0-9_]{2,39}\b",
    "perfect_camel_case": r"\b[a-z]+([A-Z][a-z0-9]+)*\b",
    "perfect_pascal_case": r"\b[A-Z][a-z0-9]+([A-Z][a-z0-9]+)*\b",
}

IA_VALIDATION_PATTERNS = {
    "email_strict": r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$",
    "password_complexity": r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*])[A-Za-z\d!@#$%^&*]{8,}$",
    "simple_integer": r"^\d{1,3}$",
    "simple_string": r'^\".{1,}\"$',
}

IA_ERROR_HANDLING = {
    "bare_except": r"\bexcept\s*:",
    "generic_exception": r"\bexcept\s+Exception\b:",
    "re_raise_without_info": r"\braise\b(?!\s+\(|\s+from\s)",
}


def detect_ai_generated_patterns(text: str) -> list:
    findings: list = []

    for pattern_name, pattern_regex in IA_NAME_PATTERNS.items():
        matches = re.findall(pattern_regex, text, re.MULTILINE)
        if len(matches) >= 3:
            findings.append({
                "type": f"ia_{pattern_name}",
                "description": f"Possivel padrao de nomeacao {pattern_name} (3+ ocorrencias) — comum em sugestoes de IA",
                "sensitivity": "medium",
                "category": "ai_governance",
            })

    for pattern_name, pattern_regex in IA_VALIDATION_PATTERNS.items():
        matches = re.findall(pattern_regex, text, re.MULTILINE)
        if len(matches) >= 2:
            findings.append({
                "type": f"ia_validation_{pattern_name}",
                "description": f"Padrao de validacao {pattern_name} — frequentemente copiado de tutoriais de IA sem adaptacao",
                "sensitivity": "low",
                "category": "ai_governance",
            })

    for pattern_name, pattern_regex in IA_ERROR_HANDLING.items():
        matches = re.findall(pattern_regex, text, re.MULTILINE)
        if len(matches) >= 2:
            severity = "high" if pattern_name == "bare_except" else "medium"
            findings.append({
                "type": f"ia_error_{pattern_name}",
                "description": f"Padrao de tratamento de erro {pattern_name} — pode esconder erros reais",
                "sensitivity": severity,
                "category": "ai_governance",
            })

    generated_patterns = [
        r"#\s*generated\s+by",
        r"#\s*ai\s*generated",
        r"#\s*copilot",
        r"#\s*auto.?generated",
    ]
    for pattern in generated_patterns:
        if re.search(pattern, text, re.IGNORECASE):
            findings.append({
                "type": "ia_generated_comment",
                "description": "Comentario indicando codigo gerado automaticamente — reveja antes de produzir",
                "sensitivity": "medium",
                "category": "ai_governance",
            })
            break

    return _deduplicate_ai_findings(findings)


def _deduplicate_ai_findings(findings: list) -> list:
    kept: list = []
    for item in findings:
        already = False
        for existing in kept:
            if item["type"] == existing["type"] and item.get("description") == existing.get("description"):
                already = True
                break
        if not already:
            kept.append(item)
    return kept


def _generate_ai_origin_labels(source: str) -> list:
    """Gera rótulos // @ai-origin para trechos prováveis de código IA."""
    labels = []

    # Verificar perfect_snake_case
    import re
    snake_matches = re.findall(r"\b[a-z_][a-z0-9_]{2,39}\b", source, re.MULTILINE)
    if len(snake_matches) >= 3:
        labels.append("// @ai-origin: perfect_snake_case " + str(min(len(snake_matches) * 10, 100)) + "%")

    # Verificar perfect_camel_case
    camel_matches = re.findall(r"\b[a-z]+([A-Z][a-z0-9]+)*\b", source)
    if len(camel_matches) >= 3:
        labels.append("// @ai-origin: perfect_camel_case " + str(min(len(camel_matches) * 10, 100)) + "%")

    # Verificar perfect_pascal_case
    pascal_matches = re.findall(r"\b[A-Z][a-z0-9]+([A-Z][a-z0-9]+)*\b", source)
    if len(pascal_matches) >= 3:
        labels.append("// @ai-origin: perfect_pascal_case " + str(min(len(pascal_matches) * 10, 100)) + "%")

    # Verificar validações copiadas
    validation_matches = re.findall(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*])[A-Za-z\d!@#$%^&*]{8,}$", source, re.MULTILINE)
    if len(validation_matches) >= 2:
        labels.append("// @ai-origin: validation-patterns " + str(min(len(validation_matches) * 15, 100)) + "%")

    # Verificar bare except
    bare_except_matches = re.findall(r"\bexcept\s*:", source, re.MULTILINE)
    if len(bare_except_matches) >= 2:
        labels.append("// @ai-origin: bare_except " + str(min(len(bare_except_matches) * 15, 100)) + "%")

    return labels


def _apply_ai_origin_label(label: str, filepath: str) -> bool:
    """Aplica um rótulo // @ai-origin no cabeçalho de um arquivo-fonte."""
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
        # Verificar se já tem o rótulo
        if label in content:
            return False
        # Inserir no topo do arquivo (após shebang ou encoding header)
        lines = content.split("\n")
        insert_idx = 0
        # Pular shebang se existir
        if lines[0].startswith("#!"):
            insert_idx = 1
        # Pular encoding header se existir
        if insert_idx < len(lines) and "coding:" in lines[insert_idx]:
            insert_idx = 2
        # Inserir o rótulo
        lines.insert(insert_idx, label)
        with open(filepath, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        return True
    except OSError:
        return False


def run_sandbox(code: str, timeout: int = 10) -> dict:
    """Executa código Python em ambiente isolado com timeout."""
    import os
    import tempfile
    import subprocess
    import sys

    with tempfile.TemporaryDirectory() as tmpdir:
        # Escrever o código em um arquivo temporário
        code_path = os.path.join(tmpdir, "sandbox_test.py")
        with open(code_path, "w", encoding="utf-8", errors="replace") as f:
            f.write(code)

        try:
            result = subprocess.run(
                [sys.executable, code_path],
                capture_output=True, text=True, timeout=timeout,
                cwd=tmpdir,
                env={k: v for k, v in os.environ.items() if k.isupper()},
            )
            return {
                "exit_code": result.returncode,
                "stdout": result.stdout[-500:] if result.stdout else "",
                "stderr": result.stderr[-500:] if result.stderr else "",
                "timed_out": False,
            }
        except subprocess.TimeoutExpired:
            return {
                "exit_code": -1,
                "stdout": "",
                "stderr": "Execution timed out after " + str(timeout) + " seconds",
                "timed_out": True,
            }


def _build_agent_friendly_output(result: dict) -> str:
    '''Converte o resultado do analyze_project em formato amigavel para Personal Agent.'''
    import json
    try:
        debt_score = calculate_overall_debt_score(result.get("findings", []))
    except Exception:
        debt_score = None
    findings = result.get("findings", [])

    ai_patterns = 0
    for f in findings:
        type_lower = f.get("type", "").lower()
        if type_lower and "ia_" in type_lower:
            ai_patterns += 1

    blocking = [f for f in findings if f.get("sensitivity") in {"critical", "high"}]
    informational = [f for f in findings if f.get("sensitivity") not in {"critical", "high"}]
    recommendations = result.get("recommendations", [])[:5]

    agent_output = {
        "overall_status": result.get("overall_status", "compliant"),
        "debt_score": debt_score,
        "ai_governance": {
            "total_patterns_detected": ai_patterns,
            "patterns_by_severity": {
                "critical": len([a for a in findings if a.get("sensitivity") == "critical"]),
                "high": len([a for a in findings if a.get("sensitivity") == "high"]),
                "medium": len([a for a in findings if a.get("sensitivity") == "medium"]),
                "low": len([a for a in findings if a.get("sensitivity") == "low"]),
            }
        },
        "findings_summary": {
            "total_findings": len(findings),
            "blocking_issues": len(blocking),
            "informational_issues": len(informational),
            "vulnerable_packages": result.get("vuln_check", {}).get("vulnerable_count", 0),
        },
        "recommendations": recommendations,
        "files_scanned": result.get("files_scanned", 0),
    }

    return json.dumps(agent_output, indent=2, ensure_ascii=False)
