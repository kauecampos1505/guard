"""Usando o Guard como biblioteca, sem passar pelo terminal.

    python examples/api_usage.py
"""

from guard_compliance import analyze_project, format_output

# 1. Análise completa de um diretório (aqui, o projeto de exemplo do CI)
resultado = analyze_project(
    "examples/sample_leaky_project",
    regulations=["lgpd", "gdpr"],
    offline=True,  # não consulta rede; usa apenas o banco local de CVEs
)

print("Status:", resultado["overall_status"])
print("Arquivos analisados:", resultado["files_scanned"])
print("Achados de dados pessoais:", len(resultado["findings"]))
print("Dependências vulneráveis:", resultado["vuln_check"]["vulnerable_count"])
print()

# 2. Percorrendo os achados
for achado in resultado["findings"][:5]:
    print(
        f"  {achado['type']:20} {achado['file']}:{achado['line']:>4}"
        f"  sensibilidade={achado['sensitivity']}"
    )

print()

# 3. Dependências com CVE
for dep in resultado["vuln_check"]["vulnerable_packages"][:5]:
    print(
        f"  {dep['package']} {dep['installed_version']} -> {dep['fixed_in']}"
        f"  ({dep['severity']}, {dep.get('cve', 'sem CVE')})"
    )

print()

# 4. Saída em outro formato (table, json, sarif)
print(format_output(
    resultado["findings"],
    resultado["vuln_check"],
    resultado["regulations_checked"],
    resultado["overall_status"],
    "json",
)[:400])

# 5. Recomendações acionáveis
for rec in resultado["recommendations"][:3]:
    print("-", rec)
