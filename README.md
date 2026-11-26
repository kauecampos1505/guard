# Guard

[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://pypi.org/project/guard-compliance/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Tests](https://github.com/kauecampos1505/guard/actions/workflows/ci.yml/badge.svg)](https://github.com/kauecampos1505/guard/actions)

**Encontra dados pessoais, segredos e vulnerabilidades no seu código — antes que eles virem um vazamento.**

```bash
guard .
```

Um comando. Sem conta, sem chave de API, sem mandar seu código para lugar nenhum.

---

## O que ele faz

Você roda o Guard na pasta do projeto. Ele responde três perguntas:

1. **Meu código tem dados pessoais?** CPF, CNPJ, e-mail, telefone, cartão, IBAN, dado de saúde…
2. **Tenho segredo commitado?** Chave de API, senha, chave privada, token de acesso.
3. **Alguma dependência tem CVE conhecida?** Com a versão que corrige cada uma.

A saída é uma tabela legível para você, **JSON** para automação e **SARIF** para o GitHub Code Scanning.

```
Guard — Relatório de Conformidade
Regulações: LGPD, GDPR, CCPA | Arquivos analisados: 142

  ⚠ LGPD · cpf — *********09 (src/import_clientes.py:47)
  🔴 Segredo · api_key — sk-***********4f2 (config/settings.py:12)
  🟠 Dependência · pillow 12.3.0 → 13.0.0 (CVE-2026-1234)

Dados pessoais: 8 | Segredos: 1 | Dependências vulneráveis: 1
Status: NON-COMPLIANT
```

Os valores aparecem mascarados na tela — o Guard não imprime o CPF de ninguém no seu terminal nem no log do CI.

## Por que isso importa

A LGPD (Art. 46) exige medidas técnicas de proteção, e o Art. 52 prevê multa de até **2% do faturamento, limitada a R$ 50 milhões por infração**. Mas o problema não começa na multa — começa em coisas pequenas que ninguém revisa:

- uma planilha de clientes que entrou no commit "só pra testar";
- um `print(cliente)` de debug que ficou no código;
- a chave de produção no `.env` que alguém commitou por engano;
- uma biblioteca de 2021 com CVE crítica que ninguém atualizou.

Nada disso é detectado por teste unitário, linter ou code review. O Guard existe para colocar essa checagem no mesmo lugar onde você já coloca os testes: no `git push`.

## Instalação

```bash
pip install guard-compliance
```

Opcional — cobertura contínua de CVEs (usa a base pública OSV/PyPA):

```bash
pip install "guard-compliance[audit]"
```

## Uso

```bash
guard .                       # analisa o diretório atual
guard ./backend               # analisa outro diretório

guard . -c                    # --check: exit 1 se houver problema (use no CI)
guard . -j                    # --json
guard . -s                    # --sarif
guard . -r lgpd               # só LGPD (aceita: lgpd, gdpr, ccpa)
guard . --offline             # não consulta rede (usa apenas o banco local)
guard . -i "migrations/*"     # ignora caminhos (pode repetir a flag)
```

### No GitHub Actions

```yaml
name: guard

on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # necessário para enviar o SARIF

jobs:
  compliance:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install "guard-compliance[audit]"
      - run: guard . -s > guard.sarif
        continue-on-error: true          # gera o relatório mesmo reprovando
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: guard.sarif
      - run: guard . -c                  # reprova o job se encontrar problema
```

Os achados aparecem na aba **Security → Code scanning** do repositório, com arquivo e linha.

## O que ele detecta

| Categoria | Exemplos |
|---|---|
| **LGPD** | CPF, CNPJ, e-mail, telefone brasileiro, nome completo |
| **GDPR** | e-mail, nome completo, IBAN, dado de saúde |
| **CCPA** | e-mail, SSN, telefone dos EUA |
| **Financeiro** | cartão de crédito, IBAN |
| **Segredos** | chave de API, senha, chave privada, token embutidos no código |
| **Dependências** | pacotes Python com CVE conhecida + versão que corrige |

Cada achado vem com **arquivo, linha e nível de sensibilidade** (crítico, alto, médio, baixo). Segredo e cartão são sempre críticos: reprovam direto.

## Funciona em qualquer projeto, não só Python

A detecção de dados e segredos é **agnóstica de linguagem** — ela lê o conteúdo dos arquivos. São analisados por padrão:

```
.py .js .ts .jsx .tsx .json .yaml .yml .toml .ini .cfg
.env .sql .md .txt .sh
```

Projeto em Node, PHP, Ruby, Java ou Go? Funciona para dados pessoais e segredos. A checagem de **CVE** é específica de Python (lê o ambiente `pip` instalado), então em outros ecossistemas ela não se aplica — veja [Limites conhecidos](#limites-conhecidos).

## Ignorando caminhos

Crie um `.guardignore` na raiz do projeto (um glob por linha, `#` para comentário):

```gitignore
tests/fixtures/
migrations/
docs/exemplos.md
```

Ou passe na hora: `guard . -i "tests/*" -i "*.min.js"`.

## Usando como biblioteca

```python
from guard_compliance import analyze_project

resultado = analyze_project(".", regulations=["lgpd", "gdpr"])

print(resultado["overall_status"])        # compliant | at-risk | non-compliant
print(len(resultado["findings"]))          # achados de dados pessoais

for achado in resultado["findings"]:
    print(achado["type"], achado["file"], achado["line"])

for dep in resultado["vuln_check"]["vulnerable_packages"]:
    print(dep["package"], dep["installed_version"], "→", dep["fixed_in"])
```

## Fontes de CVE

O Guard usa duas fontes, nesta ordem:

1. **Banco local curado** — sempre disponível, funciona offline, cobre os pacotes mais usados com CVEs reais e a versão que corrige cada um.
2. **OSV / PyPA via `pip-audit`** — cobertura contínua de toda a base pública. Precisa de rede e do extra `[audit]`.

Se o `pip-audit` não estiver instalado ou não houver rede, o Guard avisa no relatório e segue com o banco local. Ele nunca falha por causa disso. Use `--offline` para não tentar rede de jeito nenhum (ambientes air-gapped).

## Limites conhecidos

Ser honesto sobre o que a ferramenta **não** faz é parte de ser confiável:

- **Não é parecer jurídico.** O Guard aponta onde há dado pessoal e onde há risco técnico. Se aquele dado pode ser tratado, sob qual base legal, e o que a ANPD vai entender disso é análise de advogado ou DPO.
- **Análise textual, não de fluxo de dados.** Ele encontra `cpf = "123..."` no código. Ele não segue o dado pela aplicação para saber se ele foi para um log, para um bucket público ou para um terceiro.
- **Banco local de CVEs é curado e pequeno.** Para cobertura completa, instale o extra `[audit]`.
- **Checagem de CVE é só Python.** O ecossistema de dependências lido é o `pip` do ambiente atual.
- **Falsos positivos existem.** Um nome de variável `nome_completo` pode aparecer como achado; um e-mail de exemplo em documentação também. É por isso que existe o `.guardignore` — e é por isso que o padrão é *avisar*, não bloquear, a menos que você use `-c`.

## Licença

MIT — use, modifique e distribua, inclusive comercialmente. Veja [LICENSE](LICENSE).

Se o Guard te economizou tempo, a melhor contribuição é abrir uma issue com um falso positivo ou um padrão que faltou.
