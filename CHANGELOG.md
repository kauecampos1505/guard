# Changelog

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).
O projeto segue [Versionamento Semântico](https://semver.org/lang/pt-BR/).

## [0.2.0] — 2026-11-26

### Adicionado

- Checagem de CVEs via OSV/PyPA (`pip-audit`) como fonte opcional, com fallback
  automático para o banco local quando não há rede ou o extra não está instalado.
- Flag `--offline` para ambientes sem acesso à internet.
- Saída SARIF para o GitHub Code Scanning.
- `.guardignore` e flag `-i/--ignore` para excluir caminhos.
- Relatório com a origem de cada CVE (banco local ou OSV).

### Alterado

- Pacote renomeado para `guard-compliance` e módulo para `guard_compliance`,
  evitando colisão do nome genérico `compliance` no `site-packages`.
- O projeto passa a ser distribuído sozinho; o roteador de ferramentas para LLMs
  locais saiu do pacote e vive em repositório separado.

### Corrigido

- Erro de tipo na formatação da tabela quando não havia achados.
- Falsos positivos em massa do detector de nome completo (2.393 ocorrências).

## [0.1.0]

- Primeira versão com detecção LGPD, GDPR e CCPA, banco local de CVEs e saída
  em tabela e JSON.
