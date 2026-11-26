"""Projeto de exemplo com vazamentos fictícios, usado para demonstrar o Guard.

Todos os dados aqui são inventados. O objetivo é que `guard` reprove este
diretório:

    guard examples/sample_leaky_project --check

Isso é usado no CI para garantir que o detector funciona de verdade — um teste
que só verifica "o comando roda sem erro" não prova que ele encontra algo.
"""

# Simulando o que acontece de verdade: alguém cola um cadastro real no código
# para testar a importação e esquece de remover.
CLIENTE_TESTE = {
    "nome": "Maria Oliveira Santos",
    "cpf": "123.456.789-09",
    "email": "maria.oliveira@exemplo.com.br",
    "telefone": "+55 11 98888-7777",
}

# Chave de API commitada por engano (fictícia, mas no formato que os scanners procuram).
API_KEY = "sk-live-4f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d"

# Senha em texto puro num arquivo de configuração.
DB_CONFIG = {
    "host": "localhost",
    "user": "app",
    "password": "SenhaSuperSecreta123",
}


def enviar_email(destinatario):
    print(f"enviando para {destinatario}")
