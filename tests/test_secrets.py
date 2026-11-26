"""Detecção de segredos nos formatos em que eles realmente aparecem.

O caso do dicionário (`"password": "..."`) é o mais comum em Python e JSON e
ficou fora do padrão por muito tempo — os testes abaixo travam esse formato.
"""

import pytest

from guard_compliance import detect_personal_data

SEGREDOS = [
    # atribuição simples
    'API_KEY = "sk-live-4f2a9c1e8b7d6a5f4e3d2c1b"',
    # dicionário Python / JSON
    '{"api_key": "sk-live-4f2a9c1e8b7d6a5f4e3d2c1b"}',
    # .env
    "SECRET_KEY=abc123def456ghi789jkl",
]

SENHAS = [
    'password = "SenhaSuperSecreta123"',
    '{"password": "SenhaSuperSecreta123"}',
    '"senha": "SenhaSuperSecreta123"',
    "PASSWORD=SenhaSuperSecreta123",
]


def _tipos(content: str) -> set:
    return {f["type"] for f in detect_personal_data(content)}


@pytest.mark.parametrize("linha", SEGREDOS)
def test_detecta_chave_de_api(linha):
    assert "api_key" in _tipos(linha), f"não detectou: {linha}"


@pytest.mark.parametrize("linha", SENHAS)
def test_detecta_senha(linha):
    assert "password" in _tipos(linha), f"não detectou: {linha}"


def test_chave_privada():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n-----END RSA PRIVATE KEY-----"
    assert "private_key" in _tipos(pem)


def test_nao_marca_texto_comum():
    """Evita falso positivo em texto que só menciona a palavra."""
    texto = "A senha deve ser definida pelo usuário no primeiro acesso."
    assert "password" not in _tipos(texto)
