"""Testes para Technical Debt Score e AI Governance do Guard."""
import pytest
import re
from guard_compliance import (
    calculate_debt_score_from_file,
    calculate_overall_debt_score,
    detect_ai_generated_patterns,
    _deduplicate_ai_findings,
)


class TestCalculateDebtScoreFromFile:
    """Testes para calculate_debt_score_from_file."""

    def test_valid_python_file(self):
        """Deve calcular score de um arquivo Python válido."""
        # Cria um arquivo temporário com código simples
        import tempfile
        import os

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", delete=False, encoding="utf-8"
        ) as f:
            f.write("def hello():\n    return 'world'\n")
            tmpfile = f.name

        try:
            score = calculate_debt_score_from_file(tmpfile)
            # Arquivo simples deve ter score baixo (boa saúde)
            assert isinstance(score, int)
            assert 0 <= score <= 100
        finally:
            os.unlink(tmpfile)

    def test_nonexistent_file(self):
        """Deve retornar None para arquivo que não existe."""
        score = calculate_debt_score_from_file("/caminho/que/nao/existe.py")
        assert score is None

    def test_empty_file(self):
        """Deve lidar com arquivo vazio."""
        import tempfile
        import os

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", delete=False, encoding="utf-8"
        ) as f:
            f.write("")
            tmpfile = f.name

        try:
            score = calculate_debt_score_from_file(tmpfile)
            assert isinstance(score, int)
            assert 0 <= score <= 100
        finally:
            os.unlink(tmpfile)


class TestCalculateOverallDebtScore:
    """Testes para calculate_overall_debt_score."""

    def test_empty_findings(self):
        """Deve retornar None quando findings estiverem vazios."""
        score = calculate_overall_debt_score([])
        assert score is None

    def test_critical_findings(self):
        """Deve somar pontos para findings críticos."""
        findings = [{"sensitivity": "critical", "file": "test.py"}]
        score = calculate_overall_debt_score(findings)
        # 1 finding crítico = 25 pontos
        assert score == 25

    def test_mixed_findings(self):
        """Deve somar pontos mistos corretamente."""
        findings = [
            {"sensitivity": "critical", "file": "a.py"},
            {"sensitivity": "high", "file": "a.py"},  # mesmo arquivo = +5 penalty
            {"sensitivity": "low", "file": "b.py"},
        ]
        score = calculate_overall_debt_score(findings)
        # critical(25) + high(15) + low(3) + duplicate file(5) = 48
        assert score == 48

    def test_max_capped_at_100(self):
        """Deve ser capado no máximo 100."""
        # Muitos findings críticos
        findings = [
            {"sensitivity": "critical", "file": f"file{i}.py"}
            for i in range(10)  # 10 findings críticos = 250, mas deve ser capado em 100
        ]
        score = calculate_overall_debt_score(findings)
        assert score == 100


class TestDetectAIGeneratedPatterns:
    """Testes para detect_ai_generated_patterns."""

    def test_perfect_snake_case(self):
        """Deve detectar nomes snake_case perfeitos (3+ ocorrências)."""
        text = """
        user_name = 'test'
        db_name = 'mydb'
        api_name = 'myapi'
        config_name = 'myconfig'
        token_name = 'mytoken'
        """
        findings = detect_ai_generated_patterns(text)
        # Deve ter pelo menos 1 achado (5 nomes snake_case perfeitos)
        assert len(findings) >= 1

    def test_perfect_camel_case(self):
        """Deve detectar nomes camelCase perfeitos (3+ ocorrências)."""
        text = """
        userName = 'test'
        dbName = 'mydb'
        apiKey = 'mykey'
        firstName = 'John'
        lastName = 'Doe'
        """
        findings = detect_ai_generated_patterns(text)
        assert len(findings) >= 1

    def test_perfect_pascal_case(self):
        """Deve detectar nomes PascalCase perfeitos (3+ ocorrências)."""
        text = """
        UserName = 'test'
        DbName = 'mydb'
        ApiKey = 'mykey'
        FirstName = 'John'
        """
        findings = detect_ai_generated_patterns(text)
        assert len(findings) >= 1

    def test_email_validation_pattern(self):
        """Deve detectar padrões de validação de e-mail."""
        text = """
        def validate_email(email):
            import re
            pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
            return bool(re.match(pattern, email))

        def validate_password(password):
            import re
            pattern = r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*])[A-Za-z\d!@#$%^&*]{8,}$'
            return bool(re.match(pattern, password))
        """
        findings = detect_ai_generated_patterns(text)
        # Pelo menos 2 padrões de validação (email + password)
        assert len(findings) >= 2

    def test_bare_except(self):
        """Deve detectar bare except (2+ ocorrências)."""
        text = """
        try:
            data = func()
        except:
            pass

        try:
            vals = items()
        except:
            pass
        """
        findings = detect_ai_generated_patterns(text)
        assert len(findings) >= 1
        # Deve ser do tipo ia_bare_except
        assert any(f["type"] == "ia_error_bare_except" for f in findings)

    def test_ai_generated_comment(self):
        """Deve detectar comentários indicando código gerado por IA."""
        text = """
        # Copilot generated this function
        def calculate():
            pass
        """
        findings = detect_ai_generated_patterns(text)
        assert len(findings) >= 1
        assert any(f["type"] == "ia_generated_comment" for f in findings)


class TestDeduplicateAIFindings:
    """Testes para _deduplicate_ai_findings."""

    def test_same_type_same_description(self):
        """Deve remover deduplicação quando tipo e descrição são iguais."""
        findings = [
            {"type": "ia_snake_case", "description": "Teste description"},
            {"type": "ia_snake_case", "description": "Teste description"},  # idêntico
            {"type": "ia_snake_case", "description": "Outra description"},  # diferente
        ]
        kept = _deduplicate_ai_findings(findings)
        # Deve manter apenas 2 (remover o duplicado exato)
        assert len(kept) == 2

    def test_different_types_kept(self):
        """Deve manter findings de tipos diferentes."""
        findings = [
            {"type": "ia_snake_case", "description": "Snake case"},
            {"type": "ia_camel_case", "description": "Camel case"},
        ]
        kept = _deduplicate_ai_findings(findings)
        assert len(kept) == 2

    def test_no_duplicates(self):
        """Deve manter todos quando não há duplicatas."""
        findings = [
            {"type": "ia_snake_case", "description": "Snake case"},
            {"type": "ia_camel_case", "description": "Camel case"},
            {"type": "ia_pascal_case", "description": "Pascal case"},
        ]
        kept = _deduplicate_ai_findings(findings)
        assert len(kept) == 3