# -*- coding: utf-8 -*-
"""Regras de PII por regex, compartilhadas pelo parser e pelo extrator de features."""
import re


# 1. Padrões de Regex para PII Estruturadas
REGEX_PATTERNS = {
    "CPF": r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b|\b\d{11}\b",
    "EMAIL": r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b",
    "TELEFONE": r"(?<!\w)(?:(?:\+55\s?)?(?:\(\d{2}\)\s?|\d{2}\s)(?:9\d{4}|\d{4})[-\s]?\d{4}|(?:9\d{4}|\d{4})-\d{4})(?!\w)"
}


def cpf_valido(cpf: str) -> bool:
    """Confere os dois dígitos verificadores de um CPF de 11 dígitos."""
    numeros = re.sub(r"\D", "", cpf)
    if len(numeros) != 11 or numeros == numeros[0] * 11:
        return False
    for i in (9, 10):
        soma = sum(int(numeros[j]) * (i + 1 - j) for j in range(i))
        if (soma * 10 % 11) % 10 != int(numeros[i]):
            return False
    return True


def mascarar_cpf(match: "re.Match") -> str:
    """CPF com pontuação é sempre mascarado; 11 dígitos soltos só se forem um CPF válido."""
    texto = match.group()
    if re.search(r"\D", texto) or cpf_valido(texto):
        return "[MASCARADO: CPF]"
    return texto


def mascarar_por_regex(texto: str) -> str:
    """Passo A: aplica os padrões estruturados (CPF, e-mail, telefone)."""
    for tipo_pii, pattern in REGEX_PATTERNS.items():
        if tipo_pii == "CPF":
            texto = re.sub(pattern, mascarar_cpf, texto)
        else:
            texto = re.sub(pattern, f"[MASCARADO: {tipo_pii}]", texto)
    return texto


def contem_pii(payload_text: str) -> int:
    """Retorna 1 se o regex mascararia algo no texto (há PII estruturada), senão 0."""
    return int(mascarar_por_regex(payload_text) != payload_text)
