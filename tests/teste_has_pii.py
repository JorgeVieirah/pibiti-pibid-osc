from src.feature_extractor import contem_pii

casos = [
    ("CPF formatado",        "CPF 123.456.789-09",     1),
    ("11 dígitos válidos",   "CPF 12345678909",        1),
    ("11 dígitos qualquer",  "Pedido 20261116123",     0),
    ("Telefone com DDD",     "tel (92) 99123-4567",    1),
    ("8 dígitos qualquer",   "protocolo 12345678",     0),
    ("E-mail",               "mail a@b.com",           1),
    ("Texto limpo",          "GET /index.html",        0),
]
for desc, texto, esperado in casos:
    obtido = contem_pii(texto)
    print("OK   " if obtido == esperado else "FALHA", desc, "->", obtido)
