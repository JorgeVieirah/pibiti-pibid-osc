import re
from src.pcap_parser import mascarar_por_regex

# (descrição, texto, deve ser mascarado?)
casos = [
    ("CPF formatado",                  "CPF 123.456.789-09",       True),
    ("CPF sem pontuação",              "CPF 12345678909",          True),
    ("11 dígitos que não é CPF",       "Pedido número 20261116123", False),
    ("Telefone (DDD) com parênteses",  "tel (92) 99123-4567",      True),
    ("Telefone DDD sem parênteses",    "tel 92 99123-4567",        True),
    ("Telefone com +55",               "tel +55 92 99123-4567",    True),
    ("Telefone fixo",                  "tel (92) 3234-5678",       True),
    ("Data ISO",                       "data 2026-11-16",          False),
    ("Porta e status",                 "porta 8080 status 200",    False),
    ("Endereço IP",                    "ip 192.168.0.10",          False),
    ("Número qualquer de 8 dígitos",   "protocolo 12345678",       False),
    ("Telefone sem DDD com traço",     "tel 99123-4567",           True),
    ("Telefone (DDD) sem separador",   "tel (92)991234567",        True),
    ("Dois números de 4 dígitos",      "anos 2026 2027",           False),
    ("Timestamp de 10 dígitos",        "ts 1700000000",            False),
]

for descricao, texto, esperado in casos:
    saida = mascarar_por_regex(texto)
    mascarou = "[MASCARADO" in saida
    sobrou_parenteses = "([MASCARADO" in saida
    ok = (mascarou == esperado) and not sobrou_parenteses
    print(("OK    " if ok else "FALHA ") + descricao)
    print("       entrada :", texto)
    print("       saída   :", saida)
