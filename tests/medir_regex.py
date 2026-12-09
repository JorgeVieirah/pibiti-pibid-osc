import re
from collections import Counter
from faker import Faker
from src.pcap_parser import mascarar_por_regex

fake = Faker("pt_BR")
Faker.seed(1)

tipos = [
    ("CPF", fake.cpf),
    ("TELEFONE", fake.phone_number),
    ("EMAIL", fake.email),
]

for marca, gerar in tipos:
    total = 1000
    formatos_falhos = Counter()
    for _ in range(total):
        valor = gerar()
        saida = mascarar_por_regex(f"contato: {valor}")
        if saida != f"contato: [MASCARADO: {marca}]":
            formatos_falhos[re.sub(r"\d", "9", valor)] += 1
    ok = total - sum(formatos_falhos.values())
    print(f"\n{marca}: {ok}/{total} mascarados por inteiro")
    for formato, qtd in formatos_falhos.most_common(8):
        print(f"   falhou {qtd:4d}x  formato: {formato}")
