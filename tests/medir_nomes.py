import random
import re
from collections import defaultdict
from faker import Faker
from src.pcap_parser import anonimizar_payload_texto

fake = Faker("pt_BR")
Faker.seed(11)
random.seed(11)

TITULOS = {"Sr.", "Sra.", "Srta.", "Dr.", "Dra."}
PARTICULAS = {"de", "da", "do", "das", "dos", "e"}


def telefone():
    return f"({random.choice([92, 11, 21, 85])}) 9{random.randint(1000, 9999)}-{random.randint(1000, 9999)}"


FORMATOS = {
    "formulario": lambda n: f"nome={n}&cpf={fake.cpf()}&telefone={telefone()}",
    "frase":      lambda n: f"O cliente {n} solicitou retorno pelo telefone {telefone()}.",
    "json":       lambda n: '{"usuario": "%s", "email": "%s"}' % (n, fake.email()),
    "saudacao":   lambda n: f"Olá, {n}! Seu pedido foi confirmado.",
}


def partes_do_nome(nome):
    return [t for t in nome.split()
            if t not in TITULOS and t.lower() not in PARTICULAS and len(t) > 2]


print("=== NOMES ===")
total_geral = defaultdict(int)
for formato, montar in FORMATOS.items():
    contagem = defaultdict(int)
    falhas = []
    for _ in range(75):
        nome = fake.name()
        texto = montar(nome)
        saida = anonimizar_payload_texto(texto)
        partes = partes_do_nome(nome)
        sobrou = [p for p in partes if re.search(rf"\b{re.escape(p)}\b", saida)]
        if not sobrou:
            categoria = "mascarado por inteiro"
        elif len(sobrou) < len(partes):
            categoria = "vazou parcialmente"
        else:
            categoria = "vazou tudo"
        contagem[categoria] += 1
        total_geral[categoria] += 1
        if sobrou and len(falhas) < 3:
            falhas.append((texto, saida))
    print(f"\n{formato}: " + " | ".join(f"{k}: {v}" for k, v in contagem.items()))
    for entrada, saida in falhas:
        print("   exemplo de falha:")
        print("     entrada:", entrada)
        print("     saída  :", saida)

print("\nTOTAL (300):", dict(total_geral))

print("\n=== TEXTOS LIMPOS ===")
MODELOS_LIMPOS = [
    "GET /index.html HTTP/1.1",
    "status=ok&codigo=200&tempo_ms={r}",
    "keepalive=1&sessao={r}",
    "POST /login HTTP/1.1 usuario_anonimo=1",
    "Conexao estabelecida na porta {p} com latencia de {r} ms",
    "erro 500 ao processar requisicao numero {r}",
]
alterados = []
for _ in range(100):
    t = random.choice(MODELOS_LIMPOS).format(r=random.randint(10, 99999), p=random.choice([80, 443, 8080]))
    s = anonimizar_payload_texto(t)
    if s != t:
        alterados.append((t, s))
print(f"alterados sem necessidade: {len(alterados)}/100")
for t, s in alterados[:5]:
    print("   ", t, "->", s)
