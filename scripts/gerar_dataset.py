import csv
import os
import random
import string

from faker import Faker
from scapy.all import IP, TCP, UDP, Raw, wrpcap

fake = Faker("pt_BR")
Faker.seed(2026)
random.seed(2026)

SAIDA = os.path.expanduser("~/pibiti-dados/raw")
os.makedirs(SAIDA, exist_ok=True)


def telefone():
    ddd = random.choice([92, 11, 21, 85])
    return f"({ddd}) 9{random.randint(1000, 9999)}-{random.randint(1000, 9999)}"


def registro_pii():
    return f"nome={fake.name()}&cpf={fake.cpf()}&telefone={telefone()}&email={fake.email()}"


def enchimento(n):
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=max(n, 1)))


def payload_normal():
    if random.random() < 0.08:
        return registro_pii()
    alvo = random.randint(50, 500)
    base = random.choice([
        "GET /index.html HTTP/1.1 ",
        "POST /api/v1/dados HTTP/1.1 ",
        "status=ok&codigo=200 ",
        "keepalive=1 ",
    ])
    return base + "dado=" + enchimento(alvo - len(base) - 5)


def payload_anomalo():
    alvo = random.randint(1000, 1400)
    if random.random() < 0.7:
        texto = ""
        while len(texto) < alvo:
            texto += registro_pii() + ";"
        return texto[:alvo]
    return "dados=" + enchimento(alvo - 6)


def montar(payload, porta_destino, instante, udp=False, flags="PA"):
    ip = IP(src=f"10.0.0.{random.randint(2, 50)}", dst=f"10.0.1.{random.randint(2, 20)}")
    porta_origem = random.randint(32768, 60999)
    if udp:
        camada = UDP(sport=porta_origem, dport=porta_destino)
    else:
        camada = TCP(sport=porta_origem, dport=porta_destino, flags=flags)
    pkt = ip / camada / Raw(load=payload.encode("utf-8"))
    pkt.time = instante
    return pkt


def pacote_normal(instante):
    porta = random.choices([80, 443, 8080, 53], weights=[35, 40, 15, 10])[0]
    flags = random.choice(["PA"] * 8 + ["A"] * 2)
    return montar(payload_normal(), porta, instante, udp=(porta == 53), flags=flags)


def pacote_anomalo(instante):
    porta = random.choice([4444, 9001, 8081, 1337, 6667])
    return montar(payload_anomalo(), porta, instante, flags="PA")


def delta_normal():
    return max(random.expovariate(5), 0.01)


def delta_anomalo():
    return random.uniform(0.0005, 0.005)


def gerar_normais(n, t0):
    pacotes, t = [], t0
    for _ in range(n):
        t += delta_normal()
        pacotes.append(pacote_normal(t))
    return pacotes, t


def gerar_misto(n_normal, n_anomalo, t0):
    rajadas, restante = [], n_anomalo
    while restante > 0:
        k = min(random.randint(20, 50), restante)
        rajadas.append(k)
        restante -= k

    base, resto = divmod(n_normal, len(rajadas))
    pacotes, rotulos, t = [], [], t0
    for i, k in enumerate(rajadas):
        antes = base + (1 if i < resto else 0)
        for _ in range(antes):
            t += delta_normal()
            pacotes.append(pacote_normal(t))
            rotulos.append(0)
        for _ in range(k):
            t += delta_anomalo()
            pacotes.append(pacote_anomalo(t))
            rotulos.append(1)
    return pacotes, rotulos


T0 = 1_700_000_000.0
treino, fim = gerar_normais(6000, T0)
validacao, fim = gerar_normais(1000, fim + 60)
teste, rotulos = gerar_misto(1000, 1000, fim + 60)

wrpcap(os.path.join(SAIDA, "treino.pcap"), treino)
wrpcap(os.path.join(SAIDA, "validacao.pcap"), validacao)
wrpcap(os.path.join(SAIDA, "teste.pcap"), teste)

with open(os.path.join(SAIDA, "teste_rotulos.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["packet_id", "rotulo"])
    for i, r in enumerate(rotulos):
        w.writerow([i + 1, r])

print(f"treino.pcap   : {len(treino)} pacotes")
print(f"validacao.pcap: {len(validacao)} pacotes")
print(f"teste.pcap    : {len(teste)} pacotes ({sum(rotulos)} anômalos)")
print("Gerado em:", SAIDA)
