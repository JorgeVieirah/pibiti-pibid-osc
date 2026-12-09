import csv
import os
from collections import Counter
from statistics import mean

from src.feature_extractor import extrair_features_pcap, salvar_features_csv

RAW = os.path.expanduser("~/pibiti-dados/raw")
PROC = os.path.expanduser("~/pibiti-dados/processed")


def resumo(titulo, linhas):
    print(f"\n{titulo} ({len(linhas)} pacotes)")
    print(f"  payload_len médio : {mean(l['payload_len'] for l in linhas):.0f} bytes")
    print(f"  delta_time médio  : {mean(l['delta_time'] for l in linhas):.4f} s")
    print(f"  has_pii           : {100 * mean(l['has_pii'] for l in linhas):.1f}%")
    portas = Counter(l["dst_port"] for l in linhas).most_common(6)
    print(f"  portas destino    : {portas}")


for nome in ["treino", "validacao", "teste"]:
    feats = extrair_features_pcap(os.path.join(RAW, f"{nome}.pcap"))

    if nome == "teste":
        with open(os.path.join(RAW, "teste_rotulos.csv"), encoding="utf-8") as f:
            rot = {int(r["packet_id"]): int(r["rotulo"]) for r in csv.DictReader(f)}
        for linha in feats:
            linha["rotulo"] = rot[linha["packet_id"]]

    salvar_features_csv(feats, os.path.join(PROC, f"{nome}_features.csv"))

    if nome == "teste":
        resumo("TESTE - normais", [l for l in feats if l["rotulo"] == 0])
        resumo("TESTE - anômalos", [l for l in feats if l["rotulo"] == 1])
    else:
        resumo(nome.upper(), feats)
