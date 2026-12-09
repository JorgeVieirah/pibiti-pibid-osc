# -*- coding: utf-8 -*-
"""Carrega os CSVs de features e prepara as entradas dos modelos."""
import os

import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler

# packet_id e timestamp (identificadores) e rotulo (gabarito) ficam de fora
COLUNAS_ENTRADA = [
    "delta_time", "frame_len", "protocol", "src_port",
    "dst_port", "tcp_flags", "payload_len", "has_pii",
]
PASTA = os.path.expanduser("~/pibiti-dados/processed")


def carregar(nome: str) -> pd.DataFrame:
    return pd.read_csv(os.path.join(PASTA, f"{nome}_features.csv"))


def preparar():
    """Devolve X_treino, X_val, X_teste, y_teste e o scaler (ajustado só no treino)."""
    treino, val, teste = carregar("treino"), carregar("validacao"), carregar("teste")
    scaler = StandardScaler().fit(treino[COLUNAS_ENTRADA])
    X_treino = scaler.transform(treino[COLUNAS_ENTRADA])
    X_val = scaler.transform(val[COLUNAS_ENTRADA])
    X_teste = scaler.transform(teste[COLUNAS_ENTRADA])
    y_teste = teste["rotulo"].to_numpy()
    return X_treino, X_val, X_teste, y_teste, scaler


if __name__ == "__main__":
    X_treino, X_val, X_teste, y_teste, _ = preparar()
    print("treino:", X_treino.shape, "| validação:", X_val.shape, "| teste:", X_teste.shape)
    tem_nan = any(np.isnan(x).any() for x in (X_treino, X_val, X_teste))
    print("NaN em algum conjunto:", tem_nan)
    print("média do treino (deve ser ~0):", np.round(X_treino.mean(axis=0), 3))

    df = pd.DataFrame(X_teste, columns=COLUNAS_ENTRADA)
    df["rotulo"] = y_teste
    print("\nMédia padronizada no teste, por grupo (0 = normal, 1 = anômalo):")
    print(df.groupby("rotulo").mean().round(2).T)
