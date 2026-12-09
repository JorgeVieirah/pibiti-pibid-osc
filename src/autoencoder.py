# -*- coding: utf-8 -*-
"""Autoencoder (PyTorch) treinado só com tráfego normal."""
import copy
import os

import joblib
import numpy as np
import pandas as pd
import torch
from torch import nn

try:
    from src.preprocessamento import preparar
except ModuleNotFoundError:
    from preprocessamento import preparar

PASTA_MODELOS = "models"
SEMENTE = 2026


class Autoencoder(nn.Module):
    def __init__(self, n_entradas: int = 8):
        super().__init__()
        self.codificador = nn.Sequential(
            nn.Linear(n_entradas, 16), nn.ReLU(),
            nn.Linear(16, 8), nn.ReLU(),
            nn.Linear(8, 4),
        )
        self.decodificador = nn.Sequential(
            nn.Linear(4, 8), nn.ReLU(),
            nn.Linear(8, 16), nn.ReLU(),
            nn.Linear(16, n_entradas),
        )

    def forward(self, x):
        return self.decodificador(self.codificador(x))


def erro_reconstrucao(modelo, X, dispositivo):
    """Erro quadrático médio de cada pacote: é a nota de anomalia."""
    modelo.eval()
    with torch.no_grad():
        x = torch.tensor(X, dtype=torch.float32, device=dispositivo)
        return ((modelo(x) - x) ** 2).mean(dim=1).cpu().numpy()


def treinar(X_treino, X_val, dispositivo, max_epocas=500, paciencia=20, lote=128, lr=1e-3):
    torch.manual_seed(SEMENTE)
    np.random.seed(SEMENTE)
    modelo = Autoencoder(X_treino.shape[1]).to(dispositivo)
    otimizador = torch.optim.Adam(modelo.parameters(), lr=lr)
    perda_fn = nn.MSELoss()
    dados = torch.tensor(X_treino, dtype=torch.float32, device=dispositivo)
    val = torch.tensor(X_val, dtype=torch.float32, device=dispositivo)
    gerador = torch.Generator().manual_seed(SEMENTE)

    historico, melhor, melhor_estado, sem_melhora = [], float("inf"), None, 0
    for epoca in range(1, max_epocas + 1):
        modelo.train()
        ordem = torch.randperm(len(dados), generator=gerador)
        soma = 0.0
        for i in range(0, len(dados), lote):
            idx = ordem[i:i + lote].to(dispositivo)
            lote_x = dados[idx]
            otimizador.zero_grad()
            perda = perda_fn(modelo(lote_x), lote_x)
            perda.backward()
            otimizador.step()
            soma += perda.item() * len(idx)
        perda_treino = soma / len(dados)

        modelo.eval()
        with torch.no_grad():
            perda_val = perda_fn(modelo(val), val).item()
        historico.append({"epoca": epoca, "perda_treino": perda_treino, "perda_val": perda_val})

        if perda_val < melhor - 1e-6:
            melhor, melhor_estado, sem_melhora = perda_val, copy.deepcopy(modelo.state_dict()), 0
        else:
            sem_melhora += 1
        if epoca == 1 or epoca % 10 == 0:
            print(f"época {epoca:3d} | treino {perda_treino:.4f} | validação {perda_val:.4f}")
        if sem_melhora >= paciencia:
            print(f"Parada antecipada na época {epoca} (melhor validação: {melhor:.4f})")
            break

    modelo.load_state_dict(melhor_estado)
    return modelo, pd.DataFrame(historico)


if __name__ == "__main__":
    X_treino, X_val, X_teste, y_teste, scaler = preparar()
    dispositivo = torch.device("cpu")
    modelo, historico = treinar(X_treino, X_val, dispositivo)

    os.makedirs(PASTA_MODELOS, exist_ok=True)
    torch.save(modelo.state_dict(), os.path.join(PASTA_MODELOS, "autoencoder.pt"))
    joblib.dump(scaler, os.path.join(PASTA_MODELOS, "scaler.joblib"))
    historico.to_csv(os.path.join(PASTA_MODELOS, "historico_treino.csv"), index=False)

    e_val = erro_reconstrucao(modelo, X_val, dispositivo)
    e_teste = erro_reconstrucao(modelo, X_teste, dispositivo)
    print("\nErro de reconstrução médio (por pacote):")
    print(f"  validação (normal) : {e_val.mean():.4f}")
    print(f"  teste - normais    : {e_teste[y_teste == 0].mean():.4f}")
    print(f"  teste - anômalos   : {e_teste[y_teste == 1].mean():.4f}")
    print("\nModelo, scaler e histórico salvos em models/")
