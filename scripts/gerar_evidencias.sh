#!/usr/bin/env bash
# Gera o arquivo de evidência da validação do mascaramento e do dataset.
# Rodar da raiz do repositório, com a .venv ativa:  bash scripts/gerar_evidencias.sh
set -u
cd "$(dirname "$0")/.." || exit 1

DATA=$(date +%Y-%m-%d)
SAIDA="docs/evidencias/validacao-${DATA}.txt"
mkdir -p docs/evidencias
FILTRO='Loading weights|unauthenticated'

hashes() { (cd ~/pibiti-dados && sha256sum raw/*.pcap raw/*.csv processed/*.csv 2>/dev/null); }
run() { echo; echo "--- $1 ---"; shift; "$@" 2>&1 | grep -v -E "$FILTRO"; }

{
echo "=== EVIDENCIA DE VALIDACAO DO MASCARAMENTO E DO DATASET ==="
echo "Data/hora : $(date '+%Y-%m-%d %H:%M:%S %Z')"
echo "Commit    : $(git rev-parse HEAD)"
ALT=$(git status --short --untracked-files=all | grep -v " docs/evidencias/")
echo "Alteracoes nao comitadas: ${ALT:-nenhuma}"
echo "Python    : $(python --version 2>&1)"
echo "Pacotes   :"
python -m pip freeze 2>/dev/null | grep -i -E "^(faker|scapy|transformers|torch|numpy)==" | sed 's/^/   /'
echo "Modelo NER: liaad/NER_harem_bert-base-portuguese-cased (aggregation_strategy=simple)"
echo "Sementes  : Faker.seed e random.seed fixas nos scripts de scripts/ e tests/"

run "tests/teste_regex.py" env PYTHONPATH=. python tests/teste_regex.py
run "tests/teste_has_pii.py" env PYTHONPATH=. python tests/teste_has_pii.py
run "tests/medir_regex.py (1000 amostras por tipo)" env PYTHONPATH=. python tests/medir_regex.py
run "tests/medir_nomes.py (300 nomes, 100 textos limpos)" env PYTHONPATH=. python tests/medir_nomes.py

ANTES=$(hashes)
run "scripts/gerar_dataset.py (regeneracao do dataset)" python scripts/gerar_dataset.py
run "scripts/extrair_dataset.py (features e resumo)" env PYTHONPATH=. python scripts/extrair_dataset.py
DEPOIS=$(hashes)

echo; echo "--- SHA-256 do dataset apos a regeneracao ---"
echo "$DEPOIS"
if [ "$ANTES" = "$DEPOIS" ]; then
  echo "REPRODUTIBILIDADE: dataset regenerado identico ao anterior"
else
  echo "REPRODUTIBILIDADE: DIFERENTE do anterior"
fi
} 2>&1 | tee "$SAIDA"
