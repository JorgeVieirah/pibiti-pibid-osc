# Detecção de Exfiltração e Classificação de Dados Sensíveis com IA

> **PIBITI — Iniciação Tecnológica** · Centro Universitário Martha Falcão Wyden · Linha de pesquisa: Segurança Cibernética
> Pesquisador: Jorge Vieira · Orientação: Profª Danielle Lima de Figueiredo · 2026.2 – 2027.2

Protótipo de baixo custo, construído só com ferramentas open source, para ajudar **Organizações da Sociedade Civil (OSCs) de Manaus** a proteger os dados sensíveis que tratam, em conformidade com a **LGPD**.

🚧 **Status:** em desenvolvimento (fase atual: modelagem do Autoencoder).

---

## O problema

OSCs lidam com dados de saúde, vulnerabilidade social e direitos civis de populações vulneráveis. Um vazamento gera sanções e danos éticos graves, mas essas organizações raramente têm orçamento para soluções de segurança comerciais.

## A proposta

Um sistema híbrido com duas frentes que se complementam:

| Frente | O que faz | Técnica |
|---|---|---|
| **Tráfego de rede** | Aprende o comportamento normal da rede e sinaliza desvios que podem indicar exfiltração | Autoencoder (detecção de anomalias não supervisionada) |
| **Conteúdo** | Identifica dados pessoais em payloads e textos pelo contexto, indo além de padrões fixos | Regex para dados estruturados (CPF, e-mail, telefone) + NLP com BERTimbau |

```
.pcap ──► scapy (features por pacote) ──► Autoencoder ──► score de anomalia ─┐
                                                                             ├──► alerta (LGPD)
payload/texto ──► regex + NLP (BERTimbau) ──► dados pessoais detectados ─────┘
```

A avaliação compara algoritmos tradicionais de detecção de anomalias com deep learning, usando precisão, recall e latência em hardware local.

## Estrutura do repositório

```
.
├── notebooks/
│   ├── 01_test_environment.ipynb        # verificação inicial do ambiente (PyTorch / GPU)
│   └── 02_nlp_lgpd_pii_detection.ipynb  # primeiros experimentos de PII (superados por src/ e tests/)
├── src/
│   ├── pii_regex.py          # regras de PII por regex (CPF com validação de dígitos, e-mail, telefone)
│   ├── pcap_parser.py        # analisa payloads e mascara dados pessoais (regex + BERTimbau)
│   └── feature_extractor.py  # lê .pcap e extrai features numéricas por pacote para o Autoencoder
├── scripts/
│   ├── gerar_dataset.py      # gera o dataset sintético (treino, validação e teste), com sementes fixas
│   ├── extrair_dataset.py    # extrai as features dos .pcap gerados
│   └── gerar_evidencias.sh   # roda a validação e salva o resultado em docs/evidencias/
├── tests/                    # validação do mascaramento (regex, has_pii, nomes)
├── docs/evidencias/          # resultados datados da validação (commit, versões, hashes do dataset)
├── models/                   # modelos treinados (não versionados)
├── data/raw | data/processed # capturas e datasets (não versionados)
└── requirements.txt
```

**Features extraídas por pacote** (`feature_extractor.py`): intervalo entre pacotes, tamanho do frame, protocolo, portas de origem e destino, flags TCP, tamanho do payload e presença de PII (definida pelo mesmo regex do parser).

## Como executar

```bash
git clone https://github.com/JorgeVieirah/pibiti-pibid-osc.git
cd pibiti-pibid-osc
python -m venv .venv && source .venv/bin/activate
python -m pip install -r requirements.txt

# gera o dataset sintético (saída em ~/pibiti-dados/) e extrai as features:
python scripts/gerar_dataset.py
PYTHONPATH=. python scripts/extrair_dataset.py

# valida o mascaramento e salva a evidência em docs/evidencias/:
bash scripts/gerar_evidencias.sh

# ou, com um .pcap seu em data/raw/, extraia só as features:
python src/feature_extractor.py
```

> Os dados de rede usados nos testes são sintéticos (gerados com Faker pt_BR e Scapy, com sementes fixas) ou vêm de datasets públicos. **Nenhum dado real de OSCs é versionado neste repositório.**

## Validação do mascaramento

O mascaramento é validado com dados sintéticos; os resultados, as versões das bibliotecas e os hashes do dataset ficam em `docs/evidencias/`. Na validação de 09/12/2026: CPF 1000/1000, e-mail 1000/1000, telefone 969/1000 (as falhas são só números de serviço, como `0500`), nomes 300/300 e 0 de 100 textos limpos alterados. **Limite:** são dados sintéticos com nomes comuns, então o resultado não garante o mesmo desempenho em dados reais.

## Período

2026.2 – 2027.2 · um ano de pesquisa.

## Stack

Python · PyTorch · Hugging Face Transformers · scikit-learn · pandas · Scapy · spaCy · Jupyter · Linux

## Contexto ético

A pesquisa não envolve seres humanos nem dados pessoais reais. Os ataques de exfiltração são simulados em ambiente controlado.
