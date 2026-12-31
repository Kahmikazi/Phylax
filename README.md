# Phylax

> **AI-Assisted Defensive Malware Triage Platform**

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![LLM](https://img.shields.io/badge/Inference-OpenAI--Compatible-000000?style=flat-square)](#supported-llm-backends)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)](LICENSE)

**Phylax** (Greek: *guardian / watcher*) is a lightweight, self-hosted defensive triage platform built for isolated homelabs and blue-team workflows. It combines deterministic **YARA** rule matching with **plug-and-play AI inference** to analyze suspicious artifacts, extract Indicators of Compromise (IOCs), and generate structured Markdown incident reports.

Powered by a **universal OpenAI-compatible LLM client**, Phylax works offline against local backends (Ollama, LM Studio, vLLM, llama.cpp) or with any remote OpenAI-compatible API endpoint simply by updating your `.env` file.

---

## Core Features

* **Universal LLM Backend:** Uses a single OpenAI-compatible client (`app/services/llm_client.py`) to swap between **Ollama**, **LM Studio**, **vLLM**, **llama.cpp**, or external OpenAI-compatible APIs without code changes.
* **Deterministic + AI Triage:** Pairs static artifact collection and **YARA** signature scanning with LLM-assisted contextual reasoning so alerts stay grounded in observable evidence.
* **Lightweight Reactive UI:** Built with **Jinja2**, **HTMX**, and **Tailwind CSS**—no heavy Node/SPA build chain required. Includes live case polling, one-click IOC copying, and clean case detail views.
* **Zero-Dependency Persistence:** Stores case history, scan metadata, extracted IOCs, and triage verdicts locally in **SQLite**.
* **One-Click Reporting:** Exports complete triage cases directly to **Markdown** for lab notes, tickets, or documentation.

---

## Architecture

```text
[ Artifact / Suspicious Sample ]
               │
               ▼
┌────────────────────────────────────┐
│  Collector & Static Analysis       │  (collector/)
│  Hashing, metadata, strings, YARA  │  (rules/)
└──────────────────┬─────────────────┘
                   │
                   ▼
┌────────────────────────────────────┐
│  Phylax Core (FastAPI + SQLite)    │  (app/)
│  Case queue, IOC parser, REST API  │
└──────────┬──────────────────┬──────┘
           │                  │
           ▼                  ▼
┌───────────────────┐  ┌─────────────────────────────┐
│  Universal LLM    │  │  Web UI (HTMX + Tailwind)   │
│  Client           │  │  Dashboard & Case Polling   │
│  (OpenAI-compat.) │  └─────────────────────────────┘
└─────────┬─────────┘
          │
          ▼
   Ollama · LM Studio · vLLM · llama.cpp · OpenAI-compatible API
```

---

## Repository Layout

```text
Phylax/
├── app/
│   ├── config.py              # Environment & LLM endpoint configuration
│   ├── database.py            # SQLite connection and schema initialization
│   ├── schemas.py             # Pydantic models for cases, IOCs, and verdicts
│   ├── services/
│   │   └── llm_client.py      # Universal OpenAI-compatible async LLM client
│   ├── templates/
│   │   ├── base.html          # Shared layout (HTMX + Tailwind)
│   │   ├── dashboard.html     # Active triage queue & live polling
│   │   └── case_detail.html   # IOC copy, YARA hits, AI analysis, MD export
│   └── main.py                # FastAPI entrypoint, background triage, health checks
├── collector/                 # Artifact ingestion & static preprocessing
├── rules/                     # Local YARA detection rules
├── .env.example               # Sample configuration for LLM backends
├── requirements.txt           # Python dependencies
└── README.md
```

---

## Supported LLM Backends

Any server exposing an OpenAI-compatible `/v1/chat/completions` endpoint works out of the box:

| Backend | Example `LLM_BASE_URL` | `LLM_API_KEY` |
| :--- | :--- | :--- |
| **Ollama** | `http://127.0.0.1:11434/v1` | `ollama` |
| **LM Studio** | `http://127.0.0.1:1234/v1` | `lm-studio` |
| **vLLM / llama.cpp** | `http://127.0.0.1:8000/v1` | *(optional / as configured)* |
| **OpenAI-Compatible API** | `https://api.example.com/v1` | Your provider API key |

---

## Quick Start

### 1. Clone & Set Up Environment
```bash
git clone [https://github.com/Kahmikazi/Phylax.git](https://github.com/Kahmikazi/Phylax.git)
cd Phylax

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure Your LLM Backend
```bash
cp .env.example .env
```

Edit `.env` to match your provider (example using local Ollama):
```env
LLM_BASE_URL=[http://127.0.0.1:11434/v1](http://127.0.0.1:11434/v1)
LLM_API_KEY=ollama
LLM_MODEL=qwen2.5-coder:7b
PHYLAX_DB_PATH=./phylax.db
```

### 3. Run the Server
```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```
Open `http://127.0.0.1:8000` in your browser to access the Phylax dashboard.

---

## Security & Isolation Notice

Phylax is strictly a **defensive triage tool** intended for isolated lab environments, authorized incident response, and educational research. Always detonate or handle untrusted malware samples inside properly isolated virtual machines with no outbound routing, and avoid sending sensitive telemetry to third-party cloud LLM endpoints.

---

## License

Released under the [MIT License](LICENSE).