import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent

# Universal OpenAI-compatible LLM settings
# Examples:
#   Ollama:     http://localhost:11434/v1  (API key: "ollama")
#   LM Studio:  http://localhost:1234/v1   (API key: "lm-studio")
#   OpenRouter: https://openrouter.ai/api/v1
#   OpenAI:     https://api.openai.com/v1
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "http://localhost:11434/v1").rstrip("/")
LLM_API_KEY = os.getenv("LLM_API_KEY", "ollama")
DEFAULT_MODEL = os.getenv("DEFAULT_MODEL", "qwen2.5-coder-abliterate:7b")

DB_PATH = Path(os.getenv("DB_PATH", str(BASE_DIR / "phylax.db")))
YARA_RULES_DIR = Path(os.getenv("YARA_RULES_DIR", str(BASE_DIR / "rules")))
