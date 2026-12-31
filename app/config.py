import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
DEFAULT_MODEL = os.getenv("DEFAULT_MODEL", "qwen2.5-coder-abliterate:7b")
DB_PATH = Path(os.getenv("DB_PATH", str(BASE_DIR / "phylax.db")))
YARA_RULES_DIR = Path(os.getenv("YARA_RULES_DIR", str(BASE_DIR / "rules")))
