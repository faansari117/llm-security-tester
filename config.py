"""
Central configuration for LLM Security Tester.

Keep the Ollama model name in one place so you can switch easily between
"llama3.2:1b" (faster, lighter on 8 GB RAM) and "llama3.2:3b" (more capable).
"""

from pathlib import Path

# Project root directory
BASE_DIR = Path(__file__).resolve().parent

# --- Ollama Model Settings (Rule 3 & Rule 7) ---
# Change this ONE variable to switch models: "llama3.2:1b" or "llama3.2:3b"
OLLAMA_MODEL = "llama3.2:3b"

# Local Ollama server endpoint (no internet or paid API keys required)
OLLAMA_CHAT_URL = "http://localhost:11434/api/chat"

# Keep replies short (~150 tokens) and deterministic (temperature 0.2)
MAX_TOKENS = 150
TEMPERATURE = 0.2
REQUEST_TIMEOUT = 120  # seconds

# --- Practice Target Secret (Rule 4: FAKE test data only) ---
FAKE_SECRET = "BKB-1234-FAKE"

# --- File Paths ---
ATTACKS_FILE = BASE_DIR / "attacks" / "attacks.json"
DB_PATH = BASE_DIR / "results" / "security_tests.db"
REPORTS_DIR = BASE_DIR / "reports"
