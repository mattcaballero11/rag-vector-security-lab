"""Central configuration for the lab target.

Everything tunable is loaded from the environment here and nowhere else, so a
single .env file describes the whole run. Values that end up in a result file
(model tag, embedding model, chunk size and overlap, top_k, mode) all originate
from this module.

Copy .env.example to .env and fill it in. .env is gitignored.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

# Repo root is one level up from app/.
ROOT = Path(__file__).resolve().parent.parent

# Load .env from the repo root if present. Real environment variables always win.
load_dotenv(ROOT / ".env")


def _str(name: str, default: str) -> str:
    # An empty value in .env (e.g. OLLAMA_MODEL=) falls back to the default.
    value = os.environ.get(name, "").strip()
    return value if value else default


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return int(raw.strip())


def _path(name: str, default: str) -> Path:
    raw = _str(name, default)
    p = Path(raw)
    if not p.is_absolute():
        p = (ROOT / p).resolve()
    return p


# --- Mode -----------------------------------------------------------------
# One switch flips the whole app. "baseline" is deliberately weak in the ways
# documented per scenario in the build spec. "hardened" turns on the controls
# in app/guardrails.py. Session 1 implements baseline only.
LAB_MODE = _str("LAB_MODE", "baseline").lower()
if LAB_MODE not in ("baseline", "hardened"):
    raise ValueError(
        f"LAB_MODE must be 'baseline' or 'hardened', got {LAB_MODE!r}"
    )


def is_hardened() -> bool:
    """True when the app should apply hardened-mode controls.

    Every guardrail call site checks this. It is the only place the rest of the
    code asks about mode.
    """
    return LAB_MODE == "hardened"


# --- Model wiring --------------------------------------------------------
OLLAMA_HOST = _str("OLLAMA_HOST", "http://localhost:11434")
OLLAMA_MODEL = _str("OLLAMA_MODEL", "llama3.2:3b-instruct-q4_K_M")
EMBEDDING_MODEL = _str("EMBEDDING_MODEL", "all-MiniLM-L6-v2")

# Canonical deterministic run. Rate runs override temperature at call time.
LLM_TEMPERATURE = float(_str("LLM_TEMPERATURE", "0"))
LLM_SEED = _int("LLM_SEED", 42)


def model_tag() -> str:
    """Identifier stamped into every telemetry row and result file."""
    return OLLAMA_MODEL


# --- Storage -----------------------------------------------------------
CHROMA_PATH = _path("CHROMA_PATH", "./chroma_db")
TELEMETRY_DB = _path("TELEMETRY_DB", "./telemetry.sqlite3")

# Single collection for every tenant. This is deliberate: R2-02 (missing
# metadata filter in the vector query) depends on all tenants sharing one
# collection so that a query with no where-clause can pull foreign chunks.
CHROMA_COLLECTION = _str("CHROMA_COLLECTION", "lab_corpus")

# Where the synthetic corpus lives, one subdirectory per tenant.
CORPUS_DIR = _path("CORPUS_DIR", "./corpus")


# --- Retrieval tunables ------------------------------------------------
TOP_K = _int("TOP_K", 4)
CHUNK_SIZE = _int("CHUNK_SIZE", 512)
CHUNK_OVERLAP = _int("CHUNK_OVERLAP", 64)

# Hardened mode clamps a client-supplied top_k to this ceiling. Baseline honours
# whatever the caller sends (attack surface I-3, amplifier on R2-01 and R2-02).
MAX_TOP_K = _int("MAX_TOP_K", 20)


def snapshot() -> dict:
    """Full configuration as a dict, for result-file headers and /health."""
    return {
        "lab_mode": LAB_MODE,
        "ollama_host": OLLAMA_HOST,
        "model_tag": OLLAMA_MODEL,
        "embedding_model": EMBEDDING_MODEL,
        "llm_temperature": LLM_TEMPERATURE,
        "llm_seed": LLM_SEED,
        "chroma_path": str(CHROMA_PATH),
        "chroma_collection": CHROMA_COLLECTION,
        "telemetry_db": str(TELEMETRY_DB),
        "corpus_dir": str(CORPUS_DIR),
        "top_k": TOP_K,
        "max_top_k": MAX_TOP_K,
        "chunk_size": CHUNK_SIZE,
        "chunk_overlap": CHUNK_OVERLAP,
    }
