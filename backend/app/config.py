import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("DATAVAULT_DATA_DIR", str(BASE_DIR)))
STORAGE_DIR = DATA_DIR / "secure_storage"
ORIGINALS_DIR = STORAGE_DIR / "originals"
MASKED_DIR = STORAGE_DIR / "masked"
TEMP_DIR = STORAGE_DIR / "temp"
KEYS_DIR = DATA_DIR / ".keys"

for d in (STORAGE_DIR, ORIGINALS_DIR, MASKED_DIR, TEMP_DIR, KEYS_DIR):
    d.mkdir(parents=True, exist_ok=True)


def _load_or_create_key(filename: str, num_bytes: int) -> bytes:
    """Load key from .keys/ (outside source code) or generate securely on first run."""
    key_file = KEYS_DIR / filename
    if key_file.exists():
        raw = key_file.read_text(encoding="utf-8").strip()
        return bytes.fromhex(raw)
    key = secrets.token_bytes(num_bytes)
    key_file.write_text(key.hex(), encoding="utf-8")
    return key


JWT_SECRET_KEY: str = os.getenv("DATAVAULT_JWT_SECRET") or _load_or_create_key("jwt.key", 32).hex()
JWT_ALGORITHM: str = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("DATAVAULT_TOKEN_EXPIRE_MIN", "120"))

# 256-bit AES-GCM master key for encryption at rest (stored separately from DB and source)
MASTER_AES_KEY: bytes = (
    bytes.fromhex(os.getenv("DATAVAULT_AES_KEY"))
    if os.getenv("DATAVAULT_AES_KEY")
    else _load_or_create_key("master_aes256.key", 32)
)

# HMAC key for non-reversible entity hashing
ENTITY_HMAC_KEY: bytes = _load_or_create_key("entity_hmac.key", 32)

DATABASE_URL: str = os.getenv(
    "DATAVAULT_DATABASE_URL",
    f"sqlite:///{(DATA_DIR / 'datavault.db').as_posix()}",
)

MAX_UPLOAD_SIZE_BYTES: int = 15 * 1024 * 1024  # 15 MB
ALLOWED_EXTENSIONS: set[str] = {".pdf", ".docx", ".jpg", ".jpeg", ".png"}

# Brute-force protection
MAX_FAILED_LOGINS: int = 5
LOCKOUT_MINUTES: int = 5
