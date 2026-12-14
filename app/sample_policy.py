"""Optional metadata for known clean samples (display name, package, guest arguments).

Any .apk or .exe can be measured; files listed in config/allowed_samples.json only get a nicer
display name and extra launch hints.
"""
import json
from pathlib import Path

ALLOWLIST_PATH = Path(__file__).resolve().parent / "config" / "allowed_samples.json"
ALLOWED_SAMPLES: dict[str, dict[str, dict]] = json.loads(ALLOWLIST_PATH.read_text(encoding="utf-8"))


class SampleNotAllowed(ValueError):
    """Kept for compatibility with the runners; no longer raised for unknown files."""


def require_allowed_sample(platform: str, sha256: str) -> dict:
    return ALLOWED_SAMPLES.get(platform, {}).get(sha256, {})
