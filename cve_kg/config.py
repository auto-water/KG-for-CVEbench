"""Path and environment configuration for the CVE knowledge graph.

Secrets loaded from `.env` are never printed or logged by this module.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Final

try:  # python-dotenv is available in the target environment.
    from dotenv import dotenv_values
except Exception:  # pragma: no cover - fallback parser if dependency missing
    dotenv_values = None  # type: ignore[assignment]


_DEFAULT_ROOT = Path(__file__).resolve().parent.parent


def _env_path(name: str, default: Path) -> Path:
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    return Path(value.strip()).expanduser()


ROOT: Final[Path] = _env_path("CVE_KG_ROOT", _DEFAULT_ROOT)
REFERENCE_DIR: Final[Path] = ROOT / "reference"
CVE_LIST_PATH: Final[Path] = REFERENCE_DIR / "cve_id_list.txt"
DATA_DIR: Final[Path] = ROOT / "data"
RAW_DIR: Final[Path] = DATA_DIR / "raw"
DISTILLED_DIR: Final[Path] = DATA_DIR / "distilled"
REPORTS_DIR: Final[Path] = DATA_DIR / "reports"
DEFAULT_DB_PATH: Final[Path] = _env_path(
    "CVE_KG_DB_PATH", DATA_DIR / "cve_kg.sqlite"
)
_DEFAULT_ENV_CANDIDATE = (
    ROOT / ".env" if (ROOT / ".env").is_file() else ROOT.parent / ".env"
)
DEFAULT_ENV_PATH: Final[Path] = _env_path(
    "CVE_KG_ENV_PATH", _DEFAULT_ENV_CANDIDATE
)

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def load_cve_id_list(path: Path | str = CVE_LIST_PATH) -> list[str]:
    """Load and validate CVE IDs from a text file.

    Blank lines and `#` comments are ignored. IDs must match
    ``CVE-YYYY-NNNN+`` (where the numeric suffix has at least 4 digits).
    Duplicates are removed while preserving the first-seen order.
    """

    list_path = Path(path)
    seen: set[str] = set()
    result: list[str] = []
    with list_path.open("r", encoding="utf-8") as handle:
        for lineno, raw_line in enumerate(handle, start=1):
            # Strip inline comments as well as full-line comments.
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            if not _CVE_ID_RE.match(line):
                raise ValueError(
                    f"Invalid CVE ID {line!r} at {list_path}:{lineno}"
                )
            if line not in seen:
                seen.add(line)
                result.append(line)
    return result


def _parse_env_file_fallback(env_path: Path) -> dict[str, str]:
    """Minimal .env parser used only if python-dotenv is unavailable."""

    values: dict[str, str] = {}
    if not env_path.is_file():
        return values
    with env_path.open("r", encoding="utf-8") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[len("export ") :].strip()
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()
            if not key:
                continue
            if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
                quote = value[0]
                value = value[1:-1]
                if quote == '"':
                    value = (
                        value.replace("\\n", "\n")
                        .replace("\\t", "\t")
                        .replace('\\"', '"')
                        .replace("\\\\", "\\")
                    )
            values[key] = value
    return values


def load_env_config(env_path: Path | str = DEFAULT_ENV_PATH) -> dict[str, str]:
    """Load key/value pairs from a `.env` file without exposing secrets.

    The returned mapping may contain secrets and must not be printed or
    logged. Missing files yield an empty dict. This function does not mutate
    ``os.environ`` and performs no logging.
    """

    path = Path(env_path)
    if not path.is_file():
        return {}

    if dotenv_values is not None:
        raw_values = dotenv_values(dotenv_path=path)
        return {
            str(key): str(value)
            for key, value in raw_values.items()
            if key is not None and value is not None
        }

    return _parse_env_file_fallback(path)
