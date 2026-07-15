"""
Safely generate local production secrets without printing them.

Usage from the project folder:

    python generate_production_secrets.py --write

The script creates .env.production from .env.example when needed, then updates
FLASK_SECRET_KEY and ENCRYPTION_KEY when they are missing/placeholders or when
--force is provided. Secret values are never printed to stdout.
"""
from __future__ import annotations

import argparse
import re
import secrets
from pathlib import Path

from cryptography.fernet import Fernet


ROOT = Path(__file__).resolve().parent
ENV_PATH = ROOT / ".env.production"
EXAMPLE_ENV_PATH = ROOT / ".env.example"
PLACEHOLDER_RE = re.compile(r"(CHANGE_ME|GENERATE_WITH|<.*>|your_secret|change_me)", re.IGNORECASE)


def _load_or_create_env_lines(path: Path) -> tuple[list[str], str]:
    if path.exists():
        return path.read_text(encoding="utf-8").splitlines(), "existing"
    if not EXAMPLE_ENV_PATH.exists():
        raise SystemExit(".env.production wurde nicht gefunden und .env.example fehlt als Vorlage.")
    path.write_text(EXAMPLE_ENV_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    return path.read_text(encoding="utf-8").splitlines(), "created_from_example"


def _value_is_missing_or_placeholder(value: str) -> bool:
    return not value.strip() or bool(PLACEHOLDER_RE.search(value.strip()))


def _replace_env_value(lines: list[str], key: str, value: str, force: bool) -> tuple[list[str], str]:
    prefix = f"{key}="
    for index, line in enumerate(lines):
        if not line.startswith(prefix):
            continue
        current = line[len(prefix):]
        if _value_is_missing_or_placeholder(current):
            lines[index] = f"{prefix}{value}"
            return lines, "updated"
        if force:
            lines[index] = f"{prefix}{value}"
            return lines, "rotated"
        return lines, "kept"
    lines.append(f"{prefix}{value}")
    return lines, "added"


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate .env.production secrets without printing secret values.")
    parser.add_argument("--write", action="store_true", help="Write generated secrets to .env.production.")
    parser.add_argument("--force", action="store_true", help="Rotate existing non-placeholder values as well.")
    args = parser.parse_args()

    if not args.write:
        print("DRY_RUN: no files changed. Run with --write to update .env.production.")
        return 0

    lines, env_status = _load_or_create_env_lines(ENV_PATH)
    lines, flask_status = _replace_env_value(lines, "FLASK_SECRET_KEY", secrets.token_hex(64), args.force)
    lines, encryption_status = _replace_env_value(lines, "ENCRYPTION_KEY", Fernet.generate_key().decode(), args.force)
    ENV_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"ENV_FILE={env_status}")
    print(f"FLASK_SECRET_KEY={flask_status}")
    print(f"ENCRYPTION_KEY={encryption_status}")
    print("DONE: secret values were written but not printed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
