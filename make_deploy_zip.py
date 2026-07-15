"""
make_deploy_zip.py - create a clean deployment ZIP
=================================================
Run from the project folder:

    python make_deploy_zip.py

deploy_clean.zip contains only files that belong on the server.

Excluded automatically:
  .env, *.bak, instance/, scratch/, tests/, __pycache__/, .pytest_cache/,
  *.pyc, *.db, *.sqlite, *.log, .git/, export_*.json, venv/, ...
"""
import pathlib
import re
import sys
import zipfile


ROOT = pathlib.Path(__file__).parent.resolve()
OUTPUT = ROOT / "deploy_clean.zip"

# Directories skipped completely.
SKIP_DIRS = {
    "scratch", "__pycache__", ".pytest_cache",
    "instance", ".git", "venv", ".venv", "env",
    "node_modules", ".idea", ".vscode", "tests",
    # Skip any nested 'email system' directory that may appear when old ZIPs are extracted here
    "email system",
}

# Individual filenames skipped.
SKIP_FILES = {
    ".env", ".env.production", ".gitignore", "app.py.bak", "make_deploy_zip.py",
    "deploy_clean.zip", "pytest.ini", "test_app.py",
    "setup_autostart.bat", "start.bat",
    "start_background.bat", "start_silent.vbs",
}

# File suffixes skipped.
SKIP_SUFFIXES = {
    ".pyc", ".pyo", ".pyd",
    ".bak", ".tmp",
    ".db", ".sqlite", ".sqlite3",
    ".log",
}

# Filename prefixes skipped.
SKIP_PREFIXES = ("export_", "pytest_", "pytest_final", "test_", "verify_")

# Template files that must never be in a production ZIP (dev-only pages).
SKIP_TEMPLATES = {"dev_admin.html"}

REQUIRED_IN_ZIP = {
    "app.py",
    "requirements.txt",
    "generate_production_secrets.py",
    "Procfile",
    "runtime.txt",
    ".env.example",
    "GO_LIVE_CHECKLIST.md",
    "LIVE_HOSTING_SETUP.md",
    "LIVE_ACCEPTANCE_PROTOCOL.md",
    "LIVE_EXTERNAL_TEST_PACKET.md",
    "DSGVO_BETRIEBSANLEITUNG.md",
    "FINAL_CUSTOMER_READINESS_AUDIT.md",
}

FORBIDDEN_IN_ZIP = {
    ".env",
    ".env.production",
    ".gitignore",
    "test_app.py",
    "app.py.bak",
    "make_deploy_zip.py",
    "deploy_clean.zip",
    "dev_admin.html",
}

SECRET_PATTERNS = (
    # Require ≥20 chars after prefix to avoid false positives on documentation placeholders
    re.compile(r"sk_(?:test|live)_[A-Za-z0-9]{20,}"),
    re.compile(r"pk_(?:test|live)_[A-Za-z0-9]{20,}"),
    re.compile(r"whsec_[A-Za-z0-9]{20,}"),
)


def should_skip(rel: pathlib.Path) -> bool:
    for part in rel.parts:
        if part in SKIP_DIRS:
            return True
    if rel.name in SKIP_FILES:
        return True
    # Skip dev-only templates
    if "templates" in rel.parts and rel.name in SKIP_TEMPLATES:
        return True
    if rel.suffix.lower() in SKIP_SUFFIXES:
        return True
    for prefix in SKIP_PREFIXES:
        if rel.name.startswith(prefix):
            return True
    return False


def validate_zip(path: pathlib.Path) -> list[str]:
    errors = []
    with zipfile.ZipFile(path) as zf:
        names = {info.filename for info in zf.infolist()}
        missing = sorted(REQUIRED_IN_ZIP - names)
        forbidden = sorted(FORBIDDEN_IN_ZIP & names)
        test_files = sorted(name for name in names if name.startswith("test_") or name.startswith("tests/"))
        scratch_files = sorted(name for name in names if name.startswith("scratch/"))

        if missing:
            errors.append(f"Fehlende Pflichtdateien: {', '.join(missing)}")
        if forbidden:
            errors.append(f"Verbotene Dateien enthalten: {', '.join(forbidden)}")
        if test_files:
            errors.append(f"Testdateien enthalten: {', '.join(test_files[:5])}")
        if scratch_files:
            errors.append(f"Scratch-Dateien enthalten: {', '.join(scratch_files[:5])}")

        secret_hits = []
        for info in zf.infolist():
            # Skip binary/large files and known-safe template files
            if info.file_size == 0 or info.file_size > 2_000_000:
                continue
            # Skip .env.example (contains only placeholder values, not real secrets)
            if info.filename.endswith(".env.example"):
                continue
            text = zf.read(info).decode("utf-8", errors="replace")
            if any(pattern.search(text) for pattern in SECRET_PATTERNS):
                secret_hits.append(info.filename)
        if secret_hits:
            errors.append(f"Moegliche echte Stripe/Webhook-Secrets gefunden: {', '.join(sorted(set(secret_hits)))}")
    return errors


included, skipped = [], []

with zipfile.ZipFile(OUTPUT, "w", zipfile.ZIP_DEFLATED) as zf:
    for file in sorted(ROOT.rglob("*")):
        if not file.is_file():
            continue
        rel = file.relative_to(ROOT)
        if should_skip(rel):
            skipped.append(str(rel))
        else:
            zf.write(file, rel)
            included.append(str(rel))

print(f"\nOK  {OUTPUT.name} wurde erstellt")
print(f"   {len(included)} Dateien enthalten")
print(f"   {len(skipped)} Dateien ausgeschlossen\n")

if skipped:
    print("Ausgeschlossene Dateien:")
    for s in skipped:
        print(f"   -  {s}")

print(f"\nFertig: {OUTPUT}")

validation_errors = validate_zip(OUTPUT)
if validation_errors:
    print("\nFEHLER: deploy_clean.zip ist nicht sauber:")
    for error in validation_errors:
        print(f"   -  {error}")
    sys.exit(1)

print("\nOK  Paketpruefung bestanden")
print("   -  Pflichtdateien inklusive LIVE_HOSTING_SETUP.md enthalten")
print("   -  .env, Tests, scratch und lokale Daten ausgeschlossen")
print("   -  Keine Stripe/Webhook-Secret-Muster gefunden")
