import argparse
import ipaddress
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

try:
    from dotenv import dotenv_values
except ImportError:  # pragma: no cover - dependency is in requirements.txt
    dotenv_values = None


ROOT = Path(__file__).resolve().parent

PLACEHOLDERS = {
    "",
    "change_me",
    "change_me_in_production",
    "your_secret_here",
    "test",
    "dev",
    "development",
    "demo",
    "placeholder",
    "123",
    "secret",
    "none",
    "null",
    "undefined",
    "example",
    "sample",
}

PLACEHOLDER_SUBSTRINGS = {
    "change_me",
    "your_secret_here",
    "deine-domain.de",
    "meinrestaurant.de",
    "musterstrasse",
    "musterstraße",
}

REQUIRED_ENV = [
    "FLASK_ENV",
    "LOCAL_ONLY_MODE",
    "FLASK_SECRET_KEY",
    "ENCRYPTION_KEY",
    "DATABASE_URL",
    "STRIPE_PUBLISHABLE_KEY",
    "STRIPE_SECRET_KEY",
    "STRIPE_WEBHOOK_SECRET",
    "STRIPE_PRICE_PLUS",
    "STRIPE_PRICE_PRO",
    "STRIPE_PRICE_ULTRA",
    "LEGAL_BUSINESS_NAME",
    "LEGAL_ADDRESS",
    "LEGAL_EMAIL",
    "AUTH_SMTP_HOST",
    "AUTH_SMTP_FROM",
    "RATELIMIT_STORAGE_URI",
    "BASE_URL",
]

REQUIRED_REQUIREMENTS = {
    "flask",
    "flask-sqlalchemy",
    "flask-wtf",
    "flask-limiter",
    "stripe",
    "redis",
    "psycopg2-binary",
    "gunicorn",
}


def _clean(value):
    return str(value or "").strip()


def _is_placeholder(value):
    normalized = _clean(value).lower()
    return normalized in PLACEHOLDERS or any(marker in normalized for marker in PLACEHOLDER_SUBSTRINGS)


def _is_local_url(value):
    try:
        host = (urlparse(_clean(value).replace("postgres://", "postgresql://", 1)).hostname or "").lower()
        if host in {"localhost", "127.0.0.1", "::1"}:
            return True
        return bool(host and ipaddress.ip_address(host).is_private)
    except (TypeError, ValueError):
        return False


def _load_env(path):
    data = dict(os.environ)
    env_path = Path(path)
    if env_path.exists():
        if dotenv_values:
            for key, value in dotenv_values(env_path).items():
                if value is not None:
                    data[key] = value
        else:
            for raw_line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                data[key.strip()] = value.strip().strip('"').strip("'")
    return data


def _record(results, ok, label, detail, warn_only=False):
    """Append a check result. warn_only=True downgrades FAIL to WARN (non-blocking)."""
    results.append((ok, label, detail, warn_only))


def check_files(results):
    required_files = ["app.py", "Procfile", "runtime.txt", "requirements.txt", ".env.example"]
    for name in required_files:
        _record(results, (ROOT / name).exists(), f"file:{name}", "present" if (ROOT / name).exists() else "missing")

    runtime_path = ROOT / "runtime.txt"
    if runtime_path.exists():
        runtime = runtime_path.read_text(encoding="utf-8", errors="ignore").strip()
        match = re.fullmatch(r"python-(\d+)\.(\d+)\.(\d+)", runtime)
        ok = bool(match and (int(match.group(1)), int(match.group(2))) >= (3, 11))
        _record(results, ok, "runtime.txt", "python 3.11+ required")

    procfile_path = ROOT / "Procfile"
    if procfile_path.exists():
        procfile = procfile_path.read_text(encoding="utf-8", errors="ignore")
        ok = "gunicorn" in procfile and "app:app" in procfile and "$PORT" in procfile
        _record(results, ok, "Procfile", "gunicorn app:app must bind to $PORT")

    requirements_path = ROOT / "requirements.txt"
    if requirements_path.exists():
        lines = {
            line.strip().split("==", 1)[0].split(">=", 1)[0].split("[", 1)[0].lower()
            for line in requirements_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        for package in sorted(REQUIRED_REQUIREMENTS):
            _record(results, package in lines, f"requirements:{package}", "required package")


def check_env(results, env, allow_test_stripe=False, local_dev=False):
    """Check environment variables.

    local_dev=True downgrades infrastructure-only checks (PostgreSQL, Redis,
    FLASK_ENV=production, HTTPS/proxy settings) to WARN so that a local
    development environment can still reach PASS status.
    """
    # Required env vars — always hard-fail if missing or placeholder
    # FLASK_ENV is special: 'development' is in PLACEHOLDERS (invalid for prod) but OK locally
    for key in REQUIRED_ENV:
        value = _clean(env.get(key))
        is_ok = bool(value) and not _is_placeholder(value)
        # In local-dev, FLASK_ENV=development is acceptable (just a warning)
        warn = local_dev and key == "FLASK_ENV"
        _record(results, is_ok, f"env:{key}", "set to a non-placeholder value", warn_only=warn)


    _record(
        results,
        _clean(env.get("FLASK_ENV")).lower() == "production",
        "env:FLASK_ENV",
        "must be production (use .env.production for deployment)",
        warn_only=local_dev,
    )
    _record(
        results,
        _clean(env.get("LOCAL_ONLY_MODE")).lower() in {"1", "true", "yes", "on"},
        "env:LOCAL_ONLY_MODE",
        "must be true",
    )

    database_url = _clean(env.get("DATABASE_URL")).lower()
    _record(
        results,
        database_url.startswith("postgresql://") or database_url.startswith("postgres://"),
        "env:DATABASE_URL",
        "must use PostgreSQL in production (SQLite OK for local dev)",
        warn_only=local_dev,
    )
    _record(
        results,
        _is_local_url(database_url) or (local_dev and "sqlite" in database_url),
        "env:DATABASE_URL_LOCAL",
        "must use localhost or a private local-network address",
        warn_only=local_dev,
    )

    ratelimit_uri = _clean(env.get("RATELIMIT_STORAGE_URI")).lower()
    _record(
        results,
        bool(ratelimit_uri) and not ratelimit_uri.startswith("memory://"),
        "env:RATELIMIT_STORAGE_URI",
        "must use Redis/KeyDB in production (memory:// OK for local dev)",
        warn_only=local_dev,
    )
    _record(
        results,
        _is_local_url(ratelimit_uri) or (local_dev and ratelimit_uri.startswith("memory://")),
        "env:RATELIMIT_STORAGE_LOCAL",
        "must use localhost or a private local-network address",
        warn_only=local_dev,
    )

    for key in ("OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET"):
        _record(results, not _clean(env.get(key)), f"env:{key}", "must stay empty in local-only mode")

    unsafe_false_flags = [
        "ALLOW_DEV_PAYMENT_BYPASS",
        "ALLOW_DEMO_CLIENT_FALLBACK",
        "EMAIL_DIAGNOSTIC_VERBOSE",
        "FLASK_DEBUG",
        "DEBUG",
        "APP_DEBUG",
    ]
    for key in unsafe_false_flags:
        _record(
            results,
            _clean(env.get(key)).lower() not in {"1", "true", "yes", "on"},
            f"env:{key}",
            "must be false/off",
        )

    # MASTER_PASSWORD: hard-fail in production, warn-only in local dev
    _record(
        results,
        not _clean(env.get("MASTER_PASSWORD")),
        "env:MASTER_PASSWORD",
        "must be empty in production (local dev: acceptable with caution)",
        warn_only=local_dev,
    )

    _record(
        results,
        _clean(env.get("OAUTHLIB_INSECURE_TRANSPORT")) not in {"1", "true", "yes", "on"},
        "env:OAUTHLIB_INSECURE_TRANSPORT",
        "must not be enabled in production (local HTTP dev: acceptable with caution)",
        warn_only=local_dev,
    )

    _record(
        results,
        _clean(env.get("TRUST_PROXY_HEADERS")).lower() in {"1", "true", "yes", "on"},
        "env:TRUST_PROXY_HEADERS",
        "should be true behind a production proxy (not needed for local dev)",
        warn_only=local_dev,
    )

    publishable = _clean(env.get("STRIPE_PUBLISHABLE_KEY"))
    secret = _clean(env.get("STRIPE_SECRET_KEY"))
    webhook = _clean(env.get("STRIPE_WEBHOOK_SECRET"))
    # In local-dev mode always allow test keys alongside --allow-test-stripe
    allow_test = allow_test_stripe or local_dev
    publishable_prefixes = ("pk_live_", "pk_test_") if allow_test else ("pk_live_",)
    secret_prefixes = ("sk_live_", "sk_test_") if allow_test else ("sk_live_",)
    stripe_mode_detail = "live key required (test key OK in local-dev/staging)" if not allow_test else "live or test key allowed"
    _record(
        results,
        publishable.startswith(publishable_prefixes),
        "env:STRIPE_PUBLISHABLE_KEY",
        stripe_mode_detail,
        warn_only=local_dev and not publishable.startswith("pk_live_"),
    )
    _record(
        results,
        secret.startswith(secret_prefixes),
        "env:STRIPE_SECRET_KEY",
        stripe_mode_detail,
        warn_only=local_dev and not secret.startswith("sk_live_"),
    )
    _record(results, webhook.startswith("whsec_"), "env:STRIPE_WEBHOOK_SECRET", "must look like whsec_")

    for key in ["STRIPE_PRICE_PLUS", "STRIPE_PRICE_PRO", "STRIPE_PRICE_ULTRA"]:
        _record(results, _clean(env.get(key)).startswith("price_"), f"env:{key}", "must look like price_...")

    base_url = _clean(env.get("BASE_URL"))
    is_valid_url = base_url.startswith("http://") or base_url.startswith("https://")
    _record(
        results,
        is_valid_url,
        "env:BASE_URL_FORMAT",
        "must be a valid HTTP or HTTPS URL (http://... or https://...)"
    )

    is_not_local = not _is_local_url(base_url)
    _record(
        results,
        is_not_local,
        "env:BASE_URL_PRODUCTION",
        "must not point to localhost or a private local IP in production",
        warn_only=local_dev,
    )


def print_results(results, local_dev=False):
    failures = 0
    warnings = 0
    mode_label = "LOCAL-DEV" if local_dev else "PRODUCTION"
    print(f"=== PRODUCTION READINESS CHECK ({mode_label}) ===")
    print("No secret values are printed; only names and status are shown.")
    for ok, label, detail, warn_only in results:
        if ok:
            marker = "OK  "
        elif warn_only:
            marker = "WARN"
            warnings += 1
        else:
            marker = "FAIL"
            failures += 1
        print(f"{marker} {label:<36} {detail}")
    print("==================================")
    if failures:
        print(f"Result: NOT READY ({failures} failing checks, {warnings} warnings)")
    elif warnings:
        print(f"Result: PASS — local-dev mode ({warnings} infra warnings, deploy with .env.production)")
    else:
        print("Result: READY")
    return failures


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check production deployment readiness without printing secrets."
    )
    parser.add_argument("--env-file", default=str(ROOT / ".env"), help="Path to the env file to check.")
    parser.add_argument(
        "--allow-test-stripe",
        action="store_true",
        help="Allow Stripe test keys for sandbox/staging checks.",
    )
    parser.add_argument(
        "--local-dev",
        action="store_true",
        help=(
            "Downgrade infra-only checks (PostgreSQL, Redis, FLASK_ENV=production, "
            "HTTPS/proxy settings, MASTER_PASSWORD, live Stripe keys) to WARN instead "
            "of FAIL. Use this to verify local development configuration is otherwise "
            "correct. Always run WITHOUT --local-dev before actual deployment."
        ),
    )
    args = parser.parse_args(argv)

    results = []
    check_files(results)
    check_env(
        results,
        _load_env(args.env_file),
        allow_test_stripe=args.allow_test_stripe,
        local_dev=args.local_dev,
    )
    return 1 if print_results(results, local_dev=args.local_dev) else 0


if __name__ == "__main__":
    sys.exit(main())
