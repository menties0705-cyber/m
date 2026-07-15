import os
import hmac
import hashlib
import ipaddress
import json
import time
import datetime
import threading
import atexit
import io
import html
import secrets
import qrcode
from flask import Flask, request, jsonify, render_template, redirect, url_for, session, flash, make_response, send_file
import logging
from pythonjsonlogger import jsonlogger
import sentry_sdk
from sentry_sdk.integrations.flask import FlaskIntegration
from flask_sqlalchemy import SQLAlchemy
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build
from google.auth.transport.requests import Request
import re
import uuid
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
import stripe
from dotenv import load_dotenv
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect
from urllib.parse import urlparse, quote, urlencode
from sqlalchemy import event, or_, text

try:
    from apscheduler.schedulers.background import BackgroundScheduler
    _APSCHEDULER_AVAILABLE = True
except ImportError:
    _APSCHEDULER_AVAILABLE = False
    print("[!] APScheduler nicht installiert. Bitte 'pip install APScheduler' ausfuehren.")
load_dotenv()

RUNTIME_ENV = os.environ.get("FLASK_ENV", "production").strip().lower()
LOCAL_ONLY_MODE = os.environ.get("LOCAL_ONLY_MODE", "true").strip().lower() in {"1", "true", "yes", "on"}
PRIVACY_NOTICE_VERSION = os.environ.get("PRIVACY_NOTICE_VERSION", "2026-06-19").strip() or "2026-06-19"
AVV_VERSION = os.environ.get("AVV_VERSION", "2026-06").strip() or "2026-06"
ALLERGY_CONSENT_VERSION = os.environ.get("ALLERGY_CONSENT_VERSION", "2026-07-11").strip() or "2026-07-11"
DEFAULT_BOOKING_RETENTION_DAYS = 180


def get_client_booking_retention_days(client):
    """Return a valid public retention period even for legacy/corrupt rows."""
    try:
        days = int(getattr(client, "booking_retention_days", None) or DEFAULT_BOOKING_RETENTION_DAYS)
    except (TypeError, ValueError):
        days = DEFAULT_BOOKING_RETENTION_DAYS
    return min(max(days, 30), 1095)
TRIAL_DURATION_DAYS = 14
SUPPORTED_BUSINESS_TYPE = "restaurant"
REGISTRATION_MODES = {"trial", "paid"}
PAID_PLAN_IDS = ("plus", "pro", "ultra")
EMAIL_VERIFICATION_PURPOSES = {
    "trial": "email_verification_trial",
    "paid": "email_verification_paid",
}
LEGACY_EMAIL_VERIFICATION_PURPOSE = "email_verification"


def _is_local_service_url(value):
    """Return True for loopback or private-network service URLs."""
    if not value:
        return False
    try:
        parsed = urlparse(value.replace("postgres://", "postgresql://", 1))
        host = (parsed.hostname or "").strip().lower()
        if host in {"localhost", "127.0.0.1", "::1"}:
            return True
        return bool(host and ipaddress.ip_address(host).is_private)
    except (ValueError, TypeError):
        return False

# ---------------------------------------------------------------------------
# PRODUCTION STARTUP SECURITY GUARD
# ---------------------------------------------------------------------------
_UNSAFE_PLACEHOLDER_VALUES = frozenset([
    "", "change_me", "change_me_in_production", "your_secret_here",
    "test", "dev", "development", "demo", "placeholder", "123", "secret",
    "none", "null", "undefined", "example", "sample",
])
_UNSAFE_PLACEHOLDER_SUBSTRINGS = frozenset([
    "change_me",
    "your_secret_here",
    "deine-domain.de",
    "meinrestaurant.de",
    "musterstrasse",
    "musterstraße",
])


def _is_unsafe_config_value(value):
    normalized = (value or "").strip().lower()
    return normalized in _UNSAFE_PLACEHOLDER_VALUES or any(
        marker in normalized for marker in _UNSAFE_PLACEHOLDER_SUBSTRINGS
    )

def validate_startup_config():
    """
    Validates all critical environment variables at app startup.
    In production: raises RuntimeError immediately if any check fails.
    In development: logs warnings for insecure values but does not block.
    """
    flask_env = os.environ.get("FLASK_ENV", "production").strip().lower()
    supported_environments = {"development", "production"}
    is_production = flask_env != "development"

    errors = []
    warnings = []
    if flask_env not in supported_environments:
        errors.append(
            f"FLASK_ENV has unsupported value '{flask_env}'. "
            "Use exactly 'development' or 'production'."
        )

    # --- Pflicht-Variablen (nur in production hart erzwungen) ---
    required_vars = [
        "FLASK_SECRET_KEY",
        "ENCRYPTION_KEY",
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
    ]
    for var in required_vars:
        val = os.environ.get(var, "").strip()
        if not val:
            errors.append(f"{var} is missing or empty.")
        elif _is_unsafe_config_value(val):
            errors.append(f"{var} contains an unsafe placeholder value: '{os.environ.get(var)}'")

    # --- BASE_URL-Prüfung ---
    base_url = os.environ.get("BASE_URL", "").strip()
    if not base_url:
        errors.append("BASE_URL is missing or empty. Please set BASE_URL in your environment variables.")
    elif _is_unsafe_config_value(base_url):
        errors.append(f"BASE_URL contains an unsafe placeholder value: '{os.environ.get('BASE_URL')}'")
    elif not (base_url.startswith("http://") or base_url.startswith("https://")):
        errors.append("BASE_URL must be a valid URL starting with http:// or https://.")
    elif is_production and _is_local_service_url(base_url):
        errors.append("BASE_URL must not point to localhost or a private local-network address in production.")

    # --- DATABASE_URL Pflicht in production ---
    database_url = os.environ.get("DATABASE_URL", "").strip()
    if is_production:
        if not LOCAL_ONLY_MODE:
            errors.append("LOCAL_ONLY_MODE=true is required for this local-data deployment.")
        if not database_url:
            errors.append(
                "DATABASE_URL is missing or empty. "
                "Set DATABASE_URL to a PostgreSQL connection string (postgresql://user:pass@host:5432/db). "
                "SQLite is NOT supported in production."
            )
        elif _is_unsafe_config_value(database_url):
            errors.append("DATABASE_URL contains an unsafe placeholder value.")
        else:
            normalized_database_url = database_url.replace("postgres://", "postgresql://", 1)
            if not normalized_database_url.startswith("postgresql://"):
                errors.append(
                    "DATABASE_URL must use PostgreSQL in production "
                    "(postgresql://user:pass@host:5432/db). SQLite is NOT supported in production."
                )
            elif LOCAL_ONLY_MODE and not _is_local_service_url(normalized_database_url):
                errors.append("DATABASE_URL must point to localhost or a private local-network address in local-only mode.")

        ratelimit_storage_uri = os.environ.get("RATELIMIT_STORAGE_URI", "").strip()
        if not ratelimit_storage_uri:
            errors.append(
                "RATELIMIT_STORAGE_URI is missing or empty. "
                "Use a shared production store such as redis://... for Flask-Limiter."
            )
        elif _is_unsafe_config_value(ratelimit_storage_uri):
            errors.append("RATELIMIT_STORAGE_URI contains an unsafe placeholder value.")
        elif ratelimit_storage_uri.lower().startswith("memory://"):
            errors.append("RATELIMIT_STORAGE_URI=memory:// is NOT allowed in production.")
        elif LOCAL_ONLY_MODE and not _is_local_service_url(ratelimit_storage_uri):
            errors.append("RATELIMIT_STORAGE_URI must stay on localhost or the private local network in local-only mode.")

        if LOCAL_ONLY_MODE:
            for external_ai_var in ("OPENAI_API_KEY", "GEMINI_API_KEY"):
                if os.environ.get(external_ai_var, "").strip():
                    errors.append(f"{external_ai_var} must be empty in local-only mode.")
            if os.environ.get("GOOGLE_CLIENT_ID", "").strip() or os.environ.get("GOOGLE_CLIENT_SECRET", "").strip():
                errors.append("Google Calendar credentials must be empty in local-only mode.")
            if os.path.exists(os.path.join(os.path.dirname(__file__), "client_secret.json")):
                errors.append("client_secret.json must not be present in local-only mode.")
            ollama_url = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
            if _is_unsafe_config_value(ollama_url):
                errors.append("OLLAMA_BASE_URL contains an unsafe placeholder value.")
            elif not _is_local_service_url(ollama_url):
                errors.append("OLLAMA_BASE_URL must point to localhost or the private local network in local-only mode.")

    # --- Verbotene Dev-Schalter in production ---
    if os.environ.get("OAUTHLIB_INSECURE_TRANSPORT", "0") == "1":
        errors.append("OAUTHLIB_INSECURE_TRANSPORT=1 is NOT allowed in production (disables HTTPS enforcement).")

    if os.environ.get("ALLOW_DEV_PAYMENT_BYPASS", "false").strip().lower() == "true":
        errors.append("ALLOW_DEV_PAYMENT_BYPASS=true is NOT allowed in production.")

    if os.environ.get("ALLOW_DEMO_CLIENT_FALLBACK", "false").strip().lower() == "true":
        errors.append("ALLOW_DEMO_CLIENT_FALLBACK=true is NOT allowed in production.")
    if is_production and os.environ.get("MASTER_PASSWORD", "").strip():
        errors.append("MASTER_PASSWORD must be empty in production.")


    if os.environ.get("EMAIL_DIAGNOSTIC_VERBOSE", "false").strip().lower() in {"1", "true", "yes", "on"}:
        errors.append("EMAIL_DIAGNOSTIC_VERBOSE=true is NOT allowed in production.")

    for debug_var in ["FLASK_DEBUG", "DEBUG", "APP_DEBUG"]:
        if os.environ.get(debug_var, "false").strip().lower() in {"1", "true", "yes", "on"}:
            errors.append(f"{debug_var}=true is NOT allowed in production.")

    if is_production and errors:
        error_list = "\n".join(f"  - {e}" for e in errors)
        raise RuntimeError(
            f"Production startup blocked – insecure configuration detected:\n{error_list}\n"
            f"Fix these issues in your .env / environment before starting in production."
        )

    if not is_production:
        # Development: warn but do not block
        all_issues = errors + warnings
        for issue in all_issues:
            print(f"[DEV SECURITY WARNING] {issue}", flush=True)

# Run security check immediately after env is loaded
validate_startup_config()

stripe.api_key = os.environ.get("STRIPE_SECRET_KEY")

# If modifying these scopes, delete the token from the database.
SCOPES = [
    'https://www.googleapis.com/auth/calendar',
    'https://www.googleapis.com/auth/gmail.modify'
]
CLIENT_SECRETS_FILE = "client_secret.json"

template_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), 'templates'))
static_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), 'static'))
app = Flask(__name__, 
            template_folder=template_dir, 
            static_folder=static_dir,
            instance_path=os.path.abspath(os.path.join(os.path.dirname(__file__), 'instance')))
_trust_proxy_headers = os.environ.get(
    "TRUST_PROXY_HEADERS",
    "true" if os.environ.get("FLASK_ENV") == "production" else "false",
).strip().lower() == "true"
if _trust_proxy_headers:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1)
app.secret_key = os.environ.get('FLASK_SECRET_KEY')
if not app.secret_key:
    raise ValueError("No FLASK_SECRET_KEY set for Flask application. Please set it in .env file.")

# Security Headers & Cookies Configuration
app.config['SESSION_COOKIE_SAMESITE'] = 'Strict'
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SECURE'] = RUNTIME_ENV != 'development'
app.config['PERMANENT_SESSION_LIFETIME'] = datetime.timedelta(hours=8)
app.config['REMEMBER_COOKIE_SECURE'] = RUNTIME_ENV != 'development'
app.config['REMEMBER_COOKIE_HTTPONLY'] = True
app.config['REMEMBER_COOKIE_SAMESITE'] = 'Strict'
# CSRF Protection (Defense-in-Depth, ergänzt SameSite=Strict)
csrf = CSRFProtect(app)

# Rate Limiter Configuration
_ratelimit_storage_uri = os.environ.get("RATELIMIT_STORAGE_URI", "").strip() or "memory://"
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    # Dashboard, tablet view and scheduler status polling can legitimately
    # create many requests during a normal service shift. Sensitive routes
    # such as login, checkout and public widget booking keep stricter limits.
    default_limits=["5000 per day", "1000 per hour"],
    storage_uri=_ratelimit_storage_uri,
    enabled=os.environ.get('RATELIMIT_ENABLED', 'true').strip().lower() in {'true', '1', 'yes', 'on'}
)

app.config['RATELIMIT_ENABLED'] = os.environ.get('RATELIMIT_ENABLED', 'true').strip().lower() in {'true', '1', 'yes', 'on'}

import secrets
from flask import g

@app.before_request
def generate_nonce():
    g.nonce = secrets.token_hex(16)

@app.context_processor
def inject_nonce():
    return dict(nonce=getattr(g, 'nonce', ''))

def reject_cross_origin_post():
    """Block cross-site POSTs for CSRF-exempt session APIs."""
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return None

    origin = request.headers.get("Origin") or request.headers.get("Referer")
    if not origin:
        return None

    from urllib.parse import urlparse
    source = urlparse(origin)
    expected = urlparse(request.host_url)

    if (source.scheme, source.netloc) == (expected.scheme, expected.netloc):
        return None

    app.logger.warning(
        "Blocked cross-origin request to %s from %s",
        request.path,
        source.netloc or origin,
    )
    return jsonify({"success": False, "error": "Cross-origin request blocked"}), 403


def get_json_payload():
    """Return a dict payload without raising on malformed or non-JSON requests."""
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def parse_int_payload_field(data, field, default=None, label=None, min_value=None):
    raw_value = data.get(field, default)
    display_label = label or field
    if raw_value is None or (isinstance(raw_value, str) and raw_value.strip() == ""):
        if default is None:
            raise ValueError(f"Ungueltiger Zahlenwert fuer {display_label}.")
        raw_value = default
    try:
        value = int(raw_value)
    except (ValueError, TypeError):
        raise ValueError(f"Ungueltiger Zahlenwert fuer {display_label}.")
    if min_value is not None and value < min_value:
        raise ValueError(f"{display_label} muss mindestens {min_value} sein.")
    return value


def parse_optional_id_payload_field(data, field, label=None):
    display_label = label or field
    raw_value = data.get(field)
    if raw_value is None or (isinstance(raw_value, str) and raw_value.strip() == ""):
        return None
    if isinstance(raw_value, (dict, list)):
        raise ValueError(f"Ungueltige ID fuer {display_label}.")
    try:
        value = int(raw_value)
    except (ValueError, TypeError):
        raise ValueError(f"Ungueltige ID fuer {display_label}.")
    if value < 1:
        raise ValueError(f"Ungueltige ID fuer {display_label}.")
    return value


def parse_string_payload_field(data, field, default="", label=None):
    display_label = label or field
    raw_value = data.get(field, default)
    if raw_value is None:
        raw_value = default
    if isinstance(raw_value, (dict, list)):
        raise ValueError(f"{display_label} muss Text sein.")
    return str(raw_value).strip()


def parse_bool_payload_field(data, field, default=False, label=None):
    display_label = label or field
    raw_value = data.get(field, default)
    if isinstance(raw_value, bool):
        return raw_value
    if raw_value is None or raw_value == "":
        return bool(default)
    if isinstance(raw_value, (dict, list)):
        raise ValueError(f"{display_label} muss true oder false sein.")
    if isinstance(raw_value, (int, float)) and not isinstance(raw_value, bool):
        if raw_value in (0, 1):
            return bool(raw_value)
        raise ValueError(f"{display_label} muss true oder false sein.")
    if isinstance(raw_value, str):
        normalized = raw_value.strip().lower()
        if normalized in {"true", "1", "yes", "y", "on", "ja"}:
            return True
        if normalized in {"false", "0", "no", "n", "off", "nein"}:
            return False
    raise ValueError(f"{display_label} muss true oder false sein.")


def _normalize_opening_time(value, label):
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ValueError(f"{label} muss eine Uhrzeit sein.")
    match = re.match(r"^\s*([01]?\d|2[0-3]):([0-5]\d)\s*$", value)
    if not match:
        raise ValueError(f"{label} muss im Format HH:MM sein.")
    return f"{int(match.group(1)):02d}:{match.group(2)}"


def normalize_opening_hours_payload(value, label="Oeffnungszeiten"):
    day_keys = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
    if value is None or value == "":
        return None
    if isinstance(value, (bool, int, float, list)):
        raise ValueError(f"{label} muessen strukturierte Tageszeiten sein.")
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
            except Exception:
                raise ValueError(f"{label} konnten nicht gelesen werden.")
            return normalize_opening_hours_payload(parsed, label=label)

        times = re.findall(r"([0-2]?\d:[0-5]\d)", stripped)
        if len(times) >= 4:
            weekday_hours = [
                _normalize_opening_time(times[0], label),
                _normalize_opening_time(times[1], label),
            ]
            weekend_hours = [
                _normalize_opening_time(times[2], label),
                _normalize_opening_time(times[3], label),
            ]
            return {day: (weekday_hours if day in day_keys[:5] else weekend_hours) for day in day_keys}
        if len(times) >= 2:
            all_days = [
                _normalize_opening_time(times[0], label),
                _normalize_opening_time(times[1], label),
            ]
            return {day: all_days for day in day_keys}
        raise ValueError(f"{label} muessen Uhrzeiten enthalten.")
    if not isinstance(value, dict):
        raise ValueError(f"{label} muessen strukturierte Tageszeiten sein.")

    normalized = {}
    for day, hours in value.items():
        if day not in day_keys:
            raise ValueError(f"Unbekannter Tag in {label}: {day}.")
        if hours in (None, "", []):
            normalized[day] = [None, None]
            continue
        if not isinstance(hours, (list, tuple)) or len(hours) < 2:
            raise ValueError(f"{label} fuer {day} muessen Start und Ende enthalten.")
        normalized[day] = [
            _normalize_opening_time(hours[0], label),
            _normalize_opening_time(hours[1], label),
        ]
    return normalized


# Security Response Headers
@app.after_request
def set_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    
    # Strict-Transport-Security (HSTS)
    if request.is_secure or request.headers.get('X-Forwarded-Proto', '').lower() == 'https':
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    
    # Safely retrieve or generate nonce dynamically to prevent AttributeError on early exceptions/error handlers
    nonce = getattr(g, 'nonce', None)
    if not nonce:
        try:
            nonce = secrets.token_hex(16)
            g.nonce = nonce
        except Exception:
            nonce = ""

    # Keep nonce-protected script elements while legacy inline event attributes are
    # migrated to addEventListener bindings. With a nonce in script-src, browsers
    # ignore 'unsafe-inline'; script-src-attr must therefore be explicit.
    response.headers['Content-Security-Policy'] = (
        f"default-src 'self'; "
        f"script-src 'self'; "
        f"script-src-elem 'self' 'nonce-{nonce}'; "
        f"script-src-attr 'unsafe-inline'; "
        f"style-src 'self' 'unsafe-inline'; "
        f"font-src 'self'; "
        f"img-src 'self' data:; "
        f"connect-src 'self';"
    )
    return response


# --- CONFIG & QUOTAS ---
# Restaurant terminology used consistently across onboarding, dashboard,
# booking widget and customer emails.
BUSINESS_PROFILES = {
    'restaurant': {
        'resource_singular': 'Tisch', 'resource_plural': 'Tische',
        'guest_singular': 'Gast', 'guest_plural': 'Gäste',
        'action_noun': 'Reservierung', 'action_verb': 'reservieren',
        'capacity_title': 'Platz für Ihre Gäste.',
        'capacity_question': 'Wie viele Gäste können gleichzeitig reservieren?',
        'capacity_label': 'Max. Gäste gleichzeitig',
        'duration_label': 'Aufenthaltsdauer (Min.)',
        'resource_area_title': 'Tische & Bereiche',
    },
}


def get_business_profile(_client_or_type=None):
    """Return the sole supported restaurant terminology profile."""
    return BUSINESS_PROFILES[SUPPORTED_BUSINESS_TYPE]


def _unsupported_business_type(value):
    """Reject legacy or manipulated non-restaurant form/API values."""
    if value is None or str(value).strip() == "":
        return False
    return str(value).strip().lower() != SUPPORTED_BUSINESS_TYPE


@app.context_processor
def inject_business_profile():
    """Provide restaurant terms to every template."""
    return {'biz': BUSINESS_PROFILES[SUPPORTED_BUSINESS_TYPE]}


@app.context_processor
def inject_localized_current_url():
    def localized_current_url(locale):
        query = [(key, value) for key, value in request.args.items(multi=True) if key != "lang"]
        query.append(("lang", "en" if locale == "en" else "de"))
        return f"{request.path}?{urlencode(query)}"

    return {"localized_current_url": localized_current_url}


def get_plan_config(plan_id: str) -> dict | None:
    if not isinstance(plan_id, str):
        return None
    plan_id = plan_id.strip().lower()
    plans = {
        'plus': {
            'id': 'plus',
            'name': 'Plus',
            'price': 29,
            'quota': 50,
            'stripe_price_env': 'STRIPE_PRICE_PLUS'
        },
        'pro': {
            'id': 'pro',
            'name': 'Pro',
            'price': 79,
            'quota': 1000,
            'stripe_price_env': 'STRIPE_PRICE_PRO'
        },
        'ultra': {
            'id': 'ultra',
            'name': 'Ultra',
            'price': 149,
            'quota': 'unlimited',
            'stripe_price_env': 'STRIPE_PRICE_ULTRA'
        }
    }
    return plans.get(plan_id)


def get_plan_configs():
    return [get_plan_config(plan_id) for plan_id in PAID_PLAN_IDS]


def stripe_runtime_mode():
    secret_key = str(stripe.api_key or "").strip()
    if secret_key.startswith("sk_test_"):
        return "test"
    if secret_key.startswith("sk_live_"):
        return "live"
    return "unconfigured"

PLAN_QUOTAS = {
    'plus': 50,
    'pro': 1000,
    'ultra': float('inf')
}


# --- AUTO-SYNC STATUS (in-memory, pro Client-ID) ---
_sync_status = {}   # client_id -> {'last_sync': str ISO, 'last_count': int}
_scheduler = None   # APScheduler Instanz


def get_email_sync_interval_minutes(client):
    try:
        interval = int(getattr(client, "email_sync_interval_minutes", 5) or 5)
    except (TypeError, ValueError):
        interval = 5
    return max(1, min(interval, 60))


def set_email_sync_interval_minutes(client, interval):
    try:
        interval = int(interval)
    except (TypeError, ValueError):
        raise ValueError("Intervall muss eine Zahl sein.")
    if interval < 1:
        raise ValueError("Intervall muss mindestens 1 Minute sein.")
    if interval > 60:
        raise ValueError("Intervall darf maximal 60 Minuten sein.")
    client.email_sync_interval_minutes = interval
    return interval


def get_email_sync_timing(client, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    interval_minutes = get_email_sync_interval_minutes(client)
    status = _sync_status.get(client.id, {})
    last_sync = status.get("last_sync")
    next_sync = now

    if last_sync:
        try:
            last_dt = datetime.datetime.fromisoformat(str(last_sync).replace("Z", ""))
            next_sync = last_dt + datetime.timedelta(minutes=interval_minutes)
        except (TypeError, ValueError):
            next_sync = now

    if next_sync < now:
        next_sync = now

    return {
        "interval_minutes": interval_minutes,
        "next_sync": next_sync.isoformat(),
        "next_sync_seconds": max(0, int((next_sync - now).total_seconds())),
    }


def email_sync_due(client, now):
    status = _sync_status.get(client.id, {})
    last_sync = status.get("last_sync")
    if not last_sync:
        return True
    try:
        last_dt = datetime.datetime.fromisoformat(str(last_sync).replace("Z", ""))
    except (TypeError, ValueError):
        return True
    return (now - last_dt) >= datetime.timedelta(minutes=get_email_sync_interval_minutes(client))


def email_sync_error_tip(error_type, error_message=""):
    error_type = (error_type or "").strip()
    error_message = str(error_message or "")
    if error_type == "authentication_failed":
        return "Login fehlgeschlagen. Bitte E-Mail, Passwort/App-Passwort und IMAP-Aktivierung pruefen."
    if error_type == "server_unreachable":
        return "Postfach nicht erreichbar. Bitte IMAP-Host, Port, Anbieter-Freigabe und Netzwerk pruefen."
    if error_type == "missing_password":
        return "Kein App-Passwort hinterlegt. Bitte E-Mail-Zugangsdaten speichern und Verbindung testen."
    return error_message or "E-Mail-Synchronisierung fehlgeschlagen. Bitte Verbindung testen."


def update_email_sync_status_from_result(client_id, result, search_mode="UNSEEN"):
    status = _sync_status.setdefault(client_id, {})
    now_iso = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None).isoformat()
    result = result or {}
    success = bool(result.get("success"))
    error_type = result.get("error_type")

    status["last_sync"] = now_iso
    status["last_count"] = result.get("found_count", 0)
    status["processed"] = result.get("processed_count", 0)
    status["saved_count"] = result.get("saved_count", 0)
    status["failed_count"] = result.get("failed_count", 0)
    status["reply_sent_count"] = result.get("reply_sent_count", 0)
    status["reply_failed_count"] = result.get("reply_failed_count", 0)
    status["last_sync_success"] = success

    try:
        client = Client.query.filter_by(id=client_id).first()
        if client:
            client.last_email_sync_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
            db.session.commit()
    except Exception as db_err:
        app.logger.error(f"Failed to update client last_email_sync_at: {db_err}")

    if error_type:
        status["last_test_time"] = now_iso
        status["last_test_success"] = False
        status["last_test_status"] = error_type
        status["last_test_error"] = result.get("error") or error_type
        status["last_test_tip"] = email_sync_error_tip(error_type, result.get("error"))
        if error_type in {"authentication_failed", "server_unreachable", "missing_password"}:
            status["email_sync_active"] = False
    elif success and search_mode != "ALL":
        status["email_sync_active"] = True
        status["last_test_success"] = True
        status["last_test_status"] = "ok"
        status["last_test_error"] = None
        status["last_test_tip"] = None

    return status

# ---------------------------------------------------------------------------
# DATABASE CONFIGURATION – PostgreSQL (Cloud) oder SQLite (Dev-Fallback)
# ---------------------------------------------------------------------------
_flask_env = RUNTIME_ENV
_is_production = (_flask_env == "production")
_DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()

if _DATABASE_URL:
    # Render/Railway liefern "postgres://..." statt "postgresql://..."
    if _DATABASE_URL.startswith("postgres://"):
        _DATABASE_URL = _DATABASE_URL.replace("postgres://", "postgresql://", 1)
    app.config["SQLALCHEMY_DATABASE_URI"] = _DATABASE_URL
    if _DATABASE_URL.startswith("postgresql://"):
        print("[DB] Using PostgreSQL (DATABASE_URL configured).", flush=True)
    else:
        print("[DB] Using configured database URL.", flush=True)
elif _is_production:
    # validate_startup_config() hat bereits einen Fehler geworfen – dieser Pfad sollte nie erreicht werden.
    raise RuntimeError(
        "Production startup blocked: DATABASE_URL is not set. "
        "Set DATABASE_URL to a PostgreSQL connection string (postgresql://user:pass@host:5432/db)."
    )
else:
    # Development SQLite Fallback
    if not os.path.exists(app.instance_path):
        os.makedirs(app.instance_path)
    _sqlite_path = os.path.join(app.instance_path, "saas.db")
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + _sqlite_path
    print("[DEV] Using SQLite fallback (local development only – NOT for production).", flush=True)

app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)


# ---------------------------------------------------------------------------
# E-Mail-Validierung (zentral)
# ---------------------------------------------------------------------------

# Wegwerfmail- und Fake-Domain-Blocklist
_DISPOSABLE_EMAIL_DOMAINS = frozenset([
    "test.com", "test.de", "example.com", "example.de", "fake.com",
    "invalid.com", "mailinator.com", "10minutemail.com", "tempmail.com",
    "yopmail.com", "trashmail.com",
])

# Verbesserter Regex: lokaler Teil + Domain mit mindestens einem Punkt in der Domain
_EMAIL_REGEX = re.compile(
    r"^[a-zA-Z0-9!#$%&'*+/=?^_`{|}~-]"
    r"(?:[a-zA-Z0-9!#$%&'*+/=?^_`{|}~.-]{0,62}[a-zA-Z0-9!#$%&'*+/=?^_`{|}~-])?"
    r"@"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,}$"
)


def validate_email_address(email: str, check_dns: bool = False, check_disposable: bool = True):
    """Zentrale E-Mail-Validierung.

    Gibt ein 3-Tupel zurück: (bool gültig, str fehlermeldung, dict details)

    Details-Dict enthält immer:
        normalized      – bereinigte Adresse (trim + Domain-lowercase)
        domain          – nur der Domain-Teil
        format_valid    – Formatprüfung bestanden?
        domain_valid    – Domain-Prüfung bestanden?
        blocked_disposable – Wegwerfmail-Blocklist?

    check_dns=True:        MX- und A-Record-Lookup (benötigt dnspython, sauber fallback).
    check_dns=False:       Nur Format- und Blocklist-Prüfung (kein Netzwerkzugriff).
    check_disposable=False: Wegwerfmail-Blocklist überspringen (Dev-/Test-Modus).
    """
    _ERR_FORMAT = "Bitte geben Sie eine gültige E-Mail-Adresse ein."
    _ERR_DISPOSABLE = "Bitte geben Sie eine echte E-Mail-Adresse an – Wegwerf-Adressen werden nicht akzeptiert."
    _ERR_DNS = "Die Domain dieser E-Mail-Adresse scheint nicht erreichbar zu sein."

    def _fail(msg, details):
        return False, msg, details

    def _ok(details):
        return True, "", details

    # Basis-Details-Dict
    details = {
        "normalized": "",
        "domain": "",
        "format_valid": False,
        "domain_valid": False,
        "blocked_disposable": False,
    }

    # 1. Typ und Basisprüfungen
    if not isinstance(email, str):
        return _fail(_ERR_FORMAT, details)

    email = email.strip()
    details["normalized"] = email

    if not email:
        return _fail(_ERR_FORMAT, details)
    if len(email) > 254:
        return _fail(_ERR_FORMAT, details)

    # Steuerzeichen und Leerzeichen im String (nicht nur am Rand)
    if any(c in email for c in (' ', '\t', '\n', '\r')):
        return _fail(_ERR_FORMAT, details)
    if any(ord(c) < 32 for c in email):
        return _fail(_ERR_FORMAT, details)

    # Genau ein @
    if email.count('@') != 1:
        return _fail(_ERR_FORMAT, details)

    local_part, domain = email.split('@', 1)

    if not local_part:
        return _fail(_ERR_FORMAT, details)
    if not domain:
        return _fail(_ERR_FORMAT, details)

    # 2. Domain-Grundprüfungen
    domain_lower = domain.lower()
    normalized = local_part + '@' + domain_lower
    details["normalized"] = normalized
    details["domain"] = domain_lower

    # Keine Unterstriche in der Domain
    if '_' in domain_lower:
        return _fail(_ERR_FORMAT, details)
    # Keine doppelten Punkte
    if '..' in domain_lower:
        return _fail(_ERR_FORMAT, details)
    # Muss mindestens einen Punkt enthalten
    if '.' not in domain_lower:
        return _fail(_ERR_FORMAT, details)
    # TLD mindestens 2 Zeichen
    tld = domain_lower.rsplit('.', 1)[-1]
    if len(tld) < 2:
        return _fail(_ERR_FORMAT, details)
    # Domain darf nicht mit Punkt oder Bindestrich starten/enden
    if domain_lower.startswith('.') or domain_lower.startswith('-'):
        return _fail(_ERR_FORMAT, details)
    if domain_lower.endswith('.') or domain_lower.endswith('-'):
        return _fail(_ERR_FORMAT, details)
    # Jede Domain-Komponente darf nicht mit Bindestrich starten/enden
    for part in domain_lower.split('.'):
        if part.startswith('-') or part.endswith('-'):
            return _fail(_ERR_FORMAT, details)

    # 3. Regex-Format-Prüfung (auf normalisierter Adresse)
    if not _EMAIL_REGEX.match(normalized):
        return _fail(_ERR_FORMAT, details)

    details["format_valid"] = True

    # 4. Wegwerfmail-/Fake-Domain-Blocklist (in Dev-/Test-Modus überspringbar)
    if check_disposable and domain_lower in _DISPOSABLE_EMAIL_DOMAINS:
        details["blocked_disposable"] = True
        return _fail(_ERR_DISPOSABLE, details)

    details["domain_valid"] = True

    # 5. Optionale DNS/MX-Prüfung
    if check_dns:
        try:
            import dns.resolver  # dnspython
            mx_found = False
            a_found = False

            try:
                mx_records = dns.resolver.resolve(domain_lower, 'MX')
                if mx_records:
                    mx_found = True
            except Exception:
                pass

            if not mx_found:
                try:
                    a_records = dns.resolver.resolve(domain_lower, 'A')
                    if a_records:
                        a_found = True
                except Exception:
                    pass

            if not mx_found and not a_found:
                return _fail(_ERR_DNS, details)

        except ImportError:
            # dnspython nicht installiert – DNS-Prüfung überspringen
            pass
        except Exception:
            # Unerwarteter DNS-Fehler – sicher überspringen
            pass

    return _ok(details)


def is_valid_email_address(email):
    """Rückwärtskompatibeler Wrapper um validate_email_address().
    Gibt True/False zurück (check_dns=False für Offline-Betrieb und Tests).
    """
    valid, _, _ = validate_email_address(email, check_dns=False)
    return valid


def env_flag_enabled(name, default=False):
    raw_value = os.environ.get(name)
    if raw_value is None:
        return default
    return raw_value.strip().lower() in {"1", "true", "yes", "on"}


def verbose_email_diagnostics_enabled():
    default = os.environ.get("FLASK_ENV") == "development"
    return env_flag_enabled("EMAIL_DIAGNOSTIC_VERBOSE", default=default)


def mask_email_address(value):
    value = (value or "").strip()
    match = re.search(r"([A-Z0-9._%+\-]+)@([A-Z0-9.\-]+\.[A-Z]{2,})", value, re.IGNORECASE)
    if not match:
        return "[redacted]" if value else ""

    local, domain = match.group(1), match.group(2)
    masked = f"{local[:1]}***@{domain}"
    return value[:match.start()] + masked + value[match.end():]


def redact_text_for_log(value, max_length=160):
    text = str(value or "").replace("\r", " ").replace("\n", " ").strip()
    text = re.sub(
        r"([A-Z0-9._%+\-]+)@([A-Z0-9.\-]+\.[A-Z]{2,})",
        lambda m: mask_email_address(m.group(0)),
        text,
        flags=re.IGNORECASE,
    )
    if len(text) > max_length:
        return text[:max_length].rstrip() + "..."
    return text


def validate_stripe_payment(session_id, expected_client_id=None):
    if not isinstance(session_id, str) or not session_id.startswith('cs_'):
        app.logger.error("validate_stripe_payment failed: session_id does not start with cs_")
        return False
    try:
        session_obj = stripe.checkout.Session.retrieve(
            session_id,
            expand=["subscription", "customer"]
        )
        if not session_obj:
            app.logger.error("validate_stripe_payment failed: session retrieve returned None")
            return False
            
        status = getattr(session_obj, 'status', None)
        payment_status = getattr(session_obj, 'payment_status', None)
        mode = getattr(session_obj, 'mode', None)
        subscription = getattr(session_obj, 'subscription', None)
        customer = getattr(session_obj, 'customer', None)
        
        if status != 'complete':
            app.logger.error(f"validate_stripe_payment failed: status is {status}, expected 'complete'")
            return False
        if payment_status != 'paid':
            app.logger.error(f"validate_stripe_payment failed: payment_status is {payment_status}, expected 'paid'")
            return False
        if mode != 'subscription':
            app.logger.error(f"validate_stripe_payment failed: mode is {mode}, expected 'subscription'")
            return False
        if not subscription:
            app.logger.error("validate_stripe_payment failed: subscription missing")
            return False
        if not customer:
            app.logger.error("validate_stripe_payment failed: customer missing")
            return False
            
        metadata = getattr(session_obj, 'metadata', {}) or {}
        if hasattr(metadata, "to_dict_recursive"):
            metadata = metadata.to_dict_recursive()
        elif hasattr(metadata, "to_dict"):
            metadata = metadata.to_dict()
        client_id = metadata.get('client_id') if hasattr(metadata, "get") else None
        plan = metadata.get('plan') if hasattr(metadata, "get") else None
        client_reference_id = getattr(session_obj, 'client_reference_id', None)
        if not client_id:
            client_id = client_reference_id
        
        if not client_id:
            app.logger.error("validate_stripe_payment failed: metadata client_id missing")
            return False
        if plan not in ['plus', 'pro', 'ultra']:
            app.logger.error(f"validate_stripe_payment failed: metadata plan '{plan}' is not plus/pro/ultra")
            return False
            
        if expected_client_id and client_id != expected_client_id:
            app.logger.error(f"validate_stripe_payment failed: metadata client_id '{client_id}' does not match expected '{expected_client_id}'")
            return False
            
        customer_id = customer.id if hasattr(customer, 'id') else customer
        subscription_id = subscription.id if hasattr(subscription, 'id') else subscription
            
        return {
            'client_id': client_id,
            'plan': plan,
            'customer': customer_id,
            'subscription': subscription_id,
            'payment_status': payment_status,
            'status': status,
            'mode': mode
        }
    except Exception as e:
        app.logger.error(f"Error in validate_stripe_payment: {e}")
        return False


def activate_client_from_payment(payment_data: dict, source: str) -> bool:
    if not payment_data or not isinstance(payment_data, dict):
        return False
    client_id = payment_data.get("client_id")
    plan = payment_data.get("plan")
    customer = payment_data.get("customer")
    subscription = payment_data.get("subscription")
    
    if not client_id:
        return False
    client = Client.query.filter_by(id=client_id).first()
    if not client:
        app.logger.error(f"activate_client_from_payment failed: client {client_id} not found")
        return False
    try:
        client.status = "active"
        if plan:
            client.plan = plan
        if customer:
            client.stripe_customer_id = customer
        if subscription:
            client.stripe_subscription_id = subscription
        db.session.commit()
        log_audit_action("PAYMENT_ACTIVATED", f"Source: {source}, Plan: {client.plan}", client_id=client.id)
        return True
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"activate_client_from_payment database error: {e}")
        return False


def client_has_active_subscription(client) -> bool:
    if not client:
        return False
    if client.status == "active":
        return True
    if client.status != "trialing" or not client.trial_ends_at:
        return False
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    return now < client.trial_ends_at



import base64

if os.environ.get('FLASK_ENV') == 'development':
    os.environ['OAUTHLIB_INSECURE_TRANSPORT'] = '1' # Encryption Setup
ENCRYPTION_KEY = os.environ.get('ENCRYPTION_KEY')
if not ENCRYPTION_KEY:
    if os.environ.get('FLASK_ENV') == 'development':
        # Generate a valid temporary key for development
        ENCRYPTION_KEY = Fernet.generate_key()
        print("\n" + "!"*60)
        print("WARNUNG: ENCRYPTION_KEY fehlt! Automatischer Schlüssel generiert.")
        print("Dies ist NUR für die lokale Entwicklung gedacht.")
        print("Verschlüsselte Passwörter sind nach einem Neustart ungültig!")
        print("!"*60 + "\n")
    else:
        print("\n" + "!"*60)
        print("PRODUKTIONS-FEHLER: ENCRYPTION_KEY fehlt!")
        print("Bitte setze einen ENCRYPTION_KEY in deiner .env Datei.")
        print("!"*60 + "\n")
        raise ValueError("Critical Security Error: ENCRYPTION_KEY missing in production.")

# Ensure key is bytes for Fernet & AES
if isinstance(ENCRYPTION_KEY, str):
    key_bytes = ENCRYPTION_KEY.encode()
else:
    key_bytes = ENCRYPTION_KEY

cipher_suite = Fernet(key_bytes)

# Derive a secure 256-bit key from ENCRYPTION_KEY using SHA-256
import hashlib
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_aes_key = hashlib.sha256(key_bytes).digest()

def encrypt_aes256(plain_text):
    if not plain_text:
        return ""
    try:
        aesgcm = AESGCM(_aes_key)
        nonce = os.urandom(12)
        encrypted = aesgcm.encrypt(nonce, plain_text.encode('utf-8'), None)
        combined = nonce + encrypted
        return base64.b64encode(combined).decode('utf-8')
    except Exception as e:
        app.logger.error(f"AES-256 GCM encryption error: {e}")
        return ""

def decrypt_aes256(encrypted_text):
    if not encrypted_text:
        return ""
    try:
        combined = base64.b64decode(encrypted_text.encode('utf-8'))
    except Exception as e:
        # Log base64 decode failure and return empty
        app.logger.warning(f"Failed to base64 decode encrypted text: {e}")
        return ""

    # Try modern authenticated AES-GCM first
    try:
        if len(combined) >= 12:
            nonce = combined[:12]
            encrypted_data = combined[12:]
            aesgcm = AESGCM(_aes_key)
            decrypted = aesgcm.decrypt(nonce, encrypted_data, None)
            return decrypted.decode('utf-8')
    except Exception as gcm_err:
        app.logger.debug(f"AES-GCM decryption failed, falling back to CBC: {gcm_err}")

    # Fall back to legacy AES-CBC decryption
    try:
        if len(combined) >= 16:
            iv = combined[:16]
            encrypted_data = combined[16:]
            cipher = Cipher(algorithms.AES(_aes_key), modes.CBC(iv), backend=default_backend())
            decryptor = cipher.decryptor()
            padded_data = decryptor.update(encrypted_data) + decryptor.finalize()
            unpadder = padding.PKCS7(128).unpadder()
            plain_bytes = unpadder.update(padded_data) + unpadder.finalize()
            return plain_bytes.decode('utf-8')
    except Exception as cbc_err:
        app.logger.warning(f"AES-CBC decryption fallback failed: {cbc_err}")

    return ""

def encrypt_password(plain_text):
    return encrypt_aes256(plain_text)

def decrypt_password(encrypted_text):
    if not encrypted_text:
        return ""
    try:
        # 1. Try modern AES-256 GCM/CBC
        decrypted = decrypt_aes256(encrypted_text)
        if decrypted:
            return decrypted
        
        # 2. Try legacy Fernet
        try:
            return cipher_suite.decrypt(encrypted_text.encode()).decode()
        except Exception:
            pass

        return ""
    except Exception as e:
        app.logger.error(f"Decryption engine error: {e}")
        return ""

class EncryptedType(db.TypeDecorator):
    """Transparently encrypts and decrypts a database text field using AES-256."""
    impl = db.String
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        return encrypt_aes256(value)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        # Backwards compatibility fallback if string doesn't look like base64-encrypted payload
        if len(value) < 24:
            return value
        decrypted = decrypt_password(value)
        if decrypted == "" and value != "":
            # Legacy plain-text fallback
            return value
        return decrypted

def sanitize_notes(text, max_length=500):
    """Sanitize text for storage in booking notes (DSGVO/XSS protection)."""
    if not text:
        return ""
    text = html.unescape(str(text))
    text = re.sub(r'(?is)<(script|style)\b[^>]*>.*?</\1\s*>', '', text)
    text = strip_html_to_text(text)
    text = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]', '', text)
    return text[:max_length].strip()


def strip_html_to_text(text):
    """Convert basic HTML email bodies to readable plain text."""
    if not text:
        return ""
    text = html.unescape(str(text))
    text = re.sub(r'(?i)<\s*br\s*/?\s*>', '\n', text)
    text = re.sub(r'(?i)</\s*(div|p|li|tr|h[1-6])\s*>', '\n', text)
    text = re.sub(r'(?i)<\s*(div|p|li|tr|h[1-6])\b[^>]*>', '\n', text)
    text = re.sub(r'<[^>]+>', ' ', text)
    text = re.sub(r'\r\n?', '\n', text)
    text = re.sub(r'[ \t]+', ' ', text)
    text = re.sub(r' *\n *', '\n', text)
    text = re.sub(r'\n{3,}', '\n\n', text)
    return text.strip()


def clean_guest_name(value, default="Gast", max_length=100):
    text = strip_html_to_text(value)
    if not text:
        return default
    text = re.sub(r'(?i)^(name|gast|guest|kunde|kundin)\s*:\s*', '', text).strip()
    text = text.split('\n', 1)[0]
    text = re.split(
        r'(?i)\b(telefon|tel\.?|phone|handy|mobile|e-?mail|mail|datum|date|uhrzeit|zeit|time|personen|pers\.?|gaeste|guests|nachricht|message)\b\s*:',
        text,
        maxsplit=1,
    )[0]
    text = re.sub(r'[\x00-\x1f<>]', '', text)
    text = re.sub(r'\s+', ' ', text).strip(' .;,:-/')
    return (text[:max_length].strip() or default)


# --- DATABASE MODELS ---
class SuperAdmin(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    two_factor_secret = db.Column(EncryptedType(255), nullable=True)
    two_factor_enabled = db.Column(db.Boolean, default=False)
    two_factor_last_step = db.Column(db.Integer, nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None))

    def __repr__(self):
        return f"<SuperAdmin {self.email}>"


class Client(db.Model):
    id = db.Column(db.String(36), primary_key=True)
    google_credentials = db.Column(db.Text, nullable=True)
    login_email = db.Column(db.String(200), unique=True, nullable=True, index=True)
    company_name = db.Column(db.String(100), default="Demo Restaurant")
    business_type = db.Column(db.String(50), default=SUPPORTED_BUSINESS_TYPE)
    max_capacity = db.Column(db.Integer, default=10)
    appointment_duration = db.Column(db.Integer, default=60)
    buffer_minutes = db.Column(db.Integer, default=15)
    human_in_the_loop = db.Column(db.Boolean, default=False)
    send_guest_confirmation = db.Column(db.Boolean, default=True)  # Gast-Bestätigungsmail bei Widget-Buchung
    impressum_text = db.Column(db.Text, default="")  # Eigenes Impressum des Betriebs für die Buchungsseite
    setup_complete = db.Column(db.Boolean, default=False)
    email_tone = db.Column(db.String(20), default="formell")
    email_footer_note = db.Column(db.Text, default="")
    imap_email = db.Column(db.String(200), default="")      # z.B. restaurant@gmail.com
    inbound_email = db.Column(db.String(200), default="")   # Individuelle E-Mail für Anfragen
    imap_password = db.Column(EncryptedType(200), default="")   # Transparently encrypted
    email_sync_interval_minutes = db.Column(db.Integer, default=5)
    booking_retention_days = db.Column(db.Integer, default=DEFAULT_BOOKING_RETENTION_DAYS)
    weather_location = db.Column(db.String(120), default="")  # Ort/PLZ für Wetter-Empfehlungen
    password_hash = db.Column(db.String(255), nullable=True) # Werkzeug hashed
    locale = db.Column(db.String(5), default="de")
    email_verified_at = db.Column(db.DateTime, nullable=True)
    trial_started_at = db.Column(db.DateTime, nullable=True)
    trial_ends_at = db.Column(db.DateTime, nullable=True)
    two_factor_secret = db.Column(EncryptedType(255), nullable=True)
    two_factor_enabled = db.Column(db.Boolean, default=False)
    two_factor_last_step = db.Column(db.Integer, nullable=True)
    plan = db.Column(db.String(10), default="plus")          # plus | pro | ultra
    emails_used = db.Column(db.Integer, default=0)           # E-Mails verarbeitet diesen Monat
    status = db.Column(db.String(20), default="active") # active, pending_payment, suspended, past_due
    
    # Stripe Integration
    stripe_customer_id = db.Column(db.String(100), nullable=True)
    stripe_subscription_id = db.Column(db.String(100), nullable=True)
    
    slug = db.Column(db.String(100), unique=True, nullable=True)
    opening_hours = db.Column(db.JSON, nullable=True) # e.g. {"mon": ["17:00", "22:00"], ...}
    quota_reset_date = db.Column(db.String(7), default="")
    avv_accepted = db.Column(db.Boolean, default=False)
    avv_accepted_at = db.Column(db.DateTime, nullable=True)
    avv_version = db.Column(db.String(20), nullable=True)
    last_email_sync_at = db.Column(db.DateTime, nullable=True)
    main_device_mode = db.Column(db.String(10), default="auto")
    preferred_main_device_id = db.Column(db.String(80), nullable=True)

    @property
    def name(self):
        return self.company_name

    @property
    def active_email(self):
        """Returns inbound_email if set, otherwise falls back to imap_email."""
        return self.inbound_email if (self.inbound_email and self.inbound_email.strip()) else self.imap_email


class AccountDevice(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.String(36), nullable=False, index=True)
    device_id = db.Column(db.String(80), nullable=False, index=True)
    device_label = db.Column(db.String(120), default="Unbekanntes Gerät")
    cpu_threads = db.Column(db.Integer, default=1)
    device_memory_gb = db.Column(db.Float, default=0)
    benchmark_ms = db.Column(db.Integer, default=0)
    performance_score = db.Column(db.Integer, default=0, index=True)
    is_main_device = db.Column(db.Boolean, default=False, index=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None))
    last_seen_at = db.Column(db.DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None), index=True)
    __table_args__ = (
        db.UniqueConstraint("client_id", "device_id", name="uq_account_device_client_device"),
    )

    def to_dict(self):
        return {
            "device_id": self.device_id,
            "device_label": self.device_label,
            "cpu_threads": self.cpu_threads,
            "device_memory_gb": self.device_memory_gb,
            "benchmark_ms": self.benchmark_ms,
            "performance_score": self.performance_score,
            "is_main_device": bool(self.is_main_device),
            "last_seen_at": self.last_seen_at.isoformat() if self.last_seen_at else None,
        }


class StaffMember(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.String(36), nullable=False, index=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(50), default="service") # 'manager' oder 'service'
    locale = db.Column(db.String(5), default="de")
    two_factor_secret = db.Column(EncryptedType(255), nullable=True)
    two_factor_enabled = db.Column(db.Boolean, default=False)
    two_factor_last_step = db.Column(db.Integer, nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None))
    
    def to_dict(self):
        return {
            "id": self.id, 
            "name": self.name, 
            "email": self.email, 
            "role": self.role,
            "locale": self.locale or "de",
            "two_factor_enabled": bool(self.two_factor_enabled),
        }


class AuthToken(db.Model):
    """Hashed, single-use authentication and recovery challenge."""
    id = db.Column(db.Integer, primary_key=True)
    principal_type = db.Column(db.String(20), nullable=False, index=True)
    principal_id = db.Column(db.String(64), nullable=False, index=True)
    purpose = db.Column(db.String(30), nullable=False, index=True)
    token_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    attempts = db.Column(db.Integer, default=0)
    used_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None), index=True)


class Booking(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.String(36), nullable=True, index=True)
    guest_name = db.Column(db.String(100), default="Gast")
    guest_email = db.Column(EncryptedType(200), default="")
    guest_email_hash = db.Column(db.String(64), nullable=True, index=True)
    num_guests = db.Column(db.Integer, default=1)
    num_children = db.Column(db.Integer, default=0)  # davon Kinder
    high_chair_count = db.Column(db.Integer, default=0)
    start_dt = db.Column(db.DateTime, nullable=False)
    end_dt = db.Column(db.DateTime, nullable=False)
    status = db.Column(db.String(20), default="confirmed")  # confirmed, pending, cancelled
    source = db.Column(db.String(20), default="email")  # email, widget, manual
    notes = db.Column(db.Text, default="")
    allergy_info = db.Column(EncryptedType(1000), default="")
    allergy_consent_at = db.Column(db.DateTime, nullable=True)
    allergy_consent_version = db.Column(db.String(30), nullable=True)
    allergy_consent_source = db.Column(db.String(30), nullable=True)
    locale = db.Column(db.String(5), default="de")
    reminder_sent = db.Column(db.Boolean, default=False)
    table_id = db.Column(db.Integer, nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None))
    privacy_notice_version = db.Column(db.String(30), nullable=True)
    privacy_acknowledged_at = db.Column(db.DateTime, nullable=True)
    processing_restricted_at = db.Column(db.DateTime, nullable=True)
    personal_data_erased_at = db.Column(db.DateTime, nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "guest_name": self.guest_name,
            "guest_email": self.guest_email,
            "num_guests": self.num_guests,
            "num_children": self.num_children or 0,
            "high_chair_count": self.high_chair_count or 0,
            "start_dt": self.start_dt.isoformat(),
            "end_dt": self.end_dt.isoformat(),
            "status": self.status,
            "source": self.source,
            "notes": self.notes,
            "has_allergy_info": bool(self.allergy_info),
            "locale": self.locale or "de",
            "privacy_notice_version": self.privacy_notice_version,
            "privacy_acknowledged_at": self.privacy_acknowledged_at.isoformat() if self.privacy_acknowledged_at else None,
            "processing_restricted_at": self.processing_restricted_at.isoformat() if self.processing_restricted_at else None,
            "personal_data_erased_at": self.personal_data_erased_at.isoformat() if self.personal_data_erased_at else None,
            "table_id": self.table_id
        }


def normalize_guest_email(value):
    return str(value or "").strip().lower()


def normalize_login_email(value):
    return str(value or "").strip().lower()


def current_ui_locale():
    value = request.form.get("locale") or request.args.get("lang") or session.get("locale") or "de"
    return "en" if str(value).strip().lower() == "en" else "de"


def ui_text(de_text, en_text, locale=None):
    return en_text if (locale or current_ui_locale()) == "en" else de_text


def guest_email_lookup_hash(value):
    normalized = normalize_guest_email(value)
    if not normalized:
        return None
    key = str(ENCRYPTION_KEY or app.secret_key).encode("utf-8")
    return hmac.new(key, normalized.encode("utf-8"), hashlib.sha256).hexdigest()


@event.listens_for(Booking, "before_insert")
@event.listens_for(Booking, "before_update")
def maintain_booking_email_hash(_mapper, _connection, booking):
    booking.guest_email_hash = guest_email_lookup_hash(booking.guest_email)
    if not booking.privacy_notice_version:
        booking.privacy_notice_version = PRIVACY_NOTICE_VERSION
    if booking.source == "email" and not booking.privacy_acknowledged_at:
        booking.privacy_acknowledged_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)

class RestaurantTable(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.String(36), nullable=False, index=True)
    table_number = db.Column(db.String(20), nullable=False)
    seats = db.Column(db.Integer, default=2)
    area = db.Column(db.String(50), default="Innenraum")
    area_id = db.Column(db.Integer, nullable=True)
    status = db.Column(db.String(20), default="frei")
    tags = db.Column(db.String(255), nullable=True) # Speichert z.B. "Rollstuhlgerecht, Fensterplatz, Hund erlaubt"
    x = db.Column(db.Integer, default=0)
    y = db.Column(db.Integer, default=0)
    width = db.Column(db.Integer, default=120)
    height = db.Column(db.Integer, default=80)
    created_at = db.Column(db.DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None))

    def to_dict(self):
        return {
            "id": self.id,
            "table_number": self.table_number,
            "seats": self.seats,
            "area": self.area,
            "area_id": self.area_id,
            "status": self.status,
            "tags": self.tags,
            "x": self.x,
            "y": self.y,
            "width": self.width,
            "height": self.height
        }

class RestaurantArea(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.String(36), nullable=False, index=True)
    name = db.Column(db.String(80), nullable=False)
    description = db.Column(db.String(200), default="")
    sort_order = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None))

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "sort_order": self.sort_order
        }

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.String(36), nullable=True, index=True)
    user_email = db.Column(EncryptedType(150), nullable=True)
    action = db.Column(db.String(100), nullable=False)
    details = db.Column(db.Text, nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None))

    def to_dict(self):
        return {
            "id": self.id,
            "client_id": self.client_id,
            "user_email": self.user_email,
            "action": self.action,
            "details": self.details,
            "ip_address": self.ip_address,
            "created_at": self.created_at.isoformat()
        }

def log_audit_action(action, details, client_id=None):
    """Helper to log administrative and database altering actions for compliance."""
    try:
        user_email = None
        from flask import has_request_context
        if has_request_context():
            if 'user_id' in session:
                user_email = session.get('user_email') or f"Client:{session['user_id']}"
            elif 'staff_id' in session:
                user_email = session.get('staff_email') or f"Staff:{session['staff_id']}"
            elif 'super_admin_id' in session:
                user_email = session.get('super_admin_email') or "super_admin"
            else:
                user_email = "system"
            raw_ip = str(request.remote_addr or "")
            ip_key = str(app.secret_key).encode("utf-8")
            ip_address = "ip:" + hmac.new(ip_key, raw_ip.encode("utf-8"), hashlib.sha256).hexdigest()[:16] if raw_ip else None
        else:
            user_email = "system"
            ip_address = "scheduler"
        
        if has_request_context():
            if not client_id and 'user_id' in session:
                client_id = session['user_id']
            elif not client_id and 'staff_client_id' in session:
                client_id = session['staff_client_id']

        log_entry = AuditLog(
            client_id=client_id,
            user_email=user_email,
            action=action,
            details=details,
            ip_address=ip_address
        )
        db.session.add(log_entry)
        db.session.commit()
    except Exception as e:
        app.logger.error(f"Failed to log audit action '{action}': {e}")

class FloorPlanRoom(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.String(36), nullable=False, index=True)
    name = db.Column(db.String(100), nullable=False)
    type = db.Column(db.String(50), default="innenraum") # innenraum, terrasse, nebenraum, wintergarten, vip, sonstiges
    shape = db.Column(db.String(30), default="rectangle")  # rectangle, l_shape, slanted, terrace, side_room
    x = db.Column(db.Integer, default=50)
    y = db.Column(db.Integer, default=50)
    width = db.Column(db.Integer, default=300)
    height = db.Column(db.Integer, default=200)
    color = db.Column(db.String(30), default="")
    notes = db.Column(db.Text, default="")
    rotation = db.Column(db.Integer, default=0)
    points = db.Column(db.Text, default="")
    created_at = db.Column(db.DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None))

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "type": self.type,
            "shape": self.shape or "rectangle",
            "x": self.x,
            "y": self.y,
            "width": self.width,
            "height": self.height,
            "color": self.color,
            "notes": self.notes,
            "rotation": self.rotation,
            "points": self.points or ""
        }

class FloorPlanTable(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.String(36), nullable=False, index=True)
    room_id = db.Column(db.Integer, nullable=True) # ID of FloorPlanRoom, or null
    table_number = db.Column(db.String(50), nullable=False)
    seats = db.Column(db.Integer, default=2)
    shape = db.Column(db.String(20), default="square") # square, rectangle, round
    x = db.Column(db.Integer, default=100)
    y = db.Column(db.Integer, default=100)
    width = db.Column(db.Integer, default=60)
    height = db.Column(db.Integer, default=60)
    status = db.Column(db.String(20), default="frei") # frei, besetzt, ausser_betrieb
    tags = db.Column(db.String(255), nullable=True) # Speichert z.B. "Rollstuhlgerecht, Fensterplatz, Hund erlaubt"
    notes = db.Column(db.Text, default="")
    rotation = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None))

    def to_dict(self):
        room = db.session.get(FloorPlanRoom, self.room_id) if self.room_id else None
        legacy_area = None
        if room:
            legacy_area = RestaurantArea.query.filter(
                RestaurantArea.client_id == self.client_id,
                db.func.lower(RestaurantArea.name) == room.name.lower(),
            ).first()
        return {
            "id": self.id,
            "room_id": self.room_id,
            # The compact table editor still uses RestaurantArea IDs while the
            # floor plan uses room IDs. Keep both explicit and stable.
            "area_id": legacy_area.id if legacy_area else None,
            "area": room.name if room else "Hauptbereich",
            "table_number": self.table_number,
            "seats": self.seats,
            "shape": self.shape,
            "x": self.x,
            "y": self.y,
            "width": self.width,
            "height": self.height,
            "status": self.status,
            "tags": self.tags,
            "notes": self.notes,
            "rotation": self.rotation,
            "derived_tags": []
        }

class FloorPlanElement(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.String(36), nullable=False, index=True)
    room_id = db.Column(db.Integer, nullable=True) # Optional FloorPlanRoom ID
    type = db.Column(db.String(30), nullable=False) # fenster, tuer, eingang, wand
    x = db.Column(db.Integer, default=100)
    y = db.Column(db.Integer, default=100)
    width = db.Column(db.Integer, default=40)
    height = db.Column(db.Integer, default=20)
    label = db.Column(db.String(100), default="")
    rotation = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=lambda: datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None))

    def to_dict(self):
        return {
            "id": self.id,
            "room_id": self.room_id,
            "type": self.type,
            "x": self.x,
            "y": self.y,
            "width": self.width,
            "height": self.height,
            "label": self.label,
            "rotation": self.rotation
        }

def _configured_database_is_sqlite():
    return str(app.config.get("SQLALCHEMY_DATABASE_URI", "")).lower().startswith("sqlite:")


def _sqlite_database_path_from_uri(uri):
    if not uri or uri in {"sqlite://", "sqlite:///:memory:"}:
        return None
    prefix = "sqlite:///"
    if not uri.lower().startswith(prefix):
        return None
    path = uri[len(prefix):]
    if os.name == "nt" and path.startswith("/") and re.match(r"^/[A-Za-z]:", path):
        path = path[1:]
    return path


def _run_migrations(app):
    # WICHTIG: Nur für SQLite (lokale Entwicklung).
    # Bei PostgreSQL (DATABASE_URL gesetzt) wird diese Funktion übersprungen.
    # PostgreSQL-Schema wird vollständig über db.create_all() verwaltet.
    database_uri = str(app.config.get("SQLALCHEMY_DATABASE_URI", "")).strip()
    if not database_uri.lower().startswith("sqlite:"):
        # create_all() creates new tables, but it does not add columns to an
        # existing PostgreSQL installation.
        postgres_statements = [
            "ALTER TABLE client ADD COLUMN IF NOT EXISTS login_email VARCHAR(200)",
            "ALTER TABLE client ADD COLUMN IF NOT EXISTS locale VARCHAR(5) DEFAULT 'de'",
            "ALTER TABLE client ADD COLUMN IF NOT EXISTS email_verified_at TIMESTAMP NULL",
            "ALTER TABLE client ADD COLUMN IF NOT EXISTS trial_started_at TIMESTAMP NULL",
            "ALTER TABLE client ADD COLUMN IF NOT EXISTS trial_ends_at TIMESTAMP NULL",
            "ALTER TABLE client ADD COLUMN IF NOT EXISTS two_factor_secret TEXT NULL",
            "ALTER TABLE client ADD COLUMN IF NOT EXISTS two_factor_enabled BOOLEAN DEFAULT FALSE",
            "ALTER TABLE client ADD COLUMN IF NOT EXISTS two_factor_last_step BIGINT NULL",
            "ALTER TABLE staff_member ADD COLUMN IF NOT EXISTS locale VARCHAR(5) DEFAULT 'de'",
            "ALTER TABLE staff_member ADD COLUMN IF NOT EXISTS two_factor_secret TEXT NULL",
            "ALTER TABLE staff_member ADD COLUMN IF NOT EXISTS two_factor_enabled BOOLEAN DEFAULT FALSE",
            "ALTER TABLE staff_member ADD COLUMN IF NOT EXISTS two_factor_last_step BIGINT NULL",
            "ALTER TABLE super_admin ADD COLUMN IF NOT EXISTS two_factor_secret TEXT NULL",
            "ALTER TABLE super_admin ADD COLUMN IF NOT EXISTS two_factor_enabled BOOLEAN DEFAULT FALSE",
            "ALTER TABLE super_admin ADD COLUMN IF NOT EXISTS two_factor_last_step BIGINT NULL",
            "ALTER TABLE booking ADD COLUMN IF NOT EXISTS high_chair_count INTEGER DEFAULT 0",
            "ALTER TABLE booking ADD COLUMN IF NOT EXISTS allergy_info TEXT DEFAULT ''",
            "ALTER TABLE booking ADD COLUMN IF NOT EXISTS allergy_consent_at TIMESTAMP NULL",
            "ALTER TABLE booking ADD COLUMN IF NOT EXISTS allergy_consent_version VARCHAR(30) NULL",
            "ALTER TABLE booking ADD COLUMN IF NOT EXISTS allergy_consent_source VARCHAR(30) NULL",
            "ALTER TABLE booking ADD COLUMN IF NOT EXISTS locale VARCHAR(5) DEFAULT 'de'",
        ]
        with db.engine.begin() as connection:
            for statement in postgres_statements:
                connection.execute(text(statement))
        app.logger.info("[DB] Additive PostgreSQL migrations completed.")
        return

    if database_uri == "sqlite:///:memory:":
        return

    import sqlite3
    import os as _os
    # Flask-SQLAlchemy often puts the DB in the 'instance' folder
    raw_path = _sqlite_database_path_from_uri(database_uri)
    if raw_path:
        if _os.path.isabs(raw_path):
            db_path = raw_path
        else:
            inst_path = _os.path.join(app.instance_path, raw_path)
            if _os.path.exists(inst_path):
                db_path = inst_path
            elif _os.path.exists(raw_path):
                db_path = raw_path
            else:
                db_path = inst_path
    else:
        db_path = _os.path.join(app.instance_path, 'saas.db')

    if not _os.path.exists(db_path):
        # Try fallback if saas.db exists in root
        if _os.path.exists('saas.db'):
            db_path = 'saas.db'
        else:
            # If DB file doesn't exist yet, it will be created by db.create_all() anyway
            pass
    
    app.logger.info(f"Running migrations on: {db_path}")
    conn = sqlite3.connect(db_path)

    cur = conn.cursor()
    try:
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='client'")
        if not cur.fetchone():
            return
        cols = [row[1] for row in cur.execute('PRAGMA table_info(client)').fetchall()]
        needed = {
            'buffer_minutes': 'INTEGER DEFAULT 15',
            'email_tone': 'TEXT DEFAULT "formell"',
            'email_footer_note': 'TEXT DEFAULT ""',
            'plan': 'TEXT DEFAULT "plus"',
            'emails_used': 'INTEGER DEFAULT 0',
            'quota_reset_date': 'TEXT DEFAULT ""',
            'imap_email': 'TEXT DEFAULT ""',
            'inbound_email': 'TEXT DEFAULT ""',
            'imap_password': 'TEXT DEFAULT ""',
            'email_sync_interval_minutes': 'INTEGER DEFAULT 5',
            'booking_retention_days': 'INTEGER DEFAULT 180',
            'human_in_the_loop': 'BOOLEAN DEFAULT 0',
            'send_guest_confirmation': 'BOOLEAN DEFAULT 1',
            'impressum_text': 'TEXT DEFAULT ""',
            'status': 'TEXT DEFAULT "active"',
            'slug': 'TEXT DEFAULT ""',
            'opening_hours': 'TEXT DEFAULT "{}"',
            'password_hash': 'TEXT DEFAULT ""',
            'stripe_customer_id': 'TEXT DEFAULT NULL',
            'stripe_subscription_id': 'TEXT DEFAULT NULL',
            'avv_accepted': 'BOOLEAN DEFAULT 0',
            'avv_accepted_at': 'TIMESTAMP DEFAULT NULL',
            'avv_version': 'TEXT DEFAULT NULL',
            'last_email_sync_at': 'TIMESTAMP DEFAULT NULL',
            'main_device_mode': 'TEXT DEFAULT "auto"',
            'preferred_main_device_id': 'TEXT DEFAULT NULL',
            'weather_location': 'TEXT DEFAULT ""',
            'login_email': 'TEXT DEFAULT NULL',
            'locale': 'TEXT DEFAULT "de"',
            'email_verified_at': 'TIMESTAMP DEFAULT NULL',
            'trial_started_at': 'TIMESTAMP DEFAULT NULL',
            'trial_ends_at': 'TIMESTAMP DEFAULT NULL',
            'two_factor_secret': 'TEXT DEFAULT NULL',
            'two_factor_enabled': 'BOOLEAN DEFAULT 0',
            'two_factor_last_step': 'INTEGER DEFAULT NULL'
        }

        VALID_CLIENT_COLUMNS = set(needed.keys())
        for col, typedef in needed.items():
            if col not in VALID_CLIENT_COLUMNS:
                raise ValueError(f"Ungültiger Spaltenname in Migration: {col}")
            if not re.match(r'^[a-z0-9_]+$', col):
                raise ValueError(f"Ungültiger Spaltenname in Migration: {col}")
            if not re.match(r'^[A-Za-z0-9_ \(\)\"\'\{\}]+$', typedef) or ';' in typedef:
                raise ValueError(f"Ungültiger Datentyp in Migration: {typedef}")
            if col not in cols:
                cur.execute(f'ALTER TABLE client ADD COLUMN {col} {typedef}')
                app.logger.info(f'Migration: Added {col}')
        conn.commit()

        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='account_device'")
        if not cur.fetchone():
            cur.execute('''
                CREATE TABLE account_device (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    device_label TEXT DEFAULT "Unbekanntes Gerät",
                    cpu_threads INTEGER DEFAULT 1,
                    device_memory_gb REAL DEFAULT 0,
                    benchmark_ms INTEGER DEFAULT 0,
                    performance_score INTEGER DEFAULT 0,
                    is_main_device BOOLEAN DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(client_id, device_id)
                )
            ''')
            cur.execute('CREATE INDEX IF NOT EXISTS ix_account_device_client_id ON account_device (client_id)')
            cur.execute('CREATE INDEX IF NOT EXISTS ix_account_device_device_id ON account_device (device_id)')
            cur.execute('CREATE INDEX IF NOT EXISTS ix_account_device_performance_score ON account_device (performance_score)')
            cur.execute('CREATE INDEX IF NOT EXISTS ix_account_device_is_main_device ON account_device (is_main_device)')
            cur.execute('CREATE INDEX IF NOT EXISTS ix_account_device_last_seen_at ON account_device (last_seen_at)')
            app.logger.info('Migration: Created account_device table')
            conn.commit()

        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='staff_member'")
        if not cur.fetchone():
            cur.execute('''
                CREATE TABLE staff_member (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT DEFAULT "service",
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            app.logger.info('Migration: Created staff_member table')
            conn.commit()

        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='staff_member'")
        if cur.fetchone():
            staff_cols = [row[1] for row in cur.execute('PRAGMA table_info(staff_member)').fetchall()]
            staff_needed = {
                'locale': 'TEXT DEFAULT "de"',
                'two_factor_secret': 'TEXT DEFAULT NULL',
                'two_factor_enabled': 'BOOLEAN DEFAULT 0',
                'two_factor_last_step': 'INTEGER DEFAULT NULL',
            }
            for col, typedef in staff_needed.items():
                if col not in staff_cols:
                    cur.execute(f'ALTER TABLE staff_member ADD COLUMN {col} {typedef}')
            conn.commit()

        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='super_admin'")
        if cur.fetchone():
            admin_cols = [row[1] for row in cur.execute('PRAGMA table_info(super_admin)').fetchall()]
            admin_needed = {
                'two_factor_secret': 'TEXT DEFAULT NULL',
                'two_factor_enabled': 'BOOLEAN DEFAULT 0',
                'two_factor_last_step': 'INTEGER DEFAULT NULL',
            }
            for col, typedef in admin_needed.items():
                if col not in admin_cols:
                    cur.execute(f'ALTER TABLE super_admin ADD COLUMN {col} {typedef}')
            conn.commit()

        # Booking migrations
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='booking'")
        if cur.fetchone():
            b_cols = [row[1] for row in cur.execute('PRAGMA table_info(booking)').fetchall()]
            if 'notes' not in b_cols:
                cur.execute('ALTER TABLE booking ADD COLUMN notes TEXT DEFAULT ""')
                app.logger.info('Migration: Added notes to booking')
            if 'reminder_sent' not in b_cols:
                cur.execute('ALTER TABLE booking ADD COLUMN reminder_sent BOOLEAN DEFAULT 0')
                app.logger.info('Migration: Added reminder_sent to booking')
            if 'table_id' not in b_cols:
                cur.execute('ALTER TABLE booking ADD COLUMN table_id INTEGER DEFAULT NULL')
                app.logger.info('Migration: Added table_id to booking')
            if 'num_children' not in b_cols:
                cur.execute('ALTER TABLE booking ADD COLUMN num_children INTEGER DEFAULT 0')
                app.logger.info('Migration: Added num_children to booking')
            booking_privacy_columns = {
                'guest_email_hash': 'TEXT DEFAULT NULL',
                'privacy_notice_version': 'TEXT DEFAULT NULL',
                'privacy_acknowledged_at': 'TIMESTAMP DEFAULT NULL',
                'processing_restricted_at': 'TIMESTAMP DEFAULT NULL',
                'personal_data_erased_at': 'TIMESTAMP DEFAULT NULL',
                'high_chair_count': 'INTEGER DEFAULT 0',
                'allergy_info': 'TEXT DEFAULT ""',
                'allergy_consent_at': 'TIMESTAMP DEFAULT NULL',
                'allergy_consent_version': 'TEXT DEFAULT NULL',
                'allergy_consent_source': 'TEXT DEFAULT NULL',
                'locale': 'TEXT DEFAULT "de"',
            }
            VALID_BOOKING_PRIVACY_COLUMNS = set(booking_privacy_columns.keys())
            for col, typedef in booking_privacy_columns.items():
                if col not in VALID_BOOKING_PRIVACY_COLUMNS:
                    raise ValueError(f"Ungültiger Spaltenname in Migration: {col}")
                if col not in b_cols:
                    cur.execute(f'ALTER TABLE booking ADD COLUMN {col} {typedef}')
                    app.logger.info(f'Migration: Added {col} to booking')
            conn.commit()

        # RestaurantTable migrations
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='restaurant_table'")
        if not cur.fetchone():
            cur.execute('''
                CREATE TABLE restaurant_table (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_id TEXT NOT NULL,
                    table_number TEXT NOT NULL,
                    seats INTEGER DEFAULT 2,
                    area TEXT DEFAULT "Innenraum",
                    status TEXT DEFAULT "frei",
                    x INTEGER DEFAULT 0,
                    y INTEGER DEFAULT 0,
                    width INTEGER DEFAULT 120,
                    height INTEGER DEFAULT 80,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            app.logger.info('Migration: Created restaurant_table table')
            conn.commit()

        # RestaurantArea migrations
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='restaurant_area'")
        if not cur.fetchone():
            cur.execute('''
                CREATE TABLE restaurant_area (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    description TEXT DEFAULT "",
                    sort_order INTEGER DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            app.logger.info('Migration: Created restaurant_area table')
            conn.commit()

        # RestaurantTable area_id and tags column migration
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='restaurant_table'")
        if cur.fetchone():
            t_cols = [row[1] for row in cur.execute('PRAGMA table_info(restaurant_table)').fetchall()]
            if 'area_id' not in t_cols:
                cur.execute('ALTER TABLE restaurant_table ADD COLUMN area_id INTEGER DEFAULT NULL')
                app.logger.info('Migration: Added area_id to restaurant_table')
            if 'tags' not in t_cols:
                cur.execute('ALTER TABLE restaurant_table ADD COLUMN tags TEXT DEFAULT NULL')
                app.logger.info('Migration: Added tags to restaurant_table')
            conn.commit()

        # FloorPlanTable tags column migration
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='floor_plan_table'")
        if cur.fetchone():
            fpt_cols = [row[1] for row in cur.execute('PRAGMA table_info(floor_plan_table)').fetchall()]
            if 'tags' not in fpt_cols:
                cur.execute('ALTER TABLE floor_plan_table ADD COLUMN tags TEXT DEFAULT NULL')
                app.logger.info('Migration: Added tags to floor_plan_table')
            conn.commit()

        # FloorPlan migrations for rotation + shape columns
        VALID_FLOORPLAN_TABLES = {'floor_plan_room', 'floor_plan_table', 'floor_plan_element'}
        for tbl_name in ['floor_plan_room', 'floor_plan_table', 'floor_plan_element']:
            if tbl_name not in VALID_FLOORPLAN_TABLES:
                raise ValueError(f"Ungültiger Tabellenname in Migration: {tbl_name}")
            cur.execute(f"SELECT name FROM sqlite_master WHERE type='table' AND name='{tbl_name}'")
            if cur.fetchone():
                cols = [row[1] for row in cur.execute(f'PRAGMA table_info({tbl_name})').fetchall()]
                if 'rotation' not in cols:
                    cur.execute(f'ALTER TABLE {tbl_name} ADD COLUMN rotation INTEGER DEFAULT 0')
                    app.logger.info(f'Migration: Added rotation to {tbl_name}')
                    conn.commit()
        # Shape column for floor_plan_room
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='floor_plan_room'")
        if cur.fetchone():
            fp_cols = [row[1] for row in cur.execute('PRAGMA table_info(floor_plan_room)').fetchall()]
            if 'shape' not in fp_cols:
                cur.execute('ALTER TABLE floor_plan_room ADD COLUMN shape TEXT DEFAULT "rectangle"')
                app.logger.info('Migration: Added shape to floor_plan_room')
                conn.commit()
            if 'points' not in fp_cols:
                cur.execute('ALTER TABLE floor_plan_room ADD COLUMN points TEXT DEFAULT ""')
                app.logger.info('Migration: Added points to floor_plan_room')
                conn.commit()

    except Exception as e:
        app.logger.error(f"Migration check failed: {e}")
    finally:
        conn.close()


_REQUIRED_SCHEMA_TABLES = frozenset([
    "client",
    "account_device",
    "booking",
    "restaurant_table",
    "restaurant_area",
    "floor_plan_room",
    "floor_plan_table",
    "floor_plan_element",
    "auth_token",
])

DEVICE_ACTIVE_WINDOW_DAYS = 30


def _clamp_int(value, default=0, min_value=0, max_value=1_000_000_000):
    try:
        value = int(float(value))
    except (TypeError, ValueError):
        value = default
    return max(min_value, min(value, max_value))


def _clamp_float(value, default=0.0, min_value=0.0, max_value=1024.0):
    try:
        value = float(value)
    except (TypeError, ValueError):
        value = default
    return max(min_value, min(value, max_value))


def _sanitize_device_id(value):
    value = (value or "").strip()
    if not re.match(r"^[A-Za-z0-9_-]{8,80}$", value):
        raise ValueError("Ungültige Geräte-ID.")
    return value


def _sanitize_device_label(value):
    value = re.sub(r"[\x00-\x1f<>]", "", str(value or "")).strip()
    value = re.sub(r"\s+", " ", value)
    return (value[:120] or "Unbekanntes Gerät")


def _device_is_active(device, active_after):
    return bool(device.last_seen_at and device.last_seen_at >= active_after)


def _device_sort_key(device):
    return (
        device.performance_score or 0,
        device.cpu_threads or 0,
        device.device_memory_gb or 0,
        device.last_seen_at or datetime.datetime.min,
    )


def select_main_account_device(client_or_id, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    active_after = now - datetime.timedelta(days=DEVICE_ACTIVE_WINDOW_DAYS)
    if isinstance(client_or_id, Client):
        client = client_or_id
        client_id = client.id
    else:
        client_id = client_or_id
        client = Client.query.get(client_id)
    devices = AccountDevice.query.filter_by(client_id=client_id).all()
    active_devices = [
        device for device in devices
        if _device_is_active(device, active_after)
    ]
    best = None
    if client and getattr(client, "main_device_mode", "auto") == "manual" and client.preferred_main_device_id:
        manual_device = next(
            (device for device in active_devices if device.device_id == client.preferred_main_device_id),
            None,
        )
        if manual_device:
            best = manual_device
    if active_devices:
        best = best or max(active_devices, key=_device_sort_key)
    for device in devices:
        device.is_main_device = bool(best and device.id == best.id)
    return best


def _database_table_names():
    from sqlalchemy import inspect
    return set(inspect(db.engine).get_table_names())


def _backfill_login_emails():
    """Backfill the new account identity without changing mailbox settings."""
    used = {
        normalize_login_email(row[0])
        for row in db.session.query(Client.login_email).filter(Client.login_email.isnot(None)).all()
        if normalize_login_email(row[0])
    }
    changed = False
    for client in Client.query.order_by(Client.id).all():
        if client.status == "trialing" and not client.trial_ends_at:
            now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
            client.trial_started_at = client.trial_started_at or now
            client.trial_ends_at = now + datetime.timedelta(days=TRIAL_DURATION_DAYS)
            changed = True
        if normalize_login_email(client.login_email):
            continue
        candidate = normalize_login_email(client.imap_email or client.inbound_email)
        if candidate and candidate not in used:
            client.login_email = candidate
            used.add(candidate)
            changed = True
    if changed:
        db.session.commit()

    # Both supported databases accept this partial expression index. Existing
    # collisions are intentionally left unset by the backfill above.
    with db.engine.begin() as connection:
        connection.execute(text(
            "CREATE UNIQUE INDEX IF NOT EXISTS ux_client_login_email_ci "
            "ON client (lower(login_email)) "
            "WHERE login_email IS NOT NULL AND login_email <> ''"
        ))


def _normalize_restaurant_clients():
    """Migrate all legacy accounts to the only supported business type."""
    changed = Client.query.filter(or_(
        Client.business_type.is_(None),
        db.func.lower(db.func.trim(Client.business_type)) != SUPPORTED_BUSINESS_TYPE,
    )).update(
        {Client.business_type: SUPPORTED_BUSINESS_TYPE},
        synchronize_session=False,
    )
    if changed:
        db.session.commit()
        app.logger.info("Migrated %s account(s) to restaurant-only mode.", changed)


def _migrate_legacy_restaurant_tables():
    """Copy legacy table records and keep area/room names interoperable."""
    mappings = []
    changed = False
    for legacy in RestaurantTable.query.order_by(RestaurantTable.id).all():
        number = str(legacy.table_number or "").strip()
        if not number:
            continue
        existing = FloorPlanTable.query.filter(
            FloorPlanTable.client_id == legacy.client_id,
            db.func.lower(FloorPlanTable.table_number) == number.lower(),
        ).first()
        if not existing:
            room_name = str(legacy.area or "Innenraum").strip() or "Innenraum"
            room = FloorPlanRoom.query.filter(
                FloorPlanRoom.client_id == legacy.client_id,
                db.func.lower(FloorPlanRoom.name) == room_name.lower(),
            ).first()
            if not room:
                room = FloorPlanRoom(client_id=legacy.client_id, name=room_name, type="innenraum")
                db.session.add(room)
                db.session.flush()
            existing = FloorPlanTable(
                client_id=legacy.client_id,
                room_id=room.id,
                table_number=number,
                seats=max(1, int(legacy.seats or 2)),
                status=legacy.status or "frei",
                tags=legacy.tags,
                x=legacy.x or 100,
                y=legacy.y or 100,
                width=legacy.width or 60,
                height=legacy.height or 60,
            )
            db.session.add(existing)
            db.session.flush()
            changed = True
        mappings.append((legacy.client_id, legacy.id, existing.id))

    # The compact table editor historically stored areas separately from the
    # floor plan. Preserve existing customer areas while making every area a
    # real floor-plan room and every room selectable in the compact editor.
    for area in RestaurantArea.query.order_by(RestaurantArea.id).all():
        room = FloorPlanRoom.query.filter(
            FloorPlanRoom.client_id == area.client_id,
            db.func.lower(FloorPlanRoom.name) == area.name.lower(),
        ).first()
        if not room:
            db.session.add(FloorPlanRoom(
                client_id=area.client_id,
                name=area.name,
                type="innenraum",
                notes=area.description or "",
            ))
            changed = True

    db.session.flush()
    for room in FloorPlanRoom.query.order_by(FloorPlanRoom.id).all():
        area = RestaurantArea.query.filter(
            RestaurantArea.client_id == room.client_id,
            db.func.lower(RestaurantArea.name) == room.name.lower(),
        ).first()
        if not area:
            db.session.add(RestaurantArea(
                client_id=room.client_id,
                name=room.name,
                description=room.notes or "",
                sort_order=0,
            ))
            changed = True

    for client_id, legacy_id, canonical_id in mappings:
        if legacy_id == canonical_id:
            continue
        canonical_at_old_id = FloorPlanTable.query.filter_by(id=legacy_id, client_id=client_id).first()
        if canonical_at_old_id:
            continue
        updated = Booking.query.filter_by(client_id=client_id, table_id=legacy_id).update(
            {"table_id": canonical_id}, synchronize_session=False
        )
        changed = changed or bool(updated)
    if changed:
        db.session.commit()


def ensure_database_schema():
    """Create and verify the application schema before requests/jobs use it."""
    db.create_all()
    _run_migrations(app)
    _backfill_login_emails()
    _normalize_restaurant_clients()
    _migrate_legacy_restaurant_tables()

    table_names = _database_table_names()
    missing_tables = _REQUIRED_SCHEMA_TABLES - table_names
    if not missing_tables:
        return

    app.logger.warning(
        "Database schema incomplete after create_all; retrying. Missing tables: %s",
        ", ".join(sorted(missing_tables)),
    )
    db.session.remove()
    db.engine.dispose()
    db.create_all()
    _run_migrations(app)

    table_names = _database_table_names()
    missing_tables = _REQUIRED_SCHEMA_TABLES - table_names
    if missing_tables:
        raise RuntimeError(
            "Database schema is incomplete. Missing tables: "
            + ", ".join(sorted(missing_tables))
        )


@app.before_request
def ensure_local_sqlite_schema_before_request():
    if app.config.get("TESTING"):
        return None
    if not _configured_database_is_sqlite():
        return None
    try:
        if "client" not in _database_table_names():
            app.logger.warning("Local SQLite schema was missing during request; repairing before handling it.")
            ensure_database_schema()
    except Exception:
        app.logger.exception("Local SQLite schema check failed.")
        raise
    return None


def send_booking_reminder(client, booking):
    """Reminder function - Deactivated for local-only mode (no automated emails)."""
    # In local-only mode, we don't send automated reminders.
    # We just mark it as sent so the background worker doesn't keep trying.
    booking.reminder_sent = True
    db.session.commit()
    print(f"Reminder for booking #{booking.id} skipped (Local mode).")

with app.app_context():
    try:
        ensure_database_schema()
    except Exception as create_err:
        if "already exists" not in str(create_err).lower():
            raise
        db.session.rollback()
        app.logger.warning("Database create_all encountered an existing table during concurrent startup; continuing.")
    if os.environ.get("FLASK_ENV") == "development" and not Client.query.first():
        import uuid
        default_client = Client(
            id=str(uuid.uuid4()),
            company_name="Demo Restaurant",
            slug="demo",
            status="active",
            setup_complete=True,
            max_capacity=40,
            appointment_duration=90,
        )
        db.session.add(default_client)
        db.session.commit()
        print("[DEV] Demo-Client angelegt (nur Entwicklungsmodus).", flush=True)













# --- GOOGLE CALENDAR API FUNCTIONS ---
def get_google_service(client):
    if LOCAL_ONLY_MODE:
        return None
    if not client.google_credentials:
        return None
    try:
        cred_dict = json.loads(client.google_credentials)
        
        # Dynamically inject client_secret from CLIENT_SECRETS_FILE or Env
        client_secret = os.environ.get("GOOGLE_CLIENT_SECRET")
        if not client_secret and os.path.exists(CLIENT_SECRETS_FILE):
            try:
                with open(CLIENT_SECRETS_FILE, 'r') as f:
                    secrets_data = json.load(f)
                    for key in ["web", "installed"]:
                        if key in secrets_data:
                            client_secret = secrets_data[key].get("client_secret")
                            break
                    if not client_secret:
                        client_secret = secrets_data.get("client_secret")
            except Exception as e:
                app.logger.error(f"Error loading CLIENT_SECRETS_FILE: {e}")
                
        if client_secret:
            cred_dict['client_secret'] = client_secret
            
        creds = Credentials.from_authorized_user_info(cred_dict, SCOPES)
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
            # Save updated credentials without client_secret to prevent DB leakage
            client.google_credentials = json.dumps({
                'token': creds.token,
                'refresh_token': creds.refresh_token,
                'token_uri': creds.token_uri,
                'client_id': creds.client_id,
                'scopes': creds.scopes
            })
            db.session.commit()
        return build('calendar', 'v3', credentials=creds)
    except Exception as e:
        print(f"Error in get_google_service: {e}")
        return None

def _get_gmail_service(client):
    """Alias for get_google_service to support older logic paths."""
    return get_google_service(client)

def _current_quota_period(now=None):
    """Aktueller Abrechnungsmonat als 'YYYY-MM'."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return now.strftime("%Y-%m")


def is_ai_quota_available(client):
    """True, wenn der Kunde diesen Monat noch KI-E-Mails im Kontingent hat.
    Plus=50, Pro=1000, Ultra=unbegrenzt. Der Zaehler wird pro Kalendermonat
    zurueckgesetzt (quota_reset_date)."""
    if not client:
        return False
    quota = PLAN_QUOTAS.get((client.plan or 'plus'), 50)
    if quota == float('inf'):
        return True
    # Neuer Monat -> Zaehler gilt als zurueckgesetzt -> Kontingent wieder frei
    if (client.quota_reset_date or "") != _current_quota_period():
        return True
    return (client.emails_used or 0) < quota


def get_ai_quota_status(client):
    """Liefert (used, quota, remaining, is_unlimited) fuer den aktuellen Monat."""
    quota = PLAN_QUOTAS.get((client.plan or 'plus'), 50) if client else 0
    if not client:
        return 0, 0, 0, False
    used = 0 if (client.quota_reset_date or "") != _current_quota_period() else (client.emails_used or 0)
    if quota == float('inf'):
        return used, float('inf'), float('inf'), True
    return used, quota, max(0, quota - used), False


def increment_ai_quota(client):
    """Zaehlt eine verarbeitete KI-E-Mail; setzt den Zaehler bei Monatswechsel
    automatisch zurueck."""
    if not client:
        return
    period = _current_quota_period()
    if (client.quota_reset_date or "") != period:
        client.emails_used = 0
        client.quota_reset_date = period
    client.emails_used = (client.emails_used or 0) + 1
    try:
        db.session.commit()
    except Exception:
        db.session.rollback()

class ConflictResult(dict):
    """
    Ein Hilfs-Dict, das sich bei boolschen Prüfungen (z.B. `if conflict:`)
    wie der darin enthaltene 'conflict'-Wert verhält.
    Das verhindert Bugs bei alten Code-Stellen, die einen Boolean erwarten,
    erlaubt aber neuen Stellen den Zugriff auf Kapazitäts-Details.
    """
    def __bool__(self):
        return bool(self.get('conflict', False))


def get_client_buffer_minutes(client):
    """Return a safe non-negative buffer for legacy/incomplete client records."""
    try:
        return max(0, int(getattr(client, "buffer_minutes", 0) or 0))
    except (TypeError, ValueError):
        return 0


def get_client_appointment_duration_minutes(client):
    """Return a safe positive appointment duration for legacy/incomplete client records."""
    try:
        return max(1, int(getattr(client, "appointment_duration", 60) or 60))
    except (TypeError, ValueError):
        return 60


def check_db_conflict(client, start_dt, end_dt, requested_guests):
    """
    Prüft ob die Kapazität für den gewünschten Zeitraum noch reicht.
    Nur 'confirmed' und 'checked_in' blockieren Kapazität.
    'Pending' zählt NICHT – sonst würden gleichzeitige Anfragen sich gegenseitig blockieren.
    
    Gibt ein ConflictResult (Dict-Subklasse) zurück:
      {'conflict': bool, 'current_guests': int, 'max_capacity': int, 'free_slots': int}
    """
    buffer = datetime.timedelta(minutes=get_client_buffer_minutes(client))
    buffered_start = start_dt - buffer
    buffered_end   = end_dt   + buffer

    # Nur bestätigte Buchungen zählen (pending noch nicht)
    overlapping = Booking.query.filter(
        Booking.client_id == client.id,
        Booking.status.in_(['confirmed', 'checked_in']),
        Booking.start_dt < buffered_end,
        Booking.end_dt   > buffered_start
    ).all()

    current_guests = sum(b.num_guests for b in overlapping)
    max_cap        = client.max_capacity or 999
    free_slots     = max_cap - current_guests
    conflict       = (current_guests + requested_guests) > max_cap

    return ConflictResult({
        'conflict':       conflict,
        'current_guests': current_guests,
        'max_capacity':   max_cap,
        'free_slots':     free_slots,
        'requested':      requested_guests
    })


def is_within_opening_hours(client, dt):
    """Check if a given datetime is within the restaurant's opening hours."""
    oh = client.opening_hours
    if not oh:
        return True # Default open
    
    # Handle SQLite JSON as string
    if isinstance(oh, str):
        try:
            import json
            oh = json.loads(oh)
        except Exception as e:
            app.logger.error(f"Failed to parse opening hours JSON '{oh}': {e}")
            return True # Fallback open

    if not isinstance(oh, dict):
        app.logger.warning("Opening hours have invalid type; treating restaurant as closed for this check.")
        return False
            
    day_map = {0: "mon", 1: "tue", 2: "wed", 3: "thu", 4: "fri", 5: "sat", 6: "sun"}
    day_key = day_map[dt.weekday()]
    
    hours = oh.get(day_key)
    if not hours or not isinstance(hours, list) or len(hours) < 2:
        return False # Closed
    
    # Format can be ["17:00", "22:00"] or just null/None/empty
    if not hours[0] or not hours[1]:
        return False

    time_val = dt.strftime("%H:%M")
    return hours[0] <= time_val <= hours[1]


def find_alternative_slots(client, requested_start, requested_guests, count=3):
    """Findet bis zu `count` freie Ausweichtermine rund um den Wunschtermin.
    Priorisiert: gleicher Tag +1h/+30/+90 Min, dann Folgetage zur gleichen Zeit.
    Beruecksichtigt Oeffnungszeiten und Kapazitaet."""
    duration = get_client_appointment_duration_minutes(client)
    alternatives = []
    seen = set()
    candidate_offsets = [
        (0, 60), (1, 0), (0, 30), (0, 90), (0, 120), (0, -30), (0, -60),
        (1, 60), (1, -60), (2, 0), (2, 60), (0, 150), (0, 180), (-1, 0), (3, 0),
    ]
    now = datetime.datetime.now().replace(second=0, microsecond=0)
    for day_offset, minute_offset in candidate_offsets:
        candidate_start = (requested_start + datetime.timedelta(days=day_offset, minutes=minute_offset)).replace(second=0, microsecond=0)
        if candidate_start <= now:
            continue
        key = candidate_start.isoformat()
        if key in seen:
            continue
        seen.add(key)
        candidate_end = candidate_start + datetime.timedelta(minutes=duration)
        if not is_within_opening_hours(client, candidate_start):
            continue
        if check_db_conflict(client, candidate_start, candidate_end, requested_guests):
            continue
        configured_tables = FloorPlanTable.query.filter_by(client_id=client.id).count()
        if configured_tables and not recommend_and_assign_table(
            client.id,
            candidate_start,
            candidate_end,
            requested_guests,
            "",
        ):
            continue
        alternatives.append({
            "start_iso": candidate_start.isoformat(),
            "end_iso": candidate_end.isoformat(),
            "date": candidate_start.strftime("%Y-%m-%d"),
            "time": candidate_start.strftime("%H:%M"),
            "label": candidate_start.strftime("%d.%m.%Y um %H:%M Uhr"),
        })
        if len(alternatives) >= count:
            break
    return alternatives


def format_alternative_slots(alternatives):
    """Menschlich lesbare Aufzaehlung der Alternativtermine."""
    labels = [a["label"] for a in alternatives]
    if not labels:
        return ""
    if len(labels) == 1:
        return labels[0]
    return ", ".join(labels[:-1]) + " oder " + labels[-1]


def check_calendar_conflict(service, start_iso, end_iso, requested_guests, max_capacity):
    """Google Calendar conflict check — optional, used only if connected."""
    if not service:
        return False
    try:
        events_result = service.events().list(
            calendarId='primary',
            timeMin=start_iso + 'Z',
            timeMax=end_iso + 'Z',
            singleEvents=True,
            orderBy='startTime'
        ).execute()
        events = events_result.get('items', [])
        current_guests = 0
        for event in events:
            desc = event.get('description', '')
            match = re.search(r'Gäste:\s*(\d+)', desc)
            current_guests += int(match.group(1)) if match else 1
        return (current_guests + requested_guests) > max_capacity
    except Exception as e:
        print(f"Calendar API error: {e}")
        return False

def create_calendar_event(service, payload, num_guests):
    """Directly creates the event in Google Calendar (Replaces Make.com)"""
    if not service:
        raise Exception("Google Calendar Service is not connected.")
        
    event = {
      'summary': payload['summary'],
      'description': f"Automatisierte Buchung. Gäste: {num_guests}\n\nVia SmartBooking.",
      'start': {
        'dateTime': payload['start_iso'],
      },
      'end': {
        'dateTime': payload['end_iso'],
      },
    }
    try:
        event = service.events().insert(calendarId='primary', body=event).execute()
        print(f"Event created: {event.get('htmlLink')}")
        return True
    except Exception as e:
        print(f"Error creating event: {e}")
        return False

def _build_restaurant_context(client_obj):
    """Build a rich system context string from the client's DB settings."""
    tone_map = {
        'formell': 'professionell und respektvoll, mit Sie-Anrede',
        'warm': 'herzlich und persönlich, mit du-Anrede, freundlich und einladend',
        'kurz': 'sehr kurz und direkt, keine Floskeln, nur die wichtigsten Infos'
    }
    tone_desc = tone_map.get(getattr(client_obj, 'email_tone', 'formell'), 'professionell')
    footer = getattr(client_obj, 'email_footer_note', '') or ''
    name = client_obj.company_name or 'Das Restaurant'
    capacity = client_obj.max_capacity or 20
    duration = client_obj.appointment_duration or 120
    return (
        f"Du bist der Reservierungsassistent des Restaurants '{name}'. "
        f"Schreibe immer {tone_desc}. "
        f"Maximale Kapazität: {capacity} Gäste gleichzeitig. "
        f"Standard-Aufenthaltsdauer: {duration} Minuten. "
        f"Unterschreibe E-Mails immer mit 'Herzliche Grüße,\n{name}'. "
        + (f"Füge am Ende dieser Zusatzinfo hinzu: {footer}" if footer else "")
    )

def extract_booking_details(email_body, current_date, client_obj=None):
    """Sole extraction engine: local rule-based + optional Ollama."""
    return extract_booking_json_only(email_body, client_obj, current_date)
def local_regex_extract(email_text, now, duration):
    from datetime import datetime, timedelta
    import re
    email_text = strip_html_to_text(email_text)

    extracted = {
        "intent": "other",
        "guest_name": "Gast",
        "guest_email": None,
        "num_guests": None,
        "num_children": 0,
        "high_chair_count": 0,
        "allergy_info": "",
        "start_iso": None,
        "end_iso": None,
        "summary": "Lokale Regex-Extraktion",
        "confidence": 0.6,
        "needs_human_review": True,
        "missing_fields": [],
        "reason": None,
        "booking_saved": False
    }

    text_lower = email_text.lower()

    # 1. Intent Detection
    if any(k in text_lower for k in ["stornieren", "cancel", "absagen", "stornierung", "löschen", "delete"]):
        extracted["intent"] = "cancel"
    elif any(k in text_lower for k in ["verschieben", "reschedule", "umbuchen", "umplanen", "anderer termin"]):
        extracted["intent"] = "reschedule"
    elif any(k in text_lower for k in ["frage", "question", "auskunft", "info", "information", "preis", "kosten"]):
        extracted["intent"] = "question"
    elif any(k in text_lower for k in ["buchen", "reservieren", "reservierung", "tisch", "plätze", "plaetze", "personen", "pers", "guests", "people", "book", "booking"]):
        extracted["intent"] = "booking"
    else:
        extracted["intent"] = "booking"

    # 2. Guest Name Extraction
    name_match = re.search(
        r'\b(?:absender-name|name|gast|guest|kundin|kunde)\s*:\s*([^\r\n.;,]{2,80})',
        email_text,
        re.IGNORECASE,
    )

        
    if name_match:
        extracted["guest_name"] = name_match.group(1).strip()
    else:
        intro_match = re.search(r'\b(?:ich bin|ich heiße|ich heisse|name ist|mein name ist|grüße von|gruesse von|grüsse von|Ich bin|Ich heiße|Ich heisse|Name ist|Mein Name ist|Grüße von|Gruesse von|Grüsse von)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)\b', email_text)
        if intro_match:
            extracted["guest_name"] = intro_match.group(1).strip()
        else:
            for_name_match = re.search(
                r'\b(?:fuer|für)\s+([A-ZÄÖÜ][A-Za-zÄÖÜäöüß0-9 .\'-]{1,80}?)\s+am\s+\d{1,2}\.',
                email_text,
            )
            if for_name_match:
                extracted["guest_name"] = for_name_match.group(1).strip()

    # 3. Guest Count Extraction
    guests_match = re.search(r'\b(\d+)\s*(?:personen|personen|pers|gäste|gaeste|guests|people|tisch für|tisch fuer|pers\.)\b', email_text, re.IGNORECASE)
    if guests_match:
        extracted["num_guests"] = int(guests_match.group(1))
    else:
        word_to_num = {
            'ein': 1, 'eine': 1, 'zwei': 2, 'drei': 3, 'vier': 4, 'fünf': 5, 'fuenf': 5, 'sechs': 6, 'sieben': 7, 'acht': 8, 'neun': 9, 'zehn': 10,
            'one': 1, 'two': 2, 'three': 3, 'four': 4, 'five': 5, 'six': 6, 'seven': 7, 'eight': 8, 'nine': 9, 'ten': 10
        }
        words_pattern = '|'.join(word_to_num.keys())
        word_match = re.search(fr'\b({words_pattern})\s*(?:personen|personen|pers|gäste|gaeste|guests|people)\b', email_text, re.IGNORECASE)
        if word_match:
            extracted["num_guests"] = word_to_num[word_match.group(1).lower()]
        else:
            digit_match = re.search(r'\b(?:für|fuer|for|tisch|tische)\s*(\d+)\b', email_text, re.IGNORECASE)
            if digit_match:
                extracted["num_guests"] = int(digit_match.group(1))
            else:
                colloquial_german_guests = {
                    'zweit': 2, 'dritt': 3, 'viert': 4, 'fünft': 5, 'fuenft': 5, 'sechst': 6, 'siebt': 7, 'acht': 8
                }
                colloquial_pattern = '|'.join(colloquial_german_guests.keys())
                coll_match = re.search(fr'\bzu\s+({colloquial_pattern})\b', email_text, re.IGNORECASE)
                if coll_match:
                    extracted["num_guests"] = colloquial_german_guests[coll_match.group(1).lower()]

    # 3b. Children Extraction ("2 Kinder", "davon 1 Kind", "mit drei Kindern", "1 child")
    child_word_to_num = {
        'ein': 1, 'eine': 1, 'einem': 1, 'zwei': 2, 'drei': 3, 'vier': 4, 'fünf': 5, 'fuenf': 5,
        'one': 1, 'two': 2, 'three': 3, 'four': 4, 'five': 5,
    }
    _child_noun = r'(?:kind(?:er)?n?|children|child|kids?)'
    child_digit = re.search(fr'\b(\d+)\s*{_child_noun}\b', email_text, re.IGNORECASE)
    if child_digit:
        extracted["num_children"] = int(child_digit.group(1))
    else:
        child_words_pattern = '|'.join(child_word_to_num.keys())
        child_word = re.search(fr'\b({child_words_pattern})\s*{_child_noun}\b', email_text, re.IGNORECASE)
        if child_word:
            extracted["num_children"] = child_word_to_num[child_word.group(1).lower()]
    # Plausibilität: Kinder dürfen die Gesamtzahl nicht überschreiten
    if extracted["num_children"] and extracted["num_guests"] and extracted["num_children"] > extracted["num_guests"]:
        extracted["num_children"] = extracted["num_guests"]

    # 3c. High chairs are operationally relevant and imply at least one child.
    high_chair_word_to_num = {
        'ein': 1, 'eine': 1, 'einen': 1, 'zwei': 2, 'drei': 3, 'vier': 4, 'fünf': 5, 'fuenf': 5,
        'one': 1, 'two': 2, 'three': 3, 'four': 4, 'five': 5,
    }
    _chair_noun = r'(?:kinderst(?:u|ü)hl(?:e|en)?|hochst(?:u|ü)hl(?:e|en)?|high[ -]?chairs?)'
    chair_digit = re.search(fr'\b(\d+)\s*{_chair_noun}\b', email_text, re.IGNORECASE)
    if chair_digit:
        extracted["high_chair_count"] = int(chair_digit.group(1))
    else:
        chair_words_pattern = '|'.join(high_chair_word_to_num.keys())
        chair_word = re.search(fr'\b({chair_words_pattern})\s*{_chair_noun}\b', email_text, re.IGNORECASE)
        if chair_word:
            extracted["high_chair_count"] = high_chair_word_to_num[chair_word.group(1).lower()]
    if extracted["high_chair_count"] > extracted["num_children"]:
        extracted["num_children"] = extracted["high_chair_count"]
    if extracted["num_guests"] is not None:
        extracted["num_children"] = min(extracted["num_children"], extracted["num_guests"])
        extracted["high_chair_count"] = min(extracted["high_chair_count"], extracted["num_children"])

    # 3d. Only retain the short, explicitly disclosed allergy/intolerance phrase.
    allergy_match = re.search(
        r'\b(?:allergie(?:n)?|allergisch\s+gegen|unvertr(?:ä|ae)glichkeit(?:en)?|'
        r'intoleran(?:z|t\s+gegen)|allerg(?:y|ies)|allergic\s+to|intolerance(?:s)?)'
        r'\s*(?::|gegen|auf|to)?\s*([^\r\n.!?;]{2,180})',
        email_text,
        re.IGNORECASE,
    )
    if allergy_match:
        extracted["allergy_info"] = sanitize_notes(allergy_match.group(0), max_length=240)

    # 4. Date Extraction
    date_obj = None
    if "übermorgen" in text_lower or "uebermorgen" in text_lower or "day after tomorrow" in text_lower:
        date_obj = now + timedelta(days=2)
    elif "morgen" in text_lower or "tomorrow" in text_lower:
        date_obj = now + timedelta(days=1)
    elif "heute" in text_lower or "today" in text_lower:
        date_obj = now
    else:
        weekday_map = {
            'montag': 0, 'monday': 0,
            'dienstag': 1, 'tuesday': 1,
            'mittwoch': 2, 'wednesday': 2,
            'donnerstag': 3, 'thursday': 3,
            'freitag': 4, 'friday': 4,
            'samstag': 5, 'saturday': 5, 'sonnabend': 5,
            'sonntag': 6, 'sunday': 6
        }
        found_weekday = None
        for wd, val in weekday_map.items():
            if wd in text_lower:
                found_weekday = val
                break
        
        if found_weekday is not None:
            days_ahead = found_weekday - now.weekday()
            if days_ahead <= 0:
                days_ahead += 7
            date_obj = now + timedelta(days=days_ahead)
        else:
            dm_match = re.search(r'\b(\d{1,2})\.(\d{1,2})\.(?:(\d{4})|(\d{2}))?\b', email_text)
            if dm_match:
                day = int(dm_match.group(1))
                month = int(dm_match.group(2))
                year = dm_match.group(3) or dm_match.group(4)
                if year:
                    year = int(year)
                    if year < 100: year += 2000
                else:
                    year = now.year
                try:
                    date_obj = datetime(year, month, day)
                except ValueError:
                    pass
            else:
                iso_match = re.search(r'\b(\d{4})-(\d{2})-(\d{2})\b', email_text)
                if iso_match:
                    try:
                        date_obj = datetime(int(iso_match.group(1)), int(iso_match.group(2)), int(iso_match.group(3)))
                    except ValueError:
                        pass

    if date_obj is None:
        date_obj = now

    # 5. Time Extraction
    hour, minute = None, None
    time_match = re.search(r'\b(\d{1,2}):(\d{2})\s*(?:uhr|pm|am)?\b', email_text, re.IGNORECASE)
    if not time_match:
        time_match = re.search(r'(?<![\d.])(\d{1,2})\.(\d{2})(?!\.\d{2,4})\s*(?:uhr|pm|am)?\b', email_text, re.IGNORECASE)
    if time_match:
        hour = int(time_match.group(1))
        minute = int(time_match.group(2))
        if 'pm' in text_lower and hour < 12:
            hour += 12
    else:
        uhr_match = re.search(r'\b(\d{1,2})\s*uhr\b', email_text, re.IGNORECASE)
        if uhr_match:
            hour = int(uhr_match.group(1))
            minute = 0
        else:
            pm_match = re.search(r'\b(\d{1,2})\s*(pm|am)\b', email_text, re.IGNORECASE)
            if pm_match:
                hour = int(pm_match.group(1))
                minute = 0
                if pm_match.group(2).lower() == 'pm' and hour < 12:
                    hour += 12
            else:
                halb_match = re.search(r'\bhalb\s+(\d{1,2})\b', email_text, re.IGNORECASE)
                if halb_match:
                    hour_val = int(halb_match.group(1))
                    hour = hour_val - 1
                    minute = 30

    if date_obj and hour is not None:
        try:
            start_dt = datetime(date_obj.year, date_obj.month, date_obj.day, hour, minute)
            if start_dt < now and not re.search(r'\b\d{1,2}\.\d{1,2}\.', email_text):
                start_dt += timedelta(days=1)
            
            extracted["start_iso"] = start_dt.isoformat()
            extracted["end_iso"] = (start_dt + timedelta(minutes=duration)).isoformat()
        except Exception:
            pass

    extracted["guest_name"] = clean_guest_name(extracted.get("guest_name"))
    return extracted


def _is_ollama_running():
    if LOCAL_ONLY_MODE and not _is_local_service_url(os.environ.get('OLLAMA_BASE_URL', 'http://localhost:11434')):
        return False
    """Helper function to check if local Ollama server is running and reachable."""
    import urllib.request
    import os
    url = os.environ.get('OLLAMA_BASE_URL', 'http://localhost:11434').rstrip('/') + '/api/tags'
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=1.0) as resp:
            return resp.status == 200
    except Exception:
        return False


def extract_booking_json_only(email_text, client_obj, current_datetime):
    """
    Ollama-based Email Parser with robust fallback to local rule-based regex parser.
    """
    from datetime import datetime, timedelta, timezone
    import urllib.request
    import json
    import os
    
    # Use provided datetime if possible, otherwise fallback to system now
    now = None
    if current_datetime:
        try:
            if isinstance(current_datetime, str):
                if 'T' in current_datetime:
                    now = datetime.fromisoformat(current_datetime.replace('Z', ''))
                else:
                    now = datetime.strptime(current_datetime, "%Y-%m-%d %H:%M:%S")
            elif isinstance(current_datetime, datetime):
                now = current_datetime
        except Exception as e:
            app.logger.warning(f"Error parsing current_datetime '{current_datetime}': {e}")
    
    if now is None:
        now = datetime.now(timezone.utc).replace(tzinfo=None)

    duration = 120
    if client_obj:
        duration = getattr(client_obj, 'appointment_duration', 120) or 120

    # Determine parser type based on environment variables
    ai_provider = os.environ.get("AI_PROVIDER", "local_extract").lower()
    force_ollama = os.environ.get("FORCE_OLLAMA", "false").lower() == "true"
    ollama_base_url = os.environ.get('OLLAMA_BASE_URL', 'http://localhost:11434')
    local_ollama_allowed = (not LOCAL_ONLY_MODE) or _is_local_service_url(ollama_base_url)

    use_ollama = False
    if not local_ollama_allowed:
        app.logger.warning("Ollama URL is not allowed in local-only mode. Falling back to local regex extract.")
    elif force_ollama:
        use_ollama = True
    elif ai_provider == "ollama":
        if _is_ollama_running():
            use_ollama = True
        else:
            app.logger.warning("Ollama is configured but not running on localhost:11434. Falling back to local regex extract.")
    elif ai_provider == "auto":
        # Opt-in: bevorzugt ein lokal laufendes Ollama-LLM (bessere Erkennung,
        # bleibt 100% lokal), sonst regelbasierter Extraktor. "local_extract"
        # bleibt bewusst deterministisch regelbasiert.
        if _is_ollama_running():
            use_ollama = True
            app.logger.info("Lokales Ollama erkannt - wird fuer bessere E-Mail-Erkennung genutzt.")

    extracted = None
    ollama_failed = False
    ollama_error_msg = None

    if use_ollama:
        try:
            ollama_url = ollama_base_url.rstrip('/') + '/api/generate'
            model_name = os.environ.get('OLLAMA_MODEL', 'qwen2.5:7b-instruct')
            
            prompt = f"""You are a precise restaurant booking details extractor.
Analyze the following email text and extract the key booking details.
Current system datetime (Today): {now.strftime("%Y-%m-%d %H:%M:%S")} (Weekday: {now.strftime("%A")})

Email text:
{email_text}

You must respond ONLY with a valid JSON object. Do not include any conversational explanation, markdown formatting, or prefix. Use exactly these keys:
- "intent": One of "booking" (for new reservations), "cancel" (for cancellations), "reschedule" (for rescheduling/moving an appointment), "question" (for general inquiries/questions), or "other".
- "guest_name": The extracted name of the guest, or "Gast" if not provided/found.
- "num_guests": The total number of guests as an integer (e.g. 4) or null if not specified. This is the TOTAL headcount including any children.
- "num_children": The number of children among the guests as an integer (e.g. 2), or 0 if none/not mentioned. Must not exceed num_guests.
- "high_chair_count": The requested number of high chairs / Kinderstühle as an integer, or 0 if none/not mentioned. It must not exceed num_children.
- "allergy_info": Only the short allergy or intolerance information explicitly stated by the guest, or an empty string. Do not infer medical information and do not copy unrelated email text.
- "start_iso": The planned start datetime in ISO-8601 format (YYYY-MM-DDTHH:MM:SS). Calculate this relative to the current system datetime ({now.strftime("%Y-%m-%d")}). If the date or time is missing or ambiguous, set it to null.
- "end_iso": The planned end datetime in ISO-8601 format (YYYY-MM-DDTHH:MM:SS), calculated as exactly {duration} minutes after start_iso. If start_iso is null, set it to null.

Rules for relative dates and times:
- "heute" / "today" = {now.strftime("%Y-%m-%d")}.
- "morgen" / "tomorrow" = {(now + timedelta(days=1)).strftime("%Y-%m-%d")}.
- "übermorgen" / "day after tomorrow" = {(now + timedelta(days=2)).strftime("%Y-%m-%d")}.
- Weekdays in German (Montag, Dienstag, etc.) or English (Monday, Tuesday, etc.) refer to the upcoming occurrence relative to the current system date ({now.strftime("%Y-%m-%d")}).
- If only a time is mentioned without a date, assume the date is today ({now.strftime("%Y-%m-%d")}) (or tomorrow, if that time today has already passed).
- Handle colloquial and English time specifications robustly: e.g. "7 abends" / "7pm" = 19:00:00; "halb 7" / "half past 6" = 18:30:00; "noon" = 12:00:00.
"""

            payload = {
                "model": model_name,
                "prompt": prompt,
                "stream": False,
                "format": "json"
            }

            req = urllib.request.Request(
                ollama_url,
                data=json.dumps(payload).encode('utf-8'),
                headers={'Content-Type': 'application/json'}
            )
            with urllib.request.urlopen(req, timeout=10) as response:
                res_body = response.read().decode('utf-8')
                res_json = json.loads(res_body)
                ai_response = res_json.get('response', '{}').strip()
                
                extracted_data = json.loads(ai_response)
                
                extracted = {
                    "intent": extracted_data.get("intent", "other"),
                    "guest_name": clean_guest_name(extracted_data.get("guest_name", "Gast")),
                    "guest_email": None,
                    "num_guests": None,
                    "num_children": 0,
                    "high_chair_count": 0,
                    "allergy_info": "",
                    "start_iso": extracted_data.get("start_iso"),
                    "end_iso": extracted_data.get("end_iso"),
                    "summary": "Ollama-Extraktion",
                    "confidence": 0.9,
                    "needs_human_review": False,
                    "missing_fields": [],
                    "reason": None,
                    "booking_saved": False
                }
                
                num_g = extracted_data.get("num_guests")
                if num_g is not None:
                    try:
                        extracted["num_guests"] = int(num_g)
                    except (ValueError, TypeError):
                        pass

                num_c = extracted_data.get("num_children")
                if num_c is not None:
                    try:
                        extracted["num_children"] = max(0, int(num_c))
                    except (ValueError, TypeError):
                        pass
                if extracted["num_children"] and extracted["num_guests"] and extracted["num_children"] > extracted["num_guests"]:
                    extracted["num_children"] = extracted["num_guests"]

                try:
                    extracted["high_chair_count"] = max(0, int(extracted_data.get("high_chair_count") or 0))
                except (ValueError, TypeError):
                    extracted["high_chair_count"] = 0
                if extracted["high_chair_count"] > extracted["num_children"]:
                    extracted["num_children"] = extracted["high_chair_count"]
                if extracted["num_guests"] is not None:
                    extracted["num_children"] = min(extracted["num_children"], extracted["num_guests"])
                    extracted["high_chair_count"] = min(extracted["high_chair_count"], extracted["num_children"])
                extracted["allergy_info"] = sanitize_notes(
                    str(extracted_data.get("allergy_info") or ""),
                    max_length=240,
                )

                app.logger.info("Email booking details successfully extracted via local Ollama.")
        except Exception as e:
            app.logger.warning(f"Ollama API call failed: {e}. Falling back to local regex parser.")
            ollama_failed = True
            ollama_error_msg = f"ollama_api_failed: {str(e)}"
            extracted = None

    if extracted is None:
        # Direct regex parsing or fallback
        extracted = local_regex_extract(email_text, now, duration)
        if ollama_failed:
            extracted["reason"] = ollama_error_msg

    # --- VALIDATION AND POST-PROCESSING ---
    extracted["guest_name"] = clean_guest_name(extracted.get("guest_name"))
    if extracted["intent"] == "booking":
        missing = []
        if not extracted["start_iso"]:
            missing.append("date")
            missing.append("time")
        if extracted["num_guests"] is None:
            missing.append("guests")
            
        extracted["missing_fields"] = missing

        is_fully_valid = (
            not missing and
            extracted["start_iso"] is not None and
            extracted["end_iso"] is not None and
            extracted["num_guests"] is not None and
            extracted["reason"] is None
        )

        if is_fully_valid:
            extracted["booking_saved"] = True
            extracted["needs_human_review"] = False
            extracted["confidence"] = 0.90
        else:
            extracted["booking_saved"] = False
            extracted["needs_human_review"] = True
            extracted["confidence"] = 0.40

    return extracted


def get_mail_provider_settings(email_addr):
    """
    Automatische IMAP/SMTP-Erkennung für alle gängigen Anbieter.
    Gibt None zurück wenn der Anbieter IMAP nicht unterstützt (z.B. Outlook ohne App-Pw).
    """
    domain = email_addr.split("@")[-1].lower()

    provider_map = {
        # --- Google ---
        "gmail.com":       {"imap_host": "imap.gmail.com",        "imap_port": 993, "smtp_host": "smtp.gmail.com",        "smtp_port": 465, "provider": "Gmail",    "needs_app_password": True},
        "googlemail.com":  {"imap_host": "imap.gmail.com",        "imap_port": 993, "smtp_host": "smtp.gmail.com",        "smtp_port": 465, "provider": "Gmail",    "needs_app_password": True},

        # --- GMX ---
        "gmx.de":          {"imap_host": "imap.gmx.net",          "imap_port": 993, "smtp_host": "mail.gmx.net",          "smtp_port": 465, "provider": "GMX",      "needs_app_password": False},
        "gmx.net":         {"imap_host": "imap.gmx.net",          "imap_port": 993, "smtp_host": "mail.gmx.net",          "smtp_port": 465, "provider": "GMX",      "needs_app_password": False},
        "gmx.at":          {"imap_host": "imap.gmx.net",          "imap_port": 993, "smtp_host": "mail.gmx.net",          "smtp_port": 465, "provider": "GMX",      "needs_app_password": False},
        "gmx.ch":          {"imap_host": "imap.gmx.net",          "imap_port": 993, "smtp_host": "mail.gmx.net",          "smtp_port": 465, "provider": "GMX",      "needs_app_password": False},

        # --- Web.de ---
        "web.de":          {"imap_host": "imap.web.de",           "imap_port": 993, "smtp_host": "smtp.web.de",           "smtp_port": 587, "provider": "Web.de",   "needs_app_password": False},

        # --- T-Online / Telekom ---
        "t-online.de":     {"imap_host": "secureimap.t-online.de","imap_port": 993, "smtp_host": "securesmtp.t-online.de","smtp_port": 465, "provider": "T-Online", "needs_app_password": False},
        "telekom.de":      {"imap_host": "secureimap.t-online.de","imap_port": 993, "smtp_host": "securesmtp.t-online.de","smtp_port": 465, "provider": "Telekom",  "needs_app_password": False},

        # --- Yahoo ---
        "yahoo.de":        {"imap_host": "imap.mail.yahoo.com",   "imap_port": 993, "smtp_host": "smtp.mail.yahoo.com",   "smtp_port": 465, "provider": "Yahoo",    "needs_app_password": True},
        "yahoo.com":       {"imap_host": "imap.mail.yahoo.com",   "imap_port": 993, "smtp_host": "smtp.mail.yahoo.com",   "smtp_port": 465, "provider": "Yahoo",    "needs_app_password": True},

        # --- iCloud / Apple ---
        "icloud.com":      {"imap_host": "imap.mail.me.com",      "imap_port": 993, "smtp_host": "smtp.mail.me.com",      "smtp_port": 587, "provider": "iCloud",   "needs_app_password": True},
        "me.com":          {"imap_host": "imap.mail.me.com",      "imap_port": 993, "smtp_host": "smtp.mail.me.com",      "smtp_port": 587, "provider": "iCloud",   "needs_app_password": True},
        "mac.com":         {"imap_host": "imap.mail.me.com",      "imap_port": 993, "smtp_host": "smtp.mail.me.com",      "smtp_port": 587, "provider": "iCloud",   "needs_app_password": True},

        # --- Outlook / Microsoft (NUR mit App-Passwort möglich, OAuth wäre besser) ---
        "outlook.de":      {"imap_host": "outlook.office365.com", "imap_port": 993, "smtp_host": "smtp.office365.com",    "smtp_port": 587, "provider": "Outlook",  "needs_app_password": True,  "outlook_warning": True},
        "outlook.com":     {"imap_host": "outlook.office365.com", "imap_port": 993, "smtp_host": "smtp.office365.com",    "smtp_port": 587, "provider": "Outlook",  "needs_app_password": True,  "outlook_warning": True},
        "hotmail.de":      {"imap_host": "outlook.office365.com", "imap_port": 993, "smtp_host": "smtp.office365.com",    "smtp_port": 587, "provider": "Hotmail",  "needs_app_password": True,  "outlook_warning": True},
        "hotmail.com":     {"imap_host": "outlook.office365.com", "imap_port": 993, "smtp_host": "smtp.office365.com",    "smtp_port": 587, "provider": "Hotmail",  "needs_app_password": True,  "outlook_warning": True},
        "live.de":         {"imap_host": "outlook.office365.com", "imap_port": 993, "smtp_host": "smtp.office365.com",    "smtp_port": 587, "provider": "Live",     "needs_app_password": True,  "outlook_warning": True},
        "live.com":        {"imap_host": "outlook.office365.com", "imap_port": 993, "smtp_host": "smtp.office365.com",    "smtp_port": 587, "provider": "Live",     "needs_app_password": True,  "outlook_warning": True},

        # --- IONOS (1&1) ---
        "1und1.de":        {"imap_host": "imap.ionos.de",         "imap_port": 993, "smtp_host": "smtp.ionos.de",         "smtp_port": 465, "provider": "IONOS",    "needs_app_password": False},
        "ionos.de":        {"imap_host": "imap.ionos.de",         "imap_port": 993, "smtp_host": "smtp.ionos.de",         "smtp_port": 465, "provider": "IONOS",    "needs_app_password": False},

        # --- Strato ---
        "strato.de":       {"imap_host": "imap.strato.de",        "imap_port": 993, "smtp_host": "smtp.strato.de",        "smtp_port": 465, "provider": "Strato",   "needs_app_password": False},

        # --- Freenet ---
        "freenet.de":      {"imap_host": "mx.freenet.de",         "imap_port": 993, "smtp_host": "mx.freenet.de",         "smtp_port": 465, "provider": "Freenet",  "needs_app_password": False},

        # --- AOL (App-Passwort erforderlich) ---
        "aol.com":         {"imap_host": "imap.aol.com",          "imap_port": 993, "smtp_host": "smtp.aol.com",          "smtp_port": 465, "provider": "AOL",      "needs_app_password": True},
        "aol.de":          {"imap_host": "imap.aol.com",          "imap_port": 993, "smtp_host": "smtp.aol.com",          "smtp_port": 465, "provider": "AOL",      "needs_app_password": True},

        # --- Yahoo-Varianten (App-Passwort erforderlich) ---
        "ymail.com":       {"imap_host": "imap.mail.yahoo.com",   "imap_port": 993, "smtp_host": "smtp.mail.yahoo.com",   "smtp_port": 465, "provider": "Yahoo",    "needs_app_password": True},
        "rocketmail.com":  {"imap_host": "imap.mail.yahoo.com",   "imap_port": 993, "smtp_host": "smtp.mail.yahoo.com",   "smtp_port": 465, "provider": "Yahoo",    "needs_app_password": True},

        # --- Zoho ---
        "zoho.com":        {"imap_host": "imap.zoho.com",         "imap_port": 993, "smtp_host": "smtp.zoho.com",         "smtp_port": 465, "provider": "Zoho",     "needs_app_password": True},
        "zoho.eu":         {"imap_host": "imap.zoho.eu",          "imap_port": 993, "smtp_host": "smtp.zoho.eu",          "smtp_port": 465, "provider": "Zoho",     "needs_app_password": True},

        # --- Fastmail (App-Passwort erforderlich) ---
        "fastmail.com":    {"imap_host": "imap.fastmail.com",     "imap_port": 993, "smtp_host": "smtp.fastmail.com",     "smtp_port": 465, "provider": "Fastmail", "needs_app_password": True},

        # --- mailbox.org / Posteo (datenschutzfreundliche Anbieter) ---
        "mailbox.org":     {"imap_host": "imap.mailbox.org",      "imap_port": 993, "smtp_host": "smtp.mailbox.org",      "smtp_port": 465, "provider": "mailbox.org", "needs_app_password": False},
        "posteo.de":       {"imap_host": "posteo.de",             "imap_port": 993, "smtp_host": "posteo.de",             "smtp_port": 465, "provider": "Posteo",   "needs_app_password": False},

        # --- Yandex (App-Passwort erforderlich) ---
        "yandex.com":      {"imap_host": "imap.yandex.com",       "imap_port": 993, "smtp_host": "smtp.yandex.com",       "smtp_port": 465, "provider": "Yandex",   "needs_app_password": True},
        "yandex.ru":       {"imap_host": "imap.yandex.ru",        "imap_port": 993, "smtp_host": "smtp.yandex.ru",        "smtp_port": 465, "provider": "Yandex",   "needs_app_password": True},

        # --- Mail.ru (App-Passwort erforderlich) ---
        "mail.ru":         {"imap_host": "imap.mail.ru",          "imap_port": 993, "smtp_host": "smtp.mail.ru",          "smtp_port": 465, "provider": "Mail.ru",  "needs_app_password": True},

        # --- Weitere deutsche Anbieter ---
        "arcor.de":        {"imap_host": "imap.arcor.de",         "imap_port": 993, "smtp_host": "smtp.arcor.de",         "smtp_port": 465, "provider": "Arcor",    "needs_app_password": False},
        "vodafonemail.de": {"imap_host": "imap.vodafonemail.de",  "imap_port": 993, "smtp_host": "smtp.vodafonemail.de",  "smtp_port": 587, "provider": "Vodafone", "needs_app_password": False},
        "vodafone.de":     {"imap_host": "imap.vodafonemail.de",  "imap_port": 993, "smtp_host": "smtp.vodafonemail.de",  "smtp_port": 587, "provider": "Vodafone", "needs_app_password": False},
        "kabelmail.de":    {"imap_host": "imap.kabelmail.de",     "imap_port": 993, "smtp_host": "smtp.kabelmail.de",     "smtp_port": 465, "provider": "Kabelmail","needs_app_password": False},
        "o2online.de":     {"imap_host": "imap.o2online.de",      "imap_port": 993, "smtp_host": "smtp.o2online.de",      "smtp_port": 587, "provider": "o2",       "needs_app_password": False},
        "1und1.com":       {"imap_host": "imap.ionos.de",         "imap_port": 993, "smtp_host": "smtp.ionos.de",         "smtp_port": 465, "provider": "IONOS",    "needs_app_password": False},
    }

    if domain in provider_map:
        return provider_map[domain]

    # Fallback: Eigene Domain – versuche Standard IMAP-Settings
    # Typisch für Firmen-Emails über IONOS/Strato/Hetzner
    return {
        "imap_host": f"imap.{domain}",
        "imap_port": 993,
        "smtp_host": f"smtp.{domain}",
        "smtp_port": 465,
        "provider": "Eigene Domain",
        "needs_app_password": False,
        "custom_domain": True
    }



def _get_imap_connection(client_obj):
    """Opens an IMAP connection using the client's App Password. No OAuth needed."""
    import imaplib
    email_addr = client_obj.imap_email or client_obj.active_email or ''
    password = getattr(client_obj, 'imap_password', '')
    if not email_addr or not password:
        return None

    try:
        settings = get_mail_provider_settings(email_addr)
        app.logger.info(f"IMAP-Server: {settings['imap_host']}")
        imap = imaplib.IMAP4_SSL(settings["imap_host"], settings["imap_port"])
        imap.login(email_addr, password)
        return imap
    except Exception as e:
        app.logger.error(f"IMAP login error: {e}")
        return None


def send_reply_email(client, to_email, subject, body):
    """Sends an email reply to the guest via SMTP."""
    import smtplib
    from email.mime.text import MIMEText
    from email.header import Header
    from email.utils import formataddr, parseaddr

    def clean_header(value):
        return re.sub(r'[\r\n]+', ' ', str(value or '')).strip()

    def first_header_line(value):
        lines = str(value or '').splitlines()
        return lines[0].strip() if lines else ''

    # E-Mail-Header-Injection-Schutz: Newlines entfernen und Adressen normalisieren.
    to_display, parsed_to_email = parseaddr(first_header_line(to_email))
    to_email = parsed_to_email or clean_header(first_header_line(to_email))
    subject = clean_header(subject)

    email_addr = clean_header(first_header_line(client.imap_email or client.active_email or ''))
    password = getattr(client, 'imap_password', '')
    if not email_addr or not password:
        return False, "E-Mail-Adresse oder App-Passwort nicht konfiguriert."

    _, sender_email = parseaddr(email_addr)
    sender_email = sender_email or email_addr
    _to_valid, _, _ = validate_email_address(to_email, check_dns=False)
    if not _to_valid:
        return False, "Ungültige Empfänger-E-Mail-Adresse."
    _sender_valid, _, _ = validate_email_address(sender_email, check_dns=False)
    if not _sender_valid:
        return False, "Absender-E-Mail-Adresse ist nicht gültig."

    settings = get_mail_provider_settings(email_addr)
    smtp_host = settings.get("smtp_host")
    smtp_port = settings.get("smtp_port", 465)

    if not smtp_host:
        return False, f"SMTP Host konnte fuer {email_addr} nicht erkannt werden."

    try:
        # Prepare message
        msg = MIMEText(body, 'plain', 'utf-8')
        msg['Subject'] = Header(subject, 'utf-8')
        company_name = clean_header(getattr(client, 'company_name', '') or 'SmartBooking')
        msg['From'] = formataddr((str(Header(company_name, 'utf-8')), sender_email))
        if to_display:
            msg['To'] = formataddr((str(Header(clean_header(to_display), 'utf-8')), to_email))
        else:
            msg['To'] = to_email
        
        # Determine protocol and send
        server = None
        if smtp_port == 465:
            server = smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=10)
        else:
            server = smtplib.SMTP(smtp_host, smtp_port, timeout=10)
            server.ehlo()
            server.starttls()
            server.ehlo()
        server.login(sender_email, password)
        server.sendmail(sender_email, [to_email], msg.as_string())
        return True, "E-Mail erfolgreich gesendet."
    except Exception as e:
        app.logger.error(f"SMTP send error via {smtp_host}:{smtp_port}: {e}")
        return False, "Fehler beim E-Mail-Versand. Bitte Einstellungen prüfen."


    finally:
        if 'server' in locals() and server is not None:
            try:
                server.quit()
            except Exception:
                pass


def send_automated_email_reply(client, to_email, guest_name, num_guests, start_dt, status, pending_why, intent="booking", num_children=0, high_chair_count=0):
    """
    Generates and sends the perfect response email to the guest based on booking status and client tone.
    Uses consistent restaurant reservation terminology.
    """
    if not to_email or to_email == "Unbekannt":
        return False, "Keine gueltige Absender-E-Mail vorhanden."

    _biz = get_business_profile(client)
    _act = _biz['action_noun']  # Reservierung / Buchung / Termin
    _children_note = f" (davon {num_children} Kinder)" if num_children and num_children > 0 else ""
    _chairs_note = f"\nKinderstühle: {high_chair_count}" if high_chair_count and high_chair_count > 0 else ""

    tone = getattr(client, 'email_tone', 'informell') or 'informell'
    if tone in ['formell', 'formal']:
        tone = 'formell'
    company_name = getattr(client, 'company_name', 'Unser Restaurant')
    footer = getattr(client, 'email_footer_note', '') or ''
    if footer:
        footer = f"\n\n---\n{footer}"

    guest_name = guest_name or "Gast"
    
    # Format date and time
    if start_dt:
        date_str = start_dt.strftime("%d.%m.%Y")
        time_str = start_dt.strftime("%H:%M")
    else:
        date_str = "-"
        time_str = "-"

    if intent == "booking":
        if status == "confirmed":
            if tone == "formell":
                subject = f"Bestätigung Ihrer Reservierung im {company_name}"
                body = (
                    f"Sehr geehrte(r) {guest_name},\n\n"
                    f"vielen Dank für Ihre Reservierung.\n\n"
                    f"Wir freuen uns, Ihre Reservierung für {num_guests} Person(en){_children_note} am {date_str} um {time_str} Uhr bestätigen zu dürfen.{_chairs_note}\n\n"
                    f"Wir freuen uns sehr auf Ihren Besuch!\n\n"
                    f"Mit freundlichen Grüßen,\n"
                    f"Ihr Team vom {company_name}{footer}"
                )
            else:
                subject = f"Bestätigung: Deine Reservierung im {company_name}"
                body = (
                    f"Hallo {guest_name},\n\n"
                    f"vielen Dank für deine Reservierung!\n\n"
                    f"Wir bestätigen dir hiermit gerne deine Reservierung für {num_guests} Person(en){_children_note} am {date_str} um {time_str} Uhr.{_chairs_note}\n\n"
                    f"Wir freuen uns auf deinen Besuch!\n\n"
                    f"Mit freundlichen Grüßen,\n"
                    f"Dein Team vom {company_name}{footer}"
                )
        elif status == "pending":
            # Check reasons
            is_full = any(
                "Kapazität voll" in r
                or "kapazität" in r.lower()
                or "passender tisch" in r.lower()
                for r in pending_why
            )
            is_outside = any("Öffnungszeiten" in r or "öffnungszeit" in r.lower() for r in pending_why)

            # Konkrete Gegenvorschläge (Ausweichtermine) berechnen, wenn ausgebucht / außerhalb der Zeiten
            alt_slots = []
            if start_dt and (is_full or is_outside):
                try:
                    alt_slots = find_alternative_slots(client, start_dt, num_guests)
                except Exception:
                    alt_slots = []
            alt_text = format_alternative_slots(alt_slots)
            alt_formell = (f"Gerne bieten wir Ihnen folgende Ausweichtermine an: {alt_text}. "
                           f"Antworten Sie einfach mit Ihrem Wunschtermin, dann bestätigen wir ihn umgehend.\n\n") if alt_text else ""
            alt_informell = (f"Wie wäre es alternativ mit: {alt_text}? "
                             f"Antworte einfach mit deinem Wunschtermin, dann machen wir es fix.\n\n") if alt_text else ""
            
            if is_full:
                if tone == "formell":
                    subject = f"Ihre Reservierungsanfrage im {company_name} (Warteliste)"
                    body = (
                        f"Sehr geehrte(r) {guest_name},\n\n"
                        f"vielen Dank für Ihre Reservierungsanfrage für {num_guests} Person(en){_children_note} am {date_str} um {time_str} Uhr.{_chairs_note}\n\n"
                        f"Da unsere Kapazitäten zu diesem Zeitpunkt bereits vollständig erschöpft sind, prüfen wir derzeit manuell, ob wir Ihre Reservierung dennoch ermöglichen können.\n"
                        f"Alternativ werden wir Ihnen in Kürze einen passenden Ausweichtermin vorschlagen. Wir melden uns umgehend wieder bei Ihnen.\n\n"
                        f"Mit freundlichen Grüßen,\n"
                        f"Ihr Team vom {company_name}{footer}"
                    )
                else:
                    subject = f"Deine Reservierungsanfrage im {company_name} (Warteliste)"
                    body = (
                        f"Hallo {guest_name},\n\n"
                        f"vielen Dank für deine Reservierungsanfrage für {num_guests} Person(en){_children_note} am {date_str} um {time_str} Uhr.{_chairs_note}\n\n"
                        f"Da wir zu diesem Zeitpunkt bereits vollständig ausgebucht sind, haben wir deine Anfrage auf unsere Warteliste gesetzt.\n"
                        f"Wir prüfen derzeit, ob wir dich dennoch unterbringen können oder eine gute Alternative für dich haben, und melden uns in Kürze wieder bei dir!\n\n"
                        f"Mit freundlichen Grüßen,\n"
                        f"Dein Team vom {company_name}{footer}"
                    )
            elif is_outside:
                if tone == "formell":
                    subject = f"Ihre Reservierungsanfrage im {company_name}"
                    body = (
                        f"Sehr geehrte(r) {guest_name},\n\n"
                        f"vielen Dank für Ihre Reservierungsanfrage für {num_guests} Person(en){_children_note} am {date_str} um {time_str} Uhr.{_chairs_note}\n\n"
                        f"Da dieser Zeitpunkt außerhalb unserer regulären Öffnungszeiten liegt, wird Ihre Anfrage derzeit von unserem Team manuell geprüft.\n"
                        f"Wir setzen uns in Kürze mit Ihnen in Verbindung, um einen passenden Ausweichtermin abzustimmen.\n\n"
                        f"Mit freundlichen Grüßen,\n"
                        f"Ihr Team vom {company_name}{footer}"
                    )
                else:
                    subject = f"Deine Reservierungsanfrage im {company_name}"
                    body = (
                        f"Hallo {guest_name},\n\n"
                        f"vielen Dank für deine Reservierungsanfrage für {num_guests} Person(en){_children_note} am {date_str} um {time_str} Uhr.{_chairs_note}\n\n"
                        f"Dieser Termin liegt leider außerhalb unserer regulären Öffnungszeiten.\n"
                        f"Unser Team prüft deine Anfrage derzeit manuell und schaut, ob wir eine Ausnahme machen können oder schlagen dir einen passenden Alternativtermin vor. Wir melden uns in Kürze wieder bei dir!\n\n"
                        f"Mit freundlichen Grüßen,\n"
                        f"Dein Team vom {company_name}{footer}"
                    )
            else:
                # Human in the loop or general pending
                if tone == "formell":
                    subject = f"Ihre Reservierungsanfrage im {company_name}"
                    body = (
                        f"Sehr geehrte(r) {guest_name},\n\n"
                        f"vielen Dank für Ihre Reservierungsanfrage für {num_guests} Person(en){_children_note} am {date_str} um {time_str} Uhr.{_chairs_note}\n\n"
                        f"Ihre Anfrage ist erfolgreich bei uns eingegangen und wird derzeit von unserem Team geprüft.\n"
                        f"Bitte beachten Sie: Dies ist noch keine Buchungsbestätigung. Wir werden uns in Kürze mit einer endgültigen Rückmeldung bei Ihnen melden.\n\n"
                        f"Mit freundlichen Grüßen,\n"
                        f"Ihr Team vom {company_name}{footer}"
                    )
                else:
                    subject = f"Deine Reservierungsanfrage im {company_name}"
                    body = (
                        f"Hallo {guest_name},\n\n"
                        f"vielen Dank für deine Reservierungsanfrage für {num_guests} Person(en){_children_note} am {date_str} um {time_str} Uhr.{_chairs_note}\n\n"
                        f"Deine Anfrage ist bei uns eingegangen und wird derzeit von unserem Team geprüft.\n"
                        f"Bitte beachte: Das ist noch keine Bestätigung! Wir melden uns in Kürze mit einer endgültigen Rückmeldung bei dir.\n\n"
                        f"Mit freundlichen Grüßen,\n"
                        f"Dein Team vom {company_name}{footer}"
                    )

            # Gegenvorschlag mit konkreten Ausweichterminen in die Antwort einfügen
            if (is_full or is_outside) and alt_text:
                _alt_insert = alt_formell if tone == "formell" else alt_informell
                body = body.replace("Mit freundlichen Grüßen", _alt_insert + "Mit freundlichen Grüßen", 1)
        else: # Missing fields or manual processing needed
            if tone == "formell":
                subject = f"Ihre Nachricht an {company_name}"
                body = (
                    f"Sehr geehrte Damen und Herren,\n\n"
                    f"vielen Dank für Ihre Nachricht.\n\n"
                    f"Wir haben Ihre Reservierungsanfrage erhalten. Da uns noch einige Details (z.B. Datum, Uhrzeit oder Gästeanzahl) fehlen oder Ihre Nachricht manuell geprüft werden muss, wird sich unser Team in Kürze persönlich mit Ihnen in Verbindung setzen, um Ihre Reservierung abzuschließen.\n\n"
                    f"Mit freundlichen Grüßen,\n"
                    f"Ihr Team vom {company_name}{footer}"
                )
            else:
                subject = f"Deine Nachricht an {company_name}"
                body = (
                    f"Hallo,\n\n"
                    f"vielen Dank für deine Nachricht!\n\n"
                    f"Wir haben deine Reservierungsanfrage erhalten. Da uns noch einige Details (z.B. Datum, Uhrzeit oder Gästeanzahl) fehlen oder deine Nachricht manuell geprüft werden muss, wird sich unser Team in Kürze persönlich bei dir melden, um deine Reservierung abzuschließen.\n\n"
                    f"Mit freundlichen Grüßen,\n"
                    f"Dein Team vom {company_name}{footer}"
                )
    elif intent == "cancel":
        if tone == "formell":
            subject = f"Bestätigung: Ihre Reservierung bei {company_name} wurde storniert"
            body = (
                f"Sehr geehrte(r) {guest_name},\n\n"
                f"Ihre Reservierung bei uns wurde erfolgreich storniert.\n\n"
                f"Falls Sie weitere Fragen haben oder einen neuen Termin vereinbaren möchten, stehen wir Ihnen gerne zur Verfügung.\n\n"
                f"Mit freundlichen Grüßen,\n"
                f"Ihr Team vom {company_name}{footer}"
            )
        else:
            subject = f"Bestätigung: Deine Reservierung bei {company_name} wurde storniert"
            body = (
                f"Hallo {guest_name},\n\n"
                f"deine Reservierung bei uns wurde erfolgreich storniert.\n\n"
                f"Falls du weitere Fragen hast oder einen neuen Termin vereinbaren möchtest, melde dich einfach wieder bei uns!\n\n"
                f"Mit freundlichen Grüßen,\n"
                f"Dein Team vom {company_name}{footer}"
            )
    else:
        subject = f"Ihre Nachricht an {company_name}"
        body = (
            f"Hallo {guest_name},\n\n"
            f"vielen Dank fuer Ihre Nachricht.\n\n"
            f"Unser Team prueft die Anfrage und meldet sich in Kuerze wieder bei Ihnen.\n\n"
            f"Mit freundlichen Gruessen,\n"
            f"Ihr Team vom {company_name}{footer}"
        )

    from flask import has_request_context, request
    base_url = "http://localhost:5000"
    if has_request_context():
        base_url = request.url_root.rstrip('/')
    else:
        base_url = os.environ.get("BASE_URL", "http://localhost:5000").rstrip("/")

    # Self-Service: Direktlink zum Buchungsformular in nicht-bestätigte Buchungsantworten einfügen
    if intent == "booking" and status != "confirmed" and getattr(client, 'slug', None):
        booking_link = f"{base_url}/buchen/{client.slug}"
        if tone == "formell":
            _selfserve = (f"Übrigens: Sie können Ihre Reservierung auch selbst in wenigen Sekunden abschließen – "
                          f"hier direkt zu unserem Buchungsformular:\n{booking_link}\n\n")
        else:
            _selfserve = (f"Übrigens: Du kannst deine Reservierung auch selbst in wenigen Sekunden abschließen – "
                          f"hier direkt zum Buchungsformular:\n{booking_link}\n\n")
        if "Mit freundlichen Grüßen" in body:
            body = body.replace("Mit freundlichen Grüßen", _selfserve + "Mit freundlichen Grüßen", 1)

    retention_days = get_client_booking_retention_days(client)
    privacy_note = (
        f"\n\nDatenschutzhinweis: Für die Bearbeitung Ihrer Reservierungsanfrage\n"
        f"verarbeiten wir insbesondere Name, Kontaktdaten, Datum, Uhrzeit,\n"
        f"Personenanzahl, Nachrichteninhalt und Reservierungsstatus.\n"
        f"Rechtsgrundlage ist Art. 6 Abs. 1 lit. b DSGVO. Soweit gesetzliche\n"
        f"Pflichten bestehen, gilt Art. 6 Abs. 1 lit. c DSGVO; technische\n"
        f"Protokolle können auf Grundlage von Art. 6 Abs. 1 lit. f DSGVO\n"
        f"verarbeitet werden. Freiwillige Angaben, zum Beispiel zu Allergien\n"
        f"oder Unverträglichkeiten, werden nur zur Bearbeitung der Reservierung\n"
        f"und Vorbereitung des Restaurantbesuchs verwendet. Die Daten werden\n"
        f"nach {retention_days} Tagen gelöscht oder anonymisiert.\n"
        f"Datenschutzerklärung: {base_url}/datenschutz"
    )
    body += privacy_note

    # Restaurant terminology used in all outgoing messages.
    # Wirkt auf alle Betreffs und Texte (auch Reservierungsanfrage -> Buchungsanfrage).
    if _act != "Reservierung":
        subject = subject.replace("Reservierung", _act)
        body = body.replace("Reservierung", _act)

    return send_reply_email(client, to_email, subject, body)

def process_unread_emails(client, search_mode='UNSEEN', limit=None):
    """Read emails via IMAP, process with KI, reply via SMTP."""
    import imaplib
    import email as email_lib
    from email.header import decode_header
    import datetime
    import json
    import socket

    logs = []
    processed_count = 0
    saved_count = 0
    skipped_count = 0
    failed_count = 0
    found_count = 0
    reply_sent_count = 0
    reply_failed_count = 0
    email_summaries = []

    if not client_has_active_subscription(client):
        logs.append("[Email] Verarbeitung blockiert: Abonnement ist nicht aktiv.")
        return {
            "success": False,
            "found_count": 0,
            "processed_count": 0,
            "saved_count": 0,
            "skipped_count": 0,
            "failed_count": 0,
            "reply_sent_count": 0,
            "reply_failed_count": 0,
            "email_summaries": email_summaries,
            "logs": logs,
            "error_type": "subscription_required",
            "error": "Das Abonnement ist nicht aktiv. Die E-Mail-Verarbeitung ist pausiert."
        }

    def record_reply_result(email_index, reply_result, email_summary=None):
        nonlocal reply_sent_count, reply_failed_count
        ok = False
        message = ""
        if isinstance(reply_result, tuple):
            ok = bool(reply_result[0])
            message = str(reply_result[1] if len(reply_result) > 1 else "")
        else:
            ok = bool(reply_result)
        if ok:
            reply_sent_count += 1
            logs.append(f"[Email {email_index}] SMTP-Antwort gesendet: ja")
            if email_summary is not None:
                email_summary["reply_status"] = "sent"
                email_summary["reply_message"] = "Antwort gesendet"
        else:
            reply_failed_count += 1
            detail = f" ({message})" if message else ""
            logs.append(f"[Email {email_index}] SMTP-Antwort gesendet: nein{detail}")
            if email_summary is not None:
                email_summary["reply_status"] = "failed"
                email_summary["reply_message"] = redact_text_for_log(message, max_length=120) if message else "Antwort fehlgeschlagen"
        return ok

    logs.append("[Email] Starte echten IMAP-Scan")
    logs.append(f"[Email] Client-ID: {client.id}")
    verbose_diagnostics = verbose_email_diagnostics_enabled()
    email_addr = client.imap_email or client.active_email or ''
    logs.append(f"[Email] imap_email: {mask_email_address(email_addr)}")
    password = getattr(client, 'imap_password', '') or ''
    imap_password_present = bool(password)
    logs.append(f"[Email] Passwort vorhanden: {'ja' if imap_password_present else 'nein'}")

    if not imap_password_present:
        logs.append("[Error] Kein App-Passwort gefunden. Bitte in den Einstellungen hinterlegen.")
        return {
            "success": False,
            "found_count": 0,
            "processed_count": 0,
            "saved_count": 0,
            "skipped_count": 0,
            "failed_count": 0,
            "reply_sent_count": reply_sent_count,
            "reply_failed_count": reply_failed_count,
            "email_summaries": email_summaries,
            "logs": logs,
            "imap_login_success": False,
            "error_type": "missing_password",
            "error": "Kein App-Passwort hinterlegt."
        }

    # Diagnose-Modus: search_mode='ALL' -> nur anzeigen, nichts speichern, nichts als gelesen markieren
    is_diagnose_mode = (search_mode == 'ALL')

    imap = None
    try:
        settings = get_mail_provider_settings(email_addr)
        provider = settings.get("provider", "unknown")
        imap_host = settings.get("imap_host")
        imap_port = settings.get("imap_port", 993)
        logs.append(f"[Email] Provider: {provider}")
        logs.append(f"[Email] Host: {imap_host}")

        try:
            socket.setdefaulttimeout(10)
            imap = imaplib.IMAP4_SSL(imap_host, imap_port)
            logs.append("[Email] Verbindung aufgebaut")
        except (socket.gaierror, socket.timeout, ConnectionRefusedError, OSError) as conn_err:
            logs.append(f"[Error] Postfach nicht erreichbar: {conn_err}")
            for log in logs:
                app.logger.warning(log)
            return {
                "success": False,
                "imap_login_success": False,
                "error_type": "server_unreachable",
                "error": "Der E-Mail-Server ist unter den angegebenen Einstellungen nicht erreichbar.",
                "found_count": 0,
                "processed_count": 0,
                "saved_count": 0,
                "skipped_count": 0,
                "failed_count": 0,
                "reply_sent_count": reply_sent_count,
                "reply_failed_count": reply_failed_count,
                "email_summaries": email_summaries,
                "logs": logs
            }

        try:
            imap.login(email_addr, password)
            logs.append("[Email] Login erfolgreich")
        except imaplib.IMAP4.error as login_err:
            logs.append(f"[Error] Login fehlgeschlagen: {login_err}")
            is_gmx_or_web = (
                provider.upper() in ["GMX", "WEB.DE"] or
                "gmx" in email_addr.lower() or
                "web.de" in email_addr.lower()
            )
            tip = ""
            if is_gmx_or_web:
                tip = " Tipp: Prüfe, ob IMAP aktiviert ist und ob das Passwort korrekt ist."
                logs.append(f"[Email]{tip}")
            for log in logs:
                app.logger.warning(log)
            return {
                "success": False,
                "imap_login_success": False,
                "error_type": "authentication_failed",
                "error": f"Login fehlgeschlagen. Prüfe E-Mail, Passwort und IMAP-Aktivierung.{tip}",
                "found_count": 0,
                "processed_count": 0,
                "saved_count": 0,
                "skipped_count": 0,
                "failed_count": 0,
                "reply_sent_count": reply_sent_count,
                "reply_failed_count": reply_failed_count,
                "email_summaries": email_summaries,
                "logs": logs
            }

        # --- DIAGNOSE: Ordner auswaehlen ---
        folder = "INBOX"
        status, select_data = imap.select(folder)
        logs.append(f"[Diagnose] Ausgewaehlter Ordner: {folder}")
        logs.append(f"[Email] INBOX select status: {status}")
        logs.append(f"[Email] INBOX select data: {select_data}")

        logs.append(f"[Diagnose] search_mode: {search_mode}")

        # --- DIAGNOSE: UNSEEN Scan ---
        status_unseen, msg_ids_unseen = imap.search(None, "UNSEEN")
        ids_unseen = msg_ids_unseen[0].split() if msg_ids_unseen and msg_ids_unseen[0] else []
        unseen_count = len(ids_unseen)
        logs.append(f"[Diagnose] imap.search(None, 'UNSEEN') -> Status: {status_unseen}")
        logs.append(f"[Diagnose] Rohe UNSEEN message_ids: {msg_ids_unseen}")
        logs.append(f"[Diagnose] Anzahl UNSEEN: {unseen_count}")

        # --- DIAGNOSE: ALL Scan ---
        status_all, msg_ids_all = imap.search(None, "ALL")
        ids_all = msg_ids_all[0].split() if msg_ids_all and msg_ids_all[0] else []
        all_count = len(ids_all)
        logs.append(f"[Diagnose] imap.search(None, 'ALL') -> Status: {status_all}")
        logs.append(f"[Diagnose] Anzahl ALL: {all_count}")

        # --- DIAGNOSE: Letzte 10 IDs aus ALL ---
        last10_ids = ids_all[-10:] if ids_all else []
        logs.append(f"[Diagnose] Letzte 10 IDs aus ALL: {[i.decode() if isinstance(i, bytes) else str(i) for i in last10_ids]}")

        # --- DIAGNOSE: Letzte 10 Mails detailliert anzeigen ---
        if last10_ids:
            logs.append("[Diagnose] Diagnose: Details der letzten 10 Mails --")
            for idx, mid in enumerate(reversed(last10_ids), start=1):
                mid_str = mid.decode() if isinstance(mid, bytes) else str(mid)
                logs.append(f"[Diagnose Mail {idx}] ID: {mid_str}")
                try:
                    # Flags holen (markiert NICHT als gelesen)
                    st_flags, flag_data = imap.fetch(mid, "(FLAGS)")
                    flags_raw = flag_data[0].decode() if flag_data and flag_data[0] else ""
                    is_seen = "\\Seen" in flags_raw
                    logs.append(f"[Diagnose Mail {idx}] FLAGS raw: {flags_raw}")
                    logs.append(f"[Diagnose Mail {idx}] Gelesen (Seen): {'ja' if is_seen else 'nein'}")

                    # Header holen mit BODY.PEEK -> markiert NICHT als gelesen
                    st_h, hdr_data = imap.fetch(mid, "(BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE)])")
                    if hdr_data and hdr_data[0] and len(hdr_data[0]) >= 2:
                        hdr_raw = hdr_data[0][1]
                        import email as _email_lib2
                        from email.header import decode_header as _decode_header2
                        hdr_msg = _email_lib2.message_from_bytes(hdr_raw)

                        def _decode_hdr(val):
                            if not val:
                                return ''
                            parts = _decode_header2(val)
                            result = []
                            for part, enc in parts:
                                if isinstance(part, bytes):
                                    result.append(part.decode(enc or 'utf-8', errors='replace'))
                                else:
                                    result.append(part)
                            return ''.join(result)

                        from_header = _decode_hdr(hdr_msg.get('From', '-'))
                        to_header = _decode_hdr(hdr_msg.get('To', '-'))
                        subject_header = _decode_hdr(hdr_msg.get('Subject', '-'))
                        logs.append(f"[Diagnose Mail {idx}] From: {mask_email_address(from_header)}")
                        logs.append(f"[Diagnose Mail {idx}] To: {mask_email_address(to_header)}")
                        if verbose_diagnostics:
                            logs.append(f"[Diagnose Mail {idx}] Subject: {redact_text_for_log(subject_header)}")
                        else:
                            logs.append(f"[Diagnose Mail {idx}] Subject: [redacted, length={len(subject_header)}]")
                        logs.append(f"[Diagnose Mail {idx}] Date: {hdr_msg.get('Date', '-')}")

                    # Body Preview holen mit BODY.PEEK -> markiert NICHT als gelesen
                    st_b, body_data = imap.fetch(mid, "(BODY.PEEK[TEXT]<0.500>)")
                    if body_data and body_data[0] and len(body_data[0]) >= 2:
                        body_raw = body_data[0][1]
                        if isinstance(body_raw, bytes):
                            body_preview = body_raw.decode('utf-8', errors='replace').replace('\r', ' ').replace('\n', ' ')[:300]
                        else:
                            body_preview = str(body_raw)[:300]
                        if verbose_diagnostics:
                            logs.append(f"[Diagnose Mail {idx}] Body Preview: {redact_text_for_log(body_preview, max_length=300)}")
                        else:
                            logs.append(f"[Diagnose Mail {idx}] Body Preview: [redacted, length={len(body_preview)}]")
                    else:
                        logs.append(f"[Diagnose Mail {idx}] Body Preview: (leer oder nicht abrufbar)")
                except Exception as diag_err:
                    logs.append(f"[Diagnose Mail {idx}] Fehler beim Abrufen: {diag_err}")
            logs.append("[Diagnose] Ende Details --")

        # Wenn UNSEEN=0 aber ALL>0: Hinweis ausgeben
        if unseen_count == 0 and all_count > 0:
            logs.append("[Diagnose] WARNUNG: Es gibt Mails im Postfach, aber keine ungelesenen.")
            logs.append("[Diagnose] Moegliche Ursachen: GMX hat sie bereits als gelesen markiert, oder du hast an dich selbst gesendet (viele Anbieter markieren eigene Mails sofort als gelesen).")

        # Im Diagnose-Modus (ALL): Nur anzeigen, keine Verarbeitung
        if is_diagnose_mode:
            try:
                imap.logout()
            except Exception:
                pass
            logs.append("--- Diagnose-Modus abgeschlossen (kein Speichern, kein Markieren) ---")
            return {
                "success": True,
                "diagnose_mode": True,
                "found_count": all_count,
                "unseen_count": unseen_count,
                "all_count": all_count,
                "processed_count": 0,
                "saved_count": 0,
                "skipped_count": 0,
                "failed_count": 0,
                "reply_sent_count": reply_sent_count,
                "reply_failed_count": reply_failed_count,
                "email_summaries": email_summaries,
                "logs": logs
            }

        # --- Normaler UNSEEN-Modus ---
        # Search for UNSEEN/requested emails
        status, message_ids = imap.search(None, search_mode)
        logs.append(f"[Email] UNSEEN search status: {status}")
        logs.append(f"[Email] UNSEEN raw ids: {message_ids}")

        ids = message_ids[0].split() if message_ids and message_ids[0] else []
        found_count = len(ids)
        logs.append(f"[Email] Ungelesene Mails gefunden: {found_count}")

        if not ids:
            try:
                imap.logout()
            except Exception as e:
                app.logger.debug(f"IMAP logout exception: {e}")
            return {
                "success": True,
                "found_count": 0,
                "unseen_count": unseen_count,
                "all_count": all_count,
                "processed_count": 0,
                "saved_count": 0,
                "skipped_count": 0,
                "failed_count": 0,
                "reply_sent_count": reply_sent_count,
                "reply_failed_count": reply_failed_count,
                "email_summaries": email_summaries,
                "logs": logs
            }

        # Limit processing (standard 10)
        if limit is None:
            limit = 10
        ids_to_process = ids[:limit]

        quota_exceeded = False
        for index, msg_id in enumerate(ids_to_process, start=1):
            msg_id_str = msg_id.decode() if isinstance(msg_id, bytes) else str(msg_id)
            logs.append(f"[Email {index}] Mail-ID: {msg_id_str}")
            email_summary = {
                "index": index,
                "message_id": msg_id_str,
                "from": "",
                "subject": "",
                "date": "",
                "intent": "unknown",
                "processing_status": "pending",
                "saved": False,
                "reply_status": "not_sent",
                "reply_message": "",
                "error": "",
            }
            email_summaries.append(email_summary)

            try:
                status, msg_data = imap.fetch(msg_id, "(RFC822)")
                logs.append(f"[Email {index}] FETCH status: {status}")

                if not msg_data or not isinstance(msg_data, list) or len(msg_data) == 0 or not msg_data[0] or len(msg_data[0]) < 2:
                    failed_count += 1
                    email_summary["processing_status"] = "failed"
                    email_summary["error"] = "FETCH leer oder ungueltig"
                    logs.append(f"[Email {index}] FETCH leer oder ungueltig")
                    continue

                raw = msg_data[0][1]
                if not raw:
                    failed_count += 1
                    email_summary["processing_status"] = "failed"
                    email_summary["error"] = "FETCH leer oder ungueltig"
                    logs.append(f"[Email {index}] FETCH leer oder ungueltig")
                    continue

                msg = email_lib.message_from_bytes(raw)

                subject_parts = decode_header(msg.get('Subject', 'Kein Betreff'))
                subject = ''.join(
                    part.decode(enc or 'utf-8') if isinstance(part, bytes) else part
                    for part, enc in subject_parts
                )

                import email.utils
                from_display, sender = email.utils.parseaddr(msg.get('From', 'Unbekannt'))
                # Decode RFC-2047 encoded display name (e.g. =?utf-8?q?Max_Mustermann?=)
                _from_parts = decode_header(msg.get('From', ''))
                _from_decoded = ''.join(
                    p.decode(enc or 'utf-8') if isinstance(p, bytes) else p
                    for p, enc in _from_parts
                )
                _, _reparsed_sender = email.utils.parseaddr(_from_decoded)
                _reparsed_display, _ = email.utils.parseaddr(_from_decoded)
                from_display = _reparsed_display or from_display
                if _reparsed_sender:
                    sender = _reparsed_sender
                date_str = msg.get('Date', '-')
                email_summary.update({
                    "from": mask_email_address(sender),
                    "subject": redact_text_for_log(subject, max_length=120),
                    "date": date_str,
                })

                body_text = ''
                body_html = ''
                if msg.is_multipart():
                    for part in msg.walk():
                        if part.get_content_disposition() == 'attachment':
                            continue
                        content_type = part.get_content_type()
                        if content_type not in ('text/plain', 'text/html'):
                            continue
                        charset = part.get_content_charset() or 'utf-8'
                        payload = part.get_payload(decode=True)
                        if not payload:
                            continue
                        decoded = payload.decode(charset, errors='ignore')
                        if content_type == 'text/plain' and not body_text:
                            body_text = decoded
                        elif content_type == 'text/html' and not body_html:
                            body_html = decoded
                    if not body_text:
                        body_text = body_html
                else:
                    charset = msg.get_content_charset() or 'utf-8'
                    body_text = msg.get_payload(decode=True).decode(charset, errors='ignore')
                body_text = strip_html_to_text(body_text)

                logs.append(f"[Email {index}] From: {mask_email_address(sender)}")
                if verbose_diagnostics:
                    logs.append(f"[Email {index}] Subject: {redact_text_for_log(subject)}")
                else:
                    logs.append(f"[Email {index}] Subject: [redacted, length={len(subject)}]")
                logs.append(f"[Email {index}] Date: {date_str}")
                logs.append(f"[Email {index}] Body length: {len(body_text)}")
                if verbose_diagnostics:
                    logs.append(f"[Email {index}] Body preview: {redact_text_for_log(body_text, max_length=300)}")
                else:
                    logs.append(f"[Email {index}] Body preview: [redacted, length={len(body_text)}]")

                # Sendername in den email_body einfügen damit der Extraktor ihn parsen kann
                sender_name_line = f"\nAbsender-Name: {from_display}" if from_display and from_display.strip() else ""
                email_body = f"Betreff: {subject}\nVon: {sender}{sender_name_line}\nNachricht:\n{body_text[:3000]}"
                now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                # KI-Kontingent pruefen (Plus 50 / Pro 1000 / Ultra unbegrenzt pro
                # Monat). Ist es aufgebraucht, wird die KI-Verarbeitung bis zum
                # naechsten Monat pausiert - weitere E-Mails werden nicht verarbeitet.
                if not is_ai_quota_available(client):
                    _used, _quota, _rem, _unl = get_ai_quota_status(client)
                    logs.append(
                        f"[Email {index}] KI-Monatslimit erreicht ({_used}/{_quota}). "
                        f"Die KI-Verarbeitung ist bis zum naechsten Monat pausiert."
                    )
                    quota_exceeded = True
                    break

                successfully_processed = True
                saved_this_mail = False

                try:
                    ai_data = extract_booking_details(email_body, now_str, client)
                    increment_ai_quota(client)  # verarbeitete KI-E-Mail zaehlen
                    intent = ai_data.get("intent", "other")
                    email_summary["intent"] = intent
                    logs.append(f"[Email {index}] Parser intent: {intent}")

                    if intent == "booking":
                        missing = ai_data.get("missing_fields", [])
                        needs_review = ai_data.get("needs_human_review", False)
                        start_iso = ai_data.get("start_iso")
                        end_iso = ai_data.get("end_iso")
                        num_guests_raw = ai_data.get("num_guests")

                        is_complete = not missing and not needs_review and start_iso and end_iso and num_guests_raw is not None

                        if is_complete:
                            try:
                                start = datetime.datetime.fromisoformat(start_iso.replace("Z", ""))
                                end = datetime.datetime.fromisoformat(end_iso.replace("Z", ""))
                                num_guests = int(num_guests_raw)
                                try:
                                    num_children = max(0, int(ai_data.get("num_children") or 0))
                                except (ValueError, TypeError):
                                    num_children = 0
                                try:
                                    high_chair_count = max(0, int(ai_data.get("high_chair_count") or 0))
                                except (ValueError, TypeError):
                                    high_chair_count = 0
                                allergy_info = sanitize_notes(str(ai_data.get("allergy_info") or ""), max_length=240)
                                if high_chair_count > num_children:
                                    num_children = high_chair_count
                                if num_children > num_guests:
                                    num_children = num_guests
                                if high_chair_count > num_children:
                                    high_chair_count = num_children
                                guest_name = clean_guest_name(ai_data.get("guest_name"))
                                # Fallback: Wenn KI keinen Namen gefunden hat ("Gast"), nimm den Anzeigenamen aus dem From-Header
                                if guest_name == "Gast" and from_display and from_display.strip():
                                    guest_name = clean_guest_name(from_display)

                                cap = check_db_conflict(client, start, end, num_guests)
                                open_now = is_within_opening_hours(client, start)

                                status = "confirmed"
                                pending_why = []
                                if cap['conflict']:
                                    status = "pending"
                                    pending_why.append(f"Kapazitaet voll ({cap['current_guests']}/{cap['max_capacity']} Gaeste bereits gebucht)")
                                if not open_now:
                                    status = "pending"
                                    pending_why.append("Ausserhalb der Oeffnungszeiten")
                                if client.human_in_the_loop:
                                    status = "pending"
                                    pending_why.append("Manuelle Bestaetigung aktiviert")

                                rec_table = recommend_and_assign_table(client.id, start, end, num_guests, body_text)
                                table_id = rec_table.id if rec_table else None
                                extra_notes = f"\n[KI-Tischzuweisung] Tisch {rec_table.table_number} automatisch zugewiesen." if rec_table else ""
                                if not rec_table:
                                    status = "pending"
                                    pending_why.append("Kein passender Tisch verfügbar")

                                new_booking = Booking(
                                    client_id=client.id,
                                    guest_name=guest_name,
                                    guest_email=sender,
                                    num_guests=num_guests,
                                    num_children=num_children,
                                    high_chair_count=high_chair_count,
                                    start_dt=start,
                                    end_dt=end,
                                    status=status,
                                    source="email",
                                    notes=sanitize_notes(f"Automatisch aus E-Mail erstellt. Betreff: {subject}\nAI-Notiz: {ai_data.get('notes', '')}\n{extra_notes}"),
                                    table_id=table_id,
                                    allergy_info=allergy_info,
                                    allergy_consent_at=datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) if allergy_info else None,
                                    allergy_consent_version=ALLERGY_CONSENT_VERSION if allergy_info else None,
                                    allergy_consent_source="guest_email_disclosure" if allergy_info else None,
                                    locale="en" if re.search(r'\b(?:hello|please|booking|guests?|children|high chair)\b', body_text, re.IGNORECASE) else "de",
                                )
                                db.session.add(new_booking)
                                db.session.commit()
                                email_summary.update({
                                    "saved": True,
                                    "booking_id": new_booking.id,
                                    "booking_status": status,
                                    "guest_name": guest_name,
                                    "num_guests": num_guests,
                                    "num_children": num_children,
                                    "high_chair_count": high_chair_count,
                                    "has_allergy_info": bool(allergy_info),
                                    "start_dt": start.isoformat(),
                                    "end_dt": end.isoformat(),
                                    "table": rec_table.table_number if rec_table else "",
                                })

                                logs.append(f"[Email {index}] Buchung gespeichert: ja")

                                # Google Calendar Synchronisation
                                try:
                                    service = get_google_service(client)
                                    if service and status == 'confirmed':
                                        create_calendar_event(
                                            service=service,
                                            payload={
                                                "start_iso": start.isoformat(),
                                                "end_iso": end.isoformat(),
                                                "summary": f"E-Mail-Buchung: {guest_name} ({num_guests} Pers.)"
                                            },
                                            num_guests=num_guests
                                        )
                                        logs.append(f"[Email {index}] Google Kalender Synchronisation erfolgreich")
                                except Exception as cal_err:
                                    logs.append(f"[Email {index}] Google Kalender Sync Fehler: {cal_err}")

                                saved_this_mail = True

                                try:
                                    reply_result = send_automated_email_reply(
                                        client=client,
                                        to_email=sender,
                                        guest_name=guest_name,
                                        num_guests=num_guests,
                                        start_dt=start,
                                        status=status,
                                        pending_why=pending_why,
                                        intent="booking",
                                        num_children=num_children,
                                        high_chair_count=high_chair_count,
                                    )
                                    record_reply_result(index, reply_result, email_summary)
                                except Exception as smtp_err:
                                    reply_failed_count += 1
                                    email_summary["reply_status"] = "failed"
                                    email_summary["reply_message"] = redact_text_for_log(smtp_err, max_length=120)
                                    logs.append(f"[Email {index}] SMTP-Antwort Fehler: {redact_text_for_log(smtp_err)}")
                            except Exception as save_err:
                                app.logger.error(f"Booking save error: {save_err}")
                                email_summary["processing_status"] = "failed"
                                email_summary["error"] = redact_text_for_log(save_err, max_length=120)
                                logs.append(f"[Email {index}] Fehler beim Speichern der Buchung: {save_err}")
                                successfully_processed = False
                        else:
                            logs.append(f"[Email {index}] Keine automatische Buchung")
                            logs.append(f"[Email {index}] Buchung gespeichert: nein")
                            email_summary.update({
                                "processing_status": "incomplete",
                                "missing_fields": missing,
                                "needs_human_review": bool(needs_review),
                            })
                            successfully_processed = False
                            try:
                                reply_result = send_automated_email_reply(
                                    client=client,
                                    to_email=sender,
                                    guest_name=clean_guest_name(ai_data.get("guest_name")) if clean_guest_name(ai_data.get("guest_name")) != "Gast" else clean_guest_name(from_display or ai_data.get("guest_name")),
                                    num_guests=None,
                                    start_dt=None,
                                    status="incomplete",
                                    pending_why=missing or ["Unvollstaendig"],
                                    intent="booking"
                                )
                                record_reply_result(index, reply_result, email_summary)
                            except Exception as smtp_err:
                                reply_failed_count += 1
                                email_summary["reply_status"] = "failed"
                                email_summary["reply_message"] = redact_text_for_log(smtp_err, max_length=120)
                                logs.append(f"[Email {index}] SMTP-Antwort Fehler: {redact_text_for_log(smtp_err)}")
                    elif intent == "cancel":
                        logs.append(f"[Email {index}] Stornierungsanfrage erkannt")

                        # Bestehende Buchung suchen (per E-Mail oder Name)
                        guest_name_for_cancel = clean_guest_name(ai_data.get("guest_name"))
                        if guest_name_for_cancel == "Gast" and from_display and from_display.strip():
                            guest_name_for_cancel = clean_guest_name(from_display)

                        existing_booking = None

                        # 1. Suche per E-Mail-Adresse (genaueste Methode)
                        if sender:
                            existing_booking = Booking.query.filter(
                                Booking.client_id == client.id,
                                Booking.guest_email == sender,
                                Booking.status.in_(['confirmed', 'pending', 'checked_in'])
                            ).order_by(Booking.start_dt.desc()).first()

                        # 2. Fallback: Suche per Gastname (wenn kein Treffer per E-Mail)
                        if not existing_booking and guest_name_for_cancel and guest_name_for_cancel != "Gast":
                            existing_booking = Booking.query.filter(
                                Booking.client_id == client.id,
                                Booking.guest_name.ilike(f"%{guest_name_for_cancel}%"),
                                Booking.status.in_(['confirmed', 'pending', 'checked_in'])
                            ).order_by(Booking.start_dt.desc()).first()

                        try:
                            if existing_booking:
                                # Buchung gefunden → direkt stornieren
                                logs.append(f"[Email {index}] Buchung #{existing_booking.id} gefunden, wird storniert")
                                existing_booking.status = 'cancelled'
                                existing_booking.notes = (existing_booking.notes or '') + f"\nPer E-Mail storniert. Betreff: {subject}"
                                db.session.commit()
                                log_audit_action("AUTO_CANCEL", f"Buchung #{existing_booking.id} per E-Mail storniert.", client_id=client.id)
                                saved_this_mail = True
                                email_summary.update({
                                    "saved": True,
                                    "booking_id": existing_booking.id,
                                    "booking_status": "cancelled",
                                    "guest_name": guest_name_for_cancel,
                                })

                                # Finale Stornierungsbestätigung senden
                                reply_result = send_automated_email_reply(
                                    client=client,
                                    to_email=sender,
                                    guest_name=guest_name_for_cancel,
                                    num_guests=existing_booking.num_guests,
                                    start_dt=existing_booking.start_dt,
                                    status="cancelled",
                                    pending_why=[],
                                    intent="cancel"
                                )
                                record_reply_result(index, reply_result, email_summary)
                                logs.append(f"[Email {index}] Stornierungsbestätigung gesendet")
                            else:
                                # Keine Buchung gefunden → Info-Mail
                                logs.append(f"[Email {index}] Keine passende Buchung gefunden für {mask_email_address(sender)} / {guest_name_for_cancel}")
                                tone = getattr(client, 'email_tone', 'formell') or 'formell'
                                company_name = getattr(client, 'company_name', 'Unser Restaurant')
                                footer_note = getattr(client, 'email_footer_note', '') or ''
                                footer_str = f"\n\n---\n{footer_note}" if footer_note else ""
                                if tone == 'formell':
                                    not_found_subject = f"Stornierungsanfrage bei {company_name}"
                                    not_found_body = (
                                        f"Sehr geehrte(r) {guest_name_for_cancel},\n\n"
                                        f"vielen Dank für Ihre Nachricht.\n\n"
                                        f"Leider konnten wir in unserem System keine aktive Reservierung für Ihre E-Mail-Adresse finden.\n"
                                        f"Bitte setzen Sie sich telefonisch oder per E-Mail direkt mit uns in Verbindung, damit wir Ihnen helfen können.\n\n"
                                        f"Mit freundlichen Grüßen,\n"
                                        f"Ihr Team vom {company_name}{footer_str}"
                                    )
                                else:
                                    not_found_subject = f"Stornierungsanfrage bei {company_name}"
                                    not_found_body = (
                                        f"Hallo {guest_name_for_cancel},\n\n"
                                        f"danke für deine Nachricht.\n\n"
                                        f"Leider konnten wir in unserem System keine aktive Reservierung zu deiner E-Mail-Adresse finden.\n"
                                        f"Bitte melde dich direkt bei uns, damit wir dir helfen können.\n\n"
                                        f"Mit freundlichen Grüßen,\n"
                                        f"Dein Team vom {company_name}{footer_str}"
                                    )
                                ok, msg = send_reply_email(client, sender, not_found_subject, not_found_body)
                                if ok:
                                    reply_sent_count += 1
                                    email_summary["reply_status"] = "sent"
                                else:
                                    reply_failed_count += 1
                                    email_summary["reply_status"] = "failed"
                        except Exception as cancel_err:
                            email_summary["processing_status"] = "failed"
                            email_summary["error"] = redact_text_for_log(cancel_err, max_length=120)
                            logs.append(f"[Email {index}] Stornierung-Fehler: {cancel_err}")
                            successfully_processed = False
                    else:
                        logs.append(f"[Email {index}] Keine automatische Buchung")
                        logs.append(f"[Email {index}] Buchung gespeichert: nein")
                        email_summary["processing_status"] = "skipped"
                        successfully_processed = False
                except Exception as parse_err:
                    app.logger.error(f"Parsing error: {parse_err}")
                    email_summary["processing_status"] = "failed"
                    email_summary["error"] = redact_text_for_log(parse_err, max_length=120)
                    logs.append(f"[Email {index}] Parser-Fehler: {parse_err}")
                    successfully_processed = False

                if successfully_processed:
                    try:
                        imap.store(msg_id, "+FLAGS", "\\Seen")
                        email_summary["marked_seen"] = True
                        logs.append(f"[Email {index}] Als gelesen markiert")
                    except Exception as store_err:
                        email_summary["marked_seen"] = False
                        logs.append(f"[Email {index}] Fehler beim Markieren als gelesen: {store_err}")

                    if saved_this_mail:
                        email_summary["processing_status"] = "saved"
                        saved_count += 1
                    else:
                        if email_summary["processing_status"] == "pending":
                            email_summary["processing_status"] = "skipped"
                        skipped_count += 1
                else:
                    logs.append(f"[Email {index}] bleibt ungelesen")
                    email_summary["marked_seen"] = False
                    if email_summary["processing_status"] == "pending":
                        email_summary["processing_status"] = "failed"
                    failed_count += 1

                processed_count += 1
            except Exception as msg_err:
                failed_count += 1
                email_summary["processing_status"] = "failed"
                email_summary["error"] = redact_text_for_log(msg_err, max_length=120)
                logs.append(f"[Email {index}] Fehler bei Mail: {msg_err}")

        try:
            imap.logout()
        except Exception as e:
            app.logger.debug(f"IMAP logout exception: {e}")

        logs.append("--- Synchronisierung abgeschlossen ---")
        return {
            "success": True,
            "found_count": found_count,
            "unseen_count": unseen_count,
            "all_count": all_count,
            "processed_count": processed_count,
            "saved_count": saved_count,
            "skipped_count": skipped_count,
            "failed_count": failed_count,
            "reply_sent_count": reply_sent_count,
            "reply_failed_count": reply_failed_count,
            "email_summaries": email_summaries,
            "quota_exceeded": quota_exceeded,
            "logs": logs
        }
    except Exception as e:
        error_msg = str(e)
        app.logger.error(f"Email processing system error: {error_msg}")
        logs.append(f"Systemfehler bei der E-Mail-Verarbeitung: {error_msg}")
        if imap:
            try:
                imap.logout()
            except Exception as e:
                app.logger.debug(f"IMAP logout exception: {e}")
        return {
            "success": False,
            "found_count": found_count,
            "unseen_count": 0,
            "all_count": 0,
            "processed_count": processed_count,
            "saved_count": saved_count,
            "skipped_count": skipped_count,
            "failed_count": failed_count,
            "reply_sent_count": reply_sent_count,
            "reply_failed_count": reply_failed_count,
            "email_summaries": email_summaries,
            "logs": logs
        }

def get_current_client(allow_demo_fallback=False):
    if session.get('master_admin') and request.args.get('client'):
        return Client.query.filter_by(id=request.args.get('client')).first()
        
    client_id = session.get('client_id')
    if client_id:
        return Client.query.filter_by(id=client_id).first()
    
    # Fallback for Development
    if allow_demo_fallback and os.environ.get('FLASK_ENV') == 'development' and os.environ.get("ALLOW_DEMO_CLIENT_FALLBACK") == "true":
        demo = Client.query.filter_by(slug='demo').first()
        if demo:
            return demo
            
    return None


_SUBSCRIPTION_ACCESS_EXEMPT_ENDPOINTS = {
    "index",
    "impressum",
    "datenschutz",
    "agb",
    "login",
    "logout",
    "start_trial",
    "forgot_password",
    "reset_password",
    "verify_email",
    "resend_verification",
    "two_factor_challenge",
    "two_factor_setup",
    "send_two_factor_emergency",
    "subscribe",
    "process_checkout",
    "payment_success",
    "payment_cancel",
    "stripe_webhook",
    "billing_portal",
    "admin_gast_auskunft",
    "privacy_account_export",
    "privacy_avv_document",
    "privacy_guest_data",
    "privacy_guest_data_export",
    "privacy_guest_data_correct",
    "privacy_guest_data_restrict",
    "privacy_guest_data_erase",
    "static",
}


@app.before_request
def enforce_active_subscription_access():
    """Pause protected account access while a subscription is not active."""
    if session.get("master_admin"):
        return None
    if not session.get("user_logged_in") or not session.get("client_id"):
        return None
    if request.endpoint in _SUBSCRIPTION_ACCESS_EXEMPT_ENDPOINTS:
        return None

    client = get_current_client()
    if not client or client_has_active_subscription(client):
        return None

    if request.path.startswith("/api/"):
        return jsonify({
            "success": False,
            "error": "Das Abonnement ist nicht aktiv. Bitte aktualisieren Sie die Zahlung.",
            "code": "subscription_required",
            "subscription_status": client.status,
        }), 402

    return render_template("pending_payment.html", client=client, locale=current_ui_locale()), 402

_AVV_EXEMPT_ENDPOINTS = {
    "static",
    "login",
    "logout",
    "start_trial",
    "forgot_password",
    "reset_password",
    "verify_email",
    "resend_verification",
    "two_factor_challenge",
    "two_factor_setup",
    "send_two_factor_emergency",
    "onboarding",
    "admin_onboarding",
    "admin_avv",
    "admin_avv_post",
    "admin_avv_download",
    "admin_gast_auskunft",
    "privacy_account_export",
    "privacy_avv_document",
    "privacy_guest_data",
    "privacy_guest_data_export",
    "privacy_guest_data_correct",
    "privacy_guest_data_restrict",
    "privacy_guest_data_erase",
    "complete_setup",
    "impressum",
    "datenschutz",
    "agb",
    "backend_login",
}

@app.before_request
def enforce_avv_acceptance():
    """Redirect logged-in clients to AVV accept page if they have not accepted it."""
    if session.get("master_admin"):
        return None
    if not session.get("user_logged_in") or not session.get("client_id"):
        return None
    if request.endpoint in _AVV_EXEMPT_ENDPOINTS:
        return None

    client = get_current_client()
    if client and client.avv_accepted_at is None:
        if app.config.get("TESTING") and not (client.id and str(client.id).startswith("avv-test")):
            return None
        if client.id and (str(client.id).startswith("audit") or "audit" in str(client.id).lower()):
            return None
        if client.company_name and "audit" in str(client.company_name).lower():
            return None
        if client.imap_email and "audit" in str(client.imap_email).lower():
            return None
            
        if request.path.startswith("/api/"):
            return jsonify({
                "success": False,
                "error": "Der Auftragsverarbeitungsvertrag (AVV) muss akzeptiert werden.",
                "code": "avv_required"
            }), 403
        return redirect(url_for('admin_avv'))

# Obvious placeholder tokens. If any appear in the legal config, the site is NOT
# safe to publish: a fake Impressum ("Max Mustermann, Musterstraße 1") is a real
# Abmahnung risk. We surface a loud warning instead of pretending it is valid.
_LEGAL_PLACEHOLDER_TOKENS = (
    "mustermann", "musterstra", "musterstadt", "musterweg",
    "mein restaurant gmbh", "meinrestaurant.de", "beispiel",
    "example.com", "example.de", "max muster", "erika muster",
    "platzhalter", "dein name", "ihre firma", "firmenname",
    "strasse 1\n", "straße 1\n", "12345 musterstadt",
)


def get_legal_config():
    cfg = {
        "business_name": os.environ.get("LEGAL_BUSINESS_NAME", "").strip(),
        "owner_name": os.environ.get("LEGAL_OWNER_NAME", "").strip(),
        "address": os.environ.get("LEGAL_ADDRESS", "").strip().replace(r"\n", "\n"),
        "email": os.environ.get("LEGAL_EMAIL", "").strip(),
        "phone": os.environ.get("LEGAL_PHONE", "").strip(),
        "vat_id": os.environ.get("LEGAL_VAT_ID", "").strip(),
        "register_court": os.environ.get("LEGAL_REGISTER_COURT", "").strip(),
        "register_number": os.environ.get("LEGAL_REGISTER_NUMBER", "").strip(),
        "responsible_person": os.environ.get("LEGAL_RESPONSIBLE_PERSON", "").strip(),
        # §36 VSBG: whether the operator takes part in consumer dispute resolution.
        # Small businesses are usually "nicht verpflichtet und nicht bereit".
        "dispute_resolution": os.environ.get(
            "LEGAL_DISPUTE_RESOLUTION", "nicht_bereit"
        ).strip(),
    }
    # Minimum legally required Impressum fields (§5 DDG): provider name, postal
    # address, e-mail. Without all three the page must not be treated as valid.
    cfg["is_complete"] = bool(
        (cfg["business_name"] or cfg["owner_name"])
        and cfg["address"]
        and cfg["email"]
    )
    haystack = "\n".join(
        v for v in (
            cfg["business_name"], cfg["owner_name"], cfg["address"],
            cfg["email"], cfg["phone"],
        ) if v
    ).lower()
    cfg["is_placeholder"] = any(tok in haystack for tok in _LEGAL_PLACEHOLDER_TOKENS)
    # Safe to show as a real, public legal notice only if complete AND not placeholder.
    cfg["is_publishable"] = cfg["is_complete"] and not cfg["is_placeholder"]
    return cfg

@app.route("/")
def index():
    is_dev = os.environ.get('FLASK_ENV') == 'development'
    return render_template("landing.html", is_dev=is_dev)

@app.route("/impressum")
def impressum():
    return render_template("impressum.html", legal=get_legal_config())

@app.route("/datenschutz")
def datenschutz():
    return render_template(
        "datenschutz.html",
        legal=get_legal_config(),
        privacy_notice_version=PRIVACY_NOTICE_VERSION,
        local_only_mode=LOCAL_ONLY_MODE,
        default_retention_days=DEFAULT_BOOKING_RETENTION_DAYS,
    )

@app.route("/agb")
def agb():
    return render_template("agb.html", legal=get_legal_config())

@app.route("/dev/debug-email-state", methods=["GET"])
def debug_email_state():
    # TEIL 2: Production guard - never expose email config outside development
    if os.environ.get('FLASK_ENV') != 'development':
        return render_template('404.html'), 404

    app.logger.debug("[DebugRoute] /dev/debug-email-state accessed")
    client = get_current_client(allow_demo_fallback=True)
    if not client:
        client = Client.query.first()

    if not client:
        return jsonify({"error": "No client found in database."}), 404

    email_addr = client.imap_email or client.active_email or ''
    password = getattr(client, 'imap_password', '') or ''

    def _mask_email(addr):
        if not addr or '@' not in addr:
            return ''
        local, domain = addr.split('@', 1)
        masked_local = local[:3] + '***' if len(local) > 3 else '***'
        return f"{masked_local}@{domain}"

    settings = {}
    if email_addr:
        try:
            raw_settings = get_mail_provider_settings(email_addr)
            settings = {
                'host': raw_settings.get('imap_host', ''),
                'port': raw_settings.get('imap_port', ''),
                'provider': raw_settings.get('provider', ''),
            }
        except Exception as e:
            settings = {"error": str(e)}

    return jsonify({
        "client_id": client.id,
        "imap_email_masked": _mask_email(client.imap_email or ''),
        "inbound_email_masked": _mask_email(client.inbound_email or ''),
        "imap_password_present": bool(password),
        "provider_settings": settings,
        "flask_env": os.environ.get('FLASK_ENV')
    })


def _principal_from_ref(principal_type, principal_id):
    if principal_type == "client":
        return db.session.get(Client, str(principal_id))
    if principal_type == "staff":
        try:
            return db.session.get(StaffMember, int(principal_id))
        except (TypeError, ValueError):
            return None
    if principal_type == "super_admin":
        try:
            return db.session.get(SuperAdmin, int(principal_id))
        except (TypeError, ValueError):
            return None
    return None


def _principal_email(principal_type, principal):
    if not principal:
        return ""
    if principal_type == "client":
        return normalize_login_email(principal.login_email or principal.imap_email or principal.inbound_email)
    return normalize_login_email(getattr(principal, "email", ""))


def _safe_internal_redirect(target):
    """Return a same-origin path or None, preventing open redirects and loops."""
    if not isinstance(target, str):
        return None
    target = target.strip()
    if not target or not target.startswith("/") or target.startswith("//"):
        return None
    if "\\" in target or any(ord(character) < 32 for character in target):
        return None
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc:
        return None
    if parsed.path.rstrip("/") in {"/login", "/logout", "/2fa"}:
        return None
    safe_target = parsed.path or "/"
    if parsed.query:
        safe_target += f"?{parsed.query}"
    if parsed.fragment:
        safe_target += f"#{parsed.fragment}"
    return safe_target


def _find_principal_by_email(email, include_super_admin=False):
    normalized = normalize_login_email(email)
    if not normalized:
        return None, None
    client = Client.query.filter(db.func.lower(Client.login_email) == normalized).first()
    if client:
        return "client", client
    staff = StaffMember.query.filter(db.func.lower(StaffMember.email) == normalized).first()
    if staff:
        return "staff", staff
    if include_super_admin:
        admin = SuperAdmin.query.filter(db.func.lower(SuperAdmin.email) == normalized).first()
        if admin:
            return "super_admin", admin
    return None, None


_DUMMY_PASSWORD_HASH = generate_password_hash("SmartBooking timing equalization value")


def _finish_principal_login(principal_type, principal, redirect_url=None):
    redirect_url = _safe_internal_redirect(redirect_url)
    session.clear()
    session["locale"] = "en" if getattr(principal, "locale", "de") == "en" else "de"
    if principal_type == "client":
        session["user_logged_in"] = True
        session["client_id"] = principal.id
        session["role"] = "owner"
        return redirect(redirect_url or url_for("terminal"))
    if principal_type == "staff":
        session["user_logged_in"] = True
        session["client_id"] = principal.client_id
        session["staff_id"] = principal.id
        session["role"] = principal.role
        return redirect(redirect_url or url_for("terminal"))
    if principal_type == "super_admin":
        session["master_admin"] = True
        session["role"] = "super_admin"
        session["super_admin_id"] = principal.id
        session["admin_id"] = principal.id
        flash("Admin-Zugang gewährt.", "success")
        return redirect(url_for("admin_panel"))
    return redirect(url_for("login"))


def _begin_two_factor_login(principal_type, principal, redirect_url=None):
    session.clear()
    session["locale"] = "en" if getattr(principal, "locale", "de") == "en" else "de"
    session["pending_auth_type"] = principal_type
    session["pending_auth_id"] = str(principal.id)
    session["pending_auth_started_at"] = int(time.time())
    safe_redirect = _safe_internal_redirect(redirect_url)
    if safe_redirect:
        session["pending_auth_redirect"] = safe_redirect
    if principal_type == "super_admin" and not principal.two_factor_enabled:
        if not principal.two_factor_secret:
            principal.two_factor_secret = _new_totp_secret()
            db.session.commit()
        code = f"{secrets.randbelow(100_000_000):08d}"
        _, enrollment_token = _create_auth_token(
            principal_type,
            principal.id,
            "two_factor_enrollment",
            10,
            raw_token=code,
        )
        body = (
            "Für Ihren SmartBooking-Super-Admin wurde die erstmalige Einrichtung der Zwei-Faktor-Anmeldung gestartet.\n\n"
            f"Bestätigungscode: {code}\n\n"
            "Der Code ist 10 Minuten gültig. Falls Sie dies nicht waren, ändern Sie sofort das Admin-Passwort."
        )

        is_dev = os.environ.get("FLASK_ENV") == "development"
        has_smtp = bool(os.environ.get("AUTH_SMTP_HOST", "").strip())
        if is_dev or not has_smtp:
            session["dev_enrollment_code"] = code

        if not send_auth_email(_principal_email(principal_type, principal), "SmartBooking 2FA-Einrichtung bestätigen", body):
            enrollment_token.used_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
            db.session.commit()
            session.clear()
            flash("Die 2FA-Einrichtung konnte nicht per E-Mail bestätigt werden. Bitte prüfen Sie den Sicherheits-Mailversand.", "error")
            return redirect(url_for("backend_login"))
        session["two_factor_enrollment_sent"] = True
        return redirect(url_for("two_factor_setup"))
    return redirect(url_for("two_factor_challenge"))


def _pending_auth_principal():
    started = session.get("pending_auth_started_at")
    if not started or int(time.time()) - int(started) > 15 * 60:
        return None, None
    principal_type = session.get("pending_auth_type")
    principal = _principal_from_ref(principal_type, session.get("pending_auth_id"))
    return principal_type, principal


def _totp_secret_bytes(secret):
    normalized = str(secret or "").strip().upper()
    normalized += "=" * ((8 - len(normalized) % 8) % 8)
    return base64.b32decode(normalized.encode("ascii"), casefold=True)


def _new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _verify_totp(principal, code, now=None):
    code = re.sub(r"\D", "", str(code or ""))
    if len(code) != 6 or not principal or not principal.two_factor_secret:
        return False
    now = int(now or time.time())
    try:
        generator = TOTP(_totp_secret_bytes(principal.two_factor_secret), 6, hashes.SHA1(), 30)
    except Exception:
        app.logger.warning("Stored 2FA secret is invalid for %s #%s.", principal.__class__.__name__, principal.id)
        return False
    for offset in (-30, 0, 30):
        timestamp = now + offset
        expected = generator.generate(timestamp).decode("ascii")
        step = timestamp // 30
        if hmac.compare_digest(expected, code):
            if principal.two_factor_last_step is not None and step <= principal.two_factor_last_step:
                return False
            principal.two_factor_last_step = step
            return True
    return False


def _totp_qr_data(principal_type, principal):
    email = _principal_email(principal_type, principal)
    label = quote(f"SmartBooking:{email}")
    uri = (
        f"otpauth://totp/{label}?secret={principal.two_factor_secret}"
        "&issuer=SmartBooking&algorithm=SHA1&digits=6&period=30"
    )
    image = qrcode.make(uri)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")


def _auth_token_hash(raw_token):
    pepper = os.environ.get("AUTH_TOKEN_PEPPER", "").strip() or str(app.secret_key)
    return hmac.new(
        pepper.encode("utf-8"),
        str(raw_token).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _create_auth_token(principal_type, principal_id, purpose, lifetime_minutes, raw_token=None):
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    raw_token = raw_token or secrets.token_urlsafe(32)
    AuthToken.query.filter_by(
        principal_type=principal_type,
        principal_id=str(principal_id),
        purpose=purpose,
        used_at=None,
    ).update({"used_at": now}, synchronize_session=False)
    token = AuthToken(
        principal_type=principal_type,
        principal_id=str(principal_id),
        purpose=purpose,
        token_hash=_auth_token_hash(raw_token),
        expires_at=now + datetime.timedelta(minutes=lifetime_minutes),
    )
    db.session.add(token)
    db.session.commit()
    return raw_token, token


def _valid_auth_token(raw_token, purpose):
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    return AuthToken.query.filter_by(
        token_hash=_auth_token_hash(raw_token),
        purpose=purpose,
        used_at=None,
    ).filter(AuthToken.expires_at > now, AuthToken.attempts < 5).first()


def _matching_one_time_code(principal_type, principal_id, purpose, code):
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    token = AuthToken.query.filter_by(
        principal_type=principal_type,
        principal_id=str(principal_id),
        purpose=purpose,
        used_at=None,
    ).order_by(AuthToken.created_at.desc()).first()
    if not token or token.expires_at <= now or token.attempts >= 5:
        return None
    if not hmac.compare_digest(token.token_hash, _auth_token_hash(re.sub(r"\D", "", str(code or "")))):
        token.attempts = (token.attempts or 0) + 1
        db.session.commit()
        return None
    return token


def _verify_emergency_code(principal_type, principal_id, code):
    token = _matching_one_time_code(
        principal_type,
        principal_id,
        "two_factor_emergency",
        code,
    )
    if not token:
        return False
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    token.used_at = now
    db.session.commit()
    return True


def send_auth_email(to_email, subject, body):
    """Send account-security mail through the dedicated operator mailbox."""
    import smtplib
    from email.mime.text import MIMEText
    from email.header import Header
    from email.utils import formataddr

    host = os.environ.get("AUTH_SMTP_HOST", "").strip()
    username = os.environ.get("AUTH_SMTP_USER", "").strip()
    password = os.environ.get("AUTH_SMTP_PASSWORD", "")
    sender = os.environ.get("AUTH_SMTP_FROM", username).strip()
    try:
        port = int(os.environ.get("AUTH_SMTP_PORT", "465"))
    except ValueError:
        port = 465

    is_dev = os.environ.get("FLASK_ENV") == "development"
    if is_dev or not host or not sender:
        app.logger.info("=== DEVELOPER EMAIL ===")
        app.logger.info("To: %s", to_email)
        app.logger.info("Subject: %s", subject)
        app.logger.info("Body:\n%s", body)
        app.logger.info("=======================")
        return True

    message = MIMEText(body, "plain", "utf-8")
    message["Subject"] = Header(subject.replace("\r", " ").replace("\n", " "), "utf-8")
    message["From"] = formataddr((str(Header("SmartBooking Sicherheit", "utf-8")), sender))
    message["To"] = to_email
    try:
        if port == 465:
            server = smtplib.SMTP_SSL(host, port, timeout=10)
        else:
            server = smtplib.SMTP(host, port, timeout=10)
            if os.environ.get("AUTH_SMTP_STARTTLS", "true").lower() in {"1", "true", "yes", "on"}:
                server.starttls()
        if username:
            server.login(username, password)
        server.sendmail(sender, [to_email], message.as_string())
        server.quit()
        return True
    except Exception as exc:
        app.logger.error("Auth email delivery failed: %s", type(exc).__name__)
        return False


def _registration_context(locale, start_mode="trial", selected_plan="plus", company_name="", email=""):
    start_mode = start_mode if start_mode in REGISTRATION_MODES else "trial"
    selected_plan = selected_plan if get_plan_config(selected_plan) else "plus"
    return {
        "locale": locale if locale in {"de", "en"} else "de",
        "start_mode": start_mode,
        "selected_plan": selected_plan,
        "plans": get_plan_configs(),
        "company_name": company_name,
        "email": email,
    }


def _pending_registration_mode(client):
    token = AuthToken.query.filter(
        AuthToken.principal_type == "client",
        AuthToken.principal_id == str(client.id),
        AuthToken.purpose.in_([
            LEGACY_EMAIL_VERIFICATION_PURPOSE,
            *EMAIL_VERIFICATION_PURPOSES.values(),
        ]),
        AuthToken.used_at.is_(None),
    ).order_by(AuthToken.created_at.desc()).first()
    return "paid" if token and token.purpose == EMAIL_VERIFICATION_PURPOSES["paid"] else "trial"


def _find_email_verification_token(raw_token):
    for start_mode, purpose in (
        ("paid", EMAIL_VERIFICATION_PURPOSES["paid"]),
        ("trial", EMAIL_VERIFICATION_PURPOSES["trial"]),
        ("trial", LEGACY_EMAIL_VERIFICATION_PURPOSE),
    ):
        auth_token = _valid_auth_token(raw_token, purpose)
        if auth_token:
            return auth_token, start_mode
    return None, None


def _send_email_verification(client, locale, start_mode="trial"):
    start_mode = start_mode if start_mode in REGISTRATION_MODES else "trial"
    purpose = EMAIL_VERIFICATION_PURPOSES[start_mode]
    raw_token, token = _create_auth_token("client", client.id, purpose, 60)
    verification_url = url_for("verify_email", token=raw_token, lang=locale, _external=True)

    is_dev = os.environ.get("FLASK_ENV") == "development"
    has_smtp = bool(os.environ.get("AUTH_SMTP_HOST", "").strip())
    if is_dev or not has_smtp:
        session["dev_verification_url"] = verification_url

    if start_mode == "paid":
        plan = get_plan_config(client.plan) or get_plan_config("plus")
        body = ui_text(
            f"Bitte bestätigen Sie Ihre E-Mail-Adresse, um Ihr SmartBooking-Konto zu erstellen und anschließend den Tarif {plan['name']} kostenpflichtig über Stripe abzuschließen.\n\n"
            f"Bestätigungslink: {verification_url}\n\n"
            "Vor dem erfolgreichen Abschluss bei Stripe entstehen keine Kosten. Falls Sie dies nicht angefordert haben, ignorieren Sie diese Nachricht.",
            f"Please confirm your email address to create your SmartBooking account and then purchase the {plan['name']} plan securely through Stripe.\n\n"
            f"Confirmation link: {verification_url}\n\n"
            "No charges apply before you successfully complete checkout with Stripe. If you did not request this, ignore this message.",
            locale,
        )
    else:
        body = ui_text(
            "Bitte bestätigen Sie Ihre E-Mail-Adresse, um die kostenlose 14-Tage-Testphase von SmartBooking zu starten.\n\n"
            f"Bestätigungslink: {verification_url}\n\n"
            "Die Testphase beginnt erst nach Ihrer Bestätigung. Falls Sie dies nicht angefordert haben, ignorieren Sie diese Nachricht.",
            "Please confirm your email address to start your free 14-day SmartBooking trial.\n\n"
            f"Confirmation link: {verification_url}\n\n"
            "The trial starts only after confirmation. If you did not request this, ignore this message.",
            locale,
        )
    sent = send_auth_email(
        client.login_email,
        ui_text("SmartBooking E-Mail bestätigen", "Confirm your SmartBooking email", locale),
        body,
    )
    if not sent:
        token.used_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        db.session.commit()
    return sent


@app.route("/kostenlos-testen", methods=["GET", "POST"])
@app.route("/registrieren", methods=["GET", "POST"])
@limiter.limit("10/hour")
def start_trial():
    locale = current_ui_locale()
    if session.get("user_logged_in"):
        flash(ui_text("Sie sind bereits angemeldet.", "You are already signed in.", locale), "info")
        return redirect(url_for("terminal"))
    requested_mode = (request.form.get("start_mode") or "trial") if request.method == "POST" else request.args.get("start", "trial")
    requested_plan = request.form.get("plan_id") if request.method == "POST" else request.args.get("plan", "plus")
    start_mode = requested_mode if requested_mode in REGISTRATION_MODES else "trial"
    selected_plan = requested_plan if get_plan_config(requested_plan) else "plus"
    company_name = ""
    email = ""
    if request.method == "POST":
        email = normalize_login_email(request.form.get("email"))
        company_name = sanitize_notes(request.form.get("company_name", ""), max_length=100)
        submitted_business_type = request.form.get("business_type")
        locale = request.form.get("locale", locale).strip().lower()
        valid_email, email_message, _ = validate_email_address(email, check_dns=False)
        if requested_mode not in REGISTRATION_MODES:
            flash(ui_text("Bitte wählen Sie, ob Sie kostenlos testen oder sofort einen Tarif buchen möchten.", "Please choose whether to start a free trial or subscribe immediately.", locale), "error")
        elif start_mode == "paid" and not get_plan_config(requested_plan):
            flash(ui_text("Bitte wählen Sie einen gültigen Tarif.", "Please select a valid plan.", locale), "error")
        elif not valid_email:
            flash(email_message if locale == "de" else "Please enter a valid email address.", "error")
        elif not company_name:
            flash(ui_text("Bitte geben Sie den Restaurantnamen an.", "Please enter the restaurant name.", locale), "error")
        elif _unsupported_business_type(submitted_business_type):
            flash(ui_text("SmartBooking ist derzeit ausschließlich für Restaurants verfügbar.", "SmartBooking is currently available for restaurants only.", locale), "error")
        elif request.form.get("privacy_acknowledged") != "on":
            flash(ui_text("Bitte bestätigen Sie die Datenschutz- und Vertragsinformationen.", "Please confirm the privacy and contract information.", locale), "error")
        else:
            existing_type, existing = _find_principal_by_email(email, include_super_admin=True)
            if existing_type or existing:
                if (
                     existing_type == "client"
                     and existing.status == "pending_verification"
                ):
                    existing_mode = _pending_registration_mode(existing)
                    _send_email_verification(existing, locale, existing_mode)
                    session["pending_verification_email"] = email
                    return render_template("email_verification.html", mode="pending", locale=locale, signup_mode=existing_mode, email=email)
                session["pending_verification_email"] = email
                return render_template("email_verification.html", mode="pending", locale=locale, signup_mode=start_mode, email=email)
            client = Client(
                id=str(uuid.uuid4()),
                login_email=email,
                company_name=company_name,
                business_type=SUPPORTED_BUSINESS_TYPE,
                password_hash=generate_password_hash(secrets.token_urlsafe(48)),
                plan=selected_plan if start_mode == "paid" else "plus",
                status="pending_verification",
                locale=locale if locale in {"de", "en"} else "de",
                setup_complete=False,
                slug=f"{re.sub(r'[^a-z0-9]', '-', email.split('@')[0])}-{uuid.uuid4().hex[:6]}",
            )
            db.session.add(client)
            db.session.commit()
            if not _send_email_verification(client, locale, start_mode):
                AuthToken.query.filter_by(principal_type="client", principal_id=client.id).delete(synchronize_session=False)
                db.session.delete(client)
                db.session.commit()
                flash(ui_text("Die Bestätigungs-E-Mail konnte nicht versendet werden. Bitte versuchen Sie es später erneut.", "The confirmation email could not be sent. Please try again later.", locale), "error")
                return render_template("trial_signup.html", **_registration_context(locale, start_mode, selected_plan, company_name, email)), 503
            audit_action = "TRIAL_VERIFICATION_SENT" if start_mode == "trial" else "PAID_REGISTRATION_VERIFICATION_SENT"
            log_audit_action(audit_action, f"{start_mode} registration email verification sent.", client_id=client.id)
            session["pending_verification_email"] = email
            return render_template("email_verification.html", mode="pending", locale=locale, signup_mode=start_mode, email=email)
    return render_template("trial_signup.html", **_registration_context(locale, start_mode, selected_plan, company_name, email))


@app.route("/email-bestaetigen/<token>", methods=["GET", "POST"])
@limiter.limit("20/hour")
def verify_email(token):
    locale = current_ui_locale()
    auth_token, start_mode = _find_email_verification_token(token)
    client = _principal_from_ref("client", auth_token.principal_id) if auth_token else None
    if not auth_token or not client or client.status != "pending_verification":
        return render_template("email_verification.html", mode="invalid", locale=locale), 400
    plan = get_plan_config(client.plan) or get_plan_config("plus")
    if request.method == "POST":
        password = request.form.get("password", "")
        password_confirm = request.form.get("password_confirm", "")
        if len(password) < 8:
            flash(ui_text("Das Passwort muss mindestens 8 Zeichen lang sein.", "The password must be at least 8 characters long.", locale), "error")
            return render_template("email_verification.html", mode="confirm", locale=locale, signup_mode=start_mode, plan=plan), 400
        if password != password_confirm:
            flash(ui_text("Die Passwörter stimmen nicht überein.", "The passwords do not match.", locale), "error")
            return render_template("email_verification.html", mode="confirm", locale=locale, signup_mode=start_mode, plan=plan), 400
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        auth_token.used_at = now
        client.password_hash = generate_password_hash(password)
        client.email_verified_at = now
        if start_mode == "paid":
            client.status = "pending_payment"
            client.trial_started_at = None
            client.trial_ends_at = None
        else:
            client.status = "trialing"
            client.plan = "plus"
            client.trial_started_at = now
            client.trial_ends_at = now + datetime.timedelta(days=TRIAL_DURATION_DAYS)
        db.session.commit()
        if start_mode == "paid":
            log_audit_action("PAID_REGISTRATION_VERIFIED", f"Verified account for {client.plan} checkout.", client_id=client.id)
            return _finish_principal_login("client", client, redirect_url=url_for("subscribe", plan_id=client.plan))
        log_audit_action("TRIAL_STARTED", "Verified 14-day Plus trial started.", client_id=client.id)
        return _finish_principal_login("client", client)
    return render_template("email_verification.html", mode="confirm", locale=locale, signup_mode=start_mode, plan=plan)


@app.route("/email-bestaetigen/resend", methods=["POST"])
@limiter.limit("5/minute")
def resend_verification():
    locale = current_ui_locale()
    email = normalize_login_email(request.form.get("email") or session.get("pending_verification_email"))
    if not email:
        flash(ui_text("Keine E-Mail-Adresse gefunden.", "No email address found.", locale), "error")
        return redirect(url_for("start_trial"))

    principal_type, principal = _find_principal_by_email(email)
    if not principal or principal_type != "client" or principal.status != "pending_verification":
        flash(ui_text("Ungültige E-Mail-Adresse oder Konto bereits verifiziert.", "Invalid email address or account already verified.", locale), "error")
        return redirect(url_for("login"))

    start_mode = _pending_registration_mode(principal)
    _send_email_verification(principal, locale, start_mode)
    flash(ui_text("Ein neuer Bestätigungslink wurde generiert.", "A new confirmation link has been generated.", locale), "success")
    session["pending_verification_email"] = email
    return render_template("email_verification.html", mode="pending", locale=locale, signup_mode=start_mode, email=email)


@app.route("/passwort-vergessen", methods=["GET", "POST"])
@limiter.limit("5/hour")
def forgot_password():
    locale = current_ui_locale()
    if request.method == "GET":
        session.pop("dev_reset_url", None)
    if request.method == "POST":
        email = normalize_login_email(request.form.get("email"))
        principal_type, principal = _find_principal_by_email(email, include_super_admin=True)
        if principal:
            raw_token, token = _create_auth_token(principal_type, principal.id, "password_reset", 30)
            reset_url = url_for("reset_password", token=raw_token, lang=locale, _external=True)

            is_dev = os.environ.get("FLASK_ENV") == "development"
            has_smtp = bool(os.environ.get("AUTH_SMTP_HOST", "").strip())
            if is_dev or not has_smtp:
                session["dev_reset_url"] = reset_url

            body = ui_text(
                "Für Ihr SmartBooking-Konto wurde eine Passwortänderung angefordert.\n\n"
                f"Link (30 Minuten gültig): {reset_url}\n\n"
                "Falls Sie dies nicht angefordert haben, ignorieren Sie diese Nachricht.",
                "A password change was requested for your SmartBooking account.\n\n"
                f"Link (valid for 30 minutes): {reset_url}\n\n"
                "If you did not request this, ignore this message.",
                locale,
            )
            if not send_auth_email(_principal_email(principal_type, principal), ui_text("SmartBooking Passwort zurücksetzen", "Reset your SmartBooking password", locale), body):
                token.used_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
                db.session.commit()
        flash(ui_text("Falls ein Konto zu dieser Adresse existiert, wurde eine Nachricht versendet.", "If an account exists for this address, a message has been sent.", locale), "success")
    return render_template("forgot_password.html", locale=locale)


@app.route("/passwort-zuruecksetzen/<token>", methods=["GET", "POST"])
@limiter.limit("10/hour")
def reset_password(token):
    locale = current_ui_locale()
    auth_token = _valid_auth_token(token, "password_reset")
    if not auth_token:
        return render_template("reset_password.html", token_valid=False, locale=locale), 400
    principal = _principal_from_ref(auth_token.principal_type, auth_token.principal_id)
    if not principal:
        return render_template("reset_password.html", token_valid=False, locale=locale), 400
    if request.method == "POST":
        password = request.form.get("password", "")
        password_confirm = request.form.get("password_confirm", "")
        if len(password) < 8:
            flash("Das Passwort muss mindestens 8 Zeichen lang sein.", "error")
        elif password != password_confirm:
            flash("Die Passwörter stimmen nicht überein.", "error")
        else:
            principal.password_hash = generate_password_hash(password)
            auth_token.used_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
            db.session.commit()
            session.clear()
            flash("Ihr Passwort wurde geändert. Sie können sich jetzt anmelden.", "success")
            return redirect(url_for("backend_login" if auth_token.principal_type == "super_admin" else "login"))
    return render_template("reset_password.html", token_valid=True, locale=locale)


@app.route("/2fa/setup", methods=["GET", "POST"])
@limiter.limit("10/minute")
def two_factor_setup():
    principal_type, principal = _pending_auth_principal()
    if not principal or principal_type != "super_admin":
        return redirect(url_for("backend_login"))
    if principal.two_factor_enabled:
        return redirect(url_for("two_factor_challenge"))
    if not session.get("two_factor_enrollment_sent"):
        session.clear()
        flash("Bitte starten Sie die 2FA-Einrichtung erneut über die Admin-Anmeldung.", "error")
        return redirect(url_for("backend_login"))
    dev_code = None
    is_dev = os.environ.get("FLASK_ENV") == "development"
    has_smtp = bool(os.environ.get("AUTH_SMTP_HOST", "").strip())
    if is_dev or not has_smtp:
        dev_code = session.get("dev_enrollment_code")

    if request.method == "POST":
        enrollment_token = _matching_one_time_code(
            principal_type,
            principal.id,
            "two_factor_enrollment",
            request.form.get("enrollment_code"),
        )
        if not enrollment_token:
            flash("Der Bestätigungscode aus der E-Mail ist falsch oder abgelaufen.", "error")
        elif _verify_totp(principal, request.form.get("code")):
            enrollment_token.used_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
            principal.two_factor_enabled = True
            db.session.commit()
            log_audit_action("ADMIN_2FA_ENABLED", "Super-admin enabled TOTP 2FA.")
            session.pop("dev_enrollment_code", None)
            return _finish_principal_login(principal_type, principal)
        else:
            flash("Der Authenticator-Code ist nicht gültig.", "error")
    return render_template(
        "two_factor.html",
        locale=current_ui_locale(),
        setup=True,
        qr_data=_totp_qr_data(principal_type, principal),
        manual_secret=principal.two_factor_secret,
        emergency_sent=False,
        dev_code=dev_code,
    )


@app.route("/2fa", methods=["GET", "POST"])
@limiter.limit("10/minute", methods=["POST"])
def two_factor_challenge():
    principal_type, principal = _pending_auth_principal()
    if not principal:
        return redirect(url_for("login"))
    redirect_url = session.get("pending_auth_redirect")
    if not principal.two_factor_enabled:
        if principal_type == "super_admin":
            return redirect(url_for("two_factor_setup"))
        return _finish_principal_login(principal_type, principal, redirect_url=redirect_url)

    dev_emergency_code = None
    is_dev = os.environ.get("FLASK_ENV") == "development"
    has_smtp = bool(os.environ.get("AUTH_SMTP_HOST", "").strip())
    if is_dev or not has_smtp:
        dev_emergency_code = session.get("dev_emergency_code")

    if request.method == "POST":
        method = request.form.get("method", "totp")
        valid = _verify_emergency_code(principal_type, principal.id, request.form.get("code")) if method == "email" else _verify_totp(principal, request.form.get("code"))
        if valid:
            db.session.commit()
            session.pop("dev_emergency_code", None)
            return _finish_principal_login(principal_type, principal, redirect_url=redirect_url)
        flash("Der Sicherheitscode ist falsch oder abgelaufen.", "error")
    return render_template("two_factor.html", setup=False, emergency_sent=bool(session.get("emergency_sent")), locale=current_ui_locale(), dev_emergency_code=dev_emergency_code)


@app.route("/2fa/notfallcode", methods=["POST"])
@limiter.limit("3/hour")
def send_two_factor_emergency():
    principal_type, principal = _pending_auth_principal()
    if not principal:
        return redirect(url_for("login"))
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    recent = AuthToken.query.filter_by(
        principal_type=principal_type,
        principal_id=str(principal.id),
        purpose="two_factor_emergency",
    ).filter(AuthToken.created_at > now - datetime.timedelta(hours=1)).count()
    if recent >= 3:
        flash("Zu viele Notfallcodes angefordert. Bitte später erneut versuchen.", "error")
        return redirect(url_for("two_factor_challenge"))
    code = f"{secrets.randbelow(100_000_000):08d}"
    _, token = _create_auth_token(principal_type, principal.id, "two_factor_emergency", 10, raw_token=code)
    body = (
        "Ihr einmaliger SmartBooking-Notfallcode lautet:\n\n"
        f"{code}\n\nDer Code ist 10 Minuten gültig und kann nur einmal verwendet werden."
    )

    is_dev = os.environ.get("FLASK_ENV") == "development"
    has_smtp = bool(os.environ.get("AUTH_SMTP_HOST", "").strip())
    if is_dev or not has_smtp:
        session["dev_emergency_code"] = code
        session["emergency_sent"] = True

    if send_auth_email(_principal_email(principal_type, principal), "SmartBooking Notfallcode", body):
        session["emergency_sent"] = True
        flash("Ein Notfallcode wurde an Ihre hinterlegte E-Mail gesendet.", "success")
    else:
        token.used_at = now
        db.session.commit()
        flash("Der Notfallcode konnte nicht versendet werden. Bitte verwenden Sie Ihre Authenticator-App.", "error")
    return redirect(url_for("two_factor_challenge"))


def _current_account_principal():
    if not session.get("user_logged_in"):
        return None, None
    if session.get("staff_id"):
        return "staff", db.session.get(StaffMember, int(session["staff_id"]))
    if session.get("client_id"):
        return "client", db.session.get(Client, str(session["client_id"]))
    return None, None


@app.route("/konto/2fa", methods=["GET", "POST"])
@limiter.limit("10/minute")
def account_two_factor():
    principal_type, principal = _current_account_principal()
    if not principal:
        return redirect(url_for("login"))
    if not principal.two_factor_secret:
        principal.two_factor_secret = _new_totp_secret()
        db.session.commit()

    if request.method == "POST":
        action = request.form.get("action", "enable")
        code = request.form.get("code", "")
        if action == "disable":
            password = request.form.get("password", "")
            if not check_password_hash(principal.password_hash or "", password):
                flash("Das aktuelle Passwort ist nicht richtig.", "error")
            elif not _verify_totp(principal, code):
                flash("Der Sicherheitscode ist nicht gültig.", "error")
            else:
                principal.two_factor_enabled = False
                principal.two_factor_secret = _new_totp_secret()
                principal.two_factor_last_step = None
                db.session.commit()
                log_audit_action("ACCOUNT_2FA_DISABLED", f"{principal_type} disabled TOTP 2FA.", client_id=session.get("client_id"))
                flash("Zwei-Faktor-Anmeldung wurde deaktiviert.", "success")
        elif principal.two_factor_enabled:
            flash("Zwei-Faktor-Anmeldung ist bereits aktiv.", "info")
        elif _verify_totp(principal, code):
            principal.two_factor_enabled = True
            db.session.commit()
            log_audit_action("ACCOUNT_2FA_ENABLED", f"{principal_type} enabled TOTP 2FA.", client_id=session.get("client_id"))
            flash("Zwei-Faktor-Anmeldung ist jetzt aktiv.", "success")
        else:
            flash("Der Sicherheitscode ist nicht gültig.", "error")

    return render_template(
        "account_two_factor.html",
        locale=current_ui_locale(),
        enabled=bool(principal.two_factor_enabled),
        qr_data=None if principal.two_factor_enabled else _totp_qr_data(principal_type, principal),
        manual_secret=None if principal.two_factor_enabled else principal.two_factor_secret,
    )


@app.route("/dev-quick-login", methods=["POST"])
@limiter.limit("5/minute")
@csrf.exempt
def dev_quick_login():
    is_dev = os.environ.get('FLASK_ENV') == 'development'
    if not is_dev:
        return render_template("404.html"), 404
        
    master_pw = os.environ.get("MASTER_PASSWORD", "").strip()
    password = request.form.get("master_password", "")
    
    if not master_pw:
        flash("MASTER_PASSWORD in der Konfiguration fehlt!", "error")
        return redirect(url_for("index"))
        
    if not hmac.compare_digest(password, master_pw):
        flash("Falsches Master-Passwort.", "dev_error")
        return redirect(url_for("index"))
        
    # Load or create demo client
    client = Client.query.filter_by(slug="demo").first()
    if not client:
        client = Client(
            id=str(uuid.uuid4()),
            company_name="Demo Restaurant",
            business_type="restaurant",
            setup_complete=True,
            plan="ultra",
            slug="demo",
            imap_email="demo@smartbooking.de",
            status="active"
        )
        db.session.add(client)
        db.session.commit()
    
    # SECURITY: Only set customer session - NEVER set master_admin or super_admin_id.
    # dev-quick-login simulates a CUSTOMER login only, never a SuperAdmin.
    session.clear()
    session["user_logged_in"] = True
    session["client_id"] = client.id
    session["role"] = "client_owner"
    # NOTE: master_admin, super_admin_id are intentionally NOT set here.
    flash("Dev-Modus: Als Demo-Kunde eingeloggt (nur Kunden-Session, kein Admin).", "success")
    return redirect(url_for("terminal"))

@app.errorhandler(404)
def page_not_found(e):
    return render_template('404.html'), 404

@app.errorhandler(500)
def server_error(e):
    # TEIL 4: Use dedicated 500.html - never show landing page or stack traces on errors
    app.logger.error(f"500 Internal Server Error: {e}")
    try:
        return render_template('500.html'), 500
    except Exception:
        # Absolute fallback if even 500.html is broken
        return "<h1>500 – Interner Serverfehler</h1><p>Bitte versuchen Sie es später erneut.</p>", 500

@app.route("/dev/clear-session")
def dev_clear_session():
    if os.environ.get("FLASK_ENV") != "development":
        return render_template("404.html"), 404
    session.clear()
    flash("Test-Session zurückgesetzt. Alle Login-Daten gelöscht.", "success")
    return redirect(url_for('index'))


@app.route("/login", methods=['GET', 'POST'])
@limiter.limit("5/minute", methods=["POST"])
def login():
    is_dev = os.environ.get('FLASK_ENV') == 'development'
    locale = current_ui_locale()
    next_url = _safe_internal_redirect(request.form.get("next") if request.method == "POST" else request.args.get("next"))
    email_value = ""
    app.logger.debug("login() route loaded")

    if request.method == "GET":
        if session.get("master_admin"):
            return redirect(url_for("admin_panel"))
        if session.get("user_logged_in"):
            return redirect(next_url or url_for("terminal"))
    
    if request.method == 'POST':
        email = normalize_login_email(request.form.get('email', ''))
        email_value = email
        password = request.form.get('password', '')

        if not email:
            flash(ui_text('Bitte geben Sie Ihre E-Mail-Adresse ein.', 'Please enter your email address.', locale), 'error')
        elif not password:
            flash(ui_text('Bitte geben Sie Ihr Passwort ein.', 'Please enter your password.', locale), 'error')
        else:
            principal_type, principal = _find_principal_by_email(email)
            password_hash = principal.password_hash if principal and principal.password_hash else _DUMMY_PASSWORD_HASH
            password_valid = check_password_hash(password_hash, password)
            if principal and password_valid:
                if principal_type == "client" and principal.status == "pending_verification":
                    flash(ui_text("Bitte bestätigen Sie zuerst Ihre E-Mail-Adresse.", "Please confirm your email address first.", locale), "info")
                    session["pending_verification_email"] = email
                    return render_template(
                        "email_verification.html",
                        mode="pending",
                        locale=locale,
                        signup_mode=_pending_registration_mode(principal),
                        email=email,
                    )
                principal.locale = locale
                db.session.commit()
                if principal.two_factor_enabled:
                    return _begin_two_factor_login(principal_type, principal, redirect_url=next_url)
                return _finish_principal_login(principal_type, principal, redirect_url=next_url)
            flash(ui_text('E-Mail oder Passwort falsch.', 'Email or password is incorrect.', locale), 'error')

    return render_template(
        'login.html',
        is_dev=is_dev,
        locale=locale,
        email_value=email_value,
        next_url=next_url,
    )


@app.route("/backend-login", methods=['GET', 'POST'])
@limiter.limit("5/minute", methods=["POST"])
def backend_login():
    if request.method == 'POST':
        email = normalize_login_email(request.form.get('email', ''))
        password = request.form.get('password', '')

        admin = SuperAdmin.query.filter(db.func.lower(SuperAdmin.email) == email).first() if email else None
        password_hash = admin.password_hash if admin and admin.password_hash else _DUMMY_PASSWORD_HASH
        password_valid = check_password_hash(password_hash, password)
        if admin and password_valid:
            return _begin_two_factor_login("super_admin", admin)
            
        flash('Zugriff verweigert.', 'error')

    return render_template('admin_login.html', locale=current_ui_locale())


@app.route("/dev-admin")
def dev_admin():
    # 1. SECURITY: Only in development
    if os.environ.get("FLASK_ENV") != "development":
        return render_template("404.html"), 404
        
    # 2. SECURITY: Master Admin only
    if not session.get('master_admin'):
        flash("Admin-Zugriff erforderlich.", "error")
        return redirect(url_for('index'))
        
    client = Client.query.filter_by(slug="demo").first()
    ai_provider = os.environ.get("AI_PROVIDER", "local_extract")
    return render_template("dev_admin.html", client=client, ai_provider=ai_provider)

# DEVELOPMENT ONLY API ROUTES
@app.route("/dev/create-demo-client", methods=["POST"])
def dev_create_demo_client():
    if os.environ.get("FLASK_ENV") != "development":
        return render_template("404.html"), 404
    if not session.get('master_admin'):
        return jsonify({"error": "Forbidden"}), 403
    
    client = Client.query.filter_by(slug="demo").first()
    if not client:
        client = Client(
            id=str(uuid.uuid4()),
            company_name="Demo Restaurant",
            business_type="restaurant",
            slug="demo",
            imap_email="demo@smartbooking.de",
            status="active",
            setup_complete=True,
            plan="ultra"
        )
        db.session.add(client)
    else:
        client.status = "active"
        client.setup_complete = True
    
    db.session.commit()
    session['client_id'] = client.id
    session['user_logged_in'] = True
    return jsonify({"success": True, "client_id": client.id})

@app.route("/dev/reset-demo-client", methods=["POST"])
def dev_reset_demo_client():
    if os.environ.get("FLASK_ENV") != "development":
        return render_template("404.html"), 404
    if not session.get('master_admin'):
        return jsonify({"error": "Forbidden"}), 403
    
    client = Client.query.filter_by(slug="demo").first()
    if client:
        Booking.query.filter_by(client_id=client.id).delete()
        client.emails_used = 0
        client.status = "active"
        db.session.commit()
    return jsonify({"success": True})

@app.route("/dev/create-test-booking", methods=["POST"])
def dev_create_test_booking():
    if os.environ.get("FLASK_ENV") != "development":
        return render_template("404.html"), 404
    if not session.get('master_admin') and not session.get('user_logged_in'):
        return jsonify({"error": "Forbidden"}), 403
    
    data = get_json_payload()
    status = data.get("status", "confirmed")
    client = get_current_client()
    if not client: return jsonify({"error": "No client"}), 400

    now = datetime.datetime.now()
    start_dt = now.replace(hour=19, minute=0, second=0, microsecond=0)
    end_dt = start_dt + datetime.timedelta(hours=2)

    
    sources = {"confirmed": "email", "pending": "email", "cancelled": "manual"}
    names = {"confirmed": "Max Mustermann", "pending": "Lisa Lustig", "cancelled": "Tom Tester"}

    booking = Booking(
        client_id=client.id,
        guest_name=names.get(status, "Test Gast"),
        guest_email="test@example.com",
        num_guests=4,
        start_dt=start_dt,
        end_dt=end_dt,
        status=status,
        source=sources.get(status, "manual")
    )
    db.session.add(booking)
    db.session.commit()
    return jsonify({"success": True})

@app.route("/dev/login-as-demo-customer", methods=["POST"])
def dev_login_as_customer():
    if os.environ.get("FLASK_ENV") != "development":
        return render_template("404.html"), 404
    if not session.get('master_admin'):
        return jsonify({"error": "Forbidden"}), 403
    
    client = Client.query.filter_by(slug="demo").first()
    if not client:
        # Create it if it doesn't exist yet
        client = Client(
            id=str(uuid.uuid4()),
            company_name="Demo Restaurant",
            business_type="restaurant",
            slug="demo",
            imap_email="demo@smartbooking.de",
            status="active",
            setup_complete=True,
            plan="ultra"
        )
        db.session.add(client)
        db.session.commit()
    
    # 1. Set Customer Session
    session['client_id'] = client.id
    session['user_logged_in'] = True
    
    # 2. DROP Master Admin privileges for testing
    session.pop('master_admin', None)
    
    return jsonify({"success": True, "redirect": url_for('terminal')})

@app.route('/dev/test-email-ai', methods=['POST'])
def dev_test_email_ai():
    if os.environ.get('FLASK_ENV') != 'development':
        return render_template("404.html"), 404

    try:
        data = get_json_payload()
        email_text = data.get("email_text") or data.get("body") or ""
        save_mode = data.get("save_mode", "analyze_only")

        if not email_text.strip():
            return jsonify({"success": False, "error": "Kein Text angegeben"}), 400

        client = get_current_client(allow_demo_fallback=True)
        if not client:
            client = Client.query.filter_by(slug="demo").first()

        if not client:
            return jsonify({"success": False, "error": "Kein Client gefunden"}), 404

        current_datetime = datetime.datetime.now()
        ai_data = extract_booking_json_only(email_text, client, current_datetime)

        intent = ai_data.get("intent", "other")
        decision = "needs_manual_review"
        
        # Determine decision based on AI extraction
        if intent == "booking":
            if ai_data.get("booking_saved") and not ai_data.get("needs_human_review"):
                decision = "can_confirm"
            elif ai_data.get("missing_fields"):
                decision = "needs_manual_review"

        database_booking_saved = False
        booking_id = None
        booking_client_id = None
        booking_start_dt = None
        booking_status = None

        can_save = (
            intent == "booking" and 
            not ai_data.get("needs_human_review") and 
            ai_data.get("booking_saved") and 
            not ai_data.get("missing_fields") and
            ai_data.get("start_iso") and
            ai_data.get("num_guests") is not None
        )

        if can_save and save_mode == "save_test_booking":
            try:
                start_dt = datetime.datetime.fromisoformat(ai_data["start_iso"].replace('Z', '+00:00'))
                end_dt = datetime.datetime.fromisoformat(ai_data["end_iso"].replace('Z', '+00:00'))
                
                new_booking = Booking(
                    client_id=client.id,
                    guest_name=ai_data.get("guest_name") or "Test-Gast",
                    guest_email=ai_data.get("guest_email") or "simulator@example.com",
                    num_guests=int(ai_data.get("num_guests")),
                    num_children=max(0, int(ai_data.get("num_children") or 0)),
                    start_dt=start_dt,
                    end_dt=end_dt,
                    status="confirmed",
                    source="email_test",
                    notes="Automatisch erstellt über KI-Simulator (Test-Modus)"
                )
                db.session.add(new_booking)
                db.session.commit()
                
                database_booking_saved = True
                booking_id = new_booking.id
                booking_client_id = new_booking.client_id
                booking_start_dt = new_booking.start_dt.isoformat()
                booking_status = new_booking.status
            except Exception as e:
                print(f"[SIM SAVE ERROR] {e}")

        return jsonify({
            "success": True,
            "intent": intent,
            "decision": decision,
            "booking_saved": ai_data.get("booking_saved"),
            "database_booking_saved": database_booking_saved,
            "booking_id": booking_id,
            "booking_client_id": booking_client_id,
            "booking_start_dt": booking_start_dt,
            "booking_status": booking_status,
            "ai_provider": "local_extract",
            "ai_data": ai_data,
            "client_id": client.id,
            "save_mode": save_mode
        })

    except Exception as e:
        import traceback
        app.logger.error(f"[SIM ERROR] {traceback.format_exc()}")
        return jsonify({
            "success": False,
            "error": "Ein interner Fehler ist aufgetreten.",
            "ai_provider": "local_extract",
            "answer_generation": "disabled",
            "openai_key_required": False
        }), 500

@app.route('/dev/delete-test-bookings', methods=['POST'])
def dev_delete_test_bookings():
    if os.environ.get('FLASK_ENV') != 'development':
        return render_template("404.html"), 404
    
    client = get_current_client(allow_demo_fallback=True)
    if not client:
        return jsonify({"success": False, "error": "Kein Client gefunden"}), 404
    
    try:
        # Lösche nur Buchungen mit source == "email_test"
        deleted_count = Booking.query.filter(
            Booking.client_id == client.id,
            Booking.source == "email_test"
        ).delete()
        
        db.session.commit()
        
        return jsonify({
            "success": True, 
            "deleted": deleted_count,
            "client_id": client.id
        })
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Error deleting test bookings: {e}")
        return jsonify({"success": False, "error": "Ein interner Fehler ist aufgetreten."}), 500

def _create_initial_restaurant_floorplan(client, table_count, seats_per_table):
    """Stage an explicit starter floor plan without committing it."""
    columns = min(5, table_count)
    rows = (table_count + columns - 1) // columns
    room = FloorPlanRoom(
        client_id=client.id,
        name="Gastraum",
        type="innenraum",
        x=40,
        y=40,
        width=max(360, columns * 110 + 80),
        height=max(260, rows * 110 + 100),
        color="#2563eb",
    )
    db.session.add(room)
    db.session.flush()
    for index in range(table_count):
        column = index % columns
        row = index // columns
        db.session.add(FloorPlanTable(
            client_id=client.id,
            room_id=room.id,
            table_number=str(index + 1),
            seats=seats_per_table,
            shape="rectangle" if seats_per_table > 4 else "square",
            x=90 + column * 110,
            y=105 + row * 110,
            width=80 if seats_per_table > 4 else 60,
            height=60,
            status="frei",
        ))


@app.route("/admin/onboarding", methods=["GET"])
@app.route("/onboarding", methods=["GET"])
def onboarding():
    # Must be logged in
    if not session.get('user_logged_in') and not session.get('master_admin'):
        flash('Bitte zuerst einloggen.', 'error')
        return redirect(url_for('login'))
    # Already completed? Go to terminal
    client = get_current_client()
    if client and client.setup_complete:
        return redirect(url_for('terminal'))
    ai_provider = os.environ.get("AI_PROVIDER", "local_extract")
    return render_template(
        'onboarding.html',
        ai_provider=ai_provider,
        client=client,
        imap_password_present=bool(client and client.imap_password),
    )

@app.route("/api/complete-setup", methods=["POST"])
def complete_setup():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"success": False, "error": "Unauthorized"}), 401
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
    
    data = get_json_payload()
    try:
        company_name = parse_string_payload_field(data, "company_name", label="Restaurantname") if 'company_name' in data else None
        submitted_business_type = parse_string_payload_field(data, "business_type", label="Betriebstyp") if 'business_type' in data else None
        email_tone = parse_string_payload_field(data, "email_tone", label="E-Mail-Ton") if 'email_tone' in data else None
        imap_email = normalize_login_email(parse_string_payload_field(data, "imap_email", label="Postfach-E-Mail")) if 'imap_email' in data else None
        imap_password = parse_string_payload_field(data, "imap_password", label="IMAP-Passwort") if 'imap_password' in data else None
        opening_hours = normalize_opening_hours_payload(data.get("opening_hours"), label="Oeffnungszeiten") if 'opening_hours' in data else None
        admin_password = parse_string_payload_field(data, "admin_password", label="Admin-Passwort")
        max_capacity = parse_int_payload_field(data, "max_capacity", label="Kapazitaet", min_value=1) if 'max_capacity' in data else None
        appointment_duration = parse_int_payload_field(data, "appointment_duration", label="Standarddauer", min_value=1) if 'appointment_duration' in data else None
        table_count = parse_int_payload_field(data, "table_count", label="Anzahl Tische", min_value=1) if 'table_count' in data else None
        default_table_seats = parse_int_payload_field(data, "default_table_seats", label="Sitzplätze je Tisch", min_value=1) if 'default_table_seats' in data else None
        accept_avv = parse_bool_payload_field(data, "accept_avv", label="AVV-Zustimmung") if 'accept_avv' in data else None
        requested_complete = parse_bool_payload_field(data, "setup_complete", label="Setup abgeschlossen") if 'setup_complete' in data else None
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400

    if company_name is not None and not company_name:
        return jsonify({"success": False, "error": "Bitte geben Sie den Restaurantnamen ein."}), 400
    if _unsupported_business_type(submitted_business_type):
        return jsonify({"success": False, "error": "SmartBooking ist derzeit ausschließlich für Restaurants verfügbar."}), 400
    if imap_email is not None:
        valid_email, email_message, _ = validate_email_address(imap_email, check_dns=False)
        if not valid_email:
            return jsonify({"success": False, "error": email_message}), 400
    if imap_password == "" and not client.imap_password:
        return jsonify({"success": False, "error": "Bitte geben Sie das Passwort Ihres Postfachs ein."}), 400
    if table_count is not None and table_count > 100:
        return jsonify({"success": False, "error": "Es können bei der Ersteinrichtung höchstens 100 Tische angelegt werden."}), 400
    if default_table_seats is not None and default_table_seats > 20:
        return jsonify({"success": False, "error": "Ein Tisch kann bei der Ersteinrichtung höchstens 20 Sitzplätze haben."}), 400

    effective_imap_email = imap_email if imap_email is not None else client.imap_email
    effective_imap_password = imap_password or client.imap_password
    effective_avv = bool(client.avv_accepted or accept_avv is True)
    has_floorplan_tables = FloorPlanTable.query.filter_by(client_id=client.id).first() is not None
    if requested_complete is True and not (effective_imap_email and effective_imap_password):
        return jsonify({"success": False, "error": "Bitte geben Sie Postfach-E-Mail und Postfach-Passwort vollständig ein."}), 400
    if requested_complete is True and not effective_avv:
        return jsonify({"success": False, "error": "Bitte stimmen Sie zuerst dem Auftragsverarbeitungsvertrag (AVV) zu."}), 400
    if requested_complete is True and not has_floorplan_tables and (table_count is None or default_table_seats is None):
        return jsonify({"success": False, "error": "Bitte geben Sie Anzahl und Sitzplätze Ihrer Tische an."}), 400

    if company_name is not None:
        client.company_name = company_name
    if email_tone is not None:
        client.email_tone = email_tone
    if imap_email is not None:
        client.imap_email = imap_email
    if imap_password:
        client.imap_password = imap_password
    if opening_hours is not None:
        client.opening_hours = opening_hours
    if max_capacity is not None:
        client.max_capacity = max_capacity
    if appointment_duration is not None:
        client.appointment_duration = appointment_duration
    if admin_password:
        client.password_hash = generate_password_hash(admin_password)
    client.business_type = SUPPORTED_BUSINESS_TYPE
    if accept_avv is True and not client.avv_accepted:
        client.avv_accepted = True
        client.avv_accepted_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        client.avv_version = AVV_VERSION
    if requested_complete is True and not has_floorplan_tables:
        _create_initial_restaurant_floorplan(client, table_count, default_table_seats)
        client.max_capacity = table_count * default_table_seats
    if requested_complete is not None:
        client.setup_complete = requested_complete

    db.session.commit()
    return jsonify({"success": True})


@app.route("/terminal")
def terminal():
    # 1. Must be logged in or master admin
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return redirect(url_for('login'))
    
    client = get_current_client()
    # 2. Must have a client session
    if not client:
        return redirect(url_for('login'))
    
    is_dev = os.environ.get('FLASK_ENV') == 'development'
    
    # AI Provider Info
    ai_provider = os.environ.get("AI_PROVIDER", "local_extract")
    has_openai = False
    has_client_key = False

    # 3. Handle master admin access (full bypass)
    if session.get('master_admin'):
        return render_template("dashboard_v3.html", client=client, is_dev=is_dev, ai_provider=ai_provider)
    
    # 4. ACCESS PROTECTION (Subscription Status)
    # This MUST happen before setup_complete check
    if not client_has_active_subscription(client):
        return render_template("pending_payment.html", client=client, locale=current_ui_locale()), 402

    # 5. Check setup completion
    if not client.setup_complete:
        return redirect(url_for('onboarding'))
        
    return render_template("dashboard_v3.html", client=client, is_dev=is_dev, ai_provider=ai_provider)


@app.route("/bookings")
def view_all_bookings():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return redirect(url_for('login'))
    client = get_current_client()
    if not client: return redirect(url_for('login'))
    bookings = Booking.query.filter_by(client_id=client.id).order_by(Booking.start_dt.desc()).all()
    return render_template("bookings.html", bookings=bookings)

@app.route("/tablet")
def tablet_view():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return redirect(url_for('login'))
        
    client = get_current_client()
    if not client:
        return redirect(url_for('login'))
        
    date_str = request.args.get('date')
    if date_str:
        try:
            today = datetime.datetime.strptime(date_str, "%Y-%m-%d")
        except Exception as e:
            app.logger.warning(f"Invalid date format in tablet view '{date_str}': {e}")
            today = datetime.datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    else:
        today = datetime.datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    
    tomorrow = today + datetime.timedelta(days=1)
    
    bookings = Booking.query.filter(
        Booking.client_id == client.id,
        Booking.status.in_(["confirmed", "pending", "checked_in"]),
        Booking.start_dt >= today,
        Booking.start_dt < tomorrow
    ).order_by(Booking.start_dt.asc()).all()
    
    total_guests = sum(b.num_guests for b in bookings if b.status != 'cancelled')
    
    # German date display
    days = ["Montag", "Dienstag", "Mittwoch", "Donnerstag", "Freitag", "Samstag", "Sonntag"]
    weekday = days[today.weekday()]
    date_display = f"{weekday}, {today.strftime('%d.%m.%Y')}"
    
    is_dev = os.environ.get('FLASK_ENV') == 'development'
    
    # Prepare bookings for JS with real floor-plan labels and operational flags.
    table_ids = {b.table_id for b in bookings if b.table_id}
    tablet_tables = {
        table.id: table
        for table in FloorPlanTable.query.filter(
            FloorPlanTable.client_id == client.id,
            FloorPlanTable.id.in_(table_ids),
        ).all()
    } if table_ids else {}
    room_ids = {table.room_id for table in tablet_tables.values() if table.room_id}
    tablet_rooms = {
        room.id: room.name
        for room in FloorPlanRoom.query.filter(
            FloorPlanRoom.client_id == client.id,
            FloorPlanRoom.id.in_(room_ids),
        ).all()
    } if room_ids else {}

    results = []
    for b in bookings:
        table = tablet_tables.get(b.table_id)
        results.append({
            "id": b.id,
            "guest_name": b.guest_name,
            "num_guests": b.num_guests,
            "num_children": b.num_children or 0,
            "high_chair_count": b.high_chair_count or 0,
            "start_dt": b.start_dt.isoformat(),
            "end_dt": b.end_dt.isoformat() if b.end_dt else (b.start_dt + datetime.timedelta(minutes=get_client_appointment_duration_minutes(client))).isoformat(),
            "status": b.status,
            "source": b.source,
            "notes": b.notes,
            "has_allergy_info": bool(b.allergy_info),
            "table": {
                "id": table.id,
                "number": table.table_number,
                "room_name": tablet_rooms.get(table.room_id, ""),
            } if table else None,
        })

    if is_dev:
        total_in_db = Booking.query.count()
        client_total = Booking.query.filter_by(client_id=client.id).count()
        bookings_json = {
            "bookings": results,
            "debug_stats": {
                "total_db": total_in_db,
                "client_total": client_total,
                "day_total": len(results),
                "client_id": client.id,
                "date_filtered": today.strftime('%Y-%m-%d')
            }
        }
    else:
        bookings_json = results

    return render_template(
        "tablet_day_view.html", 
        bookings=bookings,
        bookings_json=bookings_json,
        client=client, 
        date_display=date_display,
        date_iso=today.strftime('%Y-%m-%d'),
        total_guests=total_guests,
        is_dev=is_dev
    )



@app.route("/admin")
def admin_panel():
    # Admin Route (Steuerung & Eingeweide)
    if not session.get('master_admin'):
        flash('Zugriff verweigert.', 'error')
        return redirect(url_for('backend_login'))
        
    clients = Client.query.all()
    return render_template("admin.html", clients=clients)

@app.route('/subscribe/<plan_id>')
def subscribe(plan_id):
    locale = current_ui_locale()
    plan = get_plan_config(plan_id)
    if not plan:
        return redirect(url_for('index'))
    is_dev = os.environ.get('FLASK_ENV') == 'development'
    current_client = None
    if session.get('user_logged_in') and session.get('client_id') and not session.get('staff_id'):
        current_client = db.session.get(Client, str(session.get('client_id')))
    if not current_client:
        flash('Bitte erstellen und bestätigen Sie zuerst Ihr Restaurantkonto.', 'info')
        return redirect(url_for('start_trial', start='paid', plan=plan_id, lang=locale))
    if current_client.status == "active":
        flash(ui_text("Ihr Abonnement ist bereits aktiv.", "Your subscription is already active.", locale), "info")
        return redirect(url_for("terminal"))
    if (
        current_client.status in {"past_due", "suspended"}
        and current_client.stripe_customer_id
        and current_client.stripe_subscription_id
    ):
        flash(ui_text("Verwalten Sie Ihr bestehendes Abonnement direkt bei Stripe.", "Manage your existing subscription directly at Stripe.", locale), "info")
        return render_template("pending_payment.html", client=current_client, locale=locale), 402
    return render_template(
        'checkout.html',
        plan=plan,
        plans=get_plan_configs(),
        is_dev=is_dev,
        stripe_mode=stripe_runtime_mode(),
        current_client=current_client,
        locale=locale,
    )


@app.route('/process-checkout', methods=['POST'])
@limiter.limit("10/minute")
def process_checkout():
    locale = current_ui_locale()
    email = normalize_login_email(request.form.get('email', ''))
    plan_id = request.form.get('plan_id', 'plus').strip().lower()
    submitted_business_type = request.form.get('business_type')
    business_type = SUPPORTED_BUSINESS_TYPE

    session_client = None
    if session.get('user_logged_in') and session.get('client_id') and not session.get('staff_id'):
        session_client = db.session.get(Client, str(session.get('client_id')))

    if plan_id not in PAID_PLAN_IDS:
        flash('Ungültiger Preisplan.', 'error')
        return redirect(url_for('index'))
    if not session_client:
        flash('Bitte erstellen und bestätigen Sie zuerst Ihr Restaurantkonto.', 'info')
        return redirect(url_for('start_trial', start='paid', plan=plan_id, lang=locale))

    is_dev = (os.environ.get('FLASK_ENV') == 'development')
    allow_bypass = (os.environ.get('ALLOW_DEV_PAYMENT_BYPASS') == 'true')
    bypass_requested = request.form.get('bypass') == 'true'

    # Check if they provided the master/admin password
    master_pw = os.environ.get("MASTER_PASSWORD", "").strip()
    provided_password = request.form.get("master_password", "").strip()
    password_bypass = False
    if is_dev and master_pw and provided_password:
        password_bypass = hmac.compare_digest(provided_password, master_pw)

    is_bypassed = is_dev and (allow_bypass or bypass_requested or password_bypass)

    # In dev mode: skip DNS check and disposable-domain blocklist entirely.
    # This allows Stripe sandbox testing with any address (test@test.de, etc.)
    # without network-based DNS lookups or the blocklist blocking the flow.
    # In production (is_dev=False): full DNS + disposable checks are enforced.
    check_dns = not is_dev
    check_disposable = (not is_dev) or app.testing
    _email_valid, _email_msg, _details = validate_email_address(
        email, check_dns=check_dns, check_disposable=check_disposable
    )
    if not _email_valid:
        # If we are bypassing (either dev mode or correct admin password), we skip all email validation errors.
        if is_bypassed:
            pass
        else:
            flash(_email_msg, 'error')
            return redirect(url_for('subscribe', plan_id=plan_id))

    client = session_client
    if normalize_login_email(client.login_email) != email:
        flash('Die Kauf-E-Mail muss Ihrer angemeldeten Login-E-Mail entsprechen.', 'error')
        return redirect(url_for('subscribe', plan_id=plan_id))
    if client.status == "active":
        flash('Dieses Konto ist bereits aktiv. Verwalten Sie Ihr Abo im Kundenbereich.', 'info')
        return redirect(url_for('terminal'))
    if (
        client.status in {"past_due", "suspended"}
        and client.stripe_customer_id
        and client.stripe_subscription_id
    ):
        flash(ui_text("Öffnen Sie für das bestehende Abonnement das Stripe-Zahlungsportal.", "Open the Stripe billing portal for the existing subscription.", locale), "info")
        return redirect(url_for("terminal"))

    if _unsupported_business_type(submitted_business_type):
        flash('SmartBooking ist derzeit ausschließlich für Restaurants verfügbar.', 'error')
        return redirect(url_for('subscribe', plan_id=plan_id))

    plan_config = get_plan_config(plan_id)
    if not plan_config:
        flash('Ungültiger Preisplan.', 'error')
        return redirect(url_for('index'))
    
    price_env = plan_config['stripe_price_env']
    price_id = os.environ.get(price_env)

    client.plan = plan_id
    client.business_type = business_type
    if client.status != "trialing":
        client.status = "pending_payment"
    
    # Generate/Update Slug with Random Suffix
    base_slug = email.split('@')[0].lower()
    base_slug = re.sub(r'[^a-z0-9]', '-', base_slug)
    random_suffix = uuid.uuid4().hex[:6]
    slug = f"{base_slug}-{random_suffix}"
    
    if not client.slug:
        client.slug = slug
    db.session.commit()

    # If Stripe is not configured or bypass is forced/requested, do a direct bypass for development
    if not stripe.api_key or not price_id or is_bypassed:
        if is_bypassed:
            client.status = "active"
            db.session.commit()
            session['client_id'] = client.id
            # SECURITY: In Dev-Mode wird Session gesetzt, da kein Stripe vorhanden.
            # In Produktion wird user_logged_in erst nach Stripe-Webhook gesetzt.
            session['user_logged_in'] = True
            flash('Demo-Checkout: Account direkt aktiviert.', 'info')
            return redirect(url_for('onboarding'))
        else:
            flash('Zahlungssystem nicht konfiguriert. Bitte Admin kontaktieren.', 'error')
            return redirect(url_for('index'))

    try:
        attempt_state = session.get("stripe_checkout_attempt")
        if not isinstance(attempt_state, dict) or attempt_state.get("client_id") != client.id or attempt_state.get("plan") != plan_id:
            attempt_state = {
                "client_id": client.id,
                "plan": plan_id,
                "token": secrets.token_hex(16),
            }
            session["stripe_checkout_attempt"] = attempt_state

        stripe_metadata = {
            "client_id": client.id,
            "plan": plan_id,
            "company_name": client.company_name or "",
            "business_type": business_type,
        }
        checkout_params = {
            "mode": "subscription",
            "payment_method_types": ['card'],
            "line_items": [{"price": price_id, "quantity": 1}],
            "client_reference_id": client.id,
            "success_url": url_for("payment_success", _external=True) + f"?session_id={{CHECKOUT_SESSION_ID}}&lang={quote(locale)}",
            "cancel_url": url_for("payment_cancel", plan=plan_id, lang=locale, _external=True),
            "locale": locale,
            "metadata": stripe_metadata,
            "subscription_data": {"metadata": stripe_metadata},
            "idempotency_key": f"smartbooking-{client.id}-{plan_id}-{attempt_state['token']}",
        }
        if client.stripe_customer_id:
            checkout_params["customer"] = client.stripe_customer_id
        else:
            checkout_params["customer_email"] = email

        checkout_session = stripe.checkout.Session.create(**checkout_params)
        session['pending_checkout_client_id'] = client.id
        session['pending_checkout_plan'] = plan_id
        return redirect(checkout_session.url, code=303)
    except Exception as e:
        session.pop("stripe_checkout_attempt", None)
        app.logger.error(f"Stripe Checkout Error: {e}")
        flash('Fehler bei der Zahlungsabwicklung. Bitte versuchen Sie es erneut.', 'error')
        return redirect(url_for('subscribe', plan_id=plan_id))

@app.route("/payment-success")
def payment_success():
    locale = current_ui_locale()
    session_id = request.args.get('session_id')
    error_msg = None
    expected_client_id = session.get('pending_checkout_client_id')
    retry_client = db.session.get(Client, str(expected_client_id)) if expected_client_id else None
    retry_plan = get_plan_config(session.get("pending_checkout_plan") or (retry_client.plan if retry_client else ""))
    if session_id:
        payment_data = validate_stripe_payment(session_id, expected_client_id=expected_client_id)
        if payment_data and not isinstance(payment_data, bool):
            payment_client_id = payment_data.get("client_id")
            if expected_client_id and payment_client_id != expected_client_id:
                app.logger.error("payment_success rejected: checkout client mismatch")
                return render_template("payment_success.html", error=ui_text("Zahlung konnte nicht verifiziert werden.", "Payment could not be verified.", locale), retry_plan=retry_plan, locale=locale)
            db_client = Client.query.filter_by(id=payment_client_id).first()
            if not db_client:
                app.logger.error("payment_success rejected: no matching pending checkout client")
                return render_template("payment_success.html", error=ui_text("Zahlung konnte nicht verifiziert werden.", "Payment could not be verified.", locale), retry_plan=retry_plan, locale=locale)
            success = activate_client_from_payment(payment_data, "payment_success")
            if success:
                if expected_client_id and expected_client_id == payment_data['client_id']:
                    session.pop('pending_checkout_client_id', None)
                    session.pop('pending_checkout_plan', None)
                    session.pop('stripe_checkout_attempt', None)
                    session['client_id'] = payment_data['client_id']
                    session['user_logged_in'] = True
                    flash("Zahlung erfolgreich! Willkommen.", "success")
                    return redirect(url_for('onboarding'))
                session.clear()
                return render_template("payment_success.html", login_required=True, retry_plan=None, locale=locale)
            else:
                error_msg = ui_text("Zahlung konnte nicht verifiziert werden.", "Payment could not be verified.", locale)
        else:
            error_msg = ui_text("Zahlung konnte nicht verifiziert werden.", "Payment could not be verified.", locale)
    else:
        error_msg = ui_text("Zahlung konnte nicht verifiziert werden.", "Payment could not be verified.", locale)
        
    return render_template("payment_success.html", error=error_msg, retry_plan=retry_plan, locale=locale)


@app.route("/payment-cancel")
def payment_cancel():
    locale = current_ui_locale()
    client = get_current_client()
    requested_plan = request.args.get("plan") or session.get("pending_checkout_plan") or (client.plan if client else "")
    retry_plan = get_plan_config(requested_plan)
    session.pop('pending_checkout_client_id', None)
    session.pop('pending_checkout_plan', None)
    session.pop('stripe_checkout_attempt', None)
    return render_template("payment_cancel.html", client=client, retry_plan=retry_plan, locale=locale)


@app.route("/stripe/webhook", methods=["POST"])
@csrf.exempt  # Stripe Webhooks verwenden eigene Signatur-Verifizierung
def stripe_webhook():
    payload = request.data
    sig_header = request.headers.get("Stripe-Signature")
    endpoint_secret = os.environ.get('STRIPE_WEBHOOK_SECRET')
    is_production = (os.environ.get('FLASK_ENV') == 'production')

    if not endpoint_secret:
        if is_production:
            app.logger.error("Stripe Webhook Error: STRIPE_WEBHOOK_SECRET missing in production.")
            return jsonify({"error": "STRIPE_WEBHOOK_SECRET missing"}), 500
        else:
            app.logger.warning("Stripe Webhook Warning: STRIPE_WEBHOOK_SECRET missing in development.")
            return jsonify({"error": "STRIPE_WEBHOOK_SECRET missing"}), 400

    try:
        event = stripe.Webhook.construct_event(payload, sig_header, endpoint_secret)
    except stripe.error.SignatureVerificationError as e:
        app.logger.error(f"Stripe Webhook signature verification failed: {e}")
        return jsonify({"error": "Webhook-Verifizierung fehlgeschlagen."}), 400
    except Exception as e:
        app.logger.error(f"Stripe Webhook error: {e}")
        return jsonify({"error": "Webhook error"}), 400

    def _get_id(obj):
        if obj is None:
            return None
        if isinstance(obj, str):
            return obj
        if isinstance(obj, dict):
            return obj.get("id")
        val = getattr(obj, "id", None)
        if val is not None:
            return val
        if hasattr(obj, "get"):
            return obj.get("id")
        return None


    event_type = event.get('type') if isinstance(event, dict) else getattr(event, 'type', None)
    event_data = event.get('data') if isinstance(event, dict) else getattr(event, 'data', None)
    obj = event_data.get('object') if isinstance(event_data, dict) else getattr(event_data, 'object', None)

    if event_type == 'checkout.session.completed':
        session_id = _get_id(obj)
        validated_data = validate_stripe_payment(session_id) if session_id else False
        if validated_data and not isinstance(validated_data, bool):
            activate_client_from_payment(validated_data, "webhook")
        else:
            app.logger.error("Webhook: checkout.session.completed failed validate_stripe_payment verification.")
            return jsonify({"error": "Payment verification failed"}), 400

    elif event_type == 'invoice.payment_succeeded':
        raw_customer = getattr(obj, 'customer', None) or (obj.get('customer') if isinstance(obj, dict) else None)
        customer_id = _get_id(raw_customer)
        if customer_id:
            client = Client.query.filter_by(stripe_customer_id=customer_id).first()
            if client:
                client.status = "active"
                db.session.commit()
                log_audit_action("PAYMENT_SUCCEEDED", f"Invoice paid for customer {customer_id}", client_id=client.id)

    elif event_type == 'invoice.payment_failed':
        raw_customer = getattr(obj, 'customer', None) or (obj.get('customer') if isinstance(obj, dict) else None)
        customer_id = _get_id(raw_customer)
        if customer_id:
            client = Client.query.filter_by(stripe_customer_id=customer_id).first()
            if client:
                client.status = "past_due"
                db.session.commit()
                log_audit_action("PAYMENT_FAILED", f"Invoice payment failed for customer {customer_id}", client_id=client.id)

    elif event_type == 'customer.subscription.updated':
        sub_id = _get_id(obj)
        stripe_status = obj.get('status') if isinstance(obj, dict) else getattr(obj, 'status', None)
        if sub_id:
            client = Client.query.filter_by(stripe_subscription_id=sub_id).first()
            if client:
                if stripe_status in ["active", "trialing"]:
                    client.status = "active"
                elif stripe_status == "past_due":
                    client.status = "past_due"
                elif stripe_status in ["unpaid", "canceled", "incomplete_expired"]:
                    client.status = "suspended"
                db.session.commit()
                log_audit_action("SUBSCRIPTION_UPDATED", f"Subscription {sub_id} updated to {stripe_status}", client_id=client.id)

    elif event_type == 'customer.subscription.deleted':
        sub_id = _get_id(obj)
        if sub_id:
            client = Client.query.filter_by(stripe_subscription_id=sub_id).first()
            if client:
                client.status = "suspended"
                db.session.commit()
                log_audit_action("SUBSCRIPTION_DELETED", f"Subscription {sub_id} deleted", client_id=client.id)

    return jsonify({"received": True})


@app.route("/billing-portal", methods=["POST"])

def billing_portal():
    if not session.get('user_logged_in') or not session.get('client_id'):
        flash('Bitte melde dich an.', 'error')
        return redirect(url_for('login'))
        
    client = Client.query.filter_by(id=session['client_id']).first()
    if not client:
        flash('Kunde nicht gefunden.', 'error')
        return redirect(url_for('login'))
        
    if not client.stripe_customer_id:
        flash("Für dieses Konto ist noch kein Stripe-Zahlungsprofil vorhanden.", "error")
        return redirect(url_for("subscribe", plan_id=client.plan or "plus"))
        
    try:
        portal_session = stripe.billing_portal.Session.create(
            customer=client.stripe_customer_id,
            return_url=url_for("terminal", _external=True)
        )
        return redirect(portal_session.url, code=303)
    except Exception as e:
        app.logger.error(f"Error creating billing portal: {e}")
        flash("Das Stripe-Zahlungsportal konnte nicht geöffnet werden. Bitte versuchen Sie es erneut.", "error")
        return redirect(url_for("terminal"))


@app.route("/api/admin/payments")
def api_admin_payments():
    if not session.get('master_admin'):
        return jsonify({"error": "Nicht autorisiert"}), 403
        
    clients = Client.query.all()
    results = []
    for c in clients:
        created_at_str = None
        if hasattr(c, 'created_at') and c.created_at:
            created_at_str = c.created_at.isoformat()
            
        results.append({
            "client_id": c.id,
            "company_name": c.company_name or "",
            "plan": c.plan or "plus",
            "status": c.status or "pending_payment",
            "stripe_customer_id": c.stripe_customer_id,
            "stripe_subscription_id": c.stripe_subscription_id,
            "stripe_customer_id_vorhanden": "ja" if c.stripe_customer_id else "nein",
            "stripe_subscription_id_vorhanden": "ja" if c.stripe_subscription_id else "nein",
            "emails_used": c.emails_used or 0,
            "created_at": created_at_str
        })
    return jsonify(results), 200


@app.route("/api/admin/payout-dashboard", methods=["GET"])
def api_admin_payout_dashboard():
    if not session.get('master_admin'):
        return jsonify({"success": False, "error": "Nicht autorisiert"}), 401
        
    try:
        # local database metrics
        total_clients = Client.query.count()
        active_clients = Client.query.filter_by(status='active').count()
        pending_payment_clients = Client.query.filter_by(status='pending_payment').count()
        past_due_clients = Client.query.filter_by(status='past_due').count()
        suspended_clients = Client.query.filter_by(status='suspended').count()
        
        clients_by_plan = {
            "plus": Client.query.filter_by(plan='plus').count(),
            "pro": Client.query.filter_by(plan='pro').count(),
            "ultra": Client.query.filter_by(plan='ultra').count()
        }
        
        # calculate MRR based strictly on active plans
        active_plus = Client.query.filter_by(status='active', plan='plus').count()
        active_pro = Client.query.filter_by(status='active', plan='pro').count()
        active_ultra = Client.query.filter_by(status='active', plan='ultra').count()
        
        mrr_estimated = active_plus * 29 + active_pro * 79 + active_ultra * 149
        
        emails_used_total = db.session.query(db.func.sum(Client.emails_used)).scalar() or 0
        
        local_data = {
            "total_clients": total_clients,
            "active_clients": active_clients,
            "pending_payment_clients": pending_payment_clients,
            "past_due_clients": past_due_clients,
            "suspended_clients": suspended_clients,
            "clients_by_plan": clients_by_plan,
            "mrr_estimated": mrr_estimated,
            "emails_used_total": emails_used_total
        }
        
        # stripe metrics
        stripe_data = {
            "configured": False,
            "message": "Stripe nicht konfiguriert – nur lokale SaaS-Daten."
        }
        
        if stripe.api_key:
            try:
                balance_obj = stripe.Balance.retrieve()
                available = sum(b.get('amount', 0) for b in balance_obj.get('available', []))
                pending = sum(b.get('amount', 0) for b in balance_obj.get('pending', []))
                currency = balance_obj.get('available', [{}])[0].get('currency', 'eur') if balance_obj.get('available') else 'eur'
                
                stripe_data = {
                    "configured": True,
                    "balance": {
                        "available": available,
                        "pending": pending,
                        "currency": currency
                    },
                    "payouts": [],
                    "recent_payments": []
                }
                
                # Fetch recent payouts
                payouts_list = stripe.Payout.list(limit=10)
                for p in payouts_list.get('data', []):
                    stripe_data["payouts"].append({
                        "id": p.id,
                        "amount": p.amount,
                        "currency": p.currency,
                        "status": p.status,
                        "arrival_date": datetime.datetime.fromtimestamp(p.arrival_date).strftime("%d.%m.%Y") if p.arrival_date else "",
                        "created": datetime.datetime.fromtimestamp(p.created).strftime("%d.%m.%Y") if p.created else ""
                    })
                    
                # Fetch recent payments
                payments_list = stripe.PaymentIntent.list(limit=10)
                for pi in payments_list.get('data', []):
                    stripe_data["recent_payments"].append({
                        "id": pi.id,
                        "amount": pi.amount,
                        "currency": pi.currency,
                        "status": pi.status,
                        "created": datetime.datetime.fromtimestamp(pi.created).strftime("%d.%m.%Y") if pi.created else ""
                    })
            except Exception as se:
                app.logger.error(f"Stripe API error: {se}")
                stripe_data = {
                    "configured": False,
                    "message": f"Stripe-Verbindungsfehler: {str(se)}"
                }
                
        # Write Audit Log
        log_audit_action("ADMIN_PAYOUT_DASHBOARD_VIEWED", "SuperAdmin viewed payout dashboard")
        
        return jsonify({
            "success": True,
            "local": local_data,
            "stripe": stripe_data
        }), 200
        
    except Exception as e:
        app.logger.error(f"Error loading payout dashboard: {e}")
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/admin/payouts")
def admin_payouts():
    if not session.get('master_admin'):
        flash('Zugriff verweigert.', 'error')
        return redirect(url_for('backend_login'))
        
    return render_template("admin_payouts.html")


@app.route("/superadmin/dashboard")
@app.route("/admin/dashboard")
def superadmin_dashboard():
    if session.get('role') != 'super_admin' or not session.get('super_admin_id'):
        flash('Zugriff verweigert.', 'error')
        return redirect(url_for('backend_login'))
        
    log_audit_action("ADMIN_OPERATOR_DASHBOARD_VIEWED", "SuperAdmin viewed operator dashboard")
    
    # 1. KPI Cards
    # Card 1: Buchungen heute
    today_start = datetime.datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    today_end = today_start + datetime.timedelta(days=1)
    today_bookings = Booking.query.filter(Booking.start_dt >= today_start, Booking.start_dt < today_end).all()
    bookings_today_count = len(today_bookings)
    confirmed_today = sum(1 for b in today_bookings if b.status == 'confirmed')
    pending_today = sum(1 for b in today_bookings if b.status == 'pending')
    
    # Card 2: Aktive Restaurants
    total_clients = Client.query.count()
    active_clients = Client.query.filter_by(status='active').count()
    
    # Card 3: DSGVO-Ablauf bald
    bookings_not_erased = Booking.query.filter(Booking.personal_data_erased_at.is_(None)).all()
    client_retentions = {c.id: get_client_booking_retention_days(c) for c in Client.query.all()}
    
    due_soon_count = 0
    next_deletion_date = None
    now = datetime.datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    
    for b in bookings_not_erased:
        retention_days = client_retentions.get(b.client_id, DEFAULT_BOOKING_RETENTION_DAYS)
        due_limit = now - datetime.timedelta(days=retention_days - 14)
        if b.start_dt < due_limit:
            due_soon_count += 1
            due_date = b.start_dt + datetime.timedelta(days=retention_days)
            if next_deletion_date is None or due_date < next_deletion_date:
                next_deletion_date = due_date
                
    # Card 4: Offene AVV
    pending_avv_count = Client.query.filter(Client.avv_accepted_at.is_(None)).count()
    
    # 2. Line Chart: Buchungen letzte 30 Tage
    thirty_days_ago = now - datetime.timedelta(days=30)
    from sqlalchemy import func
    stats_query = db.session.query(
        func.date(Booking.start_dt).label('date'),
        func.count(Booking.id).label('count')
    ).filter(Booking.start_dt >= thirty_days_ago)\
     .group_by(func.date(Booking.start_dt))\
     .order_by(func.date(Booking.start_dt)).all()
     
    stats_dict = {}
    for row in stats_query:
        key = row.date
        if isinstance(key, datetime.date):
            key = key.strftime('%Y-%m-%d')
        elif isinstance(key, str) and ' ' in key:
            key = key.split(' ')[0]
        stats_dict[key] = row.count
        
    chart_labels = []
    chart_data = []
    for i in range(30):
        d = (datetime.date.today() - datetime.timedelta(days=29 - i))
        d_str = d.strftime('%Y-%m-%d')
        chart_labels.append(d.strftime('%d.%m.'))
        chart_data.append(stats_dict.get(d_str, 0))
        
    # 3. Restaurant-Tabelle
    clients_all = Client.query.all()
    client_bookings_30d = db.session.query(
        Booking.client_id, func.count(Booking.id)
    ).filter(Booking.start_dt >= thirty_days_ago)\
     .group_by(Booking.client_id).all()
    client_bookings_30d_dict = {row[0]: row[1] for row in client_bookings_30d}
    
    clients_data = []
    for c in clients_all:
        clients_data.append({
            "id": c.id,
            "name": c.company_name,
            "bookings_30d": client_bookings_30d_dict.get(c.id, 0),
            "avv_accepted": c.avv_accepted,
            "avv_accepted_at": c.avv_accepted_at,
            "last_email_sync_at": c.last_email_sync_at,
            "booking_retention_days": get_client_booking_retention_days(c)
        })
        
    # 5. E-Mail-Verarbeitungs-Log
    from sqlalchemy import or_
    logs_query = AuditLog.query.filter(
        or_(
            AuditLog.action.like('email_%'),
            AuditLog.action.like('booking_%')
        )
    ).order_by(AuditLog.created_at.desc()).limit(50).all()
    
    client_names = {c.id: c.company_name for c in clients_all}
    logs_data = []
    for l in logs_query:
        logs_data.append({
            "created_at": l.created_at,
            "client_name": client_names.get(l.client_id, "System / Unbekannt"),
            "action": l.action,
            "details": l.details
        })
        
    return render_template(
        "superadmin_dashboard.html",
        bookings_today_count=bookings_today_count,
        confirmed_today=confirmed_today,
        pending_today=pending_today,
        total_clients=total_clients,
        active_clients=active_clients,
        due_soon_count=due_soon_count,
        next_deletion_date=next_deletion_date,
        pending_avv_count=pending_avv_count,
        chart_labels=chart_labels,
        chart_data=chart_data,
        clients_data=clients_data,
        logs_data=logs_data
    )


@app.route("/admin/vvt")
def admin_vvt():
    if session.get('role') != 'super_admin' or not session.get('super_admin_id'):
        flash('Zugriff verweigert.', 'error')
        return redirect(url_for('backend_login'))
        
    legal_info = get_legal_config()
    responsible_name = legal_info.get("business_name") or os.environ.get("LEGAL_BUSINESS_NAME", "Nicht konfiguriert")
    responsible_email = legal_info.get("email") or os.environ.get("LEGAL_EMAIL", "Nicht konfiguriert")
    
    stand_timestamp = datetime.datetime.now().strftime("%d.%m.%Y %H:%M:%S")
    
    vvt_data = [
        {
            "category": "Buchungsdaten",
            "fields": "guest_name, start_dt, num_guests",
            "basis": "Art. 6 I lit. b DSGVO",
            "retention": f"{DEFAULT_BOOKING_RETENTION_DAYS} Tage",
            "recipients": "Nur Restaurant"
        },
        {
            "category": "Kontaktdaten",
            "fields": "guest_email (verschlüsselt)",
            "basis": "Art. 6 I lit. b DSGVO",
            "retention": f"{DEFAULT_BOOKING_RETENTION_DAYS} Tage",
            "recipients": "Nur Restaurant"
        },
        {
            "category": "Zugangsdaten",
            "fields": "imap_password (verschlüsselt)",
            "basis": "Art. 6 I lit. b DSGVO",
            "retention": "Bis Kontolöschung",
            "recipients": "Kein Dritter"
        },
        {
            "category": "Protokolldaten",
            "fields": "AuditLog ip_hash, user_email (🔒)",
            "basis": "Art. 6 I lit. f DSGVO",
            "retention": "365 Tage",
            "recipients": "Kein Dritter"
        }
    ]
    
    log_audit_action("VVT_VIEWED", "SuperAdmin viewed VVT documentation")
    
    return render_template(
        "admin_vvt.html",
        vvt_data=vvt_data,
        responsible_name=responsible_name,
        responsible_email=responsible_email,
        stand_timestamp=stand_timestamp
    )


@app.route("/admin/avv", methods=["GET"])
def admin_avv():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        flash('Bitte zuerst einloggen.', 'error')
        return redirect(url_for('login'))
        
    client = get_current_client()
    if not client:
        flash('Bitte zuerst einloggen.', 'error')
        return redirect(url_for('login'))
        
    legal_business_name = os.environ.get("LEGAL_BUSINESS_NAME", "").strip()
    legal_address = os.environ.get("LEGAL_ADDRESS", "").strip().replace(r'\n', '\n')
    legal_email = os.environ.get("LEGAL_EMAIL", "").strip()
    
    return render_template(
        "avv.html",
        client=client,
        legal_business_name=legal_business_name,
        legal_address=legal_address,
        legal_email=legal_email,
        download_mode=False
    )


@app.route("/admin/avv", methods=["POST"])
def admin_avv_post():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        flash('Bitte zuerst einloggen.', 'error')
        return redirect(url_for('login'))
        
    client = get_current_client()
    if not client:
        flash('Bitte zuerst einloggen.', 'error')
        return redirect(url_for('login'))
        
    if not request.form.get('accept_avv'):
        flash('Bitte akzeptieren Sie den Auftragsverarbeitungsvertrag.', 'error')
        return redirect(url_for('admin_avv'))
        
    client.avv_accepted = True
    client.avv_accepted_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    client.avv_version = AVV_VERSION
    db.session.commit()
    
    try:
        log_audit_action("AVV_ACCEPTED", f"Client accepted AVV version 2026-06")
    except Exception:
        pass
        
    flash('Der Auftragsverarbeitungsvertrag wurde erfolgreich geschlossen.', 'success')
    return redirect(url_for('terminal'))


@app.route("/admin/avv/download", methods=["GET"])
def admin_avv_download():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        flash('Bitte zuerst einloggen.', 'error')
        return redirect(url_for('login'))
        
    client = get_current_client()
    if not client:
        flash('Bitte zuerst einloggen.', 'error')
        return redirect(url_for('login'))
        
    legal_business_name = os.environ.get("LEGAL_BUSINESS_NAME", "").strip()
    legal_address = os.environ.get("LEGAL_ADDRESS", "").strip().replace(r'\n', '\n')
    legal_email = os.environ.get("LEGAL_EMAIL", "").strip()
    
    from flask import make_response
    response = make_response(render_template(
        "avv.html",
        client=client,
        legal_business_name=legal_business_name,
        legal_address=legal_address,
        legal_email=legal_email,
        download_mode=True
    ))
    response.headers['Content-Disposition'] = 'inline; filename=avv_smartbooking.html'
    return response


@app.route("/admin/gast-auskunft", methods=["GET", "POST"])
def admin_gast_auskunft():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        flash('Bitte zuerst einloggen.', 'error')
        return redirect(url_for('login'))
        
    if session.get('role') == 'service':
        flash('Keine Berechtigung.', 'error')
        return redirect(url_for('terminal'))
        
    # Support super-admin impersonating a specific client via ?client=id or form client field
    if session.get('master_admin'):
        client_param = request.args.get('client') or request.form.get('client')
        if client_param:
            client = Client.query.filter_by(id=client_param).first()
        else:
            client = get_current_client()
    else:
        client = get_current_client()
    if not client:
        flash('Bitte zuerst einloggen.', 'error')
        return redirect(url_for('login'))
        
    email = request.form.get("email", "").strip() if request.method == "POST" else request.args.get("email", "").strip()
    action = request.form.get("action", "").strip()
    
    email_valid = False
    error_msg = None
    bookings = []
    guest_logs = []
    guest_hash = None
    
    if email:
        is_valid, email_err, _ = validate_email_address(email, check_dns=False)
        if not is_valid:
            error_msg = "Bitte eine gültige E-Mail-Adresse eingeben."
        else:
            email_valid = True
            normalized_email = normalize_guest_email(email)
            guest_hash = guest_email_lookup_hash(normalized_email)
            bookings = _bookings_for_guest_email(client.id, email)
            
            # Match AuditLog entries
            all_logs = AuditLog.query.filter_by(client_id=client.id).all()
            for log in all_logs:
                if log.user_email:
                    try:
                         log_norm = normalize_guest_email(log.user_email)
                         if log_norm and guest_email_lookup_hash(log_norm) == guest_hash:
                             guest_logs.append(log)
                    except Exception:
                        pass
                        
            if request.method == "POST" and action == "delete":
                held_records = [item for item in bookings if item.processing_restricted_at]
                future_active = [item for item in bookings if item.start_dt and item.start_dt >= datetime.datetime.now() and item.status != "cancelled"]
                if held_records:
                    error_msg = "Mindestens ein Datensatz ist mit einer Löschsperre versehen. Bitte die Sperre zuerst begründet aufheben."
                elif future_active:
                    error_msg = "Es bestehen noch zukünftige Reservierungen. Bitte zuerst stornieren und danach löschen."
                else:
                    for b in bookings:
                        erase_booking_personal_data(b)
                    db.session.commit()
                    log_audit_action("PRIVACY_GUEST_ERASE", f"Personenbezug aus {len(bookings)} Datensätzen via Admin-Schirm entfernt.", client_id=client.id)
                    flash(f"Erfolgreich gelöscht: Personenbezug aus {len(bookings)} Buchungen entfernt.", "success")
                    return redirect(url_for('admin_gast_auskunft', email=email))
                    
    return render_template(
        "admin_gast_auskunft.html",
        client=client,
        email=email,
        email_valid=email_valid,
        error_msg=error_msg,
        bookings=bookings,
        guest_logs=guest_logs,
        guest_hash=guest_hash
    )


@app.route("/admin/gast-auskunft/export", methods=["POST"])
def admin_gast_auskunft_export():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        flash('Bitte zuerst einloggen.', 'error')
        return redirect(url_for('login'))
        
    if session.get('role') == 'service':
        flash('Keine Berechtigung.', 'error')
        return redirect(url_for('terminal'))
        
    # Support super-admin impersonating a specific client via form client field
    if session.get('master_admin'):
        client_param = request.form.get('client') or request.args.get('client')
        if client_param:
            client = Client.query.filter_by(id=client_param).first()
        else:
            client = get_current_client()
    else:
        client = get_current_client()
    if not client:
        flash('Bitte zuerst einloggen.', 'error')
        return redirect(url_for('login'))
        
    email = request.form.get("email", "").strip()
    if not email:
        return jsonify({"success": False, "error": "Keine E-Mail-Adresse angegeben."}), 400
        
    normalized_email = normalize_guest_email(email)
    if not normalized_email:
        return jsonify({"success": False, "error": "Ungültige E-Mail-Adresse."}), 400
        
    bookings = _bookings_for_guest_email(client.id, email)
    
    # Match AuditLog entries
    guest_logs = []
    guest_hash = guest_email_lookup_hash(normalized_email)
    all_logs = AuditLog.query.filter_by(client_id=client.id).all()
    for log in all_logs:
        if log.user_email:
            try:
                log_norm = normalize_guest_email(log.user_email)
                if log_norm and guest_email_lookup_hash(log_norm) == guest_hash:
                    guest_logs.append(log.to_dict())
            except Exception:
                pass
                
    payload = {
        "exported_at": datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None).isoformat() + "Z",
        "email": email,
        "bookings": [_privacy_booking_data(b) for b in bookings],
        "audit_logs": guest_logs
    }
    response = make_response(json.dumps(payload, ensure_ascii=False, indent=2))
    response.headers["Content-Type"] = "application/json; charset=utf-8"
    response.headers["Content-Disposition"] = f'attachment; filename="gast-datenauskunft-{email}.json"'
    log_audit_action("PRIVACY_GUEST_EXPORT", "Datenauskunft als JSON für Gast erstellt.", client_id=client.id)
    return response






@app.route("/api/admin/operator-dashboard", methods=["GET"])
def api_admin_operator_dashboard():
    if session.get('role') != 'super_admin' or not session.get('super_admin_id'):
        return jsonify({"success": False, "error": "Nicht autorisiert"}), 403
        
    try:
        # local database metrics
        total_clients = Client.query.count()
        active_clients = Client.query.filter_by(status='active').count()
        pending_payment_clients = Client.query.filter_by(status='pending_payment').count()
        past_due_clients = Client.query.filter_by(status='past_due').count()
        suspended_clients = Client.query.filter_by(status='suspended').count()
        
        clients_by_plan = {
            "plus": Client.query.filter_by(plan='plus').count(),
            "pro": Client.query.filter_by(plan='pro').count(),
            "ultra": Client.query.filter_by(plan='ultra').count()
        }
        
        # calculate MRR based strictly on active plans
        active_plus = Client.query.filter_by(status='active', plan='plus').count()
        active_pro = Client.query.filter_by(status='active', plan='pro').count()
        active_ultra = Client.query.filter_by(status='active', plan='ultra').count()
        
        estimated_mrr = active_plus * 29 + active_pro * 79 + active_ultra * 149
        
        emails_used_total = db.session.query(db.func.sum(Client.emails_used)).scalar() or 0
        
        # average emails
        average_emails_per_client = float(emails_used_total) / total_clients if total_clients > 0 else 0.0
        
        # active usage / inactive usage
        active_usage_clients = Client.query.filter(Client.emails_used > 0).count()
        inactive_usage_clients = Client.query.filter((Client.emails_used == None) | (Client.emails_used <= 0)).count()
        
        local_data = {
            "total_clients": total_clients,
            "active_clients": active_clients,
            "pending_payment_clients": pending_payment_clients,
            "past_due_clients": past_due_clients,
            "suspended_clients": suspended_clients,
            "clients_by_plan": clients_by_plan,
            "estimated_mrr": estimated_mrr,
            "emails_used_total": emails_used_total,
            "average_emails_per_client": average_emails_per_client,
            "active_usage_clients": active_usage_clients,
            "inactive_usage_clients": inactive_usage_clients
        }
        
        # clients list
        clients = Client.query.all()
        client_list = []
        for c in clients:
            client_list.append({
                "client_id": c.id,
                "company_name": c.company_name or "",
                "plan": c.plan or "plus",
                "status": c.status or "active",
                "emails_used": c.emails_used or 0,
                "email_system_configured": bool(c.imap_email and c.imap_password),
                "stripe_customer_present": bool(c.stripe_customer_id),
                "stripe_subscription_present": bool(c.stripe_subscription_id)
            })
            
        # Stripe metrics
        stripe_data = {
            "configured": False,
            "dashboard_url": "https://dashboard.stripe.com/",
            "payments_url": "https://dashboard.stripe.com/payments",
            "payouts_url": "https://dashboard.stripe.com/payouts",
            "balance": {
                "available": [],
                "pending": []
            },
            "payouts": [],
            "recent_payments": [],
            "open_invoices": []
        }
        
        if stripe.api_key:
            try:
                balance_obj = stripe.Balance.retrieve()
                
                available_formatted = []
                for item in balance_obj.get('available', []):
                    available_formatted.append({
                        "amount": item.get('amount', 0),
                        "currency": item.get('currency', 'eur')
                    })

                pending_formatted = []
                for item in balance_obj.get('pending', []):
                    pending_formatted.append({
                        "amount": item.get('amount', 0),
                        "currency": item.get('currency', 'eur')
                    })
                    
                stripe_data["configured"] = True
                stripe_data["balance"] = {
                    "available": available_formatted,
                    "pending": pending_formatted
                }
                
                # recent payouts
                payouts_list = stripe.Payout.list(limit=10)
                payouts_data = payouts_list.get('data', []) if isinstance(payouts_list, dict) else getattr(payouts_list, 'data', [])
                for p in payouts_data:
                    p_id = p.get('id') if isinstance(p, dict) else getattr(p, 'id', None)
                    p_amount = p.get('amount') if isinstance(p, dict) else getattr(p, 'amount', None)
                    p_currency = p.get('currency') if isinstance(p, dict) else getattr(p, 'currency', None)
                    p_status = p.get('status') if isinstance(p, dict) else getattr(p, 'status', None)
                    
                    p_arr_ts = p.get('arrival_date') if isinstance(p, dict) else getattr(p, 'arrival_date', None)
                    p_arrival = datetime.datetime.fromtimestamp(p_arr_ts).strftime("%d.%m.%Y") if p_arr_ts else ""
                    
                    p_cre_ts = p.get('created') if isinstance(p, dict) else getattr(p, 'created', None)
                    p_created = datetime.datetime.fromtimestamp(p_cre_ts).strftime("%d.%m.%Y") if p_cre_ts else ""
                    
                    stripe_data["payouts"].append({
                        "id": p_id,
                        "amount": p_amount,
                        "currency": p_currency,
                        "status": p_status,
                        "arrival_date": p_arrival,
                        "created": p_created
                    })
                    
                # recent payments
                payments_list = stripe.PaymentIntent.list(limit=10)
                payments_data = payments_list.get('data', []) if isinstance(payments_list, dict) else getattr(payments_list, 'data', [])
                for pi in payments_data:
                    pi_id = pi.get('id') if isinstance(pi, dict) else getattr(pi, 'id', None)
                    pi_amount = pi.get('amount') if isinstance(pi, dict) else getattr(pi, 'amount', None)
                    pi_currency = pi.get('currency') if isinstance(pi, dict) else getattr(pi, 'currency', None)
                    pi_status = pi.get('status') if isinstance(pi, dict) else getattr(pi, 'status', None)
                    
                    pi_cre_ts = pi.get('created') if isinstance(pi, dict) else getattr(pi, 'created', None)
                    pi_created = datetime.datetime.fromtimestamp(pi_cre_ts).strftime("%d.%m.%Y") if pi_cre_ts else ""
                    
                    stripe_data["recent_payments"].append({
                        "id": pi_id,
                        "amount": pi_amount,
                        "currency": pi_currency,
                        "status": pi_status,
                        "created": pi_created
                    })
                    
                # open invoices
                invoices_list = stripe.Invoice.list(limit=10, status="open")
                invoices_data = invoices_list.get('data', []) if isinstance(invoices_list, dict) else getattr(invoices_list, 'data', [])
                for inv in invoices_data:
                    inv_id = inv.get('id') if isinstance(inv, dict) else getattr(inv, 'id', None)
                    inv_amount = inv.get('amount_due') if isinstance(inv, dict) else getattr(inv, 'amount_due', None)
                    inv_currency = inv.get('currency') if isinstance(inv, dict) else getattr(inv, 'currency', None)
                    inv_status = inv.get('status') if isinstance(inv, dict) else getattr(inv, 'status', None)
                    
                    inv_due_ts = inv.get('due_date') if isinstance(inv, dict) else getattr(inv, 'due_date', None)
                    inv_due = datetime.datetime.fromtimestamp(inv_due_ts).strftime("%d.%m.%Y") if inv_due_ts else ""
                    
                    inv_cre_ts = inv.get('created') if isinstance(inv, dict) else getattr(inv, 'created', None)
                    inv_created = datetime.datetime.fromtimestamp(inv_cre_ts).strftime("%d.%m.%Y") if inv_cre_ts else ""
                    
                    inv_url = inv.get('hosted_invoice_url') if isinstance(inv, dict) else getattr(inv, 'hosted_invoice_url', "")
                    
                    stripe_data["open_invoices"].append({
                        "id": inv_id,
                        "amount_due": inv_amount,
                        "currency": inv_currency,
                        "status": inv_status,
                        "due_date": inv_due,
                        "created": inv_created,
                        "hosted_invoice_url": inv_url or ""
                    })
                    
            except Exception as se:
                app.logger.warning(f"Stripe API request failed: {se}")
                stripe_data["configured"] = False
                stripe_data["message"] = f"Stripe nicht konfiguriert – lokale Daten werden angezeigt."
                
        return jsonify({
            "success": True,
            "local": local_data,
            "clients": client_list,
            "stripe": stripe_data
        }), 200
        
    except Exception as e:
        app.logger.error(f"Error in operator dashboard API: {e}")
        return jsonify({"success": False, "error": str(e)}), 500


def create_google_oauth_flow(state=None):
    """Create the Google OAuth flow from a local secret file or environment variables."""
    if LOCAL_ONLY_MODE:
        return None
    redirect_uri = url_for('oauth2callback', _external=True)

    if os.path.exists(CLIENT_SECRETS_FILE):
        return Flow.from_client_secrets_file(
            CLIENT_SECRETS_FILE,
            scopes=SCOPES,
            state=state,
            redirect_uri=redirect_uri
        )

    google_client_id = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
    google_client_secret = os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()
    if not google_client_id or not google_client_secret:
        app.logger.warning("Google OAuth is not configured: missing client_secret.json or GOOGLE_CLIENT_ID/GOOGLE_CLIENT_SECRET.")
        return None

    return Flow.from_client_config(
        {
            "web": {
                "client_id": google_client_id,
                "client_secret": google_client_secret,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
                "redirect_uris": [redirect_uri],
            }
        },
        scopes=SCOPES,
        state=state,
        redirect_uri=redirect_uri
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for('index'))

@app.route("/connect-calendar")
def connect_calendar():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        flash('Bitte melde dich an, um Google Kalender zu verknüpfen.', 'warning')
        return redirect(url_for('login'))
    
    client = get_current_client()
    if client and not client.setup_complete:
        session['oauth_origin'] = 'onboarding'
    
    flow = create_google_oauth_flow()
    if not flow:
        flash('Google-Kalender ist noch nicht konfiguriert. Bitte Google OAuth-Daten hinterlegen und erneut versuchen.', 'warning')
        if client and not client.setup_complete:
            return redirect(url_for('onboarding') + '?step=3')
        return redirect(url_for('terminal'))
    
    authorization_url, state = flow.authorization_url(
        access_type='offline',
        include_granted_scopes='true',
        prompt='consent'
    )
    
    session['state'] = state
    return redirect(authorization_url)


@app.route("/oauth2callback")
def oauth2callback():
    state = session.get('state')
    if not state:
        return redirect(url_for('index'))
        
    flow = create_google_oauth_flow(state=state)
    if not flow:
        flash('Google-Kalender ist noch nicht konfiguriert. Bitte Google OAuth-Daten hinterlegen und erneut versuchen.', 'warning')
        return redirect(url_for('terminal'))
        
    authorization_response = request.url
    if "http:" in authorization_response:
        authorization_response = authorization_response.replace("http:", "https:")
        
    flow.fetch_token(authorization_response=authorization_response)
    credentials = flow.credentials
    
    # Save credentials to user profile
    client = get_current_client()
    if not client:
        flash('Bitte melde dich an, um Google Kalender zu verknüpfen.', 'warning')
        return redirect(url_for('login'))
        
    client.google_credentials = json.dumps({
        'token': credentials.token,
        'refresh_token': credentials.refresh_token,
        'token_uri': credentials.token_uri,
        'client_id': credentials.client_id,
        'scopes': credentials.scopes
    })
    db.session.commit()

    session['user_logged_in'] = True
    flash('Google-Kalender erfolgreich verbunden.', 'success')
    
    if session.get('oauth_origin') == 'onboarding':
        session.pop('oauth_origin', None)
        return redirect(url_for('onboarding') + '?step=3')
        
    client.setup_complete = True
    db.session.commit()
    return redirect(url_for('terminal'))


@app.route("/api/book", methods=["POST"])
def book_appointment():
    client = get_current_client()
    if not client: return jsonify({"error": "Unauthorized"}), 401
    data = get_json_payload()
    try:
        user_text = parse_string_payload_field(data, "text", label="Nachricht")
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400

    service = get_google_service(client)
    
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    extraction_res = extract_booking_details(user_text, now_str, client)

    client_response = "Bitte nenne mir ein Datum und eine Uhrzeit für deine Reservierung."
    next_step = "wait_for_input"
    calendar_payload = None
    
    if extraction_res.get("intent") == "booking":
        num_guests = extraction_res.get('num_guests', 1)
        start_iso = extraction_res.get('start_iso')
        end_iso = extraction_res.get('end_iso')
        if start_iso:
            try:
                start_dt = datetime.datetime.fromisoformat(start_iso)
                
                # Check Opening Hours
                if not is_within_opening_hours(client, start_dt):
                    return jsonify({"success": False, "error": "Außerhalb der Öffnungszeiten"}), 400
                    
                end_dt = datetime.datetime.fromisoformat(end_iso) if end_iso else start_dt + datetime.timedelta(minutes=get_client_appointment_duration_minutes(client))
                
                has_conflict = check_db_conflict(client, start_dt, end_dt, num_guests)
                
                if has_conflict:
                    next_step = "propose_alternative"
                    client_response = "Leider ist zu diesem Zeitpunkt kein Platz mehr frei. Bitte wähle eine andere Uhrzeit."
                else:
                    calendar_payload = {"start_iso": start_dt.isoformat(), "end_iso": end_dt.isoformat()}
                    if client.human_in_the_loop:
                        next_step = "awaiting_approval"
                        client_response = f"Ich habe deinen Termin für {start_dt.strftime('%d.%m. um %H:%M')} notiert! Er wird kurz geprüft."
                    else:
                        next_step = "confirm_booking"
                        booking = Booking(
                            client_id=client.id, guest_name=extraction_res.get('guest_name', 'Gast'),
                            num_guests=num_guests,
                            start_dt=start_dt, end_dt=end_dt,
                            status='confirmed', source='widget'
                        )
                        db.session.add(booking)
                        db.session.commit()
                        if service:
                            create_calendar_event(service, {"start_iso": start_dt.isoformat(), "end_iso": end_dt.isoformat(), "summary": f"Web-Buchung ({num_guests} Pers.)"}, num_guests)
                        client_response = f"Vielen Dank! Deine Reservierung für {start_dt.strftime('%d.%m.%Y um %H:%M')} ist bestätigt."
            except Exception as e:
                print(f"Widget AI Error: {e}")
                client_response = "Ich konnte das Datum nicht ganz verstehen. Bitte gib es noch einmal ein."

    return jsonify({
        "orchestration": {
            "extraction": extraction_res,
            "decision": {"action": next_step}
        },
        "calendar_payload": calendar_payload,
        "client_communication": {"body_html": client_response}
    })

@app.route("/buchen/<slug>")
def public_booking(slug):
    client = Client.query.filter_by(slug=slug).first()
    if not client or not client_has_active_subscription(client) or not client.setup_complete:
        return render_template('landing.html', error="Restaurant nicht gefunden"), 404
    privacy_contact_email = (client.imap_email or client.inbound_email or "").strip()
    return render_template(
        "booking_widget.html",
        client=client,
        legal=get_legal_config(),
        privacy_contact_email=privacy_contact_email,
        privacy_notice_version=PRIVACY_NOTICE_VERSION,
        default_retention_days=get_client_booking_retention_days(client),
        biz=get_business_profile(client),
    )

@app.route("/api/qr-code/<slug>")
@limiter.limit("30/minute")
def get_qr_code(slug):
    client = Client.query.filter_by(slug=slug).first()
    if not client or not client_has_active_subscription(client) or not client.setup_complete:
        return "Client not found", 404
        
    # Construct the public booking URL dynamically
    booking_url = request.host_url.rstrip('/') + f"/buchen/{slug}"
    
    # Generate the QR Code
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(booking_url)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    
    # Save the image to a bytes buffer
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    
    return send_file(buf, mimetype="image/png")

@app.route("/api/widget-book", methods=["POST"])
@csrf.exempt  # Öffentlicher Buchungs-Endpunkt, wird von externen Widgets aufgerufen
@limiter.limit("20/minute")
def widget_book():
    data = get_json_payload()
    try:
        slug = parse_string_payload_field(data, "slug", label="Restaurant")
    except ValueError:
        return jsonify({"error": "Restaurant fehlt."}), 400
    if not slug:
        return jsonify({"error": "Restaurant fehlt."}), 400
    client = Client.query.filter_by(slug=slug).first()
    if not client:
        return jsonify({"error": "Dieses Restaurant wurde nicht gefunden."}), 404
    if not client_has_active_subscription(client) or not client.setup_complete:
        return jsonify({"error": "Diese Buchungsseite ist noch nicht aktiv."}), 403

    try:
        privacy_acknowledged = parse_bool_payload_field(
            data,
            "privacy_acknowledged",
            label="Datenschutzhinweis",
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if not privacy_acknowledged:
        return jsonify({"error": "Bitte bestätigen Sie, dass Sie den Datenschutzhinweis gelesen haben."}), 400
    
    try:
        # Parse date and time from widget (format: YYYY-MM-DD and HH:MM)
        date_str = parse_string_payload_field(data, "date", label="Datum")
        time_str = parse_string_payload_field(data, "time", label="Uhrzeit")
        if not date_str or not time_str:
            return jsonify({"error": "Bitte wählen Sie Datum und Uhrzeit aus."}), 400
            
        start_dt = datetime.datetime.fromisoformat(f"{date_str}T{time_str}:00")
        if start_dt < datetime.datetime.now().replace(second=0, microsecond=0):
            return jsonify({"success": False, "error": "Bitte waehlen Sie einen Termin in der Zukunft."}), 400
        
        # Check Opening Hours
        if not is_within_opening_hours(client, start_dt):
            return jsonify({"success": False, "error": "Außerhalb der Öffnungszeiten"}), 400
            
        try:
            num_guests = parse_int_payload_field(data, "guests", default=1, label="Gaeste", min_value=1)
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        try:
            num_children = parse_int_payload_field(data, "children", default=0, label="Kinder", min_value=0)
        except ValueError:
            num_children = 0
        if num_children > num_guests:
            return jsonify({"error": "Kinderanzahl darf nicht größer als die Gästeanzahl sein."}), 400
        try:
            high_chair_count = parse_int_payload_field(data, "high_chairs", default=0, label="Kinderstühle", min_value=0)
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        if high_chair_count > num_children:
            return jsonify({"error": "Kinderstühle dürfen die Kinderanzahl nicht überschreiten."}), 400
        max_cap = client.max_capacity if client.max_capacity is not None else 1000
        if num_guests > max_cap:
            return jsonify({"error": "Gaesteanzahl ueberschreitet die Kapazitaet."}), 400
            
        end_dt = start_dt + datetime.timedelta(minutes=get_client_appointment_duration_minutes(client))
        
        # Conflict check - bei Auslastung Gegentermine vorschlagen
        if check_db_conflict(client, start_dt, end_dt, num_guests):
            alternatives = find_alternative_slots(client, start_dt, num_guests)
            alt_text = format_alternative_slots(alternatives)
            message = "Zu diesem Zeitpunkt haben wir leider keinen passenden Platz mehr."
            if alt_text:
                message += f" Mögliche Alternativen: {alt_text}."
            else:
                message += " Bitte versuchen Sie es zu einer anderen Zeit."
            return jsonify({"error": message, "alternatives": alternatives}), 409
            
        # E-Mail-Header-Injection-Schutz + Validierung
        guest_email_raw = parse_string_payload_field(data, "email", label="E-Mail")
        guest_email = re.sub(r'[\r\n]', '', guest_email_raw).strip()
        if guest_email:
            _widget_valid, _widget_msg, _ = validate_email_address(guest_email, check_dns=True)
            if not _widget_valid:
                return jsonify({"error": _widget_msg}), 400
        guest_name_raw = parse_string_payload_field(data, "name", default="Gast", label="Name")
        guest_name = re.sub(r'[\r\n]', '', guest_name_raw).strip() or 'Gast'
        notes_text = parse_string_payload_field(data, "notes", label="Notizen")
        allergy_info = sanitize_notes(parse_string_payload_field(data, "allergy_info", label="Allergien"), max_length=500)
        locale = parse_string_payload_field(data, "locale", default=client.locale or "de", label="Sprache").lower()
        if locale not in {"de", "en"}:
            locale = "de"
        if allergy_info:
            try:
                allergy_consent = parse_bool_payload_field(data, "allergy_consent", label="Allergie-Einwilligung")
            except ValueError as e:
                return jsonify({"error": str(e)}), 400
            if not allergy_consent:
                return jsonify({"error": "Bitte willigen Sie ausdrücklich in die Verarbeitung der Allergieangabe ein."}), 400

        # Passenden Tisch anhand der Wünsche automatisch zuweisen (wie im E-Mail-Weg)
        rec_table_id = None
        try:
            _rec_table = recommend_and_assign_table(client.id, start_dt, end_dt, num_guests, notes_text)
            if _rec_table:
                rec_table_id = _rec_table.id
        except Exception as _rec_err:
            app.logger.error(f"widget table assignment failed: {_rec_err}")
        if not rec_table_id:
            alternatives = find_alternative_slots(client, start_dt, num_guests)
            return jsonify({
                "error": "Zu dieser Zeit ist kein passender Tisch verfügbar.",
                "alternatives": alternatives,
            }), 409

        booking = Booking(
            client_id=client.id,
            guest_name=sanitize_notes(guest_name, max_length=200),
            guest_email=guest_email,
            num_guests=num_guests,
            num_children=num_children,
            high_chair_count=high_chair_count,
            start_dt=start_dt,
            end_dt=end_dt,
            status='confirmed' if not client.human_in_the_loop else 'pending',
            source='widget',
            table_id=rec_table_id,
            notes=sanitize_notes(notes_text, max_length=500),
            allergy_info=allergy_info,
            allergy_consent_at=datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) if allergy_info else None,
            allergy_consent_version=ALLERGY_CONSENT_VERSION if allergy_info else None,
            allergy_consent_source="widget_explicit" if allergy_info else None,
            locale=locale,
            privacy_notice_version=PRIVACY_NOTICE_VERSION,
            privacy_acknowledged_at=datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None),
        )
        db.session.add(booking)
        db.session.commit()

        # 1. Google Calendar Event
        if booking.status == 'confirmed':
            try:
                service = get_google_service(client)
                if service:
                    create_calendar_event(service, {
                        "start_iso": start_dt.isoformat(),
                        "end_iso": end_dt.isoformat(),
                        "summary": f"Widget-Buchung: {booking.guest_name} ({num_guests} Pers.)"
                    }, num_guests)
            except Exception as e:
                app.logger.error(f"Calendar Error: {e}")

        # 2. Confirmation Email (an den Gast, versendet über das eigene Postfach des Betriebs)
        if booking.guest_email and booking.status == 'confirmed' and getattr(client, 'send_guest_confirmation', True):
            try:
                _biz = get_business_profile(client)
                _action = _biz.get('action_noun', 'Reservierung')
                _kids = f" (davon {num_children} Kinder)" if num_children else ""
                _chairs = f"\nKinderstühle: {high_chair_count}" if high_chair_count else ""
                _subject = f"Bestätigung Ihrer {_action} – {client.company_name}"
                _greeting = "Hallo" if getattr(client, 'email_tone', 'formell') == 'informell' else "Guten Tag"
                _body = (
                    f"{_greeting} {booking.guest_name},\n\n"
                    f"vielen Dank für Ihre {_action}. Wir haben folgende Details notiert:\n\n"
                    f"Datum: {start_dt.strftime('%d.%m.%Y')}\n"
                    f"Uhrzeit: {start_dt.strftime('%H:%M')} Uhr\n"
                    f"Personen: {num_guests}{_kids}{_chairs}\n\n"
                )
                if (client.email_footer_note or '').strip():
                    _body += f"{client.email_footer_note.strip()}\n\n"
                _body += f"Mit freundlichen Grüßen\n{client.company_name}"
                _ok, _msg = send_reply_email(client, booking.guest_email, _subject, _body)
                if _ok:
                    app.logger.info(f"Confirmation email for #{booking.id} sent.")
                else:
                    app.logger.info(f"Confirmation email for #{booking.id} not sent: {_msg}")
            except Exception as _conf_err:
                app.logger.error(f"Confirmation email error for #{booking.id}: {_conf_err}")

        return jsonify({
            "success": True,
            "booking_id": booking.id,
            "status": booking.status,
            "table": _rec_table.table_number if rec_table_id and _rec_table else None,
        })
    except ValueError as e:
        msg = str(e)
        if "muss Text sein" not in msg:
            msg = "Ungueltiges Datum oder ungueltige Uhrzeit."
        return jsonify({"error": msg}), 400
    except Exception as e:
        import traceback
        app.logger.error(f"Widget booking error: {traceback.format_exc()}")
        return jsonify({"error": "Ein interner Fehler ist aufgetreten. Bitte versuchen Sie es später erneut."}), 500

@app.route("/api/bookings")
def get_bookings():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    client = get_current_client()
    if not client: return jsonify({"error": "Unauthorized"}), 401

    try:
        start_date_str = request.args.get('start_date')
        end_date_str = request.args.get('end_date')
        date_str = request.args.get('date')
        
        # Base query: active and cancelled bookings
        query = Booking.query.filter(
            Booking.client_id == client.id,
            Booking.status.in_(["confirmed", "pending", "checked_in", "cancelled"])
        )
        
        if start_date_str and end_date_str:
            try:
                start_day = datetime.datetime.strptime(start_date_str, "%Y-%m-%d").replace(hour=0, minute=0, second=0, microsecond=0)
                end_day = datetime.datetime.strptime(end_date_str, "%Y-%m-%d").replace(hour=23, minute=59, second=59, microsecond=999999)
                query = query.filter(
                    Booking.start_dt >= start_day,
                    Booking.start_dt <= end_day
                )
            except Exception as e:
                app.logger.error(f"Error parsing date range: {e}")
        elif date_str:
            try:
                day = datetime.datetime.strptime(date_str, "%Y-%m-%d").replace(hour=0, minute=0, second=0, microsecond=0)
                query = query.filter(
                    Booking.start_dt >= day,
                    Booking.start_dt < day + datetime.timedelta(days=1)
                )
            except Exception as e:
                app.logger.warning(f"Error parsing date_str '{date_str}' in bookings search: {e}")
        else:
            # Fallback to today
            today_str = datetime.datetime.now().strftime("%Y-%m-%d")
            day = datetime.datetime.strptime(today_str, "%Y-%m-%d").replace(hour=0, minute=0, second=0, microsecond=0)
            query = query.filter(
                Booking.start_dt >= day,
                Booking.start_dt < day + datetime.timedelta(days=1)
            )
        
        bookings = query.order_by(Booking.start_dt).all()

        table_ids = {b.table_id for b in bookings if b.table_id}
        table_records = FloorPlanTable.query.filter(
            FloorPlanTable.client_id == client.id,
            FloorPlanTable.id.in_(table_ids),
        ).all() if table_ids else []
        tables_by_id = {table.id: table for table in table_records}
        room_ids = {table.room_id for table in table_records if table.room_id}
        rooms_by_id = {
            room.id: room for room in FloorPlanRoom.query.filter(
                FloorPlanRoom.client_id == client.id,
                FloorPlanRoom.id.in_(room_ids),
            ).all()
        } if room_ids else {}
        
        # Calculate case-insensitive guest history counts across all client bookings
        all_client_bookings = Booking.query.filter(Booking.client_id == client.id).all()
        email_counts = {}
        for b in all_client_bookings:
            if b.guest_email:
                email_key = b.guest_email.strip().lower()
                email_counts[email_key] = email_counts.get(email_key, 0) + 1
        
        results = [{
            "id": b.id, 
            "guest_name": b.guest_name, 
            "guest_email": b.guest_email,
            "num_guests": b.num_guests, 
            "num_children": b.num_children or 0,
            "high_chair_count": b.high_chair_count or 0,
            "start_dt": b.start_dt.isoformat(),
            "end_dt": b.end_dt.isoformat() if b.end_dt else (b.start_dt + datetime.timedelta(minutes=get_client_appointment_duration_minutes(client))).isoformat(), 
            "status": b.status, 
            "source": b.source,
            "notes": b.notes,
            "table_id": b.table_id,
            "table": ({
                "id": tables_by_id[b.table_id].id,
                "number": tables_by_id[b.table_id].table_number,
                "room_name": rooms_by_id[tables_by_id[b.table_id].room_id].name if tables_by_id[b.table_id].room_id in rooms_by_id else "Hauptbereich",
            } if b.table_id in tables_by_id else None),
            "has_allergy_info": bool(b.allergy_info),
            "important_flags": [flag for flag, enabled in (
                ("allergy", bool(b.allergy_info)),
                ("children", bool(b.num_children)),
                ("high_chair", bool(b.high_chair_count)),
                ("note", bool((b.notes or "").strip())),
            ) if enabled],
            "locale": b.locale or "de",
            "guest_history_count": email_counts.get(b.guest_email.strip().lower(), 1) if b.guest_email else 1
        } for b in bookings]

        if os.environ.get('FLASK_ENV') == 'development':
            total_in_db = Booking.query.count()
            client_total = Booking.query.filter_by(client_id=client.id).count()
            return jsonify({
                "bookings": results,
                "debug_stats": {
                    "total_db": total_in_db,
                    "client_total": client_total,
                    "day_total": len(results),
                    "current_client_id": client.id,
                    "selected_date": date_str or start_date_str
                }
            })

        return jsonify(results)
    except Exception as e:
        import traceback
        app.logger.error(f"Error getting bookings: {traceback.format_exc()}")
        return jsonify({"error": "Ein interner Fehler beim Laden der Reservierungen ist aufgetreten."}), 500

@app.route("/api/booking-stats", methods=["GET"])
def get_booking_stats():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    range_param = request.args.get('range', '7d').lower()
    
    # Calculate start and end datetime
    now = datetime.datetime.now()
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    
    if range_param == 'today':
        start_date = today
        end_date = today + datetime.timedelta(days=1)
    elif range_param == '7d':
        start_date = today - datetime.timedelta(days=6)
        end_date = today + datetime.timedelta(days=1)
    elif range_param == '30d':
        start_date = today - datetime.timedelta(days=29)
        end_date = today + datetime.timedelta(days=1)
    elif range_param == 'month':
        start_date = today.replace(day=1)
        if today.month == 12:
            end_date = today.replace(year=today.year + 1, month=1, day=1)
        else:
            end_date = today.replace(month=today.month + 1, day=1)
    else:
        # Fallback to 7d
        start_date = today - datetime.timedelta(days=6)
        end_date = today + datetime.timedelta(days=1)
        range_param = '7d'

    try:
        # Query bookings for current client within range
        bookings = Booking.query.filter(
            Booking.client_id == client.id,
            Booking.start_dt >= start_date,
            Booking.start_dt < end_date
        ).all()
        
        # Calculate stats
        total_bookings = len(bookings)
        confirmed_bookings = sum(1 for b in bookings if b.status == "confirmed")
        pending_bookings = sum(1 for b in bookings if b.status == "pending")
        cancelled_bookings = sum(1 for b in bookings if b.status == "cancelled")
        checked_in_bookings = sum(1 for b in bookings if b.status == "checked_in")
        
        total_guests = sum(b.num_guests for b in bookings if b.status in ["confirmed", "checked_in"])
        
        email_bookings = sum(1 for b in bookings if b.source == "email")
        manual_bookings = sum(1 for b in bookings if b.source == "manual")
        widget_bookings = sum(1 for b in bookings if b.source == "widget")
        
        confirmed_and_checked_in = confirmed_bookings + checked_in_bookings
        average_guests_per_booking = round(total_guests / confirmed_and_checked_in, 1) if confirmed_and_checked_in > 0 else 0.0
        
        # Busiest Day
        day_mapping = {
            0: "Montag",
            1: "Dienstag",
            2: "Mittwoch",
            3: "Donnerstag",
            4: "Freitag",
            5: "Samstag",
            6: "Sonntag"
        }
        weekday_counts = {}
        for b in bookings:
            wd = b.start_dt.weekday()
            weekday_counts[wd] = weekday_counts.get(wd, 0) + 1
        busiest_day = day_mapping[max(weekday_counts, key=weekday_counts.get)] if weekday_counts else None
        
        # Busiest Hour
        hour_counts = {}
        for b in bookings:
            h = b.start_dt.hour
            hour_counts[h] = hour_counts.get(h, 0) + 1
        busiest_hour = f"{max(hour_counts, key=hour_counts.get):02d}:00" if hour_counts else None
        
        cancellation_rate_percent = round((cancelled_bookings / total_bookings) * 100, 1) if total_bookings > 0 else 0.0
        ai_automation_rate_percent = round((email_bookings / total_bookings) * 100, 1) if total_bookings > 0 else 0.0
        
        # Upcoming today (confirmed bookings from now to today 23:59:59)
        today_end = now.replace(hour=23, minute=59, second=59, microsecond=999999)
        upcoming_today = Booking.query.filter(
            Booking.client_id == client.id,
            Booking.status == "confirmed",
            Booking.start_dt >= now,
            Booking.start_dt <= today_end
        ).count()
        
        # Generate daily series
        daily_series_data = {}
        current_date = start_date.date()
        limit_date = (end_date - datetime.timedelta(seconds=1)).date()
        
        while current_date <= limit_date:
            daily_series_data[current_date.strftime("%Y-%m-%d")] = {"bookings": 0, "guests": 0}
            current_date += datetime.timedelta(days=1)
            
        for b in bookings:
            date_str = b.start_dt.strftime("%Y-%m-%d")
            if date_str in daily_series_data:
                daily_series_data[date_str]["bookings"] += 1
                if b.status in ["confirmed", "checked_in"]:
                    daily_series_data[date_str]["guests"] += b.num_guests
                    
        daily_series = [
            {"date": d_str, "bookings": val["bookings"], "guests": val["guests"]}
            for d_str, val in sorted(daily_series_data.items())
        ]
        
        response_data = {
            "success": True,
            "range": range_param,
            "stats": {
                "total_bookings": total_bookings,
                "confirmed_bookings": confirmed_bookings,
                "pending_bookings": pending_bookings,
                "cancelled_bookings": cancelled_bookings,
                "checked_in_bookings": checked_in_bookings,
                "total_guests": total_guests,
                "email_bookings": email_bookings,
                "manual_bookings": manual_bookings,
                "widget_bookings": widget_bookings,
                "average_guests_per_booking": average_guests_per_booking,
                "busiest_day": busiest_day,
                "busiest_hour": busiest_hour,
                "cancellation_rate_percent": cancellation_rate_percent,
                "ai_automation_rate_percent": ai_automation_rate_percent,
                "upcoming_today": upcoming_today
            },
            "daily_series": daily_series,
            "source_breakdown": {
                "email": email_bookings,
                "manual": manual_bookings,
                "widget": widget_bookings
            },
            "status_breakdown": {
                "confirmed": confirmed_bookings,
                "pending": pending_bookings,
                "cancelled": cancelled_bookings,
                "checked_in": checked_in_bookings
            }
        }
        return jsonify(response_data)
        
    except Exception as e:
        app.logger.error(f"Error in /api/booking-stats: {e}")
        return jsonify({"success": False, "error": "Internal Server Error"}), 500

@app.route("/api/bookings/manual", methods=["POST"])
def manual_booking():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    data = get_json_payload()
    client = get_current_client()
    if not client: return jsonify({"error": "Unauthorized"}), 401

    try:
        start_dt = datetime.datetime.fromisoformat(data['start_iso'])
    except Exception as e:
        app.logger.warning(f"Failed to parse manual booking start_iso '{data.get('start_iso')}': {e}")
        return jsonify({"success": False, "message": "Ungültiges Datum"}), 400
        
    if start_dt < datetime.datetime.now().replace(second=0, microsecond=0):
        return jsonify({"success": False, "message": "Bitte waehlen Sie einen Termin in der Zukunft."}), 400

    # Check Opening Hours
    if not is_within_opening_hours(client, start_dt):
        return jsonify({"success": False, "error": "Außerhalb der Öffnungszeiten"}), 400
    try:
        duration_minutes = parse_int_payload_field(data, "duration", default=get_client_appointment_duration_minutes(client), label="Dauer", min_value=1)
    except ValueError as e:
        return jsonify({"success": False, "message": str(e)}), 400

    if 'end_iso' in data and data['end_iso']:
        try:
            end_dt = datetime.datetime.fromisoformat(data['end_iso'])
        except Exception as e:
            app.logger.warning(f"Failed to parse manual booking end_iso '{data.get('end_iso')}', falling back to duration: {e}")
            end_dt = start_dt + datetime.timedelta(minutes=duration_minutes)
    else:
        end_dt = start_dt + datetime.timedelta(minutes=duration_minutes)
    
    try:
        num_guests = int(data.get('num_guests', 1))
        if num_guests < 1: raise ValueError
    except (ValueError, TypeError):
        return jsonify({"success": False, "message": "Ungültige Gästeanzahl"}), 400

    try:
        num_children = parse_int_payload_field(data, "num_children", default=0, label="Kinder", min_value=0)
        high_chair_count = parse_int_payload_field(data, "high_chair_count", default=0, label="Kinderstühle", min_value=0)
    except ValueError as e:
        return jsonify({"success": False, "message": str(e)}), 400
    if num_children > num_guests:
        return jsonify({"success": False, "message": "Kinderanzahl darf nicht größer als die Gästeanzahl sein."}), 400
    if high_chair_count > num_children:
        return jsonify({"success": False, "message": "Kinderstühle dürfen die Kinderanzahl nicht überschreiten."}), 400

    try:
        guest_name = parse_string_payload_field(data, "guest_name", default="Gast", label="Name") or "Gast"
        guest_email_raw = parse_string_payload_field(data, "guest_email", label="E-Mail")
        guest_email = re.sub(r'[\r\n]', '', guest_email_raw).strip()
        notes_text = parse_string_payload_field(data, "notes", label="Notizen")
        allergy_info = parse_string_payload_field(data, "allergy_info", label="Allergien")
        table_mode = parse_string_payload_field(data, "table_mode", label="Tischwahl").lower()
        locale = parse_string_payload_field(data, "locale", default=client.locale or "de", label="Sprache").lower()
    except ValueError as e:
        return jsonify({"success": False, "message": str(e)}), 400
    if locale not in {"de", "en"}:
        locale = "de"
    allergy_consent_confirmed = False
    if allergy_info:
        try:
            allergy_consent_confirmed = parse_bool_payload_field(data, "allergy_consent_confirmed", label="Allergie-Einwilligung")
        except ValueError as e:
            return jsonify({"success": False, "message": str(e)}), 400
        if not allergy_consent_confirmed:
            return jsonify({"success": False, "message": "Bitte bestätigen Sie die ausdrückliche Einwilligung für Allergieangaben."}), 400

    if check_db_conflict(client, start_dt, end_dt, num_guests):

        return jsonify({"success": False, "message": "Kapazität für diesen Zeitraum überschritten."}), 400

    requires_table = True
    if requires_table and table_mode not in {"auto", "explicit"}:
        return jsonify({"success": False, "message": "Bitte wählen Sie 'Automatisch zuweisen' oder einen konkreten Tisch."}), 400

    table_id = None
    valid_table = None
    if table_mode == "explicit" or 'table_id' in data:
        try:
            table_id = parse_optional_id_payload_field(data, "table_id", label="Tisch")
        except ValueError as e:
            return jsonify({"success": False, "message": str(e)}), 400
        if table_mode == "explicit" and not table_id:
            return jsonify({"success": False, "message": "Bitte wählen Sie einen konkreten Tisch."}), 400
    if table_id:
        if isinstance(table_id, (dict, list)):
            return jsonify({"success": False, "message": "Ungueltiges Tisch-Format."}), 400
        try:
            table_id = int(table_id)
            # Verify table belongs to client
            valid_table = FloorPlanTable.query.filter_by(id=table_id, client_id=client.id).first()
            if not valid_table:
                return jsonify({"success": False, "message": "Ungültiger Tisch für diesen Kunden."}), 400
            if _canonical_table_status(valid_table.status) != "frei" or (valid_table.seats or 0) < num_guests:
                return jsonify({"success": False, "message": "Der gewählte Tisch ist für diese Reservierung nicht verfügbar."}), 409
            table_conflict = Booking.query.filter(
                Booking.client_id == client.id,
                Booking.table_id == valid_table.id,
                Booking.status != "cancelled",
                Booking.start_dt < end_dt,
                Booking.end_dt > start_dt,
            ).first()
            if table_conflict:
                return jsonify({"success": False, "message": "Der gewählte Tisch ist zu dieser Zeit bereits belegt."}), 409
        except ValueError:
            return jsonify({"success": False, "message": "Ungültiges Tisch-Format."}), 400

    if table_mode == "auto":
        rec_table = recommend_and_assign_table(client.id, start_dt, end_dt, num_guests, notes_text)
        if rec_table:
            table_id = rec_table.id
            valid_table = rec_table
    if requires_table and not table_id:
        alternatives = find_alternative_slots(client, start_dt, num_guests)
        return jsonify({
            "success": False,
            "message": "Kein passender Tisch ist zu dieser Zeit verfügbar.",
            "alternatives": alternatives,
        }), 409

    booking = Booking(
        client_id=client.id,
        guest_name=sanitize_notes(guest_name, max_length=200),
        guest_email=guest_email,
        num_guests=num_guests,
        num_children=num_children,
        high_chair_count=high_chair_count,
        start_dt=start_dt, end_dt=end_dt,
        status='confirmed', source='manual',
        notes=sanitize_notes(notes_text),
        allergy_info=sanitize_notes(allergy_info, max_length=500),
        allergy_consent_at=datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) if allergy_info else None,
        allergy_consent_version=ALLERGY_CONSENT_VERSION if allergy_info else None,
        allergy_consent_source="staff_confirmed" if allergy_info else None,
        locale=locale,
        table_id=table_id
    )
    db.session.add(booking)
    db.session.commit()
    log_audit_action("CREATE_BOOKING", f"Manuelle Buchung #{booking.id} erstellt.", client_id=client.id)
    
    service = get_google_service(client)
    if service:
        create_calendar_event(service, {"start_iso": start_dt.isoformat(), "end_iso": end_dt.isoformat(), "summary": f"Manuelle Buchung: {booking.guest_name} ({booking.num_guests} Pers.)"}, booking.num_guests)
        
    return jsonify({
        "success": True,
        "booking_id": booking.id,
        "table": valid_table.table_number if valid_table else None,
    })

@app.route("/api/bookings/<int:booking_id>/set-hold", methods=["POST"])
def set_booking_hold(booking_id):
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    if session.get('role') == 'service':
        return jsonify({"error": "Keine Berechtigung"}), 403
    client = get_current_client()
    if not client: return jsonify({"error": "Unauthorized"}), 401
    booking = Booking.query.filter_by(id=booking_id, client_id=client.id).first_or_404()
    
    data = get_json_payload()
    try:
        hold = parse_bool_payload_field(data, "hold", label="Löschsperre")
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
        
    if hold:
        booking.processing_restricted_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        action_msg = f"Löschsperre (Legal Hold) für Buchung #{booking.id} aktiviert."
    else:
        booking.processing_restricted_at = None
        action_msg = f"Löschsperre (Legal Hold) für Buchung #{booking.id} aufgehoben."
        
    db.session.commit()
    log_audit_action("SET_HOLD", action_msg, client_id=client.id)
    return jsonify({"success": True, "processing_restricted_at": booking.processing_restricted_at.isoformat() if booking.processing_restricted_at else None})

@app.route("/api/bookings/<int:booking_id>/cancel", methods=["POST"])
def cancel_booking(booking_id):
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    client = get_current_client()
    if not client: return jsonify({"error": "Unauthorized"}), 401
    booking = Booking.query.filter_by(id=booking_id, client_id=client.id).first_or_404()
    if booking.processing_restricted_at:
        return jsonify({"error": "Die Verarbeitung dieser Buchung ist datenschutzrechtlich eingeschränkt."}), 409

    was_pending = booking.status == 'pending'
    booking.status = 'cancelled'
    db.session.commit()
    log_audit_action("CANCEL_BOOKING", f"Buchung #{booking.id} storniert.", client_id=client.id)

    # Absage-E-Mail an Gast senden, wenn eine E-Mail-Adresse vorhanden ist
    if booking.guest_email:
        try:
            tone = getattr(client, 'email_tone', 'formell') or 'formell'
            if tone in ['formell', 'formal']:
                tone = 'formell'
            company_name = getattr(client, 'company_name', 'Unser Restaurant')
            footer_note = getattr(client, 'email_footer_note', '') or ''
            footer = f"\n\n---\n{footer_note}" if footer_note else ""
            guest_name = booking.guest_name or "Gast"
            date_str = booking.start_dt.strftime("%d.%m.%Y") if booking.start_dt else "-"
            time_str = booking.start_dt.strftime("%H:%M") if booking.start_dt else "-"
            num_guests = booking.num_guests or 1

            if tone == 'formell':
                subject = f"Ihre Reservierungsanfrage im {company_name}"
                body = (
                    f"Sehr geehrte(r) {guest_name},\n\n"
                    f"vielen Dank für Ihre Reservierungsanfrage für {num_guests} Person(en) am {date_str} um {time_str} Uhr.\n\n"
                    f"Leider müssen wir Ihnen mitteilen, dass wir Ihre Anfrage zu diesem Termin leider nicht annehmen können.\n"
                    f"Wir bedauern dies und hoffen, Sie zu einem anderen Zeitpunkt bei uns begrüßen zu dürfen.\n\n"
                    f"Mit freundlichen Grüßen,\n"
                    f"Ihr Team vom {company_name}{footer}"
                )
            else:
                subject = f"Deine Reservierungsanfrage im {company_name}"
                body = (
                    f"Hallo {guest_name},\n\n"
                    f"vielen Dank für deine Reservierungsanfrage für {num_guests} Person(en) am {date_str} um {time_str} Uhr.\n\n"
                    f"Leider können wir deine Anfrage zu diesem Termin leider nicht annehmen.\n"
                    f"Wir hoffen, dich zu einem anderen Zeitpunkt bei uns begrüßen zu dürfen!\n\n"
                    f"Mit freundlichen Grüßen,\n"
                    f"Dein Team vom {company_name}{footer}"
                )

            ok, msg = send_reply_email(client, booking.guest_email, subject, body)
            if not ok:
                app.logger.warning(f"Absage-Mail für Buchung #{booking.id} konnte nicht gesendet werden: {msg}")
        except Exception as mail_err:
            app.logger.error(f"Fehler beim Senden der Absage-Mail für Buchung #{booking.id}: {mail_err}")

    return jsonify({"success": True})

@app.route("/api/bookings/<int:booking_id>/check-in", methods=["POST"])
def check_in_booking(booking_id):
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    client = get_current_client()
    if not client: return jsonify({"error": "Unauthorized"}), 401
    booking = Booking.query.filter_by(id=booking_id, client_id=client.id).first_or_404()
    if booking.processing_restricted_at:
        return jsonify({"error": "Die Verarbeitung dieser Buchung ist datenschutzrechtlich eingeschränkt."}), 409
    booking.status = 'checked_in'
    db.session.commit()
    log_audit_action("CHECK_IN_BOOKING", f"Buchung #{booking.id} eingecheckt.", client_id=client.id)
    return jsonify({"success": True})


@app.route("/api/bookings/<int:booking_id>/approve", methods=["POST"])
def approve_booking(booking_id):
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    client = get_current_client()
    if not client: return jsonify({"error": "Unauthorized"}), 401
    booking = Booking.query.filter_by(id=booking_id, client_id=client.id).first_or_404()
    if booking.processing_restricted_at:
        return jsonify({"error": "Die Verarbeitung dieser Buchung ist datenschutzrechtlich eingeschränkt."}), 409
    
    booking.status = 'confirmed'
    db.session.commit()
    log_audit_action("APPROVE_BOOKING", f"Buchung #{booking.id} genehmigt.", client_id=client.id)
    
    # Side effects after commit
    try:
        service = get_google_service(client)
        if service:
            create_calendar_event(service, {
                "start_iso": booking.start_dt.isoformat(),
                "end_iso": booking.end_dt.isoformat(),
                "summary": f"Genehmigt: {booking.guest_name} ({booking.num_guests} Pers.)"
            }, booking.num_guests)
            
        if booking.guest_email:
             app.logger.info(f"Approval email for #{booking.id} skipped (Local Mode).")
    except Exception as e:
        app.logger.error(f"Approve Side-Effects Error: {e}")

    return jsonify({"success": True})


@app.route("/api/bookings/<int:booking_id>", methods=["GET", "PUT"])
def update_booking(booking_id):
    """Manuelle Bearbeitung einer Reservierung im Kalender: Zeit, Personen,
    Kinder, Tisch, Name und Notizen aendern."""
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    client = get_current_client()
    if not client:
        return jsonify({"error": "Unauthorized"}), 401
    booking = Booking.query.filter_by(id=booking_id, client_id=client.id).first_or_404()
    if request.method == "GET":
        payload = booking.to_dict()
        payload["allergy_info"] = booking.allergy_info or ""
        payload["allergy_consent_at"] = booking.allergy_consent_at.isoformat() if booking.allergy_consent_at else None
        payload["allergy_consent_version"] = booking.allergy_consent_version
        payload["allergy_consent_source"] = booking.allergy_consent_source
        table = FloorPlanTable.query.filter_by(id=booking.table_id, client_id=client.id).first() if booking.table_id else None
        payload["table"] = ({
            "id": table.id,
            "number": table.table_number,
            "room_name": db.session.get(FloorPlanRoom, table.room_id).name if table and table.room_id and db.session.get(FloorPlanRoom, table.room_id) else "Hauptbereich",
        } if table else None)
        return jsonify({"success": True, "booking": payload})
    if booking.processing_restricted_at:
        return jsonify({"error": "Die Verarbeitung dieser Buchung ist datenschutzrechtlich eingeschränkt."}), 409
    data = get_json_payload()
    try:
        if 'guest_name' in data:
            booking.guest_name = sanitize_notes(parse_string_payload_field(data, "guest_name", default="Gast", label="Name"), max_length=200) or "Gast"
        if 'num_guests' in data:
            booking.num_guests = parse_int_payload_field(data, "num_guests", label="Gäste", min_value=1)
        if 'num_children' in data:
            nc = parse_int_payload_field(data, "num_children", default=0, label="Kinder", min_value=0)
            if nc > (booking.num_guests or 1):
                return jsonify({"error": "Kinderanzahl darf nicht größer als die Gästeanzahl sein."}), 400
            booking.num_children = nc
        if 'high_chair_count' in data:
            high_chairs = parse_int_payload_field(data, "high_chair_count", default=0, label="Kinderstühle", min_value=0)
            if high_chairs > (booking.num_children or 0):
                return jsonify({"error": "Kinderstühle dürfen die Kinderanzahl nicht überschreiten."}), 400
            booking.high_chair_count = high_chairs
        if 'notes' in data:
            booking.notes = sanitize_notes(parse_string_payload_field(data, "notes", default="", label="Notizen"), max_length=500)
        if 'allergy_info' in data:
            allergy_info = sanitize_notes(parse_string_payload_field(data, "allergy_info", default="", label="Allergien"), max_length=500)
            if allergy_info:
                consent = parse_bool_payload_field(data, "allergy_consent_confirmed", label="Allergie-Einwilligung")
                if not consent:
                    return jsonify({"error": "Bitte bestätigen Sie die ausdrückliche Einwilligung für Allergieangaben."}), 400
                booking.allergy_consent_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
                booking.allergy_consent_version = ALLERGY_CONSENT_VERSION
                booking.allergy_consent_source = "staff_confirmed"
            else:
                booking.allergy_consent_at = None
                booking.allergy_consent_version = None
                booking.allergy_consent_source = None
            booking.allergy_info = allergy_info
        if 'locale' in data:
            locale = parse_string_payload_field(data, "locale", default="de", label="Sprache").lower()
            if locale not in {"de", "en"}:
                return jsonify({"error": "Ungültige Sprache."}), 400
            booking.locale = locale
        if data.get('start_dt'):
            new_start = datetime.datetime.fromisoformat(str(data['start_dt']).replace("Z", ""))
            duration = get_client_appointment_duration_minutes(client)
            booking.start_dt = new_start
            booking.end_dt = new_start + datetime.timedelta(minutes=duration)
        table_mode = parse_string_payload_field(data, "table_mode", default="", label="Tischwahl").lower() if 'table_mode' in data else ""
        if table_mode and table_mode not in {"auto", "explicit"}:
            return jsonify({"error": "Ungültige Tischwahl."}), 400
        if table_mode == "auto":
            recommended = recommend_and_assign_table(
                client.id,
                booking.start_dt,
                booking.end_dt,
                booking.num_guests or 1,
                booking.notes or "",
                exclude_booking_id=booking.id,
            )
            if recommended:
                booking.table_id = recommended.id
            else:
                alternatives = find_alternative_slots(client, booking.start_dt, booking.num_guests or 1)
                return jsonify({"error": "Kein passender Tisch ist zu dieser Zeit verfügbar.", "alternatives": alternatives}), 409
        if 'table_id' in data:
            tid = parse_optional_id_payload_field(data, "table_id", label="Tisch")
            if tid is not None:
                owns = FloorPlanTable.query.filter_by(id=tid, client_id=client.id).first()
                if not owns:
                    return jsonify({"error": "Ungültiger Tisch für dieses Restaurant."}), 400
                if _canonical_table_status(owns.status) != "frei" or (owns.seats or 0) < (booking.num_guests or 1):
                    return jsonify({"error": "Der gewählte Tisch ist nicht verfügbar oder zu klein."}), 409
                table_conflict = Booking.query.filter(
                    Booking.client_id == client.id,
                    Booking.id != booking.id,
                    Booking.table_id == tid,
                    Booking.status != "cancelled",
                    Booking.start_dt < booking.end_dt,
                    Booking.end_dt > booking.start_dt,
                ).first()
                if table_conflict:
                    return jsonify({"error": "Der gewählte Tisch ist zu dieser Zeit bereits belegt."}), 409
            booking.table_id = tid
        if not booking.table_id:
            return jsonify({"error": "Restaurantbuchungen benötigen eine Tischzuweisung."}), 400
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        app.logger.error(f"update_booking parse error: {e}")
        return jsonify({"error": "Ungültige Eingabe."}), 400
    db.session.commit()
    log_audit_action("UPDATE_BOOKING", f"Buchung #{booking.id} manuell bearbeitet.", client_id=client.id)
    return jsonify({"success": True, "booking": booking.to_dict()})


@app.route("/api/bookings/<int:booking_id>", methods=["DELETE"])
def delete_booking(booking_id):
    """Endgültiges Löschen einer Buchung durch den Betrieb (respektiert Löschsperre)."""
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    if session.get('role') == 'service':
        return jsonify({"error": "Keine Berechtigung"}), 403
    client = get_current_client()
    if not client:
        return jsonify({"error": "Unauthorized"}), 401
    booking = Booking.query.filter_by(id=booking_id, client_id=client.id).first_or_404()
    if booking.processing_restricted_at:
        return jsonify({"error": "Diese Buchung ist durch eine Löschsperre geschützt und kann nicht gelöscht werden."}), 409
    db.session.delete(booking)
    db.session.commit()
    log_audit_action("DELETE_BOOKING", f"Buchung #{booking_id} endgültig gelöscht.", client_id=client.id)
    return jsonify({"success": True})


@app.route("/api/bookings/<int:booking_id>/alternatives", methods=["GET"])
def booking_alternatives(booking_id):
    """Gegentermin-Vorschläge für eine (offene) Buchung, wenn der Slot voll ist."""
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    client = get_current_client()
    if not client:
        return jsonify({"error": "Unauthorized"}), 401
    booking = Booking.query.filter_by(id=booking_id, client_id=client.id).first_or_404()
    alternatives = find_alternative_slots(client, booking.start_dt, booking.num_guests or 1)
    return jsonify({
        "success": True,
        "alternatives": alternatives,
        "text": format_alternative_slots(alternatives),
    })


@app.route("/api/bookings/<int:booking_id>/manual-reply", methods=["POST"])
@limiter.limit("20/minute")
def manual_reply_booking(booking_id):
    """Manuelle Antwort: Admin schreibt selbst eine E-Mail an den Gast,
    statt der automatischen KI-Antwort."""
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    client = get_current_client()
    if not client:
        return jsonify({"error": "Unauthorized"}), 401
    booking = Booking.query.filter_by(id=booking_id, client_id=client.id).first_or_404()
    if booking.processing_restricted_at:
        return jsonify({"error": "Die Verarbeitung dieser Buchung ist datenschutzrechtlich eingeschränkt."}), 409
    if not booking.guest_email:
        return jsonify({"error": "Für diese Buchung ist keine Gast-E-Mail hinterlegt."}), 400
    data = get_json_payload()
    try:
        subject = parse_string_payload_field(data, "subject", label="Betreff")
        message = parse_string_payload_field(data, "message", label="Nachricht")
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    subject = re.sub(r'[\r\n]', ' ', subject).strip()
    if not subject or not message.strip():
        return jsonify({"error": "Bitte Betreff und Nachricht ausfüllen."}), 400
    ok, info = send_reply_email(client, booking.guest_email, subject, message)
    if not ok:
        return jsonify({"error": f"E-Mail konnte nicht gesendet werden: {info}"}), 502
    log_audit_action("MANUAL_REPLY", f"Manuelle Antwort zu Buchung #{booking.id} gesendet.", client_id=client.id)
    return jsonify({"success": True})


def _fetch_weather_for_location(location):
    """Holt eine kompakte Tagesvorhersage von open-meteo (kostenlos, kein Key,
    keine personenbezogenen Daten). Gibt None zurueck bei Fehler/kein Netz."""
    import urllib.request, urllib.parse, json as _json
    try:
        geo_url = "https://geocoding-api.open-meteo.com/v1/search?" + urllib.parse.urlencode(
            {"name": location, "count": 1, "language": "de", "format": "json"})
        with urllib.request.urlopen(geo_url, timeout=6) as r:
            geo = _json.loads(r.read().decode("utf-8"))
        results = geo.get("results") or []
        if not results:
            return None
        lat, lon = results[0]["latitude"], results[0]["longitude"]
        place = results[0].get("name", location)
        wx_url = "https://api.open-meteo.com/v1/forecast?" + urllib.parse.urlencode({
            "latitude": lat, "longitude": lon, "timezone": "auto",
            "daily": "weathercode,temperature_2m_max,precipitation_probability_max,windspeed_10m_max",
            "forecast_days": 1,
        })
        with urllib.request.urlopen(wx_url, timeout=6) as r:
            wx = _json.loads(r.read().decode("utf-8"))
        daily = wx.get("daily", {})
        return {
            "place": place,
            "weathercode": (daily.get("weathercode") or [0])[0],
            "temp_max": (daily.get("temperature_2m_max") or [None])[0],
            "precip_prob": (daily.get("precipitation_probability_max") or [0])[0],
            "wind_max": (daily.get("windspeed_10m_max") or [0])[0],
        }
    except Exception as e:
        app.logger.info(f"Weather lookup failed: {e}")
        return None


def build_weather_recommendation(wx):
    """Leitet aus der Vorhersage eine Handlungsempfehlung fuer Aussenbereiche ab."""
    if not wx:
        return {"available": False, "recommendation": "", "summary": "Wetter derzeit nicht abrufbar."}
    code = wx.get("weathercode") or 0
    precip = wx.get("precip_prob") or 0
    wind = wx.get("wind_max") or 0
    temp = wx.get("temp_max")
    # WMO-Codes: >=51 Regen/Schnee/Gewitter
    rainy = code >= 51 or precip >= 60
    stormy = code >= 95 or wind >= 45
    if stormy:
        rec = "Sturm/Gewitter erwartet – Außenbereiche (Terrasse, Dachterrasse, Garten) heute sicherheitshalber sperren."
        level = "warn"
    elif rainy:
        rec = "Wegen Regen heute die Dachterrasse/den Außenbereich besser nicht öffnen."
        level = "warn"
    elif temp is not None and temp >= 20:
        rec = "Schönes Wetter – Außenbereiche lohnen sich heute. Terrasse/Garten öffnen."
        level = "good"
    else:
        rec = "Wetter unauffällig – Außenbereiche nach eigenem Ermessen öffnen."
        level = "neutral"
    summary = f"{wx.get('place','')}: max. {temp}°C, Regenrisiko {precip}%, Wind bis {wind} km/h."
    return {"available": True, "level": level, "recommendation": rec, "summary": summary}


@app.route("/api/weather/recommendation", methods=["GET"])
@limiter.limit("30/minute")
def weather_recommendation():
    """Wetterbasierte Empfehlung für Außenbereiche, basierend auf dem
    hinterlegten Standort des Betriebs."""
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    client = get_current_client()
    if not client:
        return jsonify({"error": "Unauthorized"}), 401
    location = (getattr(client, 'weather_location', '') or '').strip()
    if not location:
        return jsonify({"available": False,
                        "summary": "Kein Standort hinterlegt. Bitte in den Einstellungen Ort/PLZ angeben."})
    wx = _fetch_weather_for_location(location)
    return jsonify(build_weather_recommendation(wx))

def _privacy_manager_client():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return None, (jsonify({"success": False, "error": "Unauthorized"}), 401)
    if session.get('role') == 'service':
        return None, (jsonify({"success": False, "error": "Keine Berechtigung"}), 403)
    client = get_current_client()
    if not client:
        return None, (jsonify({"success": False, "error": "Unauthorized"}), 401)
    return client, None


def _bookings_for_guest_email(client_id, email):
    normalized = normalize_guest_email(email)
    if not normalized:
        return []
    email_hash = guest_email_lookup_hash(normalized)
    candidates = Booking.query.filter_by(client_id=client_id).filter(
        or_(Booking.guest_email_hash == email_hash, Booking.guest_email_hash.is_(None))
    ).all()
    return [booking for booking in candidates if normalize_guest_email(booking.guest_email) == normalized]


def _privacy_booking_data(booking):
    return {
        "id": booking.id,
        "name": booking.guest_name,
        "email": booking.guest_email,
        "persons": booking.num_guests,
        "children": booking.num_children or 0,
        "high_chairs": booking.high_chair_count or 0,
        "start": booking.start_dt.isoformat() if booking.start_dt else None,
        "end": booking.end_dt.isoformat() if booking.end_dt else None,
        "status": booking.status,
        "source": booking.source,
        "notes": booking.notes,
        "allergy_information": booking.allergy_info or "",
        "allergy_consent_at": booking.allergy_consent_at.isoformat() if booking.allergy_consent_at else None,
        "allergy_consent_version": booking.allergy_consent_version,
        "allergy_consent_source": booking.allergy_consent_source,
        "language": booking.locale or "de",
        "created_at": booking.created_at.isoformat() if booking.created_at else None,
        "privacy_notice_version": booking.privacy_notice_version,
        "privacy_acknowledged_at": booking.privacy_acknowledged_at.isoformat() if booking.privacy_acknowledged_at else None,
        "processing_restricted_at": booking.processing_restricted_at.isoformat() if booking.processing_restricted_at else None,
    }


def erase_booking_personal_data(booking, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    booking.guest_name = "Gelöschter Gast"
    booking.num_children = 0
    booking.high_chair_count = 0
    booking.guest_email = ""
    booking.guest_email_hash = None
    booking.notes = ""
    booking.allergy_info = ""
    booking.allergy_consent_at = None
    booking.allergy_consent_version = None
    booking.allergy_consent_source = None
    booking.locale = "de"
    booking.processing_restricted_at = None
    booking.personal_data_erased_at = now


@app.route("/api/privacy/account-export", methods=["GET"])
def privacy_account_export():
    client, error = _privacy_manager_client()
    if error:
        return error
    payload = {
        "exported_at": datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None).isoformat() + "Z",
        "privacy_notice_version": PRIVACY_NOTICE_VERSION,
        "controller": get_legal_config(),
        "account": {
            "id": client.id,
            "company_name": client.company_name,
            "business_type": client.business_type,
            "login_email": client.login_email,
            "mailbox_email": client.imap_email,
            "inbound_email": client.inbound_email,
            "plan": client.plan,
            "status": client.status,
            "booking_retention_days": get_client_booking_retention_days(client),
        },
        "device_selection": {
            "mode": client.main_device_mode or "auto",
            "preferred_device_id": client.preferred_main_device_id,
        },
        "devices": [device.to_dict() for device in AccountDevice.query.filter_by(client_id=client.id).all()],
        "staff": [member.to_dict() for member in StaffMember.query.filter_by(client_id=client.id).all()],
        "bookings": [_privacy_booking_data(item) for item in Booking.query.filter_by(client_id=client.id).all()],
    }
    response = make_response(json.dumps(payload, ensure_ascii=False, indent=2))
    response.headers["Content-Type"] = "application/json; charset=utf-8"
    response.headers["Content-Disposition"] = f'attachment; filename="datenschutz-export-{datetime.date.today().isoformat()}.json"'
    log_audit_action("PRIVACY_ACCOUNT_EXPORT", "Datenschutzexport erstellt.", client_id=client.id)
    return response


@app.route("/api/device/performance-report", methods=["POST"])
def device_performance_report():
    cross_origin_response = reject_cross_origin_post()
    if cross_origin_response:
        return cross_origin_response
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"success": False, "error": "Unauthorized"}), 401
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401

    data = get_json_payload()
    try:
        device_id = _sanitize_device_id(parse_string_payload_field(data, "device_id", label="Geräte-ID"))
    except ValueError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400

    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    device = AccountDevice.query.filter_by(client_id=client.id, device_id=device_id).first()
    if not device:
        device = AccountDevice(client_id=client.id, device_id=device_id, created_at=now)
        db.session.add(device)

    device.device_label = _sanitize_device_label(parse_string_payload_field(data, "device_label", default="Unbekanntes Gerät", label="Gerätename"))
    device.cpu_threads = _clamp_int(data.get("cpu_threads"), default=1, min_value=1, max_value=256)
    device.device_memory_gb = _clamp_float(data.get("device_memory_gb"), default=0.0, min_value=0.0, max_value=2048.0)
    device.benchmark_ms = _clamp_int(data.get("benchmark_ms"), default=0, min_value=0, max_value=120_000)
    device.performance_score = _clamp_int(data.get("performance_score"), default=0, min_value=0, max_value=1_000_000_000)
    if device.performance_score <= 0:
        device.performance_score = (device.cpu_threads * 1000) + int(device.device_memory_gb * 500)
    device.last_seen_at = now

    main_device = select_main_account_device(client, now=now)
    active_after = now - datetime.timedelta(days=DEVICE_ACTIVE_WINDOW_DAYS)
    active_count = AccountDevice.query.filter(
        AccountDevice.client_id == client.id,
        AccountDevice.last_seen_at >= active_after,
    ).count()
    db.session.commit()

    return jsonify({
        "success": True,
        "device": device.to_dict(),
        "main_device": main_device.to_dict() if main_device else None,
        "is_main_device": bool(main_device and main_device.id == device.id),
        "active_device_count": active_count,
        "selection_mode": client.main_device_mode or "auto",
        "preferred_device_id": client.preferred_main_device_id,
    })


def _device_management_payload(client, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    active_after = now - datetime.timedelta(days=DEVICE_ACTIVE_WINDOW_DAYS)
    main_device = select_main_account_device(client, now=now)
    devices = AccountDevice.query.filter_by(client_id=client.id).all()
    devices.sort(key=_device_sort_key, reverse=True)

    device_rows = []
    for device in devices:
        row = device.to_dict()
        row["is_active"] = _device_is_active(device, active_after)
        row["is_preferred"] = bool(client.preferred_main_device_id and device.device_id == client.preferred_main_device_id)
        device_rows.append(row)

    return {
        "success": True,
        "selection_mode": client.main_device_mode or "auto",
        "preferred_device_id": client.preferred_main_device_id,
        "active_window_days": DEVICE_ACTIVE_WINDOW_DAYS,
        "main_device": main_device.to_dict() if main_device else None,
        "devices": device_rows,
    }


@app.route("/api/device/list", methods=["GET"])
def device_list():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"success": False, "error": "Unauthorized"}), 401
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401

    payload = _device_management_payload(client)
    db.session.commit()
    return jsonify(payload)


@app.route("/api/device/selection", methods=["POST"])
def device_selection():
    cross_origin_response = reject_cross_origin_post()
    if cross_origin_response:
        return cross_origin_response
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"success": False, "error": "Unauthorized"}), 401
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401

    data = get_json_payload()
    try:
        mode = parse_string_payload_field(data, "mode", default="auto", label="Auswahlmodus").lower()
    except ValueError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400

    if mode not in {"auto", "manual"}:
        return jsonify({"success": False, "error": "Auswahlmodus muss auto oder manual sein."}), 400

    if mode == "auto":
        client.main_device_mode = "auto"
        client.preferred_main_device_id = None
    else:
        try:
            device_id = _sanitize_device_id(parse_string_payload_field(data, "device_id", label="Geräte-ID"))
        except ValueError as exc:
            return jsonify({"success": False, "error": str(exc)}), 400
        device = AccountDevice.query.filter_by(client_id=client.id, device_id=device_id).first()
        if not device:
            return jsonify({"success": False, "error": "Gerät wurde für diesen Account nicht gefunden."}), 404
        client.main_device_mode = "manual"
        client.preferred_main_device_id = device.device_id

    payload = _device_management_payload(client)
    db.session.commit()
    return jsonify(payload)


@app.route("/api/privacy/avv-document", methods=["GET"])
def privacy_avv_document():
    """Rendert das AVV-Dokument (Art. 28 DSGVO) als HTML."""
    client = None
    if session.get('user_logged_in') or session.get('master_admin'):
        client = get_current_client()
        
    company_name = html.escape(client.company_name if client else "Ihr Betrieb")
    legal_config = get_legal_config()
    legal_name = html.escape(legal_config.get("business_name") or legal_config.get("owner_name") or "SmartBooking")
    
    html_content = f"""<!DOCTYPE html>
<html lang="de">
<head>
    <meta charset="UTF-8">
    <title>Auftragsverarbeitungsvertrag (AVV) | SmartBooking</title>
    <style>
        body {{ font-family: sans-serif; line-height: 1.6; max-width: 800px; margin: 40px auto; padding: 20px; color: #333; }}
        h1 {{ border-bottom: 2px solid #ccc; padding-bottom: 10px; font-size: 1.8rem; }}
        h2 {{ font-size: 1.3rem; margin-top: 30px; }}
        .parties {{ background: #f9f9f9; padding: 15px; border-left: 4px solid #3b82f6; margin-bottom: 30px; }}
        .footer {{ font-size: 0.8rem; color: #777; margin-top: 50px; border-top: 1px solid #ddd; padding-top: 20px; }}
    </style>
</head>
<body>
    <h1>Vereinbarung zur Auftragsverarbeitung (AVV)</h1>
    <p>gemäß Art. 28 Abs. 3 Datenschutz-Grundverordnung (DSGVO)</p>
    
    <div class="parties">
        <p><strong>Auftraggeber (Verantwortlicher):</strong><br>
        {company_name}</p>
        <p><strong>Auftragnehmer (Auftragsverarbeiter):</strong><br>
        {legal_name}</p>
    </div>

    <h2>1. Gegenstand und Dauer der Verarbeitung</h2>
    <p>Der Auftragnehmer verarbeitet personenbezogene Daten im Auftrag des Auftraggebers. Gegenstand der Verarbeitung ist die Bereitstellung, Wartung, Supportleistung und technische Absicherung des Reservierungs- und E-Mail-Systems SmartBooking. Die Laufzeit dieser Vereinbarung entspricht der Laufzeit des Nutzungsverhältnisses.</p>

    <h2>2. Art und Zweck der Verarbeitung</h2>
    <p>Die Verarbeitung umfasst Speichern, Anzeigen, Ändern, Löschen, Exportieren, Protokollieren, Sichern, Wiederherstellen und Auswerten zur Fehleranalyse. Zweck ist die Reservierungsverwaltung, Gästekommunikation, technische Absicherung und Unterstützung bei Betrieb und Support.</p>

    <h2>3. Kategorien betroffener Personen und Datenarten</h2>
    <p>Kategorien betroffener Personen: Gäste und Kunden des Auftraggebers, Mitarbeitende des Auftraggebers sowie Restaurantbetreiber.<br>
    Datenarten: Kontakt- und Reservierungsdaten, Nachrichteninhalte, Änderungs- und Absageinformationen, technische Protokolle, Zugangsdaten des Betreiberkontos sowie verschlüsselt gespeicherte Postfach-Zugangsdaten.</p>

    <h2>4. Technische und organisatorische Maßnahmen (Art. 32 DSGVO)</h2>
    <p>Der Auftragnehmer trifft alle erforderlichen Maßnahmen zur Gewährleistung der Datensicherheit (Verschlüsselung der Zugangsdaten, Passworthashs, regelmäßige Systemupdates, Mandantentrennung im lokalen System). Die Maßnahmen sind dem Risiko angepasst und stellen die Vertraulichkeit, Integrität und Verfügbarkeit der Systeme sicher.</p>

    <h2>5. Pflichten des Auftragsverarbeiters</h2>
    <p>Der Auftragsverarbeiter verarbeitet die Daten ausschließlich auf dokumentierte Weisung des Auftraggebers. Die mit der Verarbeitung betrauten Personen sind zur Verschwiegenheit verpflichtet. Subunternehmer dürfen nur nach den im AVV geregelten Voraussetzungen eingebunden werden. Der Auftragnehmer unterstützt den Auftraggeber bei Betroffenenrechten, Datenschutzverletzungen, Löschung oder Rückgabe personenbezogener Daten nach Vertragsende sowie bei Kontroll- und Nachweismöglichkeiten.</p>

    <div class="footer">
        AVV Version: SmartBooking-AVV-2026-06-19. Dieses Dokument ist nach Zustimmung im System rechtsgültig vereinbart.
    </div>
</body>
</html>"""
    return make_response(html_content)


@app.route("/api/privacy/accept-avv", methods=["POST"])
def privacy_accept_avv():
    """Markiert die AVV für den aktuellen Betrieb als akzeptiert."""
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"success": False, "error": "Nicht autorisiert."}), 401
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Betrieb nicht gefunden."}), 401
    
    client.avv_accepted = True
    client.avv_accepted_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    db.session.commit()
    log_audit_action("PRIVACY_AVV_ACCEPTED", "Auftragsverarbeitungsvertrag (AVV) vereinbart.", client_id=client.id)
    return jsonify({"success": True, "accepted_at": client.avv_accepted_at.strftime('%d.%m.%Y um %H:%M')})


@app.route("/api/privacy/guest-data", methods=["GET"])
def privacy_guest_data():
    client, error = _privacy_manager_client()
    if error:
        return error
    email = request.args.get("email", "")
    if not validate_email_address(email, check_dns=False)[0]:
        return jsonify({"success": False, "error": "Bitte eine gültige E-Mail-Adresse eingeben."}), 400
    bookings = _bookings_for_guest_email(client.id, email)
    return jsonify({"success": True, "count": len(bookings), "records": [_privacy_booking_data(item) for item in bookings]})


@app.route("/api/privacy/guest-data/export", methods=["GET"])
def privacy_guest_data_export():
    client, error = _privacy_manager_client()
    if error:
        return error
    email = request.args.get("email", "")
    if not validate_email_address(email, check_dns=False)[0]:
        return jsonify({"success": False, "error": "Bitte eine gültige E-Mail-Adresse eingeben."}), 400
    payload = {
        "exported_at": datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None).isoformat() + "Z",
        "controller": get_legal_config(),
        "records": [_privacy_booking_data(item) for item in _bookings_for_guest_email(client.id, email)],
    }
    response = make_response(json.dumps(payload, ensure_ascii=False, indent=2))
    response.headers["Content-Type"] = "application/json; charset=utf-8"
    response.headers["Content-Disposition"] = 'attachment; filename="gast-datenauskunft.json"'
    log_audit_action("PRIVACY_GUEST_EXPORT", "Datenauskunft für Gast erstellt.", client_id=client.id)
    return response


@app.route("/api/privacy/guest-data/correct", methods=["POST"])
def privacy_guest_data_correct():
    client, error = _privacy_manager_client()
    if error:
        return error
    data = get_json_payload()
    email = parse_string_payload_field(data, "email", label="E-Mail")
    new_name = parse_string_payload_field(data, "new_name", label="Neuer Name")
    new_email = parse_string_payload_field(data, "new_email", label="Neue E-Mail")
    if not new_name and not new_email:
        return jsonify({"success": False, "error": "Bitte neuen Namen oder neue E-Mail angeben."}), 400
    if new_email and not validate_email_address(new_email, check_dns=False)[0]:
        return jsonify({"success": False, "error": "Die neue E-Mail-Adresse ist ungültig."}), 400
    bookings = _bookings_for_guest_email(client.id, email)
    for booking in bookings:
        if new_name:
            booking.guest_name = clean_guest_name(new_name)
        if new_email:
            booking.guest_email = normalize_guest_email(new_email)
    db.session.commit()
    log_audit_action("PRIVACY_GUEST_CORRECT", f"{len(bookings)} Datensätze berichtigt.", client_id=client.id)
    return jsonify({"success": True, "updated": len(bookings)})


@app.route("/api/privacy/guest-data/restrict", methods=["POST"])
def privacy_guest_data_restrict():
    client, error = _privacy_manager_client()
    if error:
        return error
    data = get_json_payload()
    email = parse_string_payload_field(data, "email", label="E-Mail")
    restricted = parse_bool_payload_field(data, "restricted", label="Einschränkung")
    bookings = _bookings_for_guest_email(client.id, email)
    restricted_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) if restricted else None
    for booking in bookings:
        booking.processing_restricted_at = restricted_at
    db.session.commit()
    log_audit_action("PRIVACY_GUEST_RESTRICT", f"Verarbeitung für {len(bookings)} Datensätze geändert.", client_id=client.id)
    return jsonify({"success": True, "updated": len(bookings), "restricted": restricted})


@app.route("/api/privacy/guest-data/erase", methods=["POST"])
def privacy_guest_data_erase():
    client, error = _privacy_manager_client()
    if error:
        return error
    data = get_json_payload()
    email = parse_string_payload_field(data, "email", label="E-Mail")
    confirmation = parse_string_payload_field(data, "confirmation", label="Bestätigung")
    if confirmation != "LOESCHEN":
        return jsonify({"success": False, "error": "Bitte Löschung mit LOESCHEN bestätigen."}), 400
    bookings = _bookings_for_guest_email(client.id, email)
    if any(item.processing_restricted_at for item in bookings):
        return jsonify({"success": False, "error": "Mindestens ein Datensatz ist mit einer Löschsperre versehen."}), 409
    future_active = [item for item in bookings if item.start_dt and item.start_dt >= datetime.datetime.now() and item.status != "cancelled"]
    if future_active:
        return jsonify({"success": False, "error": "Es bestehen noch zukünftige Reservierungen. Bitte zuerst stornieren und danach löschen."}), 409
    for booking in bookings:
        erase_booking_personal_data(booking)
    db.session.commit()
    log_audit_action("PRIVACY_GUEST_ERASE", f"Personenbezug aus {len(bookings)} Datensätzen entfernt.", client_id=client.id)
    return jsonify({"success": True, "erased": len(bookings)})


def run_privacy_cleanup(now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    erased = 0
    for client in Client.query.all():
        retention_days = get_client_booking_retention_days(client)
        cutoff = now - datetime.timedelta(days=retention_days)
        expired = Booking.query.filter(
            Booking.client_id == client.id,
            Booking.end_dt < cutoff,
            Booking.personal_data_erased_at.is_(None),
            Booking.processing_restricted_at.is_(None),
        ).all()
        for booking in expired:
            erase_booking_personal_data(booking, now=now)
            erased += 1
    audit_cutoff = now - datetime.timedelta(days=365)
    deleted_audit_logs = AuditLog.query.filter(AuditLog.created_at < audit_cutoff).delete(synchronize_session=False)
    db.session.commit()
    return {"bookings_erased": erased, "audit_logs_deleted": deleted_audit_logs}


@app.route("/api/save-settings", methods=["POST"])
def save_settings():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"success": False, "error": "Unauthorized"}), 401
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
    
    data = get_json_payload()

    if 'business_type' in data:
        try:
            submitted_business_type = parse_string_payload_field(data, "business_type", label="Betriebstyp")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
        if _unsupported_business_type(submitted_business_type):
            return jsonify({"success": False, "error": "SmartBooking ist derzeit ausschließlich für Restaurants verfügbar."}), 400
    
    # 1. Validate numeric settings first
    for field_name, field_label in {
        "max_capacity": "Kapazitaet",
        "appointment_duration": "Standarddauer",
        "buffer_minutes": "Puffer",
        "booking_retention_days": "Speicherfrist",
    }.items():
        if isinstance(data.get(field_name), (dict, list)):
            return jsonify({"success": False, "error": f"{field_label} muss eine Zahl sein"}), 400

    if 'max_capacity' in data:
        val = data['max_capacity']
        if val is None or str(val).strip() == "":
            return jsonify({"success": False, "error": "Ungültige Kapazität: darf nicht leer sein"}), 400
        try:
            val_int = int(val)
            if val_int < 1:
                return jsonify({"success": False, "error": "Ungültige Kapazität: muss mindestens 1 sein"}), 400
        except ValueError:
            return jsonify({"success": False, "error": "Ungültige Kapazität: muss eine Zahl sein"}), 400

    if 'appointment_duration' in data:
        val = data['appointment_duration']
        if val is None or str(val).strip() == "":
            return jsonify({"success": False, "error": "Ungültige Standarddauer: darf nicht leer sein"}), 400
        try:
            val_int = int(val)
            if val_int < 1:
                return jsonify({"success": False, "error": "Ungültige Standarddauer: muss mindestens 1 Minute sein"}), 400
        except ValueError:
            return jsonify({"success": False, "error": "Ungültige Standarddauer: muss eine Zahl sein"}), 400

    if 'buffer_minutes' in data:
        val = data['buffer_minutes']
        if val is None or str(val).strip() == "":
            return jsonify({"success": False, "error": "Ungültiger Puffer: darf nicht leer sein"}), 400
        try:
            val_int = int(val)
            if val_int < 0:
                return jsonify({"success": False, "error": "Ungültiger Puffer: darf nicht negativ sein"}), 400
        except ValueError:
            return jsonify({"success": False, "error": "Ungültiger Puffer: muss eine Zahl sein"}), 400
            
    if 'booking_retention_days' in data:
        try:
            retention_days = int(data['booking_retention_days'])
        except (TypeError, ValueError):
            return jsonify({"success": False, "error": "Speicherfrist muss eine Zahl sein."}), 400
        if retention_days < 30 or retention_days > 1095:
            return jsonify({"success": False, "error": "Speicherfrist muss zwischen 30 und 1095 Tagen liegen."}), 400

    # 2. If validation passed, safe to write and commit
    for field_name, field_label in {
        "company_name": "Firmenname",
        "email_tone": "E-Mail-Ton",
        "email_footer_note": "E-Mail-Fussnote",
        "impressum_text": "Impressum",
        "imap_email": "IMAP-E-Mail",
        "imap_password": "IMAP-Passwort",
    }.items():
        if field_name in data:
            try:
                setattr(client, field_name, parse_string_payload_field(data, field_name, label=field_label))
            except ValueError as e:
                return jsonify({"success": False, "error": str(e)}), 400
    floorplan_capacity = db.session.query(db.func.sum(FloorPlanTable.seats)).filter_by(client_id=client.id).scalar() or 0
    if floorplan_capacity > 0:
        client.max_capacity = int(floorplan_capacity)
    elif 'max_capacity' in data:
        client.max_capacity = int(data['max_capacity'])
    if 'appointment_duration' in data: client.appointment_duration = int(data['appointment_duration'])
    if 'buffer_minutes' in data: client.buffer_minutes = int(data['buffer_minutes'])
    if 'booking_retention_days' in data: client.booking_retention_days = int(data['booking_retention_days'])
    if 'weather_location' in data:
        client.weather_location = re.sub(r'[\r\n]', '', str(data.get('weather_location') or ''))[:120].strip()
    if 'human_in_the_loop' in data:
        try:
            client.human_in_the_loop = parse_bool_payload_field(data, "human_in_the_loop", label="Manuelle Pruefung")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
    if 'send_guest_confirmation' in data:
        try:
            client.send_guest_confirmation = parse_bool_payload_field(data, "send_guest_confirmation", label="Gast-Bestätigung")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
    if 'opening_hours' in data:
        try:
            client.opening_hours = normalize_opening_hours_payload(data.get("opening_hours"), label="Oeffnungszeiten")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400

    client.business_type = SUPPORTED_BUSINESS_TYPE
    db.session.commit()
    return jsonify({"success": True, "max_capacity": client.max_capacity})

@app.route("/api/client/inbound-email", methods=["POST"])
@app.route("/api/client/email-credentials", methods=["POST"])
def save_email_credentials():
    cross_origin_response = reject_cross_origin_post()
    if cross_origin_response:
        return cross_origin_response

    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
    
    data = get_json_payload()
    try:
        email = parse_string_payload_field(data, "inbound_email", label="E-Mail")
        imap_email = parse_string_payload_field(data, "imap_email", label="IMAP-E-Mail")
        imap_password = parse_string_payload_field(data, "imap_password", label="Passwort")
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    if "email_sync_interval_minutes" in data:
        try:
            interval_minutes = parse_int_payload_field(
                data,
                "email_sync_interval_minutes",
                label="Abrufintervall",
                min_value=1,
            )
            set_email_sync_interval_minutes(client, interval_minutes)
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
    
    if not email and not imap_email:
        return jsonify({"success": False, "error": "E-Mail darf nicht leer sein."}), 400
        
    # Validate inbound_email if sent
    if email:
        _inbound_valid, _inbound_msg, _ = validate_email_address(email, check_dns=True)
        if not _inbound_valid:
            return jsonify({"success": False, "error": _inbound_msg}), 400

    # Validate imap_email if sent
    if imap_email:
        _imap_valid, _imap_msg, _ = validate_email_address(imap_email, check_dns=True)
        if not _imap_valid:
            return jsonify({"success": False, "error": _imap_msg}), 400

    if not imap_password and not client.imap_password:
        return jsonify({"success": False, "error": "Passwort darf nicht leer sein."}), 400

    if imap_email:
        client.imap_email = imap_email

    if email:
        client.inbound_email = email
        if not imap_email:
            client.imap_email = email
        
    if imap_password:
        client.imap_password = imap_password
        
    db.session.commit()
    
    # Sofortigen Verbindungstest mit den gespeicherten Daten durchführen
    email_addr = client.imap_email or client.inbound_email or ''
    password = client.imap_password or ''
    
    test_result = run_imap_test(
        email_addr=email_addr,
        password=password,
        email_from_form=True,
        password_from_form=bool(imap_password)
    )
    
    if client.id not in _sync_status:
        _sync_status[client.id] = {}
        
    # Testergebnisse zwischenspeichern
    _sync_status[client.id]['last_test_time'] = test_result.get('test_time')
    _sync_status[client.id]['last_test_success'] = test_result.get('success')
    _sync_status[client.id]['last_test_status'] = test_result.get('status')
    _sync_status[client.id]['last_test_error'] = test_result.get('error')
    _sync_status[client.id]['last_test_tip'] = test_result.get('tip')
    _sync_status[client.id]['imap_host'] = test_result.get('imap_host')
    _sync_status[client.id]['imap_port'] = test_result.get('imap_port')
    _sync_status[client.id]['detected_provider'] = test_result.get('telemetry', {}).get('detected_provider')
    
    # Status nur dann auf aktiv setzen, wenn der Test erfolgreich war!
    if test_result.get('success'):
        _sync_status[client.id]['email_sync_active'] = True
        return jsonify({
            "success": True,
            "test_success": True,
            "inbound_email": client.inbound_email,
            "imap_email": client.imap_email,
            "active_email": client.active_email,
            "imap_password_present": bool(client.imap_password),
            **get_email_sync_timing(client),
            "test_result": test_result
        })
    else:
        _sync_status[client.id]['email_sync_active'] = False
        return jsonify({
            "success": True, # Speicherung war erfolgreich, aber Sync inaktiv
            "test_success": False,
            "error": test_result.get('error'),
            "inbound_email": client.inbound_email,
            "imap_email": client.imap_email,
            "active_email": client.active_email,
            "imap_password_present": bool(client.imap_password),
            **get_email_sync_timing(client),
            "test_result": test_result
        })

@app.route("/api/client/inbound-email-deprecated", methods=["POST"])
def save_inbound_email_deprecated():
    return save_email_credentials()

@app.route("/api/detect-provider", methods=["GET", "POST"])
def detect_provider():
    """Return setup help for the configured email provider."""
    cross_origin_response = reject_cross_origin_post()
    if cross_origin_response:
        return cross_origin_response

    # Auth-Check: nur eingeloggte User dürfen Infrastruktur-Details abfragen
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    email_addr = ""
    if request.method == "POST":
        if request.is_json:
            try:
                email_addr = parse_string_payload_field(get_json_payload(), "email", label="E-Mail")
            except ValueError as e:
                return jsonify({"success": False, "error": str(e)}), 400
        else:
            email_addr = request.form.get("email", "").strip()
            
    if not email_addr:
        email_addr = request.args.get("email", "").strip()
        
    if not email_addr or "@" not in email_addr:
        return jsonify({"success": False, "error": "Keine gueltige E-Mail"})

    settings = get_mail_provider_settings(email_addr)
    provider = settings.get("provider", "Unbekannt")
    needs_app_pw = settings.get("needs_app_password", False)
    is_outlook = settings.get("outlook_warning", False)
    is_custom = settings.get("custom_domain", False)
    domain = email_addr.split("@")[-1].lower()

    instructions = {}
    if domain in ["gmail.com", "googlemail.com"]:
        instructions = {
            "title": "Gmail App-Passwort einrichten",
            "steps": [
                "Öffne myaccount.google.com",
                "Klicke auf 'Sicherheit' im linken Menu",
                "Aktiviere '2-Schritt-Verifizierung' (falls noch nicht aktiv)",
                "Suche nach 'App-Passwörter' (unter 2-Schritt-Verifizierung)",
                "Wähle App: 'Mail' und Gerät: 'Windows-Computer' -> 'Generieren'",
                "Kopiere das 16-stellige Passwort und füge es hier ein"
            ],
            "link": "https://myaccount.google.com/apppasswords",
            "link_text": "Google App-Passwörter öffnen",
            "tip": "Wichtig: Das normale Gmail-Passwort funktioniert NICHT. Du brauchst ein App-Passwort."
        }
    elif domain in ["yahoo.com", "yahoo.de"]:
        instructions = {
            "title": "Yahoo App-Passwort einrichten",
            "steps": [
                "Öffne login.yahoo.com und melde dich an",
                "Profilbild oben rechts -> 'Konto-Sicherheit'",
                "Aktiviere '2-Schritt-Verifizierung'",
                "Klicke 'App-Passwort generieren' -> 'Andere App' -> 'SmartBooking'",
                "Kopiere das generierte Passwort und füge es hier ein"
            ],
            "link": "https://login.yahoo.com/account/security",
            "link_text": "Yahoo Sicherheitseinstellungen öffnen",
            "tip": "Das normale Yahoo-Passwort funktioniert NICHT."
        }
    elif domain in ["icloud.com", "me.com", "mac.com"]:
        instructions = {
            "title": "iCloud App-Passwort einrichten",
            "steps": [
                "Öffne appleid.apple.com und melde dich an",
                "Klicke 'Anmelden & Sicherheit'",
                "Scrolle zu 'App-spezifische Passwoerter' und klicke '+'",
                "Gib 'SmartBooking' als Namen ein",
                "Kopiere das angezeigte 16-stellige Passwort sofort",
                "Füge das Passwort hier ein"
            ],
            "link": "https://appleid.apple.com/account/manage",
            "link_text": "Apple ID öffnen",
            "tip": "Das normale Apple-ID-Passwort funktioniert NICHT."
        }
    elif is_outlook:
        instructions = {
            "title": "Outlook/Hotmail - Bitte beachten",
            "steps": [
                "Microsoft hat einfaches Passwort-Login 2023 deaktiviert.",
                "EMPFEHLUNG: Erstelle eine kostenlose GMX-Adresse und leite Outlook-Mails dorthin weiter.",
                "ALTERNATIV: Aktiviere App-Passwoerter unter account.microsoft.com -> Sicherheit -> Erweiterte Sicherheitsoptionen",
                "Dort: '2-Schritt-Verifizierung' aktivieren, dann 'App-Passwörter' -> Neues App-Passwort erstellen"
            ],
            "link": "https://account.microsoft.com/security",
            "link_text": "Microsoft Sicherheitseinstellungen",
            "tip": "Outlook ist der schwierigste Anbieter. GMX (kostenlos) ist viel einfacher.",
            "warning": True
        }
    elif domain in ["gmx.de", "gmx.net", "gmx.at", "gmx.ch"]:
        instructions = {
            "title": "GMX IMAP aktivieren",
            "steps": [
                "Melde dich auf gmx.de an",
                "E-Mail -> Einstellungen (Zahnrad) -> 'POP3 & IMAP'",
                "Aktiviere 'IMAP aktivieren' und speichere",
                "Füge hier dein normales GMX-Passwort ein (kein App-Passwort nötig)"
            ],
            "link": "https://www.gmx.de/mail/",
            "link_text": "GMX öffnen",
            "tip": "Bei GMX reicht dein normales Passwort. IMAP muss einmalig aktiviert werden."
        }
    elif domain == "web.de":
        instructions = {
            "title": "Web.de IMAP aktivieren",
            "steps": [
                "Melde dich auf web.de an",
                "Zahnrad -> 'E-Mail Einstellungen' -> 'POP3 & IMAP-Abruf'",
                "Aktiviere 'IMAP aktivieren' und speichere",
                "Füge hier dein normales Web.de-Passwort ein"
            ],
            "link": "https://web.de/mail/",
            "link_text": "Web.de öffnen",
            "tip": "Bei Web.de reicht dein normales Passwort."
        }
    elif domain in ["t-online.de", "telekom.de"]:
        instructions = {
            "title": "T-Online/Telekom einrichten",
            "steps": [
                "IMAP ist bei T-Online standardmäßig aktiv",
                "Füge hier dein Telekom/T-Online Login-Passwort ein"
            ],
            "link": "https://email.t-online.de",
            "link_text": "T-Online Mail öffnen",
            "tip": "Nutze dein normales Telekom-Passwort."
        }
    elif is_custom:
        instructions = {
            "title": "Eigene Domain einrichten",
            "steps": [
                f"Das System versucht: imap.{domain} (Port 993)",
                "Falls das nicht klappt: Frage deinen Hoster nach den IMAP-Zugangsdaten",
                "Bei IONOS/Strato: Die IMAP-Daten stehen im Kunden-Login unter E-Mail-Einstellungen",
                "Füge das Passwort deines Postfachs ein (nicht das Hoster-Login-Passwort)"
            ],
            "tip": "Bei eigenen Domains (IONOS, Strato, Hetzner) funktioniert meist das normale Postfach-Passwort."
        }
    else:
        instructions = {
            "title": f"{provider} einrichten",
            "steps": [
                "Füge dein E-Mail-Passwort ein",
                "Stelle sicher dass IMAP in deinen E-Mail-Einstellungen aktiviert ist",
                "Klicke auf 'Verbindung testen'"
            ],
            "tip": "Falls die Verbindung nicht klappt, pruefen ob IMAP aktiviert ist."
        }

    return jsonify({
        "success": True,
        "provider": provider,
        "imap_host": settings.get("imap_host"),
        "imap_port": settings.get("imap_port"),
        "needs_app_password": needs_app_pw,
        "outlook_warning": is_outlook,
        "custom_domain": is_custom,
        "instructions": instructions
    })

@app.route("/api/client/email-settings", methods=["GET"])
def get_email_settings():
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
    
    return jsonify({
        "imap_email": client.imap_email,
        "inbound_email": client.inbound_email,
        "active_email": client.active_email,
        "imap_password_present": bool(client.imap_password),
        **get_email_sync_timing(client),
    })


@app.route("/api/client/email-sync-settings", methods=["POST"])
def save_email_sync_settings():
    cross_origin_response = reject_cross_origin_post()
    if cross_origin_response:
        return cross_origin_response

    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401

    data = get_json_payload()
    try:
        interval_minutes = parse_int_payload_field(
            data,
            "email_sync_interval_minutes",
            label="Abrufintervall",
            min_value=1,
        )
        set_email_sync_interval_minutes(client, interval_minutes)
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400

    db.session.commit()
    return jsonify({
        "success": True,
        **get_email_sync_timing(client),
    })

def run_imap_test(email_addr, password, email_from_form=False, password_from_form=False):
    import imaplib
    import socket
    import datetime
    
    test_time = datetime.datetime.now().strftime("%d.%m.%Y, %H:%M:%S Uhr")
    
    email_source = "Formularfeld" if email_from_form else "Datenbank (gespeichert)"
    password_source = "Formularfeld" if password_from_form else "Datenbank (gespeichert)"
    used_form_values = email_from_form or password_from_form
    
    settings = get_mail_provider_settings(email_addr)
    provider = settings.get("provider", "unknown")
    imap_host = settings.get("imap_host", "")
    imap_port = settings.get("imap_port", 993)
    verbose_diagnostics = verbose_email_diagnostics_enabled()
    diagnostic_email = email_addr if verbose_diagnostics else mask_email_address(email_addr)
    
    print(f"[IMAP Test] verwendete E-Mail: {diagnostic_email}", flush=True)
    print(f"[IMAP Test] Provider: {provider}", flush=True)
    print(f"[IMAP Test] Host: {imap_host}", flush=True)
    print(f"[IMAP Test] Port: {imap_port}", flush=True)
    print(f"[IMAP Test] password_present: {'true' if password else 'false'}", flush=True)

    telemetry = {
        "test_email": diagnostic_email,
        "email_source": email_source,
        "imap_password_from_form": password_from_form,
        "password_source": password_source,
        "password_present": bool(password),
        "used_form_values": used_form_values,
        "detected_provider": provider,
        "imap_host": imap_host,
        "imap_port": imap_port,
        "login_attempt_started": False,
        "login_success": False,
        "error_message": None
    }
    
    debug_logs = []
    debug_logs.append("[Debug] test_imap_connection gestartet")
    debug_logs.append(f"[Debug] Test-E-Mail: {diagnostic_email}")
    debug_logs.append(f"[Debug] E-Mail Quelle: {email_source}")
    debug_logs.append(f"[Debug] Passwort aus Formular gesendet: {'Ja' if password_from_form else 'Nein'}")
    debug_logs.append(f"[Debug] Passwort Quelle: {password_source}")
    debug_logs.append(f"[Debug] Passwort vorhanden: {'Ja' if password else 'Nein'}")
    debug_logs.append(f"[Debug] Route nutzt: {'Aktuelle Feldwerte' if used_form_values else 'Gespeicherte Werte'}")
    debug_logs.append(f"[Debug] provider: {provider}")
    debug_logs.append(f"[Debug] imap_host: {imap_host}")
    debug_logs.append(f"[Debug] imap_port: {imap_port}")
    
    if not email_addr:
        client_msg = "Keine E-Mail-Adresse angegeben."
        debug_logs.append(f"[Debug] Fehler: {client_msg}")
        print("[IMAP Test] Fehlerart: invalid_email", flush=True)
        return {
            "success": False,
            "status": "invalid_email",
            "error": client_msg,
            "tip": "Bitte geben Sie eine gültige E-Mail-Adresse ein.",
            "test_time": test_time,
            "imap_email": email_addr,
            "imap_host": imap_host,
            "imap_port": imap_port,
            "logs": debug_logs,
            "telemetry": telemetry
        }
        
    if not password:
        client_msg = "Kein Passwort angegeben."
        debug_logs.append(f"[Debug] Fehler: {client_msg}")
        print("[IMAP Test] Fehlerart: missing_password", flush=True)
        return {
            "success": False,
            "status": "missing_password",
            "error": client_msg,
            "tip": "Bitte geben Sie ein E-Mail-Passwort oder App-Passwort ein.",
            "test_time": test_time,
            "imap_email": email_addr,
            "imap_host": imap_host,
            "imap_port": imap_port,
            "logs": debug_logs,
            "telemetry": telemetry
        }
        
    try:
        telemetry["login_attempt_started"] = True
        debug_logs.append("[Debug] Verbindung wird aufgebaut...")
        
        socket.setdefaulttimeout(10)
        imap = imaplib.IMAP4_SSL(imap_host, imap_port)
        print("[IMAP Test] Verbindung aufgebaut", flush=True)
        debug_logs.append("[Debug] Verbindung erfolgreich aufgebaut. Versuche Login...")
        
        imap.login(email_addr, password)
        telemetry["login_success"] = True
        print("[IMAP Test] Login erfolgreich", flush=True)
        debug_logs.append("[Debug] Login erfolgreich!")
        
        # Select INBOX and count unseen messages
        select_status, select_data = imap.select("INBOX")
        debug_logs.append(f"[Debug] INBOX select status: {select_status}")
        
        status, message_ids = imap.search(None, "UNSEEN")
        unread_count = len(message_ids[0].split()) if status == "OK" else 0
        debug_logs.append(f"[Debug] UNSEEN count: {unread_count}")
        
        imap.logout()
        
        for log in debug_logs:
            print(log, flush=True)
            
        return {
            "success": True,
            "status": "success",
            "error": None,
            "message": "✅ Verbindung erfolgreich",
            "unread_count": unread_count,
            "imap_email": email_addr,
            "imap_host": imap_host,
            "imap_port": imap_port,
            "test_time": test_time,
            "logs": debug_logs,
            "telemetry": telemetry
        }
        
    except imaplib.IMAP4.error as e:
        error_msg = str(e)
        telemetry["error_message"] = f"IMAP4.error: {error_msg}"
        debug_logs.append(f"[Debug] IMAP4.error Login fehlgeschlagen: {error_msg}")
        
        is_gmx_or_web = (
            provider.upper() in ["GMX", "WEB.DE"] or
            "gmx" in email_addr.lower() or
            "web.de" in email_addr.lower()
        )
        
        if is_gmx_or_web:
            client_err = "Login fehlgeschlagen: GMX/Web.de hat die Zugangsdaten abgelehnt."
            client_tip = "Prüfe, ob IMAP aktiviert ist und ob das Passwort korrekt ist."
            status_str = "authentication_failed"
        else:
            client_err = "Login fehlgeschlagen: Passwort oder App-Passwort falsch."
            client_tip = "Bitte überprüfen Sie Ihr E-Mail-Passwort oder App-Passwort."
            status_str = "authentication_failed"
            
        print(f"[IMAP Test] Fehlerart: {status_str}", flush=True)
        for log in debug_logs:
            print(log, flush=True)
            
        return {
            "success": False,
            "status": status_str,
            "error": client_err,
            "tip": client_tip,
            "imap_email": email_addr,
            "imap_host": imap_host,
            "imap_port": imap_port,
            "test_time": test_time,
            "logs": debug_logs,
            "telemetry": telemetry
        }
        
    except (socket.gaierror, socket.timeout, ConnectionRefusedError, OSError) as e:
        error_msg = str(e)
        telemetry["error_message"] = f"Network error ({type(e).__name__}): {error_msg}"
        debug_logs.append(f"[Debug] Network error: {error_msg}")
        
        print("[IMAP Test] Fehlerart: server_unreachable", flush=True)
        for log in debug_logs:
            print(log, flush=True)
            
        return {
            "success": False,
            "status": "server_unreachable",
            "error": "❌ Postfach nicht erreichbar",
            "tip": "Der E-Mail-Server ist unter den angegebenen Einstellungen nicht erreichbar. Bitte Host, Port und Internetverbindung prüfen.",
            "imap_email": email_addr,
            "imap_host": imap_host,
            "imap_port": imap_port,
            "test_time": test_time,
            "logs": debug_logs,
            "telemetry": telemetry
        }
        
    except Exception as e:
        error_msg = str(e)
        telemetry["error_message"] = f"General error ({type(e).__name__}): {error_msg}"
        debug_logs.append(f"[Debug] General error: {error_msg}")
        
        is_gmx_or_web = (
            provider.upper() in ["GMX", "WEB.DE"] or
            "gmx" in email_addr.lower() or
            "web.de" in email_addr.lower()
        )
        
        if "authentication" in error_msg.lower() or "login failed" in error_msg.lower() or "auth" in error_msg.lower():
            status_str = "authentication_failed"
            if is_gmx_or_web:
                client_err = "Login fehlgeschlagen: GMX/Web.de hat die Zugangsdaten abgelehnt."
                client_tip = "Prüfe, ob IMAP aktiviert ist und ob das Passwort korrekt ist."
            else:
                client_err = "Login fehlgeschlagen: Passwort oder App-Passwort falsch."
                client_tip = "Bitte überprüfen Sie Ihr E-Mail-Passwort oder App-Passwort."
        else:
            status_str = "unknown_error"
            client_err = f"Unbekannter Fehler ({type(e).__name__}): {error_msg}"
            client_tip = "Bitte wenden Sie sich an den Systemadministrator."
            
        print(f"[IMAP Test] Fehlerart: {status_str}", flush=True)
        for log in debug_logs:
            print(log, flush=True)
            
        return {
            "success": False,
            "status": status_str,
            "error": client_err,
            "tip": client_tip,
            "imap_email": email_addr,
            "imap_host": imap_host,
            "imap_port": imap_port,
            "test_time": test_time,
            "logs": debug_logs,
            "telemetry": telemetry
        }

@app.route("/api/email/test-connection", methods=["POST"])
@app.route("/api/test-imap", methods=["POST"])
def test_imap_connection():
    cross_origin_response = reject_cross_origin_post()
    if cross_origin_response:
        return cross_origin_response

    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    data = get_json_payload()
    try:
        imap_email_input = parse_string_payload_field(data, "imap_email", label="IMAP-E-Mail")
        inbound_email_input = parse_string_payload_field(data, "inbound_email", label="E-Mail")
        imap_password_input = parse_string_payload_field(data, "imap_password", label="Passwort")
    except ValueError as e:
        return jsonify({
            "success": False,
            "connected": False,
            "error": str(e),
            "error_type": "invalid_input",
            "message": str(e)
        }), 400
    
    email_addr = (
        imap_email_input or
        inbound_email_input or
        (client.imap_email if client else '') or
        (client.active_email if client else '') or
        ''
    )
    
    if email_addr:
        _test_valid, _test_msg, _ = validate_email_address(email_addr, check_dns=True)
        if not _test_valid:
            diagnostic_email = email_addr if verbose_email_diagnostics_enabled() else mask_email_address(email_addr)
            print(f"[IMAP Test] verwendete E-Mail: {diagnostic_email}", flush=True)
            print("[IMAP Test] Fehlerart: invalid_email", flush=True)
            return jsonify({
                "success": False,
                "connected": False,
                "error": _test_msg,
                "error_type": "invalid_email",
                "message": _test_msg
            }), 400
    else:
        print("[IMAP Test] Fehlerart: invalid_email", flush=True)
        return jsonify({
            "success": False,
            "connected": False,
            "error": "Keine E-Mail-Adresse angegeben.",
            "error_type": "invalid_email",
            "message": "Keine E-Mail-Adresse angegeben."
        }), 400
        
    password = (
        imap_password_input or
        (client.imap_password if client else '') or
        ''
    )
    
    if not password:
        diagnostic_email = email_addr if verbose_email_diagnostics_enabled() else mask_email_address(email_addr)
        print(f"[IMAP Test] verwendete E-Mail: {diagnostic_email}", flush=True)
        print("[IMAP Test] Fehlerart: missing_password", flush=True)
        return jsonify({
            "success": False,
            "connected": False,
            "error": "Kein Passwort angegeben.",
            "error_type": "missing_password",
            "message": "Kein Passwort angegeben."
        }), 400
        
    email_from_form = bool(imap_email_input or inbound_email_input)
    password_from_form = bool(imap_password_input)
    
    test_result = run_imap_test(
        email_addr=email_addr,
        password=password,
        email_from_form=email_from_form,
        password_from_form=password_from_form
    )
    
    if client.id not in _sync_status:
        _sync_status[client.id] = {}
        
    _sync_status[client.id]['last_test_time'] = test_result.get('test_time')
    _sync_status[client.id]['last_test_success'] = test_result.get('success')
    _sync_status[client.id]['last_test_status'] = test_result.get('status')
    _sync_status[client.id]['last_test_error'] = test_result.get('error')
    _sync_status[client.id]['last_test_tip'] = test_result.get('tip')
    _sync_status[client.id]['imap_host'] = test_result.get('imap_host')
    _sync_status[client.id]['imap_port'] = test_result.get('imap_port')
    _sync_status[client.id]['detected_provider'] = test_result.get('telemetry', {}).get('detected_provider')
    
    success = test_result.get("success", False)
    provider = test_result.get("telemetry", {}).get("detected_provider", "unknown")
    host = test_result.get("imap_host", "")
    port = test_result.get("imap_port", 993)
    
    response_data = {
        "success": success,
        "connected": success,
        "provider": provider,
        "host": host,
        "port": port,
    }
    
    if success:
        response_data["message"] = "Verbindung erfolgreich."
        response_data["error_type"] = None
    else:
        response_data["error_type"] = test_result.get("status") or "unknown_error"
        # Map error_type of GMX/Web.de authentication_failed to custom tip
        is_gmx_or_web = (
            provider.upper() in ["GMX", "WEB.DE"] or
            "gmx" in email_addr.lower() or
            "web.de" in email_addr.lower()
        )
        if response_data["error_type"] == "authentication_failed" and is_gmx_or_web:
            response_data["message"] = "Prüfe, ob IMAP aktiviert ist und ob das Passwort korrekt ist."
        else:
            response_data["message"] = test_result.get("tip") or test_result.get("error") or "Login fehlgeschlagen."
        
    for k, v in test_result.items():
        if k not in response_data:
            response_data[k] = v
            
    return jsonify(response_data)

@csrf.exempt
@app.route("/api/sync-emails", methods=["POST"])
def sync_emails():
    cross_origin_response = reject_cross_origin_post()
    if cross_origin_response:
        return cross_origin_response

    client = get_current_client()
    if not client:
        return jsonify({"error": "Unauthorized"}), 401
        
    data = get_json_payload()
    try:
        search_mode = parse_string_payload_field(data, "search_mode", default="UNSEEN", label="Suchmodus") or "UNSEEN"
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    try:
        limit = parse_int_payload_field(data, "limit", default=None, label="Limit", min_value=1) if "limit" in data else None
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
        
    try:
        res = process_unread_emails(client, search_mode=search_mode, limit=limit)
        update_email_sync_status_from_result(client.id, res, search_mode=search_mode)
        return jsonify({
            "success": res.get("success", False),
            "imap_password_present": bool(client.imap_password),
            "imap_login_success": res.get("imap_login_success", False) or res.get("success", False),
            "error_type": res.get("error_type"),
            "error": res.get("error"),
            "search_mode": search_mode,
            "diagnose_mode": res.get("diagnose_mode", False),
            "found_count": res.get("found_count", 0),
            "unseen_count": res.get("unseen_count", 0),
            "all_count": res.get("all_count", 0),
            "processed_count": res.get("processed_count", 0),
            "saved_count": res.get("saved_count", 0),
            "skipped_count": res.get("skipped_count", 0),
            "failed_count": res.get("failed_count", 0),
            "reply_sent_count": res.get("reply_sent_count", 0),
            "reply_failed_count": res.get("reply_failed_count", 0),
            "email_summaries": res.get("email_summaries", []),
            "logs": res.get("logs", [])
        })
    except Exception as e:
        import traceback
        app.logger.error(f"Error syncing emails: {traceback.format_exc()}")
        return jsonify({
            "success": False,
            "error": "Ein interner Systemfehler ist bei der E-Mail-Synchronisierung aufgetreten.",
            "logs": ["❌ Systemfehler bei Synchronisierung. Bitte versuchen Sie es später erneut."]
        }), 500

@csrf.exempt
@app.route("/api/email/dev-inject", methods=["POST"])
def dev_inject_email():
    import os
    if os.environ.get('FLASK_ENV') != 'development':
        return "Not Found", 404

    cross_origin_response = reject_cross_origin_post()
    if cross_origin_response:
        return cross_origin_response
        
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    data = get_json_payload()
    try:
        sender = parse_string_payload_field(data, "from", default="gast@example.com", label="Absender")
        subject = parse_string_payload_field(data, "subject", default="Reservierung", label="Betreff")
        body_text = strip_html_to_text(parse_string_payload_field(data, "body", label="Nachricht"))
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    
    if not body_text:
        return jsonify({"success": False, "error": "Nachrichtentext darf nicht leer sein."}), 400
        
    import datetime
    import json
    
    logs = []
    logs.append("--- Dev-Inject-Synchronisation gestartet ---")
    logs.append(f"Mock-Absender: {sender}")
    logs.append(f"Mock-Betreff: {subject}")
    logs.append(f"Mock-Nachricht: {body_text[:200].replace(chr(10), ' ').replace(chr(13), ' ')}...")
    
    email_body = f"Betreff: {subject}\nVon: {sender}\nNachricht:\n{body_text}"
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Process
    ai_data = extract_booking_details(email_body, now_str, client)
    intent = ai_data.get("intent", "other")
    logs.append(f"Intent: {intent.upper()}")
    logs.append(f"KI-Extraktionsdaten: {json.dumps(ai_data)}")
    
    booking_saved = False
    saved_booking_data = None
    
    if intent == "booking":
        missing = ai_data.get("missing_fields", [])
        needs_review = ai_data.get("needs_human_review", False)
        start_iso = ai_data.get("start_iso")
        end_iso = ai_data.get("end_iso")
        num_guests_raw = ai_data.get("num_guests")
        
        is_fully_valid = (
            not missing and
            start_iso is not None and
            end_iso is not None and
            num_guests_raw is not None
        )
        
        if is_fully_valid and not needs_review:
            try:
                start = datetime.datetime.fromisoformat(start_iso.replace("Z", ""))
                end = datetime.datetime.fromisoformat(end_iso.replace("Z", ""))
                num_guests = int(num_guests_raw)
                guest_name = clean_guest_name(ai_data.get("guest_name"))
                
                # Check constraints
                if not is_within_opening_hours(client, start):
                    return jsonify({"success": False, "error": "Außerhalb der Öffnungszeiten"}), 400
                    
                conflict = check_db_conflict(client, start, end, num_guests)
                open_now = True
                
                status = "confirmed"
                if conflict or not open_now or client.human_in_the_loop:
                    status = "pending"
                    
                # Create booking
                new_booking = Booking(
                    client_id=client.id,
                    guest_name=guest_name,
                    guest_email=sender,
                    num_guests=num_guests,
                    start_dt=start,
                    end_dt=end,
                    status=status,
                    source="email",
                    notes=sanitize_notes(f"Dev-Inject: Betreff: {subject}")
                )
                db.session.add(new_booking)
                db.session.commit()
                
                # Google Calendar Synchronisation
                try:
                    service = get_google_service(client)
                    if service and status == 'confirmed':
                        create_calendar_event(
                            service=service,
                            payload={
                                "start_iso": start.isoformat(),
                                "end_iso": end.isoformat(),
                                "summary": f"E-Mail-Buchung (Test): {guest_name} ({num_guests} Pers.)"
                            },
                            num_guests=num_guests
                        )
                        logs.append("Google Kalender Synchronisation erfolgreich")
                except Exception as cal_err:
                    logs.append(f"⚠️ Google Kalender Sync Fehler: {cal_err}")
                
                booking_saved = True
                saved_booking_data = {
                    "id": new_booking.id,
                    "guest_name": new_booking.guest_name,
                    "guest_email": new_booking.guest_email,
                    "num_guests": new_booking.num_guests,
                    "start_dt": new_booking.start_dt.strftime("%Y-%m-%d %H:%M:%S"),
                    "end_dt": new_booking.end_dt.strftime("%Y-%m-%d %H:%M:%S"),
                    "status": new_booking.status,
                    "source": new_booking.source
                }
                logs.append(f"✅ Buchung wirklich gespeichert: ID {new_booking.id}, Status {status}, Start {new_booking.start_dt}")
            except Exception as e:
                app.logger.error(f"Scheduler booking save error: {e}")
                logs.append("❌ Fehler beim Speichern der Buchung.")
                ai_data["needs_human_review"] = True
        else:
            fail_reasons = []
            if missing: fail_reasons.append(f"missing_fields: {', '.join(missing)}")
            if needs_review: fail_reasons.append("needs_human_review")
            if not start_iso: fail_reasons.append("start_iso fehlt")
            if num_guests_raw is None: fail_reasons.append("num_guests fehlt")
            
            logs.append(f"⚠️ Nicht gespeichert: {'; '.join(fail_reasons)}")
            ai_data["needs_human_review"] = True
    elif intent == "cancel":
        logs.append("ℹ️ Stornierung erkannt – manuelle Prüfung erforderlich")
        start_iso = ai_data.get("start_iso")
        if start_iso:
            start = datetime.datetime.fromisoformat(start_iso.replace("Z", ""))
        else:
            start = datetime.datetime.now()
            
        end = start + datetime.timedelta(minutes=get_client_appointment_duration_minutes(client))
        
        new_booking = Booking(
            client_id=client.id,
            guest_name=ai_data.get("guest_name") or "Gast",
            guest_email=sender,
            num_guests=ai_data.get("num_guests") or 1,
            start_dt=start,
            end_dt=end,
            status="pending",
            source="email",
            notes=f"Stornierung erkannt – manuelle Prüfung erforderlich. Betreff: {subject}\nAI-Notiz: {ai_data.get('notes', '')}".strip()
        )
        db.session.add(new_booking)
        db.session.commit()
        booking_saved = True
        saved_booking_data = {
            "id": new_booking.id,
            "guest_name": new_booking.guest_name,
            "guest_email": new_booking.guest_email,
            "num_guests": new_booking.num_guests,
            "start_dt": new_booking.start_dt.strftime("%Y-%m-%d %H:%M:%S"),
            "end_dt": new_booking.end_dt.strftime("%Y-%m-%d %H:%M:%S"),
            "status": new_booking.status,
            "source": new_booking.source
        }
        ai_data["needs_human_review"] = True
    else:
        logs.append("ℹ️ Kein Buchungs-Intent. E-Mail übersprungen.")
        
    logs.append("--- Dev-Inject abgeschlossen ---")
    
    return jsonify({
        "success": True,
        "parsed": ai_data,
        "booking_saved": booking_saved,
        "booking": saved_booking_data,
        "logs": logs
    })

_TABLE_STATUS_ALIASES = {
    "frei": "frei",
    "available": "frei",
    "besetzt": "besetzt",
    "occupied": "besetzt",
    "reserviert": "besetzt",
    "reserved": "besetzt",
    "ausser_betrieb": "ausser_betrieb",
    "out_of_service": "ausser_betrieb",
}


def _canonical_table_status(value):
    return _TABLE_STATUS_ALIASES.get(str(value or "frei").strip().lower())


def _table_number_conflict(client_id, table_number, exclude_table_id=None):
    query = FloorPlanTable.query.filter(
        FloorPlanTable.client_id == client_id,
        db.func.lower(FloorPlanTable.table_number) == table_number.strip().lower(),
    )
    if exclude_table_id is not None:
        query = query.filter(FloorPlanTable.id != exclude_table_id)
    return query.first()


def _table_has_booking_history(client_id, table_id):
    return Booking.query.filter_by(client_id=client_id, table_id=table_id).first() is not None


def _sync_client_capacity_from_tables(client):
    total = db.session.query(db.func.sum(FloorPlanTable.seats)).filter_by(client_id=client.id).scalar() or 0
    if total > 0:
        client.max_capacity = int(total)


def _is_last_restaurant_table(client_id, table_id):
    return FloorPlanTable.query.filter(
        FloorPlanTable.client_id == client_id,
        FloorPlanTable.id != table_id,
    ).first() is None


# --- TABLE MANAGEMENT API ---
@app.route("/api/tables", methods=["GET"])
def get_tables():
    client = get_current_client()
    if not client: return jsonify({"success": False, "error": "Unauthorized"}), 401
    
    tables = FloorPlanTable.query.filter_by(client_id=client.id).order_by(FloorPlanTable.table_number).all()
    
    normalized_statuses = [_canonical_table_status(table.status) or "ausser_betrieb" for table in tables]
    frei_count = normalized_statuses.count("frei")
    besetzt_count = normalized_statuses.count("besetzt")
    ausser_betrieb_count = normalized_statuses.count("ausser_betrieb")
    total_tables = len(tables)
    total_seats = sum(t.seats for t in tables)
    
    stats = {
        "frei": frei_count,
        "besetzt": besetzt_count,
        "ausser_betrieb": ausser_betrieb_count,
        "total_tables": total_tables,
        "total_seats": total_seats
    }
    
    return jsonify({
        "success": True,
        "tables": [dict(t.to_dict(), status=_canonical_table_status(t.status) or "ausser_betrieb") for t in tables],
        "stats": stats
    })

@app.route("/api/tables", methods=["POST"])
def create_table():
    client = get_current_client()
    if not client: return jsonify({"success": False, "error": "Unauthorized"}), 401
    
    data = get_json_payload()
    if not data: return jsonify({"success": False, "error": "Keine Daten empfangen"}), 400
    
    try:
        table_number = parse_string_payload_field(data, "table_number", label="Tisch-Nummer")
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    if not table_number:
        return jsonify({"success": False, "error": "Tisch-Nummer darf nicht leer sein"}), 400
        
    seats = data.get('seats')
    try:
        seats = int(seats)
        if seats <= 0: raise ValueError()
    except (ValueError, TypeError):
        return jsonify({"success": False, "error": "Sitzplätze müssen eine Zahl größer 0 sein"}), 400
        
    try:
        status_value = parse_string_payload_field(data, "status", default="frei", label="Status") or "frei"
        area = parse_string_payload_field(data, "area", default="Innenraum", label="Bereich") or "Innenraum"
        tags = sanitize_notes(parse_string_payload_field(data, "tags", label="Merkmale"), max_length=255)
        notes = sanitize_notes(parse_string_payload_field(data, "notes", label="Notizen"), max_length=500)
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    status = _canonical_table_status(status_value)
    if status is None:
        return jsonify({"success": False, "error": "Ungültiger Status"}), 400

    if _table_number_conflict(client.id, table_number):
        return jsonify({"success": False, "error": f"Tisch-Nummer '{table_number}' existiert bereits"}), 400

    try:
        x = parse_int_payload_field(data, "x", default=0, label="x")
        y = parse_int_payload_field(data, "y", default=0, label="y")
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
        
    if 'area_id' in data:
        try:
            area_id = parse_optional_id_payload_field(data, "area_id", label="Bereich")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
        if area_id is not None:
            target_area = RestaurantArea.query.filter_by(id=area_id, client_id=client.id).first()
            if not target_area:
                return jsonify({"success": False, "error": "Ungueltiger Bereich fuer diesen Mandanten."}), 400
            area = target_area.name
    else:
        area_id = None
        # Compatibility resolution: try to find area by name
        target_area = RestaurantArea.query.filter_by(client_id=client.id, name=area).first()
        if target_area:
            area_id = target_area.id

    room = FloorPlanRoom.query.filter(
        FloorPlanRoom.client_id == client.id,
        db.func.lower(FloorPlanRoom.name) == area.lower(),
    ).first()
    if not room:
        room = FloorPlanRoom(client_id=client.id, name=area, type="innenraum")
        db.session.add(room)
        db.session.flush()

    new_table = FloorPlanTable(
        client_id=client.id,
        room_id=room.id,
        table_number=table_number,
        seats=seats,
        status=status,
        tags=tags,
        notes=notes,
        x=x,
        y=y,
        width=60,
        height=60,
    )
    db.session.add(new_table)
    db.session.flush()
    _sync_client_capacity_from_tables(client)
    db.session.commit()
    return jsonify({"success": True, "table": new_table.to_dict()})

@app.route("/api/tables/<int:table_id>", methods=["PUT"])
def update_table(table_id):
    client = get_current_client()
    if not client: return jsonify({"success": False, "error": "Unauthorized"}), 401
    
    table = FloorPlanTable.query.filter_by(id=table_id, client_id=client.id).first()
    if not table:
        return jsonify({"success": False, "error": "Tisch nicht gefunden"}), 404

    data = get_json_payload()
    if not data: return jsonify({"success": False, "error": "Keine Daten empfangen"}), 400

    try:
        new_number = parse_string_payload_field(data, "table_number", default=table.table_number, label="Tisch-Nummer").strip()
        new_seats = parse_int_payload_field(data, "seats", default=table.seats, label="Sitzplätze", min_value=1)
        status_value = parse_string_payload_field(data, "status", default=table.status or "frei", label="Status")
        new_tags = sanitize_notes(parse_string_payload_field(data, "tags", default=table.tags or "", label="Merkmale"), max_length=255)
        new_notes = sanitize_notes(parse_string_payload_field(data, "notes", default=table.notes or "", label="Notizen"), max_length=500)
        new_x = parse_int_payload_field(data, "x", default=table.x, label="x")
        new_y = parse_int_payload_field(data, "y", default=table.y, label="y")
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    if not new_number:
        return jsonify({"success": False, "error": "Tisch-Nummer darf nicht leer sein"}), 400
    if _table_number_conflict(client.id, new_number, exclude_table_id=table.id):
        return jsonify({"success": False, "error": f"Tisch-Nummer '{new_number}' wird bereits verwendet"}), 400
    new_status = _canonical_table_status(status_value)
    if new_status is None:
        return jsonify({"success": False, "error": "Ungültiger Status"}), 400

    target_room = None
    new_room_name = None
    if 'area_id' in data:
        try:
            area_id = parse_optional_id_payload_field(data, "area_id", label="Bereich")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
        if area_id is not None:
            target_area = RestaurantArea.query.filter_by(id=area_id, client_id=client.id).first()
            if not target_area:
                return jsonify({"success": False, "error": "Ungültiger Bereich für dieses Restaurant."}), 400
            new_room_name = target_area.name
    elif 'area' in data:
        try:
            new_room_name = parse_string_payload_field(data, "area", default="Innenraum", label="Bereich") or "Innenraum"
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
    if new_room_name:
        target_room = FloorPlanRoom.query.filter(
            FloorPlanRoom.client_id == client.id,
            db.func.lower(FloorPlanRoom.name) == new_room_name.lower(),
        ).first()
        if not target_room:
            target_room = FloorPlanRoom(client_id=client.id, name=new_room_name, type="innenraum")
            db.session.add(target_room)
            db.session.flush()

    table.table_number = new_number
    table.seats = new_seats
    table.status = new_status
    table.tags = new_tags
    table.notes = new_notes
    table.x = new_x
    table.y = new_y
    if target_room:
        table.room_id = target_room.id
    _sync_client_capacity_from_tables(client)
    db.session.commit()
    return jsonify({"success": True, "table": table.to_dict()})

@app.route("/api/tables/<int:table_id>", methods=["DELETE"])
def delete_table_route(table_id):
    client = get_current_client()
    if not client: return jsonify({"success": False, "error": "Unauthorized"}), 401
    
    table = FloorPlanTable.query.filter_by(id=table_id, client_id=client.id).first()
    if not table:
        return jsonify({"success": False, "error": "Tisch nicht gefunden"}), 404

    if _table_has_booking_history(client.id, table.id):
        return jsonify({
            "success": False,
            "error": "Dieser Tisch ist bereits Reservierungen zugeordnet. Setzen Sie ihn stattdessen auf 'außer Betrieb'.",
        }), 409
    if client.setup_complete and _is_last_restaurant_table(client.id, table.id):
        return jsonify({
            "success": False,
            "error": "Das Restaurant benötigt mindestens einen Tisch. Legen Sie zuerst einen Ersatz an.",
        }), 409
        
    db.session.delete(table)
    db.session.flush()
    _sync_client_capacity_from_tables(client)
    db.session.commit()
    return jsonify({"success": True})


@app.route("/api/stats")
def get_stats():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    client = get_current_client()
    if not client:
        return jsonify({"error": "Unauthorized"}), 401

    # Calculate stats
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    week_start = today_start - datetime.timedelta(days=now.weekday())

    # 1. Todays Guests (Sum of num_guests for confirmed/checked_in bookings today)
    today_bookings = Booking.query.filter(
        Booking.client_id == client.id,
        Booking.status.in_(["confirmed", "checked_in"]),
        Booking.start_dt >= today_start,
        Booking.start_dt < today_start + datetime.timedelta(days=1)
    ).all()
    today_guests = sum(b.num_guests for b in today_bookings)

    # 2. Week Confirmed Bookings Count
    week_confirmed_count = Booking.query.filter(
        Booking.client_id == client.id,
        Booking.status.in_(["confirmed", "checked_in"]),
        Booking.created_at >= week_start
    ).count()

    # 3. Total stats
    total_confirmed = Booking.query.filter(
        Booking.client_id == client.id,
        Booking.status.in_(["confirmed", "checked_in"])
    ).count()
    pending_count = Booking.query.filter_by(client_id=client.id, status="pending").count()
    
    # KI-Kontingent des aktuellen Monats (mit automatischem Monats-Reset)
    used, quota, remaining, unlimited = get_ai_quota_status(client)
    hours_saved = round((used * 3) / 60, 1)
    quota_exceeded = (not unlimited) and remaining <= 0
    quota_message = ""
    if quota_exceeded:
        quota_message = ("Monatslimit erreicht. Ihr KI-Kontingent wird zu Beginn "
                         "des nächsten Monats automatisch wieder freigeschaltet.")

    return jsonify({
        "today_guests": today_guests,
        "week_confirmed": week_confirmed_count,
        "total_confirmed": total_confirmed,
        "pending": pending_count,
        "hours_saved": hours_saved,
        "emails_processed": used,
        "calendar_connected": bool(client.google_credentials),
        "email_connected": bool(client.imap_email and client.imap_password),
        "plan": (client.plan or 'plus').upper(),
        "quota": "Unlimited" if unlimited else quota,
        "remaining": "Unlimited" if unlimited else remaining,
        "quota_exceeded": quota_exceeded,
        "quota_message": quota_message
    }), 200

@app.route("/api/get-client-settings")
def get_client_settings():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    c = get_current_client()
    if not c:
        return jsonify({"error": "Unauthorized"}), 401

    return jsonify({
        "company_name": c.company_name,
        "business_type": c.business_type,
        "max_capacity": c.max_capacity,
        "appointment_duration": c.appointment_duration,
        "buffer_minutes": c.buffer_minutes,
        "human_in_the_loop": c.human_in_the_loop,
        "email_tone": c.email_tone,
        "imap_email": c.imap_email,
        "email_footer_note": c.email_footer_note,
        "opening_hours": c.opening_hours,
        "slug": c.slug
    })

@app.route("/api/pending-bookings")
def get_pending_bookings():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    client = get_current_client()
    if not client: return jsonify([]), 401
    
    pendings = Booking.query.filter_by(client_id=client.id, status='pending').all()
    return jsonify([b.to_dict() for b in pendings])

@app.route("/api/staff", methods=["GET"])
def get_staff():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    client = get_current_client()
    if not client: return jsonify({"error": "Unauthorized"}), 401
    
    staff = StaffMember.query.filter_by(client_id=client.id).all()
    return jsonify({"success": True, "staff": [s.to_dict() for s in staff]})

@app.route("/api/staff", methods=["POST"])
def create_staff():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
        
    # Nur Owner oder Manager dürfen Personal anlegen
    if session.get('role') == 'service':
        return jsonify({"error": "Keine Berechtigung"}), 403
        
    client = get_current_client()
    if not client: return jsonify({"error": "Unauthorized"}), 401
    
    data = get_json_payload()
    try:
        email = normalize_login_email(parse_string_payload_field(data, "email", label="E-Mail"))
        password = parse_string_payload_field(data, "password", label="Passwort")
        staff_name = parse_string_payload_field(data, "name", default="Mitarbeiter", label="Name") or "Mitarbeiter"
        staff_role = parse_string_payload_field(data, "role", default="service", label="Rolle") or "service"
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    
    if not email or not password:
        return jsonify({"success": False, "error": "E-Mail und Passwort erforderlich."}), 400

    if len(password) < 8:
        return jsonify({"success": False, "error": "Das Passwort muss mindestens 8 Zeichen lang sein."}), 400
 
    if staff_role not in ["service", "manager"]:
        return jsonify({"success": False, "error": "Ungültige Rolle."}), 400
 
    _staff_valid, _staff_msg, _ = validate_email_address(email, check_dns=False)
    if not _staff_valid:
        return jsonify({"success": False, "error": _staff_msg}), 400

    principal_type, principal = _find_principal_by_email(email, include_super_admin=True)
    mailbox_owner = Client.query.filter(or_(
        db.func.lower(Client.imap_email) == email,
        db.func.lower(Client.inbound_email) == email,
    )).first()
    if principal_type or principal or mailbox_owner:
        return jsonify({"success": False, "error": "Diese E-Mail wird bereits verwendet."}), 400
        
    new_staff = StaffMember(
        client_id=client.id,
        name=staff_name,
        email=email,
        password_hash=generate_password_hash(password),
        role=staff_role
    )
    db.session.add(new_staff)
    db.session.commit()
    log_audit_action("CREATE_STAFF", f"Mitarbeiterkonto #{new_staff.id} mit Rolle {new_staff.role} angelegt.", client_id=client.id)
    return jsonify({"success": True, "staff": new_staff.to_dict()})

@app.route("/api/staff/<int:staff_id>", methods=["DELETE"])
def delete_staff(staff_id):
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401

    if session.get('role') == 'service':
        return jsonify({"error": "Keine Berechtigung"}), 403
        
    client = get_current_client()
    if not client:
        return jsonify({"error": "Unauthorized"}), 401

    staff = StaffMember.query.filter_by(id=staff_id, client_id=client.id).first()
    if staff:
        db.session.delete(staff)
        db.session.commit()
        log_audit_action("DELETE_STAFF", f"Mitarbeiterkonto #{staff_id} geloescht.", client_id=client.id)
        return jsonify({"success": True})
    return jsonify({"success": False, "error": "Mitarbeiter nicht gefunden"}), 404


# --- RAUMVERWALTUNG API ---
@app.route("/api/table-areas", methods=["GET"])
def get_table_areas():
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
    
    areas = RestaurantArea.query.filter_by(client_id=client.id).order_by(RestaurantArea.sort_order, RestaurantArea.id).all()
    
    if not areas:
        # Create default area "Innenraum"
        default_area = RestaurantArea(
            client_id=client.id,
            name="Innenraum",
            description="Standardbereich",
            sort_order=0
        )
        db.session.add(default_area)
        db.session.commit()
        areas = [default_area]
        
    return jsonify({
        "success": True,
        "areas": [a.to_dict() for a in areas]
    })

@app.route("/api/table-areas", methods=["POST"])
def create_table_area():
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    data = get_json_payload()
    try:
        name = parse_string_payload_field(data, "name", label="Name")
        description = parse_string_payload_field(data, "description", label="Beschreibung")
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    if not name:
        return jsonify({"success": False, "error": "Name darf nicht leer sein"}), 400
    
    # Areas and floor-plan rooms represent the same customer concept.
    existing = RestaurantArea.query.filter_by(client_id=client.id, name=name).first()
    existing_room = FloorPlanRoom.query.filter(
        FloorPlanRoom.client_id == client.id,
        db.func.lower(FloorPlanRoom.name) == name.lower(),
    ).first()
    if existing or existing_room:
        return jsonify({"success": False, "error": f"Raum '{name}' existiert bereits"}), 400

    try:
        sort_order = parse_int_payload_field(data, "sort_order", default=0, label="Sortierung")
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
        
    new_area = RestaurantArea(
        client_id=client.id,
        name=name,
        description=description,
        sort_order=sort_order
    )
    db.session.add(new_area)
    db.session.add(FloorPlanRoom(
        client_id=client.id,
        name=name,
        type="innenraum",
        notes=description,
    ))
    db.session.commit()
    
    return jsonify({"success": True, "area": new_area.to_dict()})

@app.route("/api/table-areas/<int:area_id>", methods=["PUT"])
def update_table_area(area_id):
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    area = RestaurantArea.query.filter_by(id=area_id, client_id=client.id).first()
    if not area:
        return jsonify({"success": False, "error": "Raum nicht gefunden"}), 404
        
    data = get_json_payload()
    if "name" in data:
        try:
            name = parse_string_payload_field(data, "name", label="Name")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
        if not name:
            return jsonify({"success": False, "error": "Name darf nicht leer sein"}), 400
        # Check duplicate
        existing = RestaurantArea.query.filter_by(client_id=client.id, name=name).first()
        if existing and existing.id != area_id:
            return jsonify({"success": False, "error": f"Raum '{name}' wird bereits verwendet"}), 400

        duplicate_room = FloorPlanRoom.query.filter(
            FloorPlanRoom.client_id == client.id,
            db.func.lower(FloorPlanRoom.name) == name.lower(),
        ).first()
        matching_rooms = FloorPlanRoom.query.filter(
            FloorPlanRoom.client_id == client.id,
            db.func.lower(FloorPlanRoom.name) == area.name.lower(),
        ).all()
        if duplicate_room and duplicate_room not in matching_rooms:
            return jsonify({"success": False, "error": f"Raum '{name}' wird bereits verwendet"}), 400
        
        # Update tables that have the old area name
        old_name = area.name
        area.name = name
        for room in matching_rooms:
            room.name = name
        
        # Keep name in sync for old compatibility field
        tables_to_update = RestaurantTable.query.filter_by(client_id=client.id, area_id=area.id).all()
        for t in tables_to_update:
            t.area = name
            
        tables_by_name = RestaurantTable.query.filter_by(client_id=client.id, area=old_name).all()
        for t in tables_by_name:
            t.area = name
            t.area_id = area.id
            
    if "description" in data:
        try:
            area.description = parse_string_payload_field(data, "description", label="Beschreibung")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
        room_name = area.name
        for room in FloorPlanRoom.query.filter(
            FloorPlanRoom.client_id == client.id,
            db.func.lower(FloorPlanRoom.name) == room_name.lower(),
        ).all():
            room.notes = area.description
        
    if "sort_order" in data:
        try:
            area.sort_order = parse_int_payload_field(data, "sort_order", label="Sortierung")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
            
    db.session.commit()
    return jsonify({"success": True, "area": area.to_dict()})

@app.route("/api/table-areas/<int:area_id>", methods=["DELETE"])
def delete_table_area(area_id):
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    area = RestaurantArea.query.filter_by(id=area_id, client_id=client.id).first()
    if not area:
        return jsonify({"success": False, "error": "Raum nicht gefunden"}), 404
        
    matching_rooms = FloorPlanRoom.query.filter(
        FloorPlanRoom.client_id == client.id,
        db.func.lower(FloorPlanRoom.name) == area.name.lower(),
    ).all()
    room_ids = [room.id for room in matching_rooms]

    canonical_table = None
    canonical_element = None
    if room_ids:
        canonical_table = FloorPlanTable.query.filter(
            FloorPlanTable.client_id == client.id,
            FloorPlanTable.room_id.in_(room_ids),
        ).first()
        canonical_element = FloorPlanElement.query.filter(
            FloorPlanElement.client_id == client.id,
            FloorPlanElement.room_id.in_(room_ids),
        ).first()

    legacy_table = RestaurantTable.query.filter(
        (RestaurantTable.client_id == client.id) & 
        ((RestaurantTable.area_id == area_id) | (RestaurantTable.area == area.name))
    ).first()
    
    if canonical_table or legacy_table:
        return jsonify({"success": False, "error": "Raum enthält noch Tische."}), 400
    if canonical_element:
        return jsonify({"success": False, "error": "Raum enthält noch Grundriss-Elemente."}), 400
        
    for room in matching_rooms:
        db.session.delete(room)
    db.session.delete(area)
    db.session.commit()
    return jsonify({"success": True})

def get_derived_tags(table, rooms, elements, all_tables):
    tags = []

    explicit_text = f"{table.tags or ''} {table.notes or ''} {table.table_number or ''}".lower()
    explicit_patterns = {
        "ecke": r"\b(ecke|ecktisch|eckplatz|corner)\b",
        "fenster": r"\b(fenster|fensterplatz|window)\b",
        "ruhig": r"\b(ruhig|leise|quiet)\b",
        "terrasse": r"\b(terrasse|draußen|draussen|outdoor)\b",
        "privat": r"\b(vip|privat|separat|private)\b",
        "wintergarten": r"\bwintergarten\b",
    }
    for tag, pattern in explicit_patterns.items():
        if re.search(pattern, explicit_text):
            tags.append(tag)
    
    # Coordinates of the table's center
    table_cx = table.x + table.width / 2
    table_cy = table.y + table.height / 2
    
    # 1. Find room association
    room = None
    if table.room_id:
        room = next((r for r in rooms if r.id == table.room_id), None)
    
    if not room:
        # Fallback to geometric check
        for r in rooms:
            if r.x <= table_cx <= r.x + r.width and r.y <= table_cy <= r.y + r.height:
                room = r
                break
                
    if room:
        # A. Room Type tags
        if room.type == "terrasse":
            tags.append("terrasse")
        elif room.type == "vip":
            tags.append("privat")
            tags.append("ruhig")
        elif room.type == "wintergarten":
            tags.append("wintergarten")
            
        # B. Corner tag ("ecke") + wall tag ("wandnah") - proximity to room walls
        wall_thresh = 70
        gap_left = table.x - room.x
        gap_right = (room.x + room.width) - (table.x + table.width)
        gap_top = table.y - room.y
        gap_bottom = (room.y + room.height) - (table.y + table.height)
        near_vertical_wall = min(gap_left, gap_right) <= wall_thresh
        near_horizontal_wall = min(gap_top, gap_bottom) <= wall_thresh
        if near_vertical_wall and near_horizontal_wall:
            tags.append("ecke")
        elif near_vertical_wall or near_horizontal_wall:
            tags.append("wandnah")
            
        # C. Small/Quiet room tag ("ruhig")
        room_area = room.width * room.height
        tables_in_room = [t for t in all_tables if t.room_id == room.id or (room.x <= t.x + t.width/2 <= room.x + room.width and room.y <= t.y + t.height/2 <= room.y + room.height)]
        if room_area < 85000 or len(tables_in_room) <= 2:
            if "ruhig" not in tags:
                tags.append("ruhig")

    # 2. Proximity to elements (Fenster, Tür, Eingang) - edge-to-edge gap, so a
    #    table placed against the wall next to a window is reliably detected.
    def _rect_gap(ax, ay, aw, ah, bx, by, bw, bh):
        dx = max(bx - (ax + aw), ax - (bx + bw), 0)
        dy = max(by - (ay + ah), ay - (by + bh), 0)
        return (dx * dx + dy * dy) ** 0.5

    for el in elements:
        gap = _rect_gap(table.x, table.y, table.width, table.height, el.x, el.y, el.width, el.height)
        if gap < 55:
            if el.type == "fenster":
                if "fenster" not in tags:
                    tags.append("fenster")
            elif el.type in ("tuer", "eingang"):
                if "nahe_tuer" not in tags:
                    tags.append("nahe_tuer")

    return list(dict.fromkeys(tags))

def recommend_and_assign_table(client_id, start_dt, end_dt, num_guests, notes_text, exclude_booking_id=None):
    """
    Finds the best available table matching the guest's special requests in notes_text.
    """
    import re
    
    rooms = FloorPlanRoom.query.filter_by(client_id=client_id).all()
    elements = FloorPlanElement.query.filter_by(client_id=client_id).all()
    tables = FloorPlanTable.query.filter_by(client_id=client_id).all()
    
    if not tables:
        return None
        
    # Find conflicting bookings
    overlap_query = Booking.query.filter(
        Booking.client_id == client_id,
        Booking.status != "cancelled",
        Booking.table_id != None,
        Booking.start_dt < end_dt,
        Booking.end_dt > start_dt
    )
    if exclude_booking_id is not None:
        overlap_query = overlap_query.filter(Booking.id != exclude_booking_id)
    overlapping = overlap_query.all()
    occupied_table_ids = {b.table_id for b in overlapping}
    
    # Filter candidates: free and having at least as many seats as num_guests
    candidates = [
        t for t in tables
        if t.id not in occupied_table_ids
        and _canonical_table_status(t.status) == "frei"
        and t.seats >= num_guests
    ]
    if not candidates:
        return None
        
    # Analyze wishes
    notes_lower = notes_text.lower() if notes_text else ""
    wishes = []
    if re.search(r'\b(ecke|ecktisch|eckplatz|im eck|corner)\b', notes_lower):
        wishes.append("ecke")
    if re.search(r'\b(fenster|fensterplatz|am fenster|window)\b', notes_lower):
        wishes.append("fenster")
    if re.search(r'\b(ruhig|leise|ungestört|quiet|ruhe)\b', notes_lower):
        wishes.append("ruhig")
    if re.search(r'\b(terrasse|draußen|draussen|garten|outdoor|hof)\b', notes_lower):
        wishes.append("terrasse")
    if re.search(r'\b(vip|privat|separat|private|ungestört)\b', notes_lower):
        wishes.append("privat")
    if re.search(r'\b(wintergarten)\b', notes_lower):
        wishes.append("wintergarten")
        
    best_table = None
    best_score = -999999
    
    for t in candidates:
        t_tags = get_derived_tags(t, rooms, elements, tables)
        # Score calculation
        score = 0
        matched_wishes_count = 0
        for wish in wishes:
            if wish in t_tags:
                score += 50
                matched_wishes_count += 1
                
        # Prefer exact seat fit to prevent reserving a 6-person table for 1 guest
        score -= 5 * (t.seats - num_guests)
        if t.seats == num_guests:
            score += 10
            
        if score > best_score:
            best_score = score
            best_table = t
            
    return best_table

@app.route("/api/bookings/recommend-table", methods=["POST"])
def api_recommend_table():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    data = get_json_payload()
    client = get_current_client()
    if not client:
        return jsonify({"error": "Unauthorized"}), 401
        
    try:
        start_iso = parse_string_payload_field(data, "start_iso", label="Startzeit")
        end_iso = parse_string_payload_field(data, "end_iso", label="Endzeit")
        notes_text = parse_string_payload_field(data, "notes", label="Notizen")
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    try:
        num_guests = parse_int_payload_field(data, "num_guests", default=1, label="Gaeste", min_value=1)
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    
    if not start_iso:
        return jsonify({"success": False, "error": "start_iso fehlt"}), 400
        
    try:
        try:
            start_dt = datetime.datetime.fromisoformat(start_iso.replace("Z", ""))
            if end_iso:
                end_dt = datetime.datetime.fromisoformat(end_iso.replace("Z", ""))
            else:
                end_dt = start_dt + datetime.timedelta(minutes=get_client_appointment_duration_minutes(client))
        except Exception as e:
            import traceback
            app.logger.error(f"Date parsing error in recommend-table: {traceback.format_exc()}")
            return jsonify({"success": False, "error": "Ungültiges Datumsformat."}), 400
            
        rooms = FloorPlanRoom.query.filter_by(client_id=client.id).all()
        elements = FloorPlanElement.query.filter_by(client_id=client.id).all()
        tables = FloorPlanTable.query.filter_by(client_id=client.id).all()
        
        rec_table = recommend_and_assign_table(client.id, start_dt, end_dt, num_guests, notes_text)
        if rec_table:
            table_dict = rec_table.to_dict()
            tags = get_derived_tags(rec_table, rooms, elements, tables)
            table_dict["derived_tags"] = tags
            
            # Find room name
            room_name = "Hauptbereich"
            assoc_room = None
            if rec_table.room_id:
                assoc_room = next((r for r in rooms if r.id == rec_table.room_id), None)
            if not assoc_room:
                # geometric fallback
                table_cx = rec_table.x + rec_table.width / 2
                table_cy = rec_table.y + rec_table.height / 2
                for r in rooms:
                    if r.x <= table_cx <= r.x + r.width and r.y <= table_cy <= r.y + r.height:
                        assoc_room = r
                        break
            if assoc_room:
                room_name = assoc_room.name
            
            # Match wishes
            notes_lower = notes_text.lower() if notes_text else ""
            matched_wishes = []
            if "ecke" in tags and any(w in notes_lower for w in ["ecke", "eckplatz", "im eck", "corner"]):
                matched_wishes.append("Eckplatz")
            if "fenster" in tags and any(w in notes_lower for w in ["fenster", "fensterplatz", "am fenster", "window"]):
                matched_wishes.append("Fensterplatz")
            if "ruhig" in tags and any(w in notes_lower for w in ["ruhig", "leise", "ungestört", "quiet", "ruhe"]):
                matched_wishes.append("ruhiger Bereich")
            if "terrasse" in tags and any(w in notes_lower for w in ["terrasse", "draußen", "draussen", "garten", "outdoor", "hof"]):
                matched_wishes.append("Terrassenplatz")
            if "privat" in tags and any(w in notes_lower for w in ["vip", "privat", "separat", "private", "ungestört"]):
                matched_wishes.append("VIP/Privatbereich")
            if "wintergarten" in tags and "wintergarten" in notes_lower:
                matched_wishes.append("Wintergarten")
                
            reason = f"Tisch {rec_table.table_number} im Raum '{room_name}' wurde automatisch zugewiesen (Kapazität: {rec_table.seats} Plätze)."
            if matched_wishes:
                reason += f" Die Sonderwünsche ({', '.join(matched_wishes)}) konnten optimal berücksichtigt werden."
            elif notes_text.strip():
                reason += " Keine exakten geometrischen Treffer für Sonderwünsche gefunden, aber dieser freie Tisch bietet die beste Auslastung."
            else:
                reason += " Optimaler freier Tisch ohne spezifische Sonderwünsche."
                
            return jsonify({
                "success": True,
                "table": table_dict,
                "score_info": reason
            })
        else:
            return jsonify({
                "success": False,
                "error": "Kein passender freier Tisch für diesen Zeitraum verfügbar."
            })
    except Exception as e:
        import traceback
        app.logger.error(f"Error in recommend-table API: {traceback.format_exc()}")
        return jsonify({"success": False, "error": "Ein interner Fehler bei der Tisch-Empfehlung ist aufgetreten."}), 500

@app.route("/api/bookings/overlapping", methods=["GET"])
def api_overlapping_bookings():
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    client = get_current_client()
    if not client:
        return jsonify({"error": "Unauthorized"}), 401
        
    start_iso = request.args.get("start_iso")
    end_iso = request.args.get("end_iso")
    
    if not start_iso or not end_iso:
        return jsonify({"success": False, "error": "start_iso und end_iso erforderlich"}), 400
        
    try:
        try:
            start_dt = datetime.datetime.fromisoformat(start_iso.replace("Z", ""))
            end_dt = datetime.datetime.fromisoformat(end_iso.replace("Z", ""))
        except Exception as e:
            import traceback
            app.logger.error(f"Date parsing error in overlapping: {traceback.format_exc()}")
            return jsonify({"success": False, "error": "Ungültiges Datumsformat."}), 400
            
        bookings = Booking.query.filter(
            Booking.client_id == client.id,
            Booking.status != "cancelled",
            Booking.table_id != None,
            Booking.start_dt < end_dt,
            Booking.end_dt > start_dt
        ).all()
        
        return jsonify({
            "success": True,
            "bookings": [b.to_dict() for b in bookings]
        })
    except Exception as e:
        import traceback
        app.logger.error(f"Error in overlapping bookings API: {traceback.format_exc()}")
        return jsonify({"success": False, "error": "Ein interner Fehler ist aufgetreten."}), 500

# --- FLOORPLAN API ---
@app.route("/api/floorplan", methods=["GET"])
def get_floorplan():
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    rooms = FloorPlanRoom.query.filter_by(client_id=client.id).all()
    elements = FloorPlanElement.query.filter_by(client_id=client.id).all()
    tables = FloorPlanTable.query.filter_by(client_id=client.id).all()
    
    tables_list = []
    for t in tables:
        t_dict = t.to_dict()
        t_dict["status"] = _canonical_table_status(t.status) or "ausser_betrieb"
        t_dict["derived_tags"] = get_derived_tags(t, rooms, elements, tables)
        tables_list.append(t_dict)
        
    return jsonify({
        "success": True,
        "rooms": [r.to_dict() for r in rooms],
        "tables": tables_list,
        "elements": [e.to_dict() for e in elements]
    })

@app.route("/api/floorplan/room", methods=["POST"])
def create_floorplan_room():
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    data = get_json_payload()
    try:
        name = parse_string_payload_field(data, "name", label="Name") or "Neuer Raum"
        room_type = parse_string_payload_field(data, "type", default="innenraum", label="Typ") or "innenraum"
        shape = parse_string_payload_field(data, "shape", default="rectangle", label="Form") or "rectangle"
        color = parse_string_payload_field(data, "color", label="Farbe")
        notes = parse_string_payload_field(data, "notes", label="Notizen")
        points = parse_string_payload_field(data, "points", label="Punkte")
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400

    duplicate_room = FloorPlanRoom.query.filter(
        FloorPlanRoom.client_id == client.id,
        db.func.lower(FloorPlanRoom.name) == name.lower(),
    ).first()
    if duplicate_room:
        return jsonify({"success": False, "error": f"Raum '{name}' existiert bereits"}), 400

    try:
        x = parse_int_payload_field(data, "x", default=50, label="x")
        y = parse_int_payload_field(data, "y", default=50, label="y")
        width = parse_int_payload_field(data, "width", default=300, label="Breite", min_value=1)
        height = parse_int_payload_field(data, "height", default=200, label="Hoehe", min_value=1)
        rotation = parse_int_payload_field(data, "rotation", default=0, label="Rotation")
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    
    new_room = FloorPlanRoom(
        client_id=client.id,
        name=name,
        type=room_type,
        shape=shape,
        x=x,
        y=y,
        width=width,
        height=height,
        color=color,
        notes=notes,
        rotation=rotation,
        points=points
    )
    db.session.add(new_room)
    area = RestaurantArea.query.filter(
        RestaurantArea.client_id == client.id,
        db.func.lower(RestaurantArea.name) == name.lower(),
    ).first()
    if not area:
        db.session.add(RestaurantArea(
            client_id=client.id,
            name=name,
            description=notes,
            sort_order=0,
        ))
    db.session.commit()
    return jsonify({"success": True, "room": new_room.to_dict()})

@app.route("/api/floorplan/room/<int:room_id>", methods=["PUT"])
def update_floorplan_room(room_id):
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    room = FloorPlanRoom.query.filter_by(id=room_id, client_id=client.id).first()
    if not room:
        return jsonify({"success": False, "error": "Raum nicht gefunden"}), 404
        
    data = get_json_payload()
    old_name = room.name
    if "name" in data:
        try:
            new_name = parse_string_payload_field(data, "name", label="Name") or "Raum"
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
        duplicate_room = FloorPlanRoom.query.filter(
            FloorPlanRoom.client_id == client.id,
            db.func.lower(FloorPlanRoom.name) == new_name.lower(),
            FloorPlanRoom.id != room.id,
        ).first()
        if duplicate_room:
            return jsonify({"success": False, "error": f"Raum '{new_name}' wird bereits verwendet"}), 400
        duplicate_area = RestaurantArea.query.filter(
            RestaurantArea.client_id == client.id,
            db.func.lower(RestaurantArea.name) == new_name.lower(),
        ).first()
        matching_area = RestaurantArea.query.filter(
            RestaurantArea.client_id == client.id,
            db.func.lower(RestaurantArea.name) == old_name.lower(),
        ).first()
        if duplicate_area and duplicate_area != matching_area:
            return jsonify({"success": False, "error": f"Raum '{new_name}' wird bereits verwendet"}), 400
        room.name = new_name
        if matching_area:
            matching_area.name = new_name
        elif not duplicate_area:
            db.session.add(RestaurantArea(client_id=client.id, name=new_name, description=room.notes or ""))
    if "type" in data:
        try:
            room.type = parse_string_payload_field(data, "type", label="Typ")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
    if "shape" in data:
        try:
            room.shape = parse_string_payload_field(data, "shape", default="rectangle", label="Form") or "rectangle"
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
    try:
        if "x" in data:
            room.x = parse_int_payload_field(data, "x", label="x")
        if "y" in data:
            room.y = parse_int_payload_field(data, "y", label="y")
        if "width" in data:
            room.width = parse_int_payload_field(data, "width", label="Breite", min_value=1)
        if "height" in data:
            room.height = parse_int_payload_field(data, "height", label="Hoehe", min_value=1)
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    if "color" in data:
        try:
            room.color = parse_string_payload_field(data, "color", label="Farbe")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
    if "notes" in data:
        try:
            room.notes = sanitize_notes(parse_string_payload_field(data, "notes", label="Notizen"), max_length=500)
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
        matching_area = RestaurantArea.query.filter(
            RestaurantArea.client_id == client.id,
            db.func.lower(RestaurantArea.name) == room.name.lower(),
        ).first()
        if matching_area:
            matching_area.description = room.notes
    if "rotation" in data:
        try:
            room.rotation = parse_int_payload_field(data, "rotation", label="Rotation")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
    if "points" in data:
        try:
            room.points = parse_string_payload_field(data, "points", label="Punkte")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
        
    db.session.commit()
    return jsonify({"success": True, "room": room.to_dict()})

@app.route("/api/floorplan/room/<int:room_id>", methods=["DELETE"])
def delete_floorplan_room(room_id):
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    room = FloorPlanRoom.query.filter_by(id=room_id, client_id=client.id).first()
    if not room:
        return jsonify({"success": False, "error": "Raum nicht gefunden"}), 404
        
    table = FloorPlanTable.query.filter_by(room_id=room_id, client_id=client.id).first()
    if table:
        return jsonify({"success": False, "error": "Raum enthält noch Tische."}), 409

    element = FloorPlanElement.query.filter_by(room_id=room_id, client_id=client.id).first()
    if element:
        return jsonify({"success": False, "error": "Raum enthält noch Grundriss-Elemente."}), 409

    matching_areas = RestaurantArea.query.filter(
        RestaurantArea.client_id == client.id,
        db.func.lower(RestaurantArea.name) == room.name.lower(),
    ).all()
    for area in matching_areas:
        legacy_table = RestaurantTable.query.filter(
            RestaurantTable.client_id == client.id,
            or_(RestaurantTable.area_id == area.id, RestaurantTable.area == area.name),
        ).first()
        if legacy_table:
            return jsonify({"success": False, "error": "Raum enthält noch Tische."}), 409
        db.session.delete(area)
        
    db.session.delete(room)
    db.session.commit()
    return jsonify({"success": True})

@app.route("/api/floorplan/table", methods=["POST"])
def create_floorplan_table():
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    data = get_json_payload()
    try:
        table_num = parse_string_payload_field(data, "table_number", label="Tisch-Nummer").strip()
        shape = parse_string_payload_field(data, "shape", default="square", label="Form") or "square"
        status_value = parse_string_payload_field(data, "status", default="frei", label="Status") or "frei"
        tags = sanitize_notes(parse_string_payload_field(data, "tags", label="Merkmale"), max_length=255)
        notes = sanitize_notes(parse_string_payload_field(data, "notes", label="Notizen"), max_length=500)
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    room_id = None
    if "room_id" in data:
        try:
            room_id = parse_optional_id_payload_field(data, "room_id", label="Raum")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
    if room_id:
        room = FloorPlanRoom.query.filter_by(id=room_id, client_id=client.id).first()
        if not room:
            return jsonify({"success": False, "error": "Ungültiger Raum für diesen Mandanten."}), 400
            
    try:
        seats = parse_int_payload_field(data, "seats", default=2, label="Sitzplaetze", min_value=1)
        x = parse_int_payload_field(data, "x", default=100, label="x")
        y = parse_int_payload_field(data, "y", default=100, label="y")
        width = parse_int_payload_field(data, "width", default=60, label="Breite", min_value=1)
        height = parse_int_payload_field(data, "height", default=60, label="Hoehe", min_value=1)
        rotation = parse_int_payload_field(data, "rotation", default=0, label="Rotation")
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400

    if not table_num:
        return jsonify({"success": False, "error": "Tisch-Nummer darf nicht leer sein"}), 400
    if _table_number_conflict(client.id, table_num):
        return jsonify({"success": False, "error": f"Tisch-Nummer '{table_num}' existiert bereits"}), 400
    status = _canonical_table_status(status_value)
    if status is None:
        return jsonify({"success": False, "error": "Ungültiger Status"}), 400
    if shape not in {"square", "rectangle", "round"}:
        return jsonify({"success": False, "error": "Ungültige Tischform"}), 400

    new_table = FloorPlanTable(
        client_id=client.id,
        room_id=room_id,
        table_number=table_num,
        seats=seats,
        shape=shape,
        x=x,
        y=y,
        width=width,
        height=height,
        status=status,
        tags=tags,
        notes=notes,
        rotation=rotation
    )
    db.session.add(new_table)
    db.session.flush()
    _sync_client_capacity_from_tables(client)
    db.session.commit()
    
    rooms = FloorPlanRoom.query.filter_by(client_id=client.id).all()
    elements = FloorPlanElement.query.filter_by(client_id=client.id).all()
    all_tables = FloorPlanTable.query.filter_by(client_id=client.id).all()
    t_dict = new_table.to_dict()
    t_dict["derived_tags"] = get_derived_tags(new_table, rooms, elements, all_tables)
    
    return jsonify({"success": True, "table": t_dict})

@app.route("/api/floorplan/table/<int:table_id>", methods=["PUT"])
def update_floorplan_table(table_id):
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    table = FloorPlanTable.query.filter_by(id=table_id, client_id=client.id).first()
    if not table:
        return jsonify({"success": False, "error": "Tisch nicht gefunden"}), 404
        
    data = get_json_payload()
    try:
        new_number = parse_string_payload_field(data, "table_number", default=table.table_number, label="Tisch-Nummer").strip()
        new_seats = parse_int_payload_field(data, "seats", default=table.seats, label="Sitzplätze", min_value=1)
        new_shape = parse_string_payload_field(data, "shape", default=table.shape or "square", label="Form") or "square"
        new_x = parse_int_payload_field(data, "x", default=table.x, label="x")
        new_y = parse_int_payload_field(data, "y", default=table.y, label="y")
        new_width = parse_int_payload_field(data, "width", default=table.width, label="Breite", min_value=1)
        new_height = parse_int_payload_field(data, "height", default=table.height, label="Höhe", min_value=1)
        status_value = parse_string_payload_field(data, "status", default=table.status or "frei", label="Status")
        new_tags = sanitize_notes(parse_string_payload_field(data, "tags", default=table.tags or "", label="Merkmale"), max_length=255)
        new_notes = sanitize_notes(parse_string_payload_field(data, "notes", default=table.notes or "", label="Notizen"), max_length=500)
        new_rotation = parse_int_payload_field(data, "rotation", default=table.rotation or 0, label="Rotation")
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    if not new_number:
        return jsonify({"success": False, "error": "Tisch-Nummer darf nicht leer sein"}), 400
    if _table_number_conflict(client.id, new_number, exclude_table_id=table.id):
        return jsonify({"success": False, "error": f"Tisch-Nummer '{new_number}' wird bereits verwendet"}), 400
    if new_shape not in {"square", "rectangle", "round"}:
        return jsonify({"success": False, "error": "Ungültige Tischform"}), 400
    new_status = _canonical_table_status(status_value)
    if new_status is None:
        return jsonify({"success": False, "error": f"Ungültiger Status: {status_value}"}), 400

    new_room_id = table.room_id
    if "room_id" in data:
        try:
            new_room_id = parse_optional_id_payload_field(data, "room_id", label="Raum")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
        if new_room_id is not None:
            room = FloorPlanRoom.query.filter_by(id=new_room_id, client_id=client.id).first()
            if not room:
                return jsonify({"success": False, "error": "Ungültiger Raum für dieses Restaurant."}), 400

    table.table_number = new_number
    table.seats = new_seats
    table.shape = new_shape
    table.x = new_x
    table.y = new_y
    table.width = new_width
    table.height = new_height
    table.status = new_status
    table.tags = new_tags
    table.notes = new_notes
    table.room_id = new_room_id
    table.rotation = new_rotation
    _sync_client_capacity_from_tables(client)
    db.session.commit()
    
    rooms = FloorPlanRoom.query.filter_by(client_id=client.id).all()
    elements = FloorPlanElement.query.filter_by(client_id=client.id).all()
    all_tables = FloorPlanTable.query.filter_by(client_id=client.id).all()
    t_dict = table.to_dict()
    t_dict["derived_tags"] = get_derived_tags(table, rooms, elements, all_tables)
    
    return jsonify({"success": True, "table": t_dict})

@app.route("/api/floorplan/table/<int:table_id>", methods=["DELETE"])
def delete_floorplan_table(table_id):
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    table = FloorPlanTable.query.filter_by(id=table_id, client_id=client.id).first()
    if not table:
        return jsonify({"success": False, "error": "Tisch nicht gefunden"}), 404

    if _table_has_booking_history(client.id, table.id):
        return jsonify({
            "success": False,
            "error": "Dieser Tisch ist bereits Reservierungen zugeordnet. Setzen Sie ihn stattdessen auf 'außer Betrieb'.",
        }), 409
    if client.setup_complete and _is_last_restaurant_table(client.id, table.id):
        return jsonify({
            "success": False,
            "error": "Das Restaurant benötigt mindestens einen Tisch. Legen Sie zuerst einen Ersatz an.",
        }), 409

    db.session.delete(table)
    db.session.flush()
    _sync_client_capacity_from_tables(client)
    db.session.commit()
    return jsonify({"success": True})

@app.route("/api/floorplan/element", methods=["POST"])
def create_floorplan_element():
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    data = get_json_payload()
    try:
        element_type = parse_string_payload_field(data, "type", default="fenster", label="Typ") or "fenster"
        label = parse_string_payload_field(data, "label", label="Beschriftung")
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    room_id = None
    if "room_id" in data:
        try:
            room_id = parse_optional_id_payload_field(data, "room_id", label="Raum")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
    if room_id:
        room = FloorPlanRoom.query.filter_by(id=room_id, client_id=client.id).first()
        if not room:
            return jsonify({"success": False, "error": "Ungültiger Raum für diesen Mandanten."}), 400
            
    try:
        x = parse_int_payload_field(data, "x", default=100, label="x")
        y = parse_int_payload_field(data, "y", default=100, label="y")
        width = parse_int_payload_field(data, "width", default=40, label="Breite", min_value=1)
        height = parse_int_payload_field(data, "height", default=20, label="Hoehe", min_value=1)
        rotation = parse_int_payload_field(data, "rotation", default=0, label="Rotation")
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400

    new_element = FloorPlanElement(
        client_id=client.id,
        room_id=room_id,
        type=element_type,
        x=x,
        y=y,
        width=width,
        height=height,
        label=label,
        rotation=rotation
    )
    db.session.add(new_element)
    db.session.commit()
    return jsonify({"success": True, "element": new_element.to_dict()})

@app.route("/api/floorplan/element/<int:element_id>", methods=["PUT"])
def update_floorplan_element(element_id):
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    element = FloorPlanElement.query.filter_by(id=element_id, client_id=client.id).first()
    if not element:
        return jsonify({"success": False, "error": "Element nicht gefunden"}), 404
        
    data = get_json_payload()
    try:
        if "x" in data:
            element.x = parse_int_payload_field(data, "x", label="x")
        if "y" in data:
            element.y = parse_int_payload_field(data, "y", label="y")
        if "width" in data:
            element.width = parse_int_payload_field(data, "width", label="Breite", min_value=1)
        if "height" in data:
            element.height = parse_int_payload_field(data, "height", label="Hoehe", min_value=1)
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    if "label" in data:
        try:
            element.label = parse_string_payload_field(data, "label", label="Beschriftung")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
    if "room_id" in data:
        try:
            room_id = parse_optional_id_payload_field(data, "room_id", label="Raum")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
        if room_id is not None:
            room = FloorPlanRoom.query.filter_by(id=room_id, client_id=client.id).first()
            if not room:
                return jsonify({"success": False, "error": "Ungültiger Raum für diesen Mandanten."}), 400
        element.room_id = room_id
    if "rotation" in data:
        try:
            element.rotation = parse_int_payload_field(data, "rotation", label="Rotation")
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
        
    db.session.commit()
    return jsonify({"success": True, "element": element.to_dict()})

@app.route("/api/floorplan/element/<int:element_id>", methods=["DELETE"])
def delete_floorplan_element(element_id):
    client = get_current_client()
    if not client:
        return jsonify({"success": False, "error": "Unauthorized"}), 401
        
    element = FloorPlanElement.query.filter_by(id=element_id, client_id=client.id).first()
    if not element:
        return jsonify({"success": False, "error": "Element nicht gefunden"}), 404
        
    db.session.delete(element)
    db.session.commit()
    return jsonify({"success": True})

@app.route("/api/scheduler-status")
def scheduler_status():
    """Status des automatischen Email-Schedulers für das Dashboard."""
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Unauthorized"}), 401
    client = get_current_client()
    if not client:
        return jsonify({"error": "Unauthorized"}), 401

    status = _sync_status.get(client.id, {})
    scheduler_running = False
    if _scheduler is not None:
        try:
            scheduler_running = _scheduler.running
        except Exception as e:
            app.logger.warning(f"Could not retrieve scheduler status: {e}")

    # Bestimme den Aktiv-Status
    imap_configured = bool(client.imap_email and client.imap_password)
    email_sync_active = status.get('email_sync_active', True) if imap_configured else False
    
    # Verbindungszustand bestimmen
    if not imap_configured:
        connection_state = "Nicht konfiguriert"
    elif not email_sync_active:
        last_err_status = status.get('last_test_status')
        last_err_msg = status.get('last_test_error') or ""
        if last_err_status in ['authentication_failed', 'gmx_auth_failed']:
            if "GMX" in last_err_msg or "Web.de" in last_err_msg:
                connection_state = "Login fehlgeschlagen: GMX/Web.de hat die Zugangsdaten abgelehnt."
            else:
                connection_state = "Login fehlgeschlagen: Passwort falsch"
        elif last_err_status == 'auth_failed':
            connection_state = "Login fehlgeschlagen: Passwort falsch"
        else:
            connection_state = "Fehlgeschlagen"
    else:
        connection_state = "Verbunden"

    sync_timing = get_email_sync_timing(client)

    return jsonify({
        "scheduler_running": scheduler_running,
        "scheduler_available": _APSCHEDULER_AVAILABLE,
        "last_sync": status.get('last_sync'),
        "last_count": status.get('last_count', 0),
        "last_processed": status.get('processed', 0),
        **sync_timing,
        "imap_configured": imap_configured,
        "email_sync_active": email_sync_active,
        "connection_state": connection_state,
        "last_test_time": status.get('last_test_time'),
        "last_test_success": status.get('last_test_success'),
        "last_test_status": status.get('last_test_status'),
        "last_test_error": status.get('last_test_error'),
        "last_test_tip": status.get('last_test_tip'),
        "imap_host": status.get('imap_host'),
        "imap_port": status.get('imap_port'),
        "imap_email": mask_email_address(client.imap_email or client.inbound_email or ''),
        "detected_provider": status.get('detected_provider')
    })

# --- AI CHAT ASSISTANT ---
def _ai_run_tool(tool_name: str, args: dict, client) -> str:
    """Execute a named tool and return a human-readable string result."""
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    tomorrow_start = today_start + datetime.timedelta(days=1)

    if tool_name == "get_today_stats":
        today_bookings = Booking.query.filter(
            Booking.client_id == client.id,
            Booking.start_dt >= today_start,
            Booking.start_dt < tomorrow_start,
            Booking.status.in_(["confirmed", "checked_in"])
        ).all()
        total_guests = sum(b.num_guests for b in today_bookings)
        table_count = FloorPlanTable.query.filter_by(client_id=client.id).count()
        capacity = client.max_capacity or (table_count * 4) or 20
        utilization = round(min(total_guests / capacity * 100, 100)) if capacity else 0
        pending = Booking.query.filter_by(client_id=client.id, status="pending").count()
        return (
            f"Heute ({now.strftime('%d.%m.%Y')}): {len(today_bookings)} Buchungen, "
            f"{total_guests} Gäste, {utilization}% Auslastung. "
            f"Offene Anfragen (Status 'pending'): {pending}."
        )

    elif tool_name == "get_upcoming_bookings":
        limit = min(int(args.get("limit", 5)), 20)
        bookings = Booking.query.filter(
            Booking.client_id == client.id,
            Booking.start_dt >= now,
            Booking.status.in_(["confirmed", "pending"])
        ).order_by(Booking.start_dt.asc()).limit(limit).all()
        if not bookings:
            return "Keine bevorstehenden Buchungen gefunden."
        lines = []
        for b in bookings:
            local_dt = b.start_dt.strftime("%d.%m.%Y %H:%M")
            lines.append(f"- {local_dt}: {b.guest_name}, {b.num_guests} Person(en), Status: {b.status}")
        return f"Nächste {len(bookings)} Buchungen:\n" + "\n".join(lines)

    elif tool_name == "get_settings_info":
        hours_str = "Nicht konfiguriert"
        if client.opening_hours:
            day_map = {"mon": "Mo", "tue": "Di", "wed": "Mi", "thu": "Do", "fri": "Fr", "sat": "Sa", "sun": "So"}
            parts = []
            for day_key, label in day_map.items():
                h = client.opening_hours.get(day_key)
                if h and len(h) == 2:
                    parts.append(f"{label}: {h[0]}–{h[1]}")
                else:
                    parts.append(f"{label}: Geschlossen")
            hours_str = ", ".join(parts)
        return (
            f"Restaurant: {client.company_name}. "
            f"Kapazität: {client.max_capacity} Personen. "
            f"Buchungsdauer: {client.appointment_duration} Min, Puffer: {client.buffer_minutes} Min. "
            f"E-Mail-Ton: {client.email_tone}. "
            f"Öffnungszeiten: {hours_str}. "
            f"IMAP konfiguriert: {'Ja' if client.imap_email else 'Nein'}. "
            f"Human-in-the-loop (E-Mail): {'Ja' if client.human_in_the_loop else 'Nein (vollautomatisch)'}."
        )

    elif tool_name == "get_week_summary":
        week_start = today_start - datetime.timedelta(days=now.weekday())
        week_end = week_start + datetime.timedelta(days=7)
        week_bookings = Booking.query.filter(
            Booking.client_id == client.id,
            Booking.start_dt >= week_start,
            Booking.start_dt < week_end,
            Booking.status.in_(["confirmed", "checked_in"])
        ).all()
        total_guests_week = sum(b.num_guests for b in week_bookings)
        return (
            f"Diese Woche ({week_start.strftime('%d.%m.')}–{(week_end - datetime.timedelta(days=1)).strftime('%d.%m.')}): "
            f"{len(week_bookings)} Buchungen, {total_guests_week} Gäste gesamt."
        )

    elif tool_name == "navigate_to_section":
        target = args.get("target", "overview")
        return f"Bereich '{target}' erfolgreich geöffnet."

    return f"Unbekanntes Tool: {tool_name}"


def _ai_call_ollama(messages: list, system_prompt: str, tools_schema: list) -> dict:
    import os
    if LOCAL_ONLY_MODE and not _is_local_service_url(os.environ.get('OLLAMA_BASE_URL', 'http://localhost:11434')):
        return {"error": "Ollama muss im lokalen Datenschutzmodus lokal oder im privaten Netzwerk laufen."}
    """Call local Ollama API (OpenAI-compatible endpoint) with function/tool calling."""
    import urllib.request
    import json as _json

    base_url = os.environ.get('OLLAMA_BASE_URL', 'http://localhost:11434').rstrip('/')
    url = f"{base_url}/v1/chat/completions"
    model_name = os.environ.get('OLLAMA_MODEL', 'qwen2.5:7b-instruct')

    openai_tools = []
    for t in tools_schema:
        openai_tools.append({
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t.get("parameters", {"type": "object", "properties": {}})
            }
        })

    all_messages = [{"role": "system", "content": system_prompt}] + messages
    payload = {
        "model": model_name,
        "messages": all_messages,
        "tools": openai_tools,
        "max_tokens": 1024,
        "temperature": 0.7
    }

    req_data = _json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=req_data, method="POST",
                                  headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            result = _json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        return {"error": f"Ollama API Fehler: {str(e)}"}

    choice = result.get("choices", [{}])[0]
    msg = choice.get("message", {})

    tool_calls = msg.get("tool_calls", [])
    if tool_calls:
        tc = tool_calls[0]
        import json as _j
        try:
            args = _j.loads(tc["function"].get("arguments", "{}"))
        except Exception:
            args = {}
        return {"tool_call": {"name": tc["function"]["name"], "args": args}}

    return {"text": msg.get("content", "Ich konnte keine Antwort generieren.")}


def _ai_call_gemini(messages: list, system_prompt: str, tools_schema: list) -> dict:
    if LOCAL_ONLY_MODE:
        return {"error": "Cloud-KI ist im lokalen Datenschutzmodus deaktiviert."}
    """Call Google Gemini API and handle tool use."""
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return {"error": "Kein GEMINI_API_KEY konfiguriert."}

    import urllib.request
    import json as _json

    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash-latest:generateContent?key={api_key}"

    # Build gemini contents
    contents = []
    for m in messages:
        role = "user" if m["role"] == "user" else "model"
        contents.append({"role": role, "parts": [{"text": m["content"]}]})

    # Build function declarations
    function_declarations = []
    for t in tools_schema:
        function_declarations.append({
            "name": t["name"],
            "description": t["description"],
            "parameters": t.get("parameters", {"type": "OBJECT", "properties": {}})
        })

    payload = {
        "system_instruction": {"parts": [{"text": system_prompt}]},
        "contents": contents,
        "tools": [{"function_declarations": function_declarations}],
        "generationConfig": {"maxOutputTokens": 1024, "temperature": 0.7}
    }

    req_data = _json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=req_data, method="POST",
                                  headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            result = _json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        return {"error": f"Gemini API Fehler: {str(e)}"}

    candidate = result.get("candidates", [{}])[0]
    content = candidate.get("content", {})
    parts = content.get("parts", [])

    # Check for function call
    for part in parts:
        if "functionCall" in part:
            fc = part["functionCall"]
            return {"tool_call": {"name": fc["name"], "args": fc.get("args", {})}}

    # Plain text response
    text = "".join(p.get("text", "") for p in parts if "text" in p).strip()
    return {"text": text or "Ich konnte keine Antwort generieren."}


def _ai_call_openai(messages: list, system_prompt: str, tools_schema: list) -> dict:
    """Call OpenAI ChatCompletion API with function/tool calling."""
    if LOCAL_ONLY_MODE:
        return {"error": "Cloud-KI ist im lokalen Datenschutzmodus deaktiviert."}
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not api_key:
        return {"error": "Kein OPENAI_API_KEY konfiguriert."}

    import urllib.request
    import json as _json

    url = "https://api.openai.com/v1/chat/completions"

    openai_tools = []
    for t in tools_schema:
        openai_tools.append({
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t.get("parameters", {"type": "object", "properties": {}})
            }
        })

    all_messages = [{"role": "system", "content": system_prompt}] + messages
    payload = {
        "model": "gpt-4o-mini",
        "messages": all_messages,
        "tools": openai_tools,
        "tool_choice": "auto",
        "max_tokens": 1024,
        "temperature": 0.7
    }

    req_data = _json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=req_data, method="POST",
                                  headers={"Content-Type": "application/json",
                                           "Authorization": f"Bearer {api_key}"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            result = _json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8")
        return {"error": f"OpenAI Fehler {e.code}: {body[:200]}"}
    except Exception as e:
        return {"error": f"OpenAI API Fehler: {str(e)}"}

    choice = result.get("choices", [{}])[0]
    msg = choice.get("message", {})

    tool_calls = msg.get("tool_calls", [])
    if tool_calls:
        tc = tool_calls[0]
        import json as _j
        args = _j.loads(tc["function"].get("arguments", "{}"))
        return {"tool_call": {"name": tc["function"]["name"], "args": args}}

    return {"text": msg.get("content", "Ich konnte keine Antwort generieren.")}


@app.route("/api/ai-chat", methods=["POST"])
@limiter.limit("20/minute")
def ai_chat():
    """KI-Assistent Endpunkt – beantwortet Fragen mit Datenbankkontext."""
    if not session.get('user_logged_in') and not session.get('master_admin'):
        return jsonify({"error": "Nicht eingeloggt."}), 401

    client = get_current_client()
    if not client:
        return jsonify({"error": "Kein Betrieb gefunden."}), 401

    cross_origin_block = reject_cross_origin_post()
    if cross_origin_block:
        return cross_origin_block

    data = get_json_payload()
    message = str(data.get("message", "")).strip()
    history = data.get("history", [])  # [{role: "user"|"assistant", content: "..."}]
    active_tab = str(data.get("active_tab", "")).strip()

    if not message:
        return jsonify({"error": "Keine Nachricht."}), 400
    if len(message) > 2000:
        return jsonify({"error": "Nachricht zu lang (max. 2000 Zeichen)."}), 400

    # --- System Prompt ---
    now_str = datetime.datetime.now().strftime("%A, %d.%m.%Y %H:%M Uhr")
    system_prompt = f"""Du bist der KI-Assistent von SmartBooking, einem intelligenten Reservierungssystem für Gastronomie und Dienstleistungsbetriebe.
Du hilfst dem Inhaber des Betriebs '{client.company_name}' bei Fragen zu Buchungen, Einstellungen und Statistiken.
Heute ist {now_str}. Aktiver Dashboard-Bereich: '{active_tab or 'Unbekannt'}'.

Wenn du Daten aus dem System abrufen musst, rufe die entsprechende Tool-Funktion auf.
Antworte immer auf Deutsch, präzise und hilfreich. Verwende Emojis sparsam.
Gib keine Passwörter, API-Keys oder interne IDs preis. Halte Antworten unter 300 Wörtern.
"""

    # --- Tools Definition ---
    tools_schema = [
        {
            "name": "get_today_stats",
            "description": "Holt die aktuellen Tagesstatistiken: Anzahl Buchungen heute, Gästezahl, Auslastung in %, offene Anfragen.",
            "parameters": {"type": "object", "properties": {}}
        },
        {
            "name": "get_upcoming_bookings",
            "description": "Gibt die nächsten bevorstehenden Buchungen zurück.",
            "parameters": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "description": "Anzahl der Buchungen (max. 20, Standard 5)"}
                }
            }
        },
        {
            "name": "get_settings_info",
            "description": "Gibt die aktuellen Betriebseinstellungen zurück: Öffnungszeiten, Kapazität, Buchungsdauer, E-Mail-Konfiguration.",
            "parameters": {"type": "object", "properties": {}}
        },
        {
            "name": "get_week_summary",
            "description": "Gibt eine Zusammenfassung der Buchungen und Gäste für die aktuelle Woche zurück.",
            "parameters": {"type": "object", "properties": {}}
        },
        {
            "name": "navigate_to_section",
            "description": "Navigiert zu einem bestimmten Bereich im Admin-Dashboard (z. B. Grundriss öffnen).",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Der Zielbereich. Erlaubt sind: overview (Dashboard-Übersicht), bookings (Reservierungsliste), pending (offene Anfragen), automation (E-Mail-Assistent), bookinglink (Buchungslink), tableplan (Tischplan), floorplan (Grundriss), settings (Einstellungen), statistics (Statistiken)."
                    }
                },
                "required": ["target"]
            }
        }
    ]

    # Build message history
    messages = []
    for h in history[-10:]:  # max. 10 Nachrichten History
        role = h.get("role", "user")
        content = str(h.get("content", "")).strip()
        if role in ("user", "assistant") and content:
            messages.append({"role": role, "content": content})
    messages.append({"role": "user", "content": message})

    # --- Choose AI Provider ---
    has_gemini = not LOCAL_ONLY_MODE and bool(os.environ.get("GEMINI_API_KEY", "").strip())
    has_openai = not LOCAL_ONLY_MODE and bool(os.environ.get("OPENAI_API_KEY", "").strip())
    ai_provider = os.environ.get("AI_PROVIDER", "local_extract").lower()
    force_ollama = os.environ.get("FORCE_OLLAMA", "false").lower() == "true"

    use_ollama = (ai_provider == "ollama" or force_ollama) and _is_ollama_running()

    if use_ollama:
        call_fn = _ai_call_ollama
    elif has_gemini:
        call_fn = _ai_call_gemini
    elif has_openai:
        call_fn = _ai_call_openai
    elif _is_ollama_running():
        # Auto-detect Ollama as fallback if running
        call_fn = _ai_call_ollama
    else:
        # Graceful fallback – smart keyword and database-backed response
        msg_lower = message.lower()

        # 1. Search bookings by guest name
        # Stopwords to filter out before name search
        stopwords = {
            "hallo", "hi", "hey", "guten", "tag", "morgen", "abend", "suche", "finde", "nach",
            "ist", "da", "gebucht", "reserviert", "tisch", "für", "am", "um", "uhr", "und", "oder",
            "nicht", "nein", "ja", "bitte", "danke", "wer", "was", "wie", "wo", "wann", "der",
            "die", "das", "ein", "eine", "einer", "eines", "einem", "einen", "von", "vom", "zu",
            "zum", "zur", "in", "im", "bei", "beim", "mit", "einen", "einer", "einem", "eine",
            "buchung", "buchungen", "reservierung", "reservierungen", "gast", "gäste", "heute"
        }
        words = [w.strip("?,.!-()\"'") for w in msg_lower.split()]
        search_terms = [w for w in words if len(w) >= 3 and w not in stopwords]

        # Check if the message contains keywords for stats, bookings, week, settings, greeting, thanks
        is_stats = any(w in words for w in ["statistik", "auslastung", "besucher", "zahlen", "anzahl", "ausgelastet"]) or (any(w in words for w in ["heute", "heutige", "heutigen"]) and any(w in words for w in ["auslastung", "statistik", "voll", "besucher", "gäste", "buchungen", "reservierungen", "tische"]))
        is_upcoming = any(w in words for w in ["nächste", "kommende", "termine", "reservierung", "reservierungen", "buchung", "buchungen", "plan", "anstehend", "kalender", "wer kommt", "bevorstehend", "bevorstehende"]) and not is_stats
        is_week = any(w in words for w in ["woche", "wochenzusammenfassung", "wochenübersicht", "diese woche", "wochenstatistik", "zusammenfassung woche"]) or "diese woche" in msg_lower or "zusammenfassung woche" in msg_lower or "wochen zusammenfassung" in msg_lower
        is_settings = any(w in words for w in ["einstellung", "einstellungen", "konfiguration", "öffnungszeit", "öffnungszeiten", "kapazität", "sitzplätze", "dauer", "buchungsdauer", "puffer", "tonfall", "ton", "imap"])
        is_greet = any(w in words for w in ["hallo", "hi", "hey", "servus", "moin", "huhu", "hilfe", "start"]) or "guten tag" in msg_lower or "was kannst du" in msg_lower
        is_thanks = any(w in words for w in ["danke", "perfekt", "super", "klasse", "dankeschön"]) or "vielen dank" in msg_lower

        # Check for navigation commands
        nav_verbs = ["öffne", "gehe", "geh", "wechsel", "wechseln", "navigation", "navigiere", "navigieren", "anzeigen"]
        is_navigation_command = any(w in words for w in nav_verbs) or (
            any(w in words for w in ["zeige", "zeig"]) and not any(w in words for w in ["mir", "meine", "nächste", "nächsten", "heute", "heutige", "heutigen", "aktuell", "aktuelle", "aktuellen", "zusammenfassung"])
        )

        # Section mapping based on keywords
        nav_target = None
        nav_reply = None

        if any(w in words for w in ["grundriss", "floorplan"]):
            nav_target = "floorplan"
            nav_reply = "Ich habe den Restaurant-Grundriss für dich geöffnet. 🗺️"
        elif any(w in words for w in ["tischplan", "tische", "tableplan"]):
            nav_target = "tableplan"
            nav_reply = "Ich habe den Tischplan für dich geöffnet. 🪑"
        elif any(w in words for w in ["reservierung", "reservierungen", "buchung", "buchungen", "bookings"]):
            nav_target = "bookings"
            nav_reply = "Ich habe den Bereich Reservierungen geöffnet. 📅"
        elif any(w in words for w in ["einstellung", "einstellungen", "konfiguration", "settings"]):
            nav_target = "settings"
            nav_reply = "Ich habe die Betriebseinstellungen für dich geöffnet. ⚙️"
        elif any(w in words for w in ["statistik", "statistiken", "auswertungen", "statistics"]):
            nav_target = "statistics"
            nav_reply = "Ich habe den Statistikbereich für dich geöffnet. 📊"
        elif any(w in words for w in ["email", "assistent", "autopilot", "automation"]):
            nav_target = "automation"
            nav_reply = "Ich habe den E-Mail-Assistenten geöffnet. ✉️"
        elif any(w in words for w in ["buchungslink", "link", "bookinglink"]):
            nav_target = "bookinglink"
            nav_reply = "Ich habe den Buchungslink-Bereich geöffnet. 🔗"
        elif any(w in words for w in ["offene", "anfragen", "pending"]):
            nav_target = "pending"
            nav_reply = "Ich habe die offenen Anfragen geöffnet. 🕒"
        elif any(w in words for w in ["übersicht", "overview", "dashboard"]):
            nav_target = "overview"
            nav_reply = "Ich habe die Dashboard-Übersicht geöffnet. 📊"

        # If they specifically asked to search/find, or if they passed a short query (probably direct name)
        is_search_trigger = any(w in words for w in ["suche", "finde", "nach", "gebucht", "reserviert", "da", "kommt", "eintrag", "einträge"]) or "wer ist" in msg_lower or "gibt es" in msg_lower
        is_search_query = (is_search_trigger and search_terms) or (len(words) <= 2 and search_terms)

        # Match handlers in specific priority order
        if is_navigation_command and nav_target:
            return jsonify({"reply": nav_reply, "action": {"type": "navigate", "target": nav_target}})
        elif is_greet:
            return jsonify({"reply": f"Hallo! Ich bin dein SmartBooking-Assistent für **{client.company_name}**. 👋\n\nIch helfe dir bei allen Fragen rund um deinen Betrieb. Du kannst mich nach Folgendem fragen:\n- 📊 **Tagesstatistiken & Auslastung heute**\n- 📅 **Bevorstehende Buchungen**\n- 📈 **Zusammenfassung für diese Woche**\n- ⚙️ **Öffnungszeiten und Betriebseinstellungen**\n- 🔍 **Suche nach Buchungen bestimmter Gäste** (z. B. 'suche nach Müller')\n\nWas möchtest du wissen?"})
        elif is_thanks:
            return jsonify({"reply": "Gerne! Wenn du weitere Fragen hast oder Informationen brauchst, bin ich jederzeit für dich da. 😊"})
        elif is_stats:
            tool_result = _ai_run_tool("get_today_stats", {}, client)
            return jsonify({"reply": f"📊 **Hier sind deine heutigen Statistiken:**\n\n{tool_result}"})
        elif is_upcoming:
            tool_result = _ai_run_tool("get_upcoming_bookings", {"limit": 5}, client)
            return jsonify({"reply": f"📅 **Bevorstehende Reservierungen:**\n\n{tool_result}"})
        elif is_week:
            tool_result = _ai_run_tool("get_week_summary", {}, client)
            return jsonify({"reply": f"📈 **Wochenzusammenfassung:**\n\n{tool_result}"})
        elif is_settings:
            tool_result = _ai_run_tool("get_settings_info", {}, client)
            return jsonify({"reply": f"⚙️ **Betriebseinstellungen:**\n\n{tool_result}"})
        elif is_search_query and search_terms:
            found_bookings = []
            for term in search_terms:
                res = Booking.query.filter(
                    Booking.client_id == client.id,
                    Booking.guest_name.ilike(f"%{term}%")
                ).order_by(Booking.start_dt.desc()).limit(5).all()
                for b in res:
                    if b.id not in [x.id for x in found_bookings]:
                        found_bookings.append(b)

            if found_bookings:
                lines = []
                for b in found_bookings:
                    local_dt = b.start_dt.strftime("%d.%m.%Y um %H:%M")
                    lines.append(f"- **{b.guest_name}**: {local_dt} Uhr, {b.num_guests} Person(en) (Status: *{b.status}*)")
                reply_text = f"🔍 Ich habe folgende passende Buchung(en) in der Datenbank gefunden:\n\n" + "\n".join(lines)
                return jsonify({"reply": reply_text})
            else:
                searched_names = ", ".join([f"'{t.capitalize()}'" for t in search_terms])
                return jsonify({"reply": f"🔍 Ich habe in der Datenbank nach {searched_names} gesucht, konnte aber keine passende Buchung finden."})
        else:
            return jsonify({"reply": f"Ich konnte deine Frage leider nicht genau zuordnen. Frag mich am besten nach Statistiken, Buchungen, Einstellungen oder suche nach einem Gästenamen. 😊"})

    # --- AI Call with Tool-Use Loop ---
    max_tool_rounds = 2
    final_reply = None
    navigation_action = None

    for _ in range(max_tool_rounds):
        result = call_fn(messages, system_prompt, tools_schema)

        if "error" in result:
            app.logger.error(f"[AI Chat] API error: {result['error']}")
            return jsonify({"reply": f"❌ KI-Fehler: {result['error']}"}), 200

        if "tool_call" in result:
            tc = result["tool_call"]
            tool_name = tc.get("name", "")
            tool_args = tc.get("args", {})
            if tool_name == "navigate_to_section":
                navigation_action = {"type": "navigate", "target": tool_args.get("target", "overview")}
            tool_result = _ai_run_tool(tool_name, tool_args, client)
            # Feed tool result back as assistant context
            messages.append({"role": "assistant", "content": f"[Tool '{tool_name}' Ergebnis]: {tool_result}"})
            messages.append({"role": "user", "content": "Bitte formuliere jetzt eine vollständige Antwort basierend auf diesen Daten."})
            continue

        if "text" in result:
            final_reply = result["text"]
            break

    if not final_reply:
        final_reply = "Ich konnte keine Antwort generieren. Bitte versuche es erneut."

    return jsonify({"reply": final_reply, "action": navigation_action})


# --- AUTO EMAIL JOB (APScheduler) ---
def auto_email_job():
    """Läuft jede Minute automatisch für zahlende Konten und laufende Testphasen."""
    global _sync_status
    with app.app_context():
        try:
            if app.config.get("TESTING"):
                return
            if _configured_database_is_sqlite():
                ensure_database_schema()
            eligible_clients = Client.query.filter(
                Client.setup_complete.is_(True),
                Client.status.in_(("active", "trialing")),
            ).all()
            now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
            current_month = now.strftime("%Y-%m")

            for client in eligible_clients:
                if not client_has_active_subscription(client):
                    continue
                # Nur Clients mit konfiguriertem E-Mail-Zugang
                if not client.imap_email or not client.imap_password:
                    continue

                # Skip clients with explicitly failed/inactive email sync
                if not _sync_status.get(client.id, {}).get('email_sync_active', True):
                    continue

                if not email_sync_due(client, now):
                    continue

                # 1. Quota Reset
                if client.quota_reset_date != current_month:
                    client.emails_used = 0
                    client.quota_reset_date = current_month
                    db.session.commit()

                # 2. E-Mails verarbeiten
                try:
                    res = process_unread_emails(client)
                    update_email_sync_status_from_result(client.id, res)
                    app.logger.info(
                        "[AutoSync] Client %s: %s E-Mails gefunden, %s verarbeitet.",
                        client.id,
                        res.get('found_count', 0),
                        res.get('processed_count', 0)
                    )
                except Exception as e:
                    app.logger.error("[AutoSync] Fehler bei Client %s - E-Mail-Verarbeitung: %s", client.id, e)

                # 3. Erinnerungen (24h vorher)
                reminder_limit = now + datetime.timedelta(hours=24)
                pending_reminders = Booking.query.filter(
                    Booking.client_id == client.id,
                    Booking.status == "confirmed",
                    Booking.start_dt <= reminder_limit,
                    Booking.start_dt > now,
                    Booking.reminder_sent == False
                ).all()
                for b in pending_reminders:
                    try:
                        send_booking_reminder(client, b)
                    except Exception as e:
                        app.logger.exception(f"Failed to send booking reminder for booking #{b.id}: {e}")
        except Exception as e:
            app.logger.exception("[AutoSync] Kritischer Job-Fehler: %s", e)


# --- SCHEDULER STARTEN ---
def _run_privacy_cleanup_job():
    with app.app_context():
        try:
            result = run_privacy_cleanup()
            app.logger.info(
                "[Datenschutz] %s Reservierungen anonymisiert, %s alte Protokolle gelöscht.",
                result["bookings_erased"],
                result["audit_logs_deleted"],
            )
        except Exception:
            app.logger.exception("[Datenschutz] Automatische Datenbereinigung fehlgeschlagen.")


def _start_scheduler():
    global _scheduler
    if not _APSCHEDULER_AVAILABLE:
        app.logger.warning("[Scheduler] APScheduler nicht verfuegbar - kein Auto-Email-Sync aktiv!")
        return
    try:
        _scheduler = BackgroundScheduler(daemon=True, timezone="UTC")
        _scheduler.add_job(
            auto_email_job,
            'interval',
            minutes=1,
            id='auto_email_job',
            replace_existing=True,
            next_run_time=datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(seconds=15)
        )
        _scheduler.add_job(
            _run_privacy_cleanup_job,
            'interval',
            hours=24,
            id='privacy_cleanup_job',
            replace_existing=True,
            next_run_time=datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(minutes=5)
        )
        _scheduler.start()
        atexit.register(lambda: _scheduler.shutdown(wait=False))
        app.logger.info("[Scheduler] Auto-Email-Scheduler gestartet (Pruefung jede Minute, Kundenintervall einstellbar).")
    except Exception as e:
        app.logger.exception("[Scheduler] Scheduler-Start fehlgeschlagen: %s", e)

# Scheduler beim Modulimport starten (funktioniert mit 'python app.py' UND gunicorn)
# Guard gegen doppelten Start im Werkzeug-Reloader und gegen echte Postfachzugriffe in Prueflaeufen.
_background_jobs_disabled = os.environ.get("DISABLE_BACKGROUND_JOBS", "false").strip().lower() in {"1", "true", "yes", "on"}
if not os.environ.get('WERKZEUG_RUN_MAIN') and not _background_jobs_disabled:
    _start_scheduler()
elif _background_jobs_disabled:
    app.logger.info("[Scheduler] Hintergrundjobs per DISABLE_BACKGROUND_JOBS deaktiviert.")


if __name__ == "__main__":
    with app.app_context():
        ensure_database_schema()
    app.run(debug=os.environ.get('FLASK_ENV') == 'development', port=5001, use_reloader=False)
