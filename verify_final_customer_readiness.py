import argparse
import datetime as dt
import os
import re
import time
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


ROOT = Path(__file__).resolve().parent
LOCAL_APP_URL = "http://127.0.0.1:5001"


@dataclass
class CheckResult:
    name: str
    status: str
    detail: str
    command: str = ""
    highlights: tuple[str, ...] = ()


def run_command(name, args, timeout=180, pass_marker=None, pending_marker=None, allow_pending=False):
    command = " ".join(str(part) for part in args)
    try:
        proc = subprocess.run(
            args,
            cwd=ROOT,
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return CheckResult(name, "FAIL", f"Timeout after {timeout}s", command)

    output = f"{proc.stdout}\n{proc.stderr}".strip()
    highlights = tuple(extract_highlights(output))

    if pass_marker and pass_marker in output and proc.returncode == 0:
        return CheckResult(name, "PASS", pass_marker, command, highlights)

    if pending_marker and pending_marker in output and (allow_pending or proc.returncode in {0, 1}):
        return CheckResult(name, "PENDING", pending_marker, command, highlights)

    if proc.returncode == 0 and not pass_marker:
        return CheckResult(name, "PASS", "completed", command, highlights)

    detail = f"exit={proc.returncode}"
    if highlights:
        detail = highlights[-1]
    return CheckResult(name, "FAIL", detail, command, highlights)


def _local_app_is_reachable(timeout=2):
    try:
        with urllib.request.urlopen(f"{LOCAL_APP_URL}/", timeout=timeout) as response:
            return response.status < 500
    except Exception:
        return False


def _tail_file(path, max_lines=20):
    if not path.exists():
        return ()
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return tuple(line.strip() for line in lines[-max_lines:] if line.strip())


def start_local_app_for_customer_checks():
    if _local_app_is_reachable():
        return None, None, CheckResult(
            "Local customer-check app server",
            "PASS",
            "already running",
            f"GET {LOCAL_APP_URL}/",
            ("LocalServerMode=existing",),
        )

    log_path = ROOT / "scratch" / "final_gate_local_server.log"
    log_path.parent.mkdir(exist_ok=True)
    log_handle = log_path.open("w", encoding="utf-8", errors="replace")
    env = os.environ.copy()
    env.setdefault("FLASK_ENV", "development")
    env.setdefault("OAUTHLIB_INSECURE_TRANSPORT", "1")

    try:
        proc = subprocess.Popen(
            [sys.executable, "app.py"],
            cwd=ROOT,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
    except Exception as exc:
        log_handle.close()
        return None, None, CheckResult(
            "Local customer-check app server",
            "FAIL",
            f"start failed: {exc}",
            f"{sys.executable} app.py",
        )

    deadline = time.time() + 60
    while time.time() < deadline:
        if proc.poll() is not None:
            log_handle.close()
            return None, None, CheckResult(
                "Local customer-check app server",
                "FAIL",
                f"exited early with {proc.returncode}",
                f"{sys.executable} app.py",
                _tail_file(log_path),
            )
        if _local_app_is_reachable():
            return proc, log_handle, CheckResult(
                "Local customer-check app server",
                "PASS",
                "started",
                f"{sys.executable} app.py",
                ("LocalServerMode=started", f"LocalServerUrl={LOCAL_APP_URL}"),
            )
        time.sleep(1)

    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=10)
    log_handle.close()
    return None, None, CheckResult(
        "Local customer-check app server",
        "FAIL",
        "timeout waiting for local app",
        f"{sys.executable} app.py",
        _tail_file(log_path),
    )


def stop_local_app_for_customer_checks(proc, log_handle):
    if proc is None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=10)
    if log_handle:
        log_handle.close()


def run_command_with_local_app(name, args, timeout=180, pass_marker=None):
    local_app_proc, local_app_log, local_app_result = start_local_app_for_customer_checks()
    if local_app_result.status != "PASS":
        return CheckResult(
            name,
            "FAIL",
            f"local app unavailable: {local_app_result.detail}",
            local_app_result.command,
            local_app_result.highlights,
        )
    try:
        return run_command(name, args, timeout=timeout, pass_marker=pass_marker)
    finally:
        stop_local_app_for_customer_checks(local_app_proc, local_app_log)


def extract_highlights(output):
    interesting = (
        " passed",
        "FAILED",
        "ERROR",
        "VERIFICATION_RESULT=",
        "ROUNDTRIP_START_RESULT=",
        "ALL_PLAN_PAYMENTS_ARRIVED=",
        "CUSTOMER READINESS AUDIT",
        "Bestanden:",
        "Fehlgeschlagen:",
        "Warnungen:",
        "KEINE PROBLEME GEFUNDEN",
        "ALL AUTOMATED E-MAIL SYSTEM TESTS",
        "ALL TESTS PASSED",
        "Result:",
        "CHECKOUT_STATUS=",
        "CHECKOUT_PAYMENT_STATUS=",
        "LOCAL_CLIENT_ACTIVE=",
        "BOOKING_FOUND=",
        "REPLY_EMAIL_CHECK_ATTEMPTED=",
        "REPLY_EMAIL_FOUND=",
        "SOURCE_EMAIL_CHECK_ATTEMPTED=",
        "SOURCE_EMAIL_SEEN=",
        "REPLY_EMAIL_CAPTURED=",
        "REPLY_RECIPIENT_OK=",
        "REPLY_BODY_OK=",
        "SEND_ATTEMPTED=",
        "GUEST_PASSWORD_PRESENT=",
        "V23_FEATURE_MATRIX_RESULT=",
        "CUSTOMER_REQUIREMENT_COVERAGE_RESULT=",
        "REQ01=",
        "REQ18=",
        "NEXT_STEP=",
    )
    lines = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        if any(token in line for token in interesting):
            lines.append(line)
    return lines[-30:]


def check_deploy_zip():
    zip_path = ROOT / "deploy_clean.zip"
    if not zip_path.exists():
        return CheckResult("Deployment ZIP", "PENDING", "deploy_clean.zip missing")

    secret_hits = []
    external_asset_hits = []
    names = []
    env_text = ""
    checklist_text = ""
    live_setup_text = ""
    live_acceptance_text = ""
    live_test_packet_text = ""
    readiness_audit_text = ""
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            names.append(info.filename)
            if info.filename in {".env.example", "GO_LIVE_CHECKLIST.md", "LIVE_HOSTING_SETUP.md", "LIVE_ACCEPTANCE_PROTOCOL.md", "LIVE_EXTERNAL_TEST_PACKET.md", "FINAL_CUSTOMER_READINESS_AUDIT.md"}:
                text = zf.read(info).decode("utf-8", errors="replace")
                if info.filename == ".env.example":
                    env_text = text
                elif info.filename == "GO_LIVE_CHECKLIST.md":
                    checklist_text = text
                elif info.filename == "LIVE_HOSTING_SETUP.md":
                    live_setup_text = text
                elif info.filename == "LIVE_ACCEPTANCE_PROTOCOL.md":
                    live_acceptance_text = text
                elif info.filename == "LIVE_EXTERNAL_TEST_PACKET.md":
                    live_test_packet_text = text
                else:
                    readiness_audit_text = text
            if info.file_size == 0 or info.file_size > 2_000_000:
                continue
            text = zf.read(info).decode("utf-8", errors="replace")
            if re.search(r"sk_(test|live)_[A-Za-z0-9]", text):
                secret_hits.append(info.filename)
            if re.search(r"pk_(test|live)_[A-Za-z0-9]", text):
                secret_hits.append(info.filename)
            if re.search(r"whsec_[A-Za-z0-9]", text):
                secret_hits.append(info.filename)
            if info.filename.endswith(".html") and re.search(
                r"<(?:script|link|img)\b[^>]+(?:src|href)=['\"]https?://",
                text,
                re.IGNORECASE,
            ):
                external_asset_hits.append(info.filename)

    has_env = ".env" in names
    has_tests = any(name.startswith("tests/") or name.startswith("test_") for name in names)
    has_scratch = any(name.startswith("scratch/") for name in names)
    has_live_hosting_setup = "LIVE_HOSTING_SETUP.md" in names
    has_live_acceptance_protocol = "LIVE_ACCEPTANCE_PROTOCOL.md" in names
    has_live_test_packet = "LIVE_EXTERNAL_TEST_PACKET.md" in names
    has_readiness_audit = "FINAL_CUSTOMER_READINESS_AUDIT.md" in names
    has_roundtrip_placeholders = "EMAIL_ROUNDTRIP_CLIENT=" in env_text
    checklist_ok = (
        "start_manual_email_roundtrip.py" in checklist_text
        and "verify_stripe_plan_payments.py" in checklist_text
        and "verify_final_customer_readiness.py" in checklist_text
        and "StripeBillingAndPayments" in checklist_text
        and "TestSecurityHardening" in checklist_text
        and "browser_customer_test.py" in checklist_text
        and "Customer requirement coverage audit" in checklist_text
        and "LIVE_EXTERNAL_TEST_PACKET.md" in checklist_text
        and "FINAL_CUSTOMER_READINESS_AUDIT.md" in checklist_text
        and "LIVE_ACCEPTANCE_PROTOCOL.md" in checklist_text
    )
    live_setup_ok = (
        "STRIPE_SECRET_KEY=sk_live_..." in live_setup_text
        and "STRIPE_WEBHOOK_SECRET=whsec_..." in live_setup_text
        and "DATABASE_URL=postgresql://" in live_setup_text
        and "RATELIMIT_STORAGE_URI=redis://" in live_setup_text
        and "keine echten Secrets" in live_setup_text
    )
    live_acceptance_ok = (
        "Live-Abnahmeprotokoll" in live_acceptance_text
        and "FINAL_GATE_RESULT=PASS" in live_acceptance_text
        and "VERIFICATION_RESULT=PASS" in live_acceptance_text
        and "verify_production_readiness.py" in live_acceptance_text
        and "Freigabe erteilt | nein" in live_acceptance_text
    )
    live_test_packet_ok = (
        "Live External Test Packet" in live_test_packet_text
        and "FINAL_GATE_RESULT=PASS" in live_test_packet_text
        and "verify_production_readiness.py" in live_test_packet_text
        and "verify_manual_email_roundtrip.py" in live_test_packet_text
        and "verify_manual_stripe_checkout.py" in live_test_packet_text
        and "deploy_clean.zip" in live_test_packet_text
        and "keine Secrets" in live_test_packet_text
    )
    readiness_audit_ok = (
        "Harte Live-Blocker" in readiness_audit_text
        and "Zahlungssperre bei nicht aktivem Abo" in readiness_audit_text
        and "Geraete und Haupt-PC" in readiness_audit_text
        and "DSGVO und lokale Verarbeitung" in readiness_audit_text
        and "Kundenanforderungs-Abdeckung" in readiness_audit_text
        and "Aktueller Stand: lokal kundenreif geprueft" in readiness_audit_text
    )

    highlights = (
        f"EntryCount={len(names)}",
        f"HasEnv={has_env}",
        f"HasTests={has_tests}",
        f"HasScratch={has_scratch}",
        f"HasLiveHostingSetup={has_live_hosting_setup}",
        f"HasLiveAcceptanceProtocol={has_live_acceptance_protocol}",
        f"HasLiveExternalTestPacket={has_live_test_packet}",
        f"HasReadinessAudit={has_readiness_audit}",
        f"HasRoundtripPlaceholders={has_roundtrip_placeholders}",
        f"ChecklistMentionsFinalStripeSecurityChecks={checklist_ok}",
        f"LiveSetupMentionsProductionRequirements={live_setup_ok}",
        f"LiveAcceptanceProtocolReady={live_acceptance_ok}",
        f"LiveExternalTestPacketReady={live_test_packet_ok}",
        f"ReadinessAuditMentionsLiveBlockers={readiness_audit_ok}",
        f"ExternalAssetHitCount={len(set(external_asset_hits))}",
        f"SecretHitCount={len(set(secret_hits))}",
    )
    ok = (
        not has_env
        and not has_tests
        and not has_scratch
        and has_live_hosting_setup
        and has_live_acceptance_protocol
        and has_live_test_packet
        and has_readiness_audit
        and has_roundtrip_placeholders
        and checklist_ok
        and live_setup_ok
        and live_acceptance_ok
        and live_test_packet_ok
        and readiness_audit_ok
        and not external_asset_hits
        and not secret_hits
    )
    return CheckResult(
        "Deployment ZIP",
        "PASS" if ok else "FAIL",
        "clean" if ok else "needs attention",
        "internal zip scan",
        highlights,
    )


def check_deploy_zip_runtime_probe():
    zip_path = ROOT / "deploy_clean.zip"
    if not zip_path.exists():
        return CheckResult("Deployment ZIP runtime probe", "PENDING", "deploy_clean.zip missing")

    try:
        with tempfile.TemporaryDirectory(prefix="smartbooking_deploy_probe_") as tmp:
            extract_dir = Path(tmp)
            with zipfile.ZipFile(zip_path) as zf:
                names = [info.filename for info in zf.infolist()]
                unsafe = []
                for name in names:
                    target = (extract_dir / name).resolve()
                    if not str(target).startswith(str(extract_dir.resolve())):
                        unsafe.append(name)
                if unsafe:
                    return CheckResult(
                        "Deployment ZIP runtime probe",
                        "FAIL",
                        "unsafe zip paths",
                        "internal zip extraction probe",
                        (f"UnsafePathCount={len(unsafe)}",),
                    )
                zf.extractall(extract_dir)

            required_runtime_files = [
                "app.py",
                "requirements.txt",
                "Procfile",
                "runtime.txt",
                "templates/dashboard_v3.html",
                "templates/booking_widget.html",
                "templates/checkout.html",
                "static/style.css",
            ]
            missing = [rel for rel in required_runtime_files if not (extract_dir / rel).exists()]
            if missing:
                return CheckResult(
                    "Deployment ZIP runtime probe",
                    "FAIL",
                    "missing runtime files",
                    "internal zip extraction probe",
                    tuple(f"Missing={item}" for item in missing[:8]),
                )

            proc = subprocess.run(
                [sys.executable, "-m", "py_compile", str(extract_dir / "app.py")],
                cwd=extract_dir,
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=60,
            )
            if proc.returncode != 0:
                output = f"{proc.stdout}\n{proc.stderr}".strip()
                highlights = tuple(line.strip() for line in output.splitlines() if line.strip())[-8:]
                return CheckResult(
                    "Deployment ZIP runtime probe",
                    "FAIL",
                    "app.py compile failed",
                    "python -m py_compile extracted/app.py",
                    highlights,
                )

            return CheckResult(
                "Deployment ZIP runtime probe",
                "PASS",
                "extracted app compiles",
                "internal zip extraction probe",
                (
                    f"RuntimeFileCount={len(names)}",
                    "PathTraversalSafe=True",
                    "AppPyCompile=True",
                    f"RequiredRuntimeFiles={len(required_runtime_files)}",
                ),
            )
    except Exception as exc:
        return CheckResult("Deployment ZIP runtime probe", "FAIL", f"probe error: {exc}")


def _legacy_check_live_values_in_production(root_path):
    """Deprecated: report generation uses check_production_readiness_blockers()."""
    env_path = root_path / ".env.production"
    if not env_path.exists():
        return False, ["File .env.production is missing"]
    
    vals = {}
    try:
        content = env_path.read_text(encoding="utf-8", errors="ignore")
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            vals[k.strip()] = v.strip().strip('"').strip("'")
    except Exception as exc:
        return False, [f"Error reading file: {exc}"]
        
    keys_to_check = [
        "BASE_URL", "DATABASE_URL", "RATELIMIT_STORAGE_URI",
        "STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET",
        "STRIPE_PRICE_PLUS", "STRIPE_PRICE_PRO", "STRIPE_PRICE_ULTRA",
        "LEGAL_BUSINESS_NAME", "LEGAL_ADDRESS", "LEGAL_EMAIL"
    ]
    
    placeholders = {
        "deine-domain.de", "CHANGE_ME", "localhost", "127.0.0.1",
        "CHANGE_ME_USER", "CHANGE_ME_PASS", "sk_live_CHANGE_ME",
        "whsec_CHANGE_ME", "price_CHANGE_ME", "Mein Restaurant GmbH",
        "Musterstraße", "datenschutz@meinrestaurant.de"
    }
    
    placeholders_found = []
    for k in keys_to_check:
        val = vals.get(k, "")
        if not val:
            placeholders_found.append(f"{k} is empty")
        elif any(p in val for p in placeholders):
            placeholders_found.append(f"{k} contains placeholder/default value")
            
    is_live_configured = len(placeholders_found) == 0
    return is_live_configured, placeholders_found


def check_production_readiness_blockers(root_path):
    try:
        import verify_production_readiness as production_readiness
    except Exception as exc:
        return False, [f"Production readiness module import failed: {exc}"]

    env_path = root_path / ".env.production"
    if not env_path.exists():
        return False, ["File .env.production is missing"]

    production_results = []
    try:
        production_readiness.check_env(
            production_results,
            production_readiness._load_env(env_path),
            allow_test_stripe=False,
            local_dev=False,
        )
    except Exception as exc:
        return False, [f"Production readiness evaluation failed: {exc}"]

    blockers = []
    for ok, label, detail, warn_only in production_results:
        if ok or warn_only:
            continue
        if label.startswith("env:"):
            blockers.append(f"{label} {detail}")

    return len(blockers) == 0, blockers


def check_customer_requirement_coverage(results):
    """Cross-check that every major customer requirement has a visible gate proof."""
    status_by_name = {result.name: result.status for result in results}
    errors = []

    required_pass_checks = [
        "Full test suite",
        "Additional tests folder",
        "Stripe checkout/webhook/billing safeguards",
        "Stripe negative payment safeguards",
        "Account roles and AES-256 safeguards",
        "Local-only data and subscription lock safeguards",
        "Floorplan verification",
        "Customer readiness audit",
        "Browser customer E2E",
        "Endpoint and route permissions",
        "QR booking link endpoint",
        "Template syntax verification",
        "Frontend statistics UI proof",
        "UX elements proof",
        "Automated email system",
        "Local email roundtrip proof",
        "v23 feature matrix",
        "Deployment ZIP",
        "Deployment ZIP runtime probe",
    ]
    for check_name in required_pass_checks:
        if status_by_name.get(check_name) != "PASS":
            errors.append(f"{check_name} is not PASS")

    allowed_external_open_checks = {
        "Stripe plan payments": {"PASS", "SKIPPED"},
        "Hosted Stripe checkout verification": {"PASS", "PENDING"},
        "Real email roundtrip starter": {"PASS", "PENDING", "SKIPPED"},
        "Real email roundtrip verification": {"PASS", "PENDING"},
        "Production readiness": {"PASS", "PENDING"},
    }
    for result in results:
        if result.status == "FAIL":
            errors.append(f"{result.name} is FAIL")
        if result.status in {"PENDING", "SKIPPED"}:
            allowed = allowed_external_open_checks.get(result.name)
            if not allowed or result.status not in allowed:
                errors.append(f"{result.name} is unexpectedly {result.status}")

    files_to_require = {
        "FINAL_CUSTOMER_READINESS_AUDIT.md": [
            "## v23-Funktionsliste",
            "## Zahlungssperre bei nicht aktivem Abo",
            "## DSGVO und lokale Verarbeitung",
            "## Kundenanforderungs-Abdeckung",
            "Echter Stripe-Checkout | PENDING",
            "Echter IMAP/SMTP-Roundtrip | PENDING",
            "Produktionskonfiguration | PENDING",
        ],
        "GO_LIVE_CHECKLIST.md": [
            "Customer requirement coverage audit",
            "verify_final_customer_readiness.py --include-stripe-payments --send-email-roundtrip",
            "FINAL_GATE_RESULT=PENDING",
        ],
        "LIVE_ACCEPTANCE_PROTOCOL.md": [
            "Live-Abnahmeprotokoll",
            "FINAL_GATE_RESULT=PASS",
            "Freigabe erteilt | nein",
        ],
        "LIVE_EXTERNAL_TEST_PACKET.md": [
            "Live External Test Packet",
            "Projektordner auf dem Hauptrechner",
            "FINAL_GATE_RESULT=PASS",
            "verify_manual_email_roundtrip.py",
            "verify_manual_stripe_checkout.py",
        ],
        "scratch/verify_v23_feature_matrix.py": [
            "REQUIRED_REPORT_ROWS",
            "REQUIRED_SNIPPETS",
            "FEATURE_TESTS",
            "V23_FEATURE_MATRIX_RESULT=PASS",
        ],
    }
    for rel_path, snippets in files_to_require.items():
        path = ROOT / rel_path
        if not path.exists():
            errors.append(f"{rel_path} is missing")
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for snippet in snippets:
            if snippet not in text:
                errors.append(f"{rel_path} missing: {snippet}")

    v23_text = (ROOT / "scratch" / "verify_v23_feature_matrix.py").read_text(encoding="utf-8", errors="replace")
    for requirement_number in range(1, 19):
        if f"{requirement_number}:" not in v23_text:
            errors.append(f"v23 requirement {requirement_number} is missing from REQUIRED_REPORT_ROWS")

    highlights = [
        f"RequiredPassChecks={len(required_pass_checks)}",
        f"ExternalOpenChecks={len(allowed_external_open_checks)}",
        "V23Requirements=18",
        "LiveBlockersDocumented=True",
    ]
    if errors:
        highlights.extend(errors[:12])
        return CheckResult(
            "Customer requirement coverage audit",
            "FAIL",
            "CUSTOMER_REQUIREMENT_COVERAGE_RESULT=FAIL",
            "internal coverage audit",
            tuple(highlights),
        )

    highlights.append("CUSTOMER_REQUIREMENT_COVERAGE_RESULT=PASS")
    return CheckResult(
        "Customer requirement coverage audit",
        "PASS",
        "CUSTOMER_REQUIREMENT_COVERAGE_RESULT=PASS",
        "internal coverage audit",
        tuple(highlights),
    )


def write_report(results, report_path):
    report_path.parent.mkdir(parents=True, exist_ok=True)
    counts = {status: sum(1 for r in results if r.status == status) for status in ["PASS", "PENDING", "FAIL", "SKIPPED"]}
    
    is_live_configured, placeholders = check_production_readiness_blockers(ROOT)
    
    lines = [
        f"# Final Customer Readiness Gate {dt.datetime.now().strftime('%Y-%m-%d %H:%M')}",
        "",
        "This report prints only statuses and masked/high-level evidence. No secrets are written.",
        "",
        "## Summary",
        "",
        f"- PASS: {counts['PASS']}",
        f"- PENDING: {counts['PENDING']}",
        f"- FAIL: {counts['FAIL']}",
        f"- SKIPPED: {counts['SKIPPED']}",
        "",
        "## Production Readiness Analysis",
        "",
        "For a real production launch, all configuration values must be replaced with live keys.",
        f"- `STRUCTURE_READY=True`",
        f"- `LIVE_VALUES_CONFIGURED={is_live_configured}`",
        "",
    ]
    if not is_live_configured:
        lines.append("### Remaining Production Checks Before Live Launch:")
        for p in placeholders:
            lines.append(f"- `{p}`")
        lines.append("")
        
    lines.extend([
        "## Checks",
        "",
    ])
    for result in results:
        lines.append(f"### {result.status} - {result.name}")
        if result.command:
            lines.append(f"`{result.command}`")
        lines.append("")
        lines.append(f"Detail: `{result.detail}`")
        if result.highlights:
            lines.append("")
            lines.append("Highlights:")
            for item in result.highlights:
                lines.append(f"- `{item}`")
        lines.append("")

    report_path.write_text("\n".join(lines), encoding="utf-8")



def main(argv=None):
    parser = argparse.ArgumentParser(description="Run the final local customer-readiness gate without printing secrets.")
    parser.add_argument("--skip-full-tests", action="store_true", help="Skip the full pytest suite.")
    parser.add_argument("--include-stripe-payments", action="store_true", help="Create real Stripe sandbox test subscriptions and cancel them again.")
    parser.add_argument("--send-email-roundtrip", action="store_true", help="Send a real reservation email from the configured guest mailbox before verification.")
    parser.add_argument("--no-report", action="store_true", help="Do not write scratch/final_customer_readiness_gate_report.md.")
    args = parser.parse_args(argv)

    py = sys.executable
    results = []

    if args.skip_full_tests:
        results.append(CheckResult("Full test suite", "SKIPPED", "skipped by --skip-full-tests"))
    else:
        results.append(run_command("Full test suite", [py, "-m", "pytest", "-q"], timeout=300, pass_marker=" passed"))
        results.append(run_command("Additional tests folder", [py, "-m", "pytest", "tests", "-q"], timeout=120))

    results.append(
        run_command(
            "Stripe checkout/webhook/billing safeguards",
            [
                py,
                "-m",
                "pytest",
                "test_app.py",
                "-q",
                "-k",
                "StripeBillingAndPayments or validate_stripe_payment_invalid_session_id or readiness_check_rejects_test_stripe_keys_by_default or readiness_check_can_allow_test_stripe_for_sandbox",
            ],
            timeout=180,
            pass_marker=" passed",
        )
    )
    results.append(run_command("Stripe negative payment safeguards", [py, "scratch/verify_stripe_negative_tests.py"], timeout=120, pass_marker="VERIFICATION_RESULT=PASS"))

    results.append(
        run_command(
            "Account roles and AES-256 safeguards",
            [
                py,
                "-m",
                "pytest",
                "test_app.py",
                "-q",
                "-k",
                "TestSecurityHardening or TestSecurityAndMultiTenancy or TestSuperAdminLogin or TestStaffMemberSystem or TestProductionSecurity or TestProductionSecurityGuards or no_sensitive_data_in_response or admin_route_blocked_for_regular_client or superadmin_routes_blocked_for_client or cross_origin_posts_blocked_for_sensitive_email_apis or staff_creation_rejects_invalid_email or staff_creation_rejects_disposable_email",
            ],
            timeout=180,
            pass_marker=" passed",
        )
    )
    results.append(
        run_command(
            "Local-only data and subscription lock safeguards",
            [
                py,
                "-m",
                "pytest",
                "test_app.py",
                "-q",
                "-k",
                "local_only_blocks_external_ollama_url_even_when_forced or local_only_blocks_cloud_ai_and_external_ollama_chat_calls or local_only_disables_google_calendar_service_and_oauth_flow or inactive_subscription_blocks_dashboard_and_keeps_local_data or inactive_subscription_blocks_protected_api_with_payment_required or inactive_subscription_blocks_direct_email_processing or inactive_subscription_keeps_privacy_exports_available or public_booking_inactive_or_incomplete_client_returns_404 or widget_requires_privacy_acknowledgement or widget_records_privacy_notice_version_and_time or widget_renders_new_privacy_checkbox_text or send_automated_email_reply_contains_new_privacy_note",
            ],
            timeout=180,
            pass_marker=" passed",
        )
    )

    results.append(run_command("Floorplan verification", [py, "verify_floorplan.py"], timeout=120, pass_marker="ALL TESTS PASSED SUCCESSFULLY"))
    results.append(run_command_with_local_app("Customer readiness audit", [py, "scratch/customer_readiness_audit.py"], timeout=420, pass_marker="CUSTOMER READINESS AUDIT PASSED"))
    results.append(run_command_with_local_app("Browser customer E2E", [py, "scratch/browser_customer_test.py"], timeout=420, pass_marker="KEINE PROBLEME GEFUNDEN"))
    results.append(run_command("Endpoint and route permissions", [py, "scratch/verify_all_endpoints.py"], timeout=180, pass_marker="VERIFICATION SUCCESSFULLY COMPLETED"))
    results.append(run_command("QR booking link endpoint", [py, "scratch/verify_qr_route.py"], timeout=120, pass_marker="SUCCESS: The local QR Code route is 100% operational"))
    results.append(run_command("Template syntax verification", [py, "scratch/verify_templates.py"], timeout=120, pass_marker="Verification complete. Errors found: 0"))
    results.append(run_command("Frontend statistics UI proof", [py, "scratch/verify_ui_proof.py"], timeout=120, pass_marker="PROOF SUCCESSFUL"))
    results.append(run_command("UX elements proof", [py, "scratch/verify_ux_elements.py"], timeout=120, pass_marker="ALL UX/UI ELEMENTS SUCCESSFULLY VERIFIED"))
    results.append(run_command("Automated email system", [py, "scratch/verify_email_system.py"], timeout=180, pass_marker="ALL AUTOMATED E-MAIL SYSTEM TESTS SUCCESSFULLY VERIFIED"))
    results.append(run_command("Local email roundtrip proof", [py, "scratch/verify_local_email_roundtrip.py"], timeout=180, pass_marker="VERIFICATION_RESULT=PASS"))
    results.append(run_command("v23 feature matrix", [py, "scratch/verify_v23_feature_matrix.py"], timeout=240, pass_marker="V23_FEATURE_MATRIX_RESULT=PASS"))

    if args.include_stripe_payments:
        results.append(run_command("Stripe plan payments", [py, "scratch/verify_stripe_plan_payments.py"], timeout=240, pass_marker="VERIFICATION_RESULT=PASS"))
    else:
        results.append(CheckResult("Stripe plan payments", "SKIPPED", "run with --include-stripe-payments to create/cancel sandbox subscriptions"))

    results.append(
        run_command(
            "Hosted Stripe checkout verification",
            [py, "scratch/verify_manual_stripe_checkout.py"],
            timeout=120,
            pass_marker="VERIFICATION_RESULT=PASS",
            pending_marker="VERIFICATION_RESULT=PENDING",
            allow_pending=True,
        )
    )

    if args.send_email_roundtrip:
        results.append(
            run_command(
                "Real email roundtrip starter",
                [py, "scratch/start_manual_email_roundtrip.py"],
                timeout=180,
                pass_marker="ROUNDTRIP_START_RESULT=PASS",
                pending_marker="ROUNDTRIP_START_RESULT=PENDING",
                allow_pending=True,
            )
        )
    else:
        results.append(CheckResult("Real email roundtrip starter", "SKIPPED", "run with --send-email-roundtrip after setting EMAIL_ROUNDTRIP_*"))

    results.append(
        run_command(
            "Real email roundtrip verification",
            [py, "scratch/verify_manual_email_roundtrip.py"],
            timeout=180,
            pass_marker="VERIFICATION_RESULT=PASS",
            pending_marker="VERIFICATION_RESULT=PENDING",
            allow_pending=True,
        )
    )

    results.append(
        run_command(
            "Production readiness",
            [py, "verify_production_readiness.py", "--env-file", ".env.production"],
            timeout=120,
            pass_marker="Result: READY",
            pending_marker="Result: NOT READY",
            allow_pending=True,
        )
    )
    results.append(check_deploy_zip())
    results.append(check_deploy_zip_runtime_probe())
    results.append(check_customer_requirement_coverage(results))

    if not args.no_report:
        write_report(results, ROOT / "scratch" / "final_customer_readiness_gate_report.md")

    print("=== FINAL CUSTOMER READINESS GATE ===")
    for result in results:
        print(f"{result.status:7} {result.name}: {result.detail}")
        for item in result.highlights[:8]:
            print(f"        {item}")
        if len(result.highlights) > 8:
            print(f"        ... {len(result.highlights) - 8} more highlight lines in report")

    fail_count = sum(1 for result in results if result.status == "FAIL")
    pending_count = sum(1 for result in results if result.status in {"PENDING", "SKIPPED"})
    print("=====================================")
    if fail_count:
        print(f"FINAL_GATE_RESULT=FAIL ({fail_count} failed, {pending_count} pending/skipped)")
        return 1
    if pending_count:
        print(f"FINAL_GATE_RESULT=PENDING ({pending_count} pending/skipped)")
        return 2
    print("FINAL_GATE_RESULT=PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
