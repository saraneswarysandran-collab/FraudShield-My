"""
SMTP Email Delivery Service for FraudShieldMY.

Reads all configuration strictly from environment variables:
  - SMTP_HOST
  - SMTP_PORT (default: 587)
  - SMTP_USERNAME (fallback: SMTP_USER)
  - SMTP_PASSWORD
  - SMTP_FROM_EMAIL (fallback: SMTP_FROM)
  - APP_BASE_URL (default: http://127.0.0.1:8002)

Security properties:
  - Rejects email header injection (CR, LF, NUL) in headers and addresses.
  - Validates APP_BASE_URL and reset URLs before building or sending emails.
  - URL-encodes raw reset tokens and HTML-escapes all dynamic values.
  - Enforces strict TLS (SMTP_SSL on port 465, mandatory STARTTLS otherwise)
    with NO plaintext fallback.
  - Never logs credentials, recipient addresses, raw tokens, or reset URLs.
"""

import html
import logging
import os
import re
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import parseaddr
from urllib.parse import parse_qs, quote, urlparse

logger = logging.getLogger("fraudshield.email")

_EMAIL_ADDR_RE = re.compile(r"^[^@\s<>\r\n\x00]+@[^@\s<>\r\n\x00]+\.[^@\s<>\r\n\x00]+$")
_GMAIL_HOSTS = frozenset({"smtp.gmail.com", "smtp.googlemail.com"})
_SMTP_TIMEOUT_SECONDS = 15


def _contains_header_injection(value: str) -> bool:
    return any(ch in value for ch in ("\r", "\n", "\x00"))


def _is_valid_email_address(value: str, *, allow_display_name: bool = False) -> bool:
    cleaned = (value or "").strip()
    if not cleaned or _contains_header_injection(cleaned):
        return False
    display_name, addr = parseaddr(cleaned)
    if not allow_display_name and display_name:
        return False
    if display_name and (_contains_header_injection(display_name) or "<" in display_name or ">" in display_name):
        return False
    if not addr or len(addr) > 254:
        return False
    return bool(_EMAIL_ADDR_RE.match(addr))


def _normalize_smtp_password(host: str, raw_password: str) -> str:
    pw = (raw_password or "").strip()
    if host.lower() in _GMAIL_HOSTS:
        # Google displays 16-character App Passwords grouped with spaces.
        pw = re.sub(r"\s+", "", pw)
    return pw


def _validate_base_url(raw_url: str) -> str:
    candidate = (raw_url or "").strip().rstrip("/")
    if not candidate or _contains_header_injection(candidate) or any(ch.isspace() for ch in candidate):
        raise ValueError("APP_BASE_URL is invalid.")
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("APP_BASE_URL must use http or https with a valid hostname.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("APP_BASE_URL must not contain credentials, query parameters, or fragments.")
    return candidate


def _validate_reset_url(reset_url: str) -> bool:
    candidate = (reset_url or "").strip()
    if not candidate or _contains_header_injection(candidate) or any(ch.isspace() for ch in candidate):
        return False
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    if parsed.username or parsed.password or parsed.fragment:
        return False
    if parsed.path.rstrip("/") != "/reset-password":
        return False
    qs = parse_qs(parsed.query)
    tokens = qs.get("token") or []
    return bool(tokens and tokens[0].strip())


def get_smtp_config() -> dict[str, object]:
    host = (os.getenv("SMTP_HOST") or "").strip()
    port_raw = (os.getenv("SMTP_PORT") or "587").strip()
    try:
        port = int(port_raw)
    except ValueError:
        port = 587
    if not (1 <= port <= 65535):
        port = 587

    # Prefer SMTP_USERNAME / SMTP_FROM_EMAIL; preserve backward compatibility with SMTP_USER / SMTP_FROM.
    user = (os.getenv("SMTP_USERNAME") or os.getenv("SMTP_USER") or "").strip()
    password = _normalize_smtp_password(host, os.getenv("SMTP_PASSWORD") or "")
    sender = (os.getenv("SMTP_FROM_EMAIL") or os.getenv("SMTP_FROM") or "").strip()
    base_url = (os.getenv("APP_BASE_URL") or "http://127.0.0.1:8002").strip().rstrip("/")
    return {
        "host": host,
        "port": port,
        "user": user,
        "password": password,
        "sender": sender,
        "base_url": base_url,
    }


def is_smtp_configured() -> bool:
    cfg = get_smtp_config()
    host = str(cfg["host"])
    sender = str(cfg["sender"])
    user = str(cfg["user"])
    password = str(cfg["password"])
    base_url = str(cfg["base_url"])

    if not host or _contains_header_injection(host) or any(ch.isspace() for ch in host):
        return False
    if not _is_valid_email_address(sender, allow_display_name=True):
        return False
    if host.lower() in _GMAIL_HOSTS and (not user or not password):
        return False
    if user and _contains_header_injection(user):
        return False
    try:
        _validate_base_url(base_url)
    except ValueError:
        return False
    return True


def build_reset_url(raw_token: str) -> str:
    base_url = _validate_base_url(str(get_smtp_config()["base_url"]))
    cleaned_token = (raw_token or "").strip()
    if not cleaned_token or _contains_header_injection(cleaned_token) or any(ch.isspace() for ch in cleaned_token):
        raise ValueError("Reset token is invalid.")
    encoded_token = quote(cleaned_token, safe="")
    return f"{base_url}/reset-password?token={encoded_token}"


def render_password_reset_email(reset_url: str, expiry_minutes: int) -> tuple[str, str]:
    """Build plain-text and mobile-friendly HTML password-reset email bodies."""
    safe_expiry = int(expiry_minutes)
    safe_url = html.escape(reset_url, quote=True)

    plain_body = (
        "FraudShieldMY — Password Reset Request\n"
        "======================================\n\n"
        "We received a request to reset the password for your FraudShieldMY account.\n\n"
        f"Click or paste the single-use link below to choose a new password "
        f"(this link expires in {safe_expiry} minutes):\n\n"
        f"{reset_url}\n\n"
        "Security Reminder:\n"
        "- If you did not request this reset, you can safely ignore this email.\n"
        "- Your current password and active signed-in sessions remain unchanged "
        "until you complete the reset.\n"
        "- Never forward this link or share it with anyone.\n\n"
        "FraudShieldMY — Online Scam Reporting & Management System\n"
        "This is an automated security message. Please do not reply."
    )

    html_body = f"""\
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>FraudShieldMY — Password Reset Request</title>
</head>
<body style="margin:0;padding:0;background-color:#F1F5F9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#0F172A;">
  <div style="display:none;max-height:0;overflow:hidden;opacity:0;color:transparent;">
    Reset your FraudShieldMY password. This single-use link expires in {safe_expiry} minutes.
  </div>
  <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="background-color:#F1F5F9;padding:24px 12px;">
    <tr>
      <td align="center">
        <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="max-width:560px;background-color:#FFFFFF;border:1px solid #E2E8F0;border-radius:14px;overflow:hidden;">
          <!-- Header -->
          <tr>
            <td style="background-color:#0B192C;padding:22px 28px;">
              <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%">
                <tr>
                  <td style="font-size:21px;font-weight:700;letter-spacing:-0.02em;color:#FFFFFF;">
                    FraudShield<span style="color:#EF4444;">MY</span>
                  </td>
                  <td align="right" style="font-size:11px;font-weight:600;letter-spacing:0.06em;text-transform:uppercase;color:#93C5FD;">
                    Security Notice
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <!-- Body -->
          <tr>
            <td style="padding:30px 28px 24px;">
              <h1 style="margin:0 0 12px;font-size:22px;line-height:1.3;color:#0F172A;">
                Reset your password
              </h1>
              <p style="margin:0 0 18px;font-size:15px;line-height:1.6;color:#334155;">
                We received a request to reset the password for your FraudShieldMY account.
                Click the button below to create a new password.
              </p>

              <!-- Expiry Callout -->
              <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="margin:0 0 22px;background-color:#EFF6FF;border:1px solid #BFDBFE;border-radius:8px;">
                <tr>
                  <td style="padding:12px 16px;font-size:13px;line-height:1.5;color:#1E40AF;">
                    <strong>Time-limited &amp; single-use:</strong> This secure link will expire in
                    <strong>{safe_expiry} minutes</strong> and can only be used once.
                  </td>
                </tr>
              </table>

              <!-- Primary Button -->
              <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 24px;">
                <tr>
                  <td align="center" style="border-radius:8px;background-color:#2563EB;">
                    <a href="{safe_url}"
                       style="display:inline-block;padding:13px 26px;font-size:15px;font-weight:600;color:#FFFFFF;text-decoration:none;border-radius:8px;">
                      Reset My Password
                    </a>
                  </td>
                </tr>
              </table>

              <!-- Fallback Copy-Paste URL -->
              <p style="margin:0 0 8px;font-size:13px;line-height:1.5;color:#475569;">
                If the button does not work, copy and paste this link into your browser:
              </p>
              <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="margin:0 0 24px;background-color:#F8FAFC;border:1px solid #E2E8F0;border-radius:8px;">
                <tr>
                  <td style="padding:12px 14px;font-size:12px;line-height:1.5;color:#1E293B;word-break:break-all;font-family:Consolas,Monaco,'Courier New',monospace;">
                    <a href="{safe_url}" style="color:#2563EB;text-decoration:underline;">{safe_url}</a>
                  </td>
                </tr>
              </table>

              <!-- Warning Box -->
              <table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="background-color:#FEF2F2;border:1px solid #FECACA;border-radius:8px;">
                <tr>
                  <td style="padding:12px 16px;font-size:13px;line-height:1.5;color:#991B1B;">
                    <strong>Didn&rsquo;t request this?</strong> You can safely ignore this email.
                    Your current password and active signed-in sessions remain unchanged unless
                    this link is completed. Never forward this email to anyone.
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <!-- Footer -->
          <tr>
            <td style="background-color:#F8FAFC;border-top:1px solid #E2E8F0;padding:18px 28px;font-size:12px;line-height:1.5;color:#64748B;">
              <strong>FraudShieldMY</strong> &mdash; Online Scam Reporting &amp; Management System<br>
              This is an automated security message. Please do not reply directly to this email.
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""

    return plain_body, html_body


def send_password_reset_email(
    to_email: str,
    reset_url: str,
    expiry_minutes: int,
) -> bool:
    """
    Send a password-reset link via SMTP with strict TLS enforcement.
    Returns True on success, False if SMTP is unconfigured, inputs are invalid,
    TLS cannot be negotiated, or delivery fails.
    Never exposes or logs credentials, recipients, raw tokens, or reset URLs.
    """
    cfg = get_smtp_config()
    host = str(cfg["host"])
    port = int(cfg["port"])
    user = str(cfg["user"])
    password = str(cfg["password"])
    sender = str(cfg["sender"])

    if not is_smtp_configured():
        logger.warning("Password reset email skipped: SMTP is not properly configured.")
        return False

    recipient = (to_email or "").strip()
    if not _is_valid_email_address(recipient, allow_display_name=False):
        logger.warning("Password reset email rejected: invalid recipient email format.")
        return False

    if not _validate_reset_url(reset_url):
        logger.warning("Password reset email rejected: reset URL failed validation.")
        return False

    subject = "FraudShieldMY — Password Reset Request"
    if _contains_header_injection(subject):
        return False

    try:
        safe_expiry = max(1, int(expiry_minutes))
    except (TypeError, ValueError):
        return False

    plain_body, html_body = render_password_reset_email(reset_url, safe_expiry)

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = recipient
    msg.set_content(plain_body)
    msg.add_alternative(html_body, subtype="html")

    try:
        context = ssl.create_default_context()
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=_SMTP_TIMEOUT_SECONDS, context=context) as server:
                server.ehlo()
                if user and password:
                    server.login(user, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=_SMTP_TIMEOUT_SECONDS) as server:
                server.ehlo()
                # Strict TLS: abort if STARTTLS is unavailable — NEVER fall back to plaintext.
                server.starttls(context=context)
                server.ehlo()
                if user and password:
                    server.login(user, password)
                server.send_message(msg)
        return True
    except smtplib.SMTPNotSupportedError:
        logger.warning("SMTP delivery aborted: server does not support required STARTTLS.")
        return False
    except Exception as exc:
        # Log exception type only — never credentials, recipient details, or reset URL.
        logger.warning("SMTP delivery failed (%s).", type(exc).__name__)
        return False
