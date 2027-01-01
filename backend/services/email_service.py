"""
SMTP Email Delivery Service for FraudShieldMY.

Reads all configuration strictly from environment variables:
  - SMTP_HOST
  - SMTP_PORT (default: 587)
  - SMTP_USER
  - SMTP_PASSWORD
  - SMTP_FROM
  - APP_BASE_URL (default: http://127.0.0.1:8002)

Never logs credentials, reset tokens, or full reset URLs.
"""

import logging
import os
import smtplib
import ssl
from email.message import EmailMessage

logger = logging.getLogger("fraudshield.email")


def get_smtp_config() -> dict[str, object]:
    host = (os.getenv("SMTP_HOST") or "").strip()
    port_raw = (os.getenv("SMTP_PORT") or "587").strip()
    try:
        port = int(port_raw)
    except ValueError:
        port = 587
    user = (os.getenv("SMTP_USER") or "").strip()
    password = os.getenv("SMTP_PASSWORD") or ""
    sender = (os.getenv("SMTP_FROM") or "").strip()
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
    return bool(cfg["host"] and cfg["sender"])


def build_reset_url(raw_token: str) -> str:
    base_url = str(get_smtp_config()["base_url"])
    return f"{base_url}/reset-password?token={raw_token}"


def send_password_reset_email(
    to_email: str,
    reset_url: str,
    expiry_minutes: int,
) -> bool:
    """
    Send a password-reset link via SMTP.
    Returns True on success, False if SMTP is unconfigured or delivery fails.
    Never exposes or logs the raw token or credentials.
    """
    cfg = get_smtp_config()
    if not cfg["host"] or not cfg["sender"]:
        logger.warning("Password reset email skipped: SMTP_HOST or SMTP_FROM is not configured.")
        return False

    msg = EmailMessage()
    msg["Subject"] = "FraudShieldMY — Password Reset Request"
    msg["From"] = str(cfg["sender"])
    msg["To"] = to_email

    plain_body = (
        "You requested a password reset for your FraudShieldMY account.\n\n"
        f"Reset your password using this link (expires in {expiry_minutes} minutes):\n"
        f"{reset_url}\n\n"
        "If you did not request this reset, you can safely ignore this email. "
        "Your current password and active sessions remain unchanged."
    )
    html_body = f"""
    <html>
      <body style="font-family:Inter,Arial,sans-serif;background:#F4F6FA;padding:24px;color:#0F172A;">
        <div style="max-width:520px;margin:0 auto;background:#FFFFFF;border:1px solid #E2E8F0;border-radius:12px;padding:28px;">
          <h2 style="margin:0 0 12px;color:#0B192C;font-size:20px;">FraudShield<span style="color:#DC2626;">MY</span></h2>
          <p style="font-size:14px;line-height:1.6;color:#334155;">
            We received a request to reset your FraudShieldMY account password.
            This single-use link expires in <strong>{expiry_minutes} minutes</strong>.
          </p>
          <p style="margin:24px 0;">
            <a href="{reset_url}"
               style="display:inline-block;background:#2563EB;color:#FFFFFF;text-decoration:none;padding:12px 20px;border-radius:8px;font-weight:600;font-size:14px;">
              Reset My Password
            </a>
          </p>
          <p style="font-size:12.5px;color:#64748B;line-height:1.5;">
            If you did not request this email, please ignore it. Your password and active sessions will remain unchanged.
          </p>
        </div>
      </body>
    </html>
    """
    msg.set_content(plain_body)
    msg.add_alternative(html_body, subtype="html")

    host = str(cfg["host"])
    port = int(cfg["port"])
    user = str(cfg["user"])
    password = str(cfg["password"])

    try:
        context = ssl.create_default_context()
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=10, context=context) as server:
                if user and password:
                    server.login(user, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=10) as server:
                server.ehlo()
                try:
                    server.starttls(context=context)
                    server.ehlo()
                except smtplib.SMTPNotSupportedError:
                    logger.warning("SMTP server does not support STARTTLS; proceeding on configured transport.")
                if user and password:
                    server.login(user, password)
                server.send_message(msg)
        return True
    except Exception as exc:
        # Log exception type only — never credentials, recipient details, or reset URL
        logger.warning("SMTP delivery failed (%s).", type(exc).__name__)
        return False
