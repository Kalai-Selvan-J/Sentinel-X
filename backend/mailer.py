"""SMTP delivery for account recovery messages.

Configure SMTP_HOST, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD, SMTP_FROM,
and APP_BASE_URL as deployment environment variables. Never commit credentials.
"""
from email.message import EmailMessage
from html import escape
from urllib.parse import urlparse
import os
import smtplib
import ssl


def is_configured():
    required = ("SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_FROM", "APP_BASE_URL")
    if not all(os.environ.get(key, "").strip() for key in required):
        return False
    try:
        port = int(os.environ["SMTP_PORT"])
    except ValueError:
        return False
    parsed = urlparse(os.environ["APP_BASE_URL"])
    return 1 <= port <= 65535 and parsed.scheme == "https" and bool(parsed.netloc)


def send_password_reset(to_email, display_name, token):
    if not is_configured():
        raise RuntimeError("Password recovery email is not configured.")
    base_url = os.environ["APP_BASE_URL"].strip().rstrip("/")
    reset_url = base_url + "/account.html?reset_token=" + token
    message = EmailMessage()
    message["Subject"] = "Reset your SENTINEL-X password"
    message["From"] = os.environ["SMTP_FROM"].strip()
    message["To"] = to_email
    greeting = display_name.strip() or "there"
    message.set_content(
        f"Hello {greeting},\n\n"
        "A password reset was requested for your SENTINEL-X account. "
        "Use the link below within 30 minutes to choose a new password:\n\n"
        f"{reset_url}\n\n"
        "If you did not request this, you can ignore this email. "
        "Your password will not change unless the link is used.\n\n"
        "SENTINEL-X account security"
    )
    message.add_alternative(
        "<p>Hello " + escape(greeting) + ",</p>"
        "<p>A password reset was requested for your SENTINEL-X account. "
        "This link expires in 30 minutes and can only be used once.</p>"
        '<p><a href="' + escape(reset_url, quote=True) + '">Reset password</a></p>'
        "<p>If you did not request this, ignore this email. Your password will not change.</p>"
        "<p>SENTINEL-X account security</p>",
        subtype="html",
    )
    host = os.environ["SMTP_HOST"].strip()
    port = int(os.environ["SMTP_PORT"])
    username = os.environ["SMTP_USERNAME"]
    password = os.environ["SMTP_PASSWORD"]
    context = ssl.create_default_context()
    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=15, context=context) as smtp:
            smtp.login(username, password)
            smtp.send_message(message)
    else:
        with smtplib.SMTP(host, port, timeout=15) as smtp:
            smtp.ehlo()
            smtp.starttls(context=context)
            smtp.ehlo()
            smtp.login(username, password)
            smtp.send_message(message)


def send_notification(to_email, subject, body):
    """Send a plain-text user notification through the configured SMTP account."""
    if not is_configured():
        raise RuntimeError("Email delivery is not configured.")
    if not isinstance(to_email, str) or len(to_email) > 254 or "@" not in to_email:
        raise ValueError("A valid recipient email is required.")
    if not isinstance(subject, str) or not subject.strip() or len(subject) > 180:
        raise ValueError("Email subject must contain 1–180 characters.")
    if not isinstance(body, str) or not body.strip() or len(body) > 8000:
        raise ValueError("Email body must contain 1–8,000 characters.")
    message = EmailMessage()
    message["Subject"] = subject.strip()
    message["From"] = os.environ["SMTP_FROM"].strip()
    message["To"] = to_email
    message.set_content(body)
    host = os.environ["SMTP_HOST"].strip()
    port = int(os.environ["SMTP_PORT"])
    context = ssl.create_default_context()
    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=15, context=context) as smtp:
            smtp.login(os.environ["SMTP_USERNAME"], os.environ["SMTP_PASSWORD"])
            smtp.send_message(message)
    else:
        with smtplib.SMTP(host, port, timeout=15) as smtp:
            smtp.ehlo()
            smtp.starttls(context=context)
            smtp.ehlo()
            smtp.login(os.environ["SMTP_USERNAME"], os.environ["SMTP_PASSWORD"])
            smtp.send_message(message)
