"""Small, local-only defensive security helpers."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from urllib.parse import urlparse


COMMON_PASSWORDS = {
    "password", "password123", "12345678", "qwerty123",
    "letmein", "admin123", "welcome123",
}


def check_password_strength(password: str) -> dict:
    """Estimate password strength without saving or transmitting the input."""
    if not isinstance(password, str):
        raise TypeError("password must be a string")

    score = 0
    suggestions = []

    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
    else:
        suggestions.append("Use at least 12 characters.")

    checks = [
        (r"[a-z]", "Add lowercase letters."),
        (r"[A-Z]", "Add uppercase letters."),
        (r"\d", "Add numbers."),
        (r"[^A-Za-z0-9]", "Add symbols."),
    ]
    for pattern, suggestion in checks:
        if re.search(pattern, password):
            score += 1
        else:
            suggestions.append(suggestion)

    if password.lower() in COMMON_PASSWORDS:
        score = 0
        suggestions.append("Avoid common passwords and predictable patterns.")

    if len(set(password)) <= 2 and password:
        score = max(0, score - 2)
        suggestions.append("Avoid repeating the same few characters.")

    label = "Weak" if score <= 2 else "Moderate" if score <= 4 else "Strong"
    return {"score": score, "rating": label, "suggestions": suggestions}


def sha256_file(file_path: str | Path) -> str:
    """Return the SHA-256 digest of a local file."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    digest = hashlib.sha256()
    with path.open("rb") as file_handle:
        for chunk in iter(lambda: file_handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compare_hashes(first: str, second: str) -> bool:
    """Compare two SHA-256 strings, ignoring letter case."""
    return first.strip().lower() == second.strip().lower()


def check_url_safety(url: str) -> dict:
    """Check URL formatting and suspicious patterns without visiting the URL."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Please enter a URL.")

    candidate = url.strip()
    normalized = candidate if "://" in candidate else f"https://{candidate}"
    parsed = urlparse(normalized)
    warnings = []

    if parsed.scheme not in {"http", "https"}:
        warnings.append("The URL does not use HTTP or HTTPS.")
    if not parsed.hostname:
        warnings.append("A valid hostname could not be identified.")
    if parsed.username or parsed.password:
        warnings.append("The URL contains embedded username or password information.")
    if parsed.scheme == "http":
        warnings.append("The URL uses HTTP rather than encrypted HTTPS.")
    if "@" in parsed.netloc:
        warnings.append("The address contains an @ symbol, which can be used in deceptive URLs.")
    if parsed.hostname and parsed.hostname.replace(".", "").isdigit():
        warnings.append("The hostname looks like an IP address.")
    if parsed.hostname and parsed.hostname.startswith("xn--"):
        warnings.append("The hostname uses punycode; check for look-alike characters.")
    if len(candidate) > 200:
        warnings.append("The URL is unusually long.")
    if any(token in candidate.lower() for token in ("login", "verify", "update-account", "urgent")):
        warnings.append("The URL contains wording sometimes used in phishing messages.")

    return {
        "url": candidate,
        "format_valid": bool(parsed.hostname and parsed.scheme in {"http", "https"}),
        "warnings": warnings,
        "note": "Heuristic only. This tool does not visit the URL or verify its reputation.",
    }
