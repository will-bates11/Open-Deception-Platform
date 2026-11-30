"""Role-based redaction of captured secrets in honeypot events.

Attackers submit credentials through many protocol fields, not only fields
named ``password``. Roles without ``credentials:read`` therefore do not receive
attacker-supplied free text at all: it is replaced by a marker, while event
type, severity, source, and session stay visible for triage.
"""

from typing import Any

from api.authorization import Permission, role_has_permission

REDACTED = "[redacted]"

# Fields whose value is a secret by definition.
SECRET_FIELDS = frozenset(
    {
        "auth_data",
        "authorization",
        "cookie",
        "credential",
        "credentials",
        "passwd",
        "password",
        "proxy-authorization",
        "secret",
        "set-cookie",
        "token",
    }
)

# Fields that carry attacker-supplied free text (request bodies, shell
# commands, SQL, protocol arguments) in which credentials routinely appear.
FREE_TEXT_FIELDS = frozenset(
    {
        "args",
        "body",
        "command_text",
        "matched_pattern",
        "query_text",
        "response_given",
    }
)

# Fields holding a URL or request path: the path is kept, the query is not.
PATH_FIELDS = frozenset({"path", "url", "uri"})


def _redact_path(value: Any) -> Any:
    if not isinstance(value, str) or "?" not in value:
        return value
    return f"{value.split('?', 1)[0]}?{REDACTED}"


def _redact(value: Any, depth: int = 0) -> Any:
    if isinstance(value, dict):
        redacted = {}
        for key, item in value.items():
            name = str(key).lower()
            if name in SECRET_FIELDS or name in FREE_TEXT_FIELDS:
                redacted[key] = REDACTED
            elif name in PATH_FIELDS:
                redacted[key] = _redact_path(item)
            elif name == "data" and depth > 0 and isinstance(item, str):
                # Message content nested inside an event payload (SMTP DATA).
                redacted[key] = REDACTED
            else:
                redacted[key] = _redact(item, depth + 1)
        return redacted
    if isinstance(value, list):
        return [_redact(item, depth) for item in value]
    return value


def event_for_role(event: Any, role: Any) -> Any:
    """Return an event with captured secrets removed unless the role may read them."""
    if role_has_permission(role if isinstance(role, str) else None, Permission.CREDENTIALS_READ):
        return event
    return _redact(event)
