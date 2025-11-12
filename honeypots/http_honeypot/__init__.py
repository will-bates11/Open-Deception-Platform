"""
HTTP honeypot package.

To avoid a hard dependency on Twisted during API startup, this package's
__init__ only re-exports the socket/thread-based implementation.
"""

from .app import HTTPHoneypot  # noqa: F401
