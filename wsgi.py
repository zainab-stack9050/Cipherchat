"""Production WSGI entrypoint (Render, Railway, Fly.io, any Docker host).

The hosting platform terminates HTTPS and forwards plain HTTP with
`X-Forwarded-*` headers, so this config skips the local mkcert files and trusts
exactly one proxy hop. Run with a SINGLE worker process (see Dockerfile):
Socket.IO connections and rate limits are held in process memory.
"""

import os
from urllib.parse import urlsplit

from werkzeug.middleware.proxy_fix import ProxyFix

from app import create_app
from config import Config, ConfigError


class ProductionConfig(Config):
    REQUIRE_LOCAL_TLS = False
    AUDIT_LOG_TO_STDOUT = True

    _origin = (os.environ.get("APP_ORIGIN") or os.environ.get("RENDER_EXTERNAL_URL") or "").rstrip("/")
    _parsed_origin = urlsplit(_origin)
    SOCKET_ALLOWED_ORIGINS = [_origin]
    CSP_CONNECT_SRC = f"'self' wss://{_parsed_origin.netloc}"

    @classmethod
    def validate(cls) -> None:
        super().validate()
        if (cls._parsed_origin.scheme != "https" or not cls._parsed_origin.netloc
                or cls._parsed_origin.path or cls._parsed_origin.query
                or cls._parsed_origin.fragment):
            raise ConfigError("APP_ORIGIN must be the public HTTPS origin, e.g. https://cipherchat.onrender.com")


app = create_app(ProductionConfig)
# SECURITY: trust exactly one proxy hop for scheme/host (needed for HTTPS-only cookies and CSRF).
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
