"""Shared pytest setup: tests run without local mkcert certificates."""
import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("SECRET_KEY", secrets.token_hex(32))

from config import Config  # noqa: E402

Config.REQUIRE_LOCAL_TLS = False
