#!/usr/bin/env python3
"""
kshield_nats.py — Universal Kernel Defense Framework (UKDF)
Shared Fail-Closed NATS TLS 1.3 / mTLS Transport Helper

Zero third-party imports at module load time (lazy `nats` import inside
async helpers) so unit tests and CLI checks run on pure Python stdlib.

Environment variables:
  NATS_URL              : Comma-separated NATS server URL(s) (default: nats://127.0.0.1:4222)
  NATS_TLS_ENABLED      : "1"/"true"/"yes"/"on"/"required" to require TLS 1.3
  NATS_TLS_CA           : Path to trusted CA PEM bundle (ECDSA P-384 or Ed25519 recommended)
  NATS_TLS_CERT         : Optional client certificate PEM (for mTLS)
  NATS_TLS_KEY          : Optional client private key PEM (for mTLS)
  NATS_TLS_SERVER_NAME  : Optional SNI / hostname override for certificate verification
"""

from __future__ import annotations

import json
import os
import ssl
from pathlib import Path
from typing import Any, Iterable, List, Optional, Tuple, Union

DEFAULT_NATS_URL = "nats://127.0.0.1:4222"
_TRUTHY = {"1", "true", "yes", "on", "required"}


class KShieldNatsTlsError(RuntimeError):
    """Raised fail-closed when NATS TLS 1.3 / mTLS configuration is invalid or incomplete."""


def _is_truthy(value: Optional[str]) -> bool:
    return (value or "").strip().lower() in _TRUTHY


def _resolve_tls_inputs(
    ca_file: Optional[str] = None,
    cert_file: Optional[str] = None,
    key_file: Optional[str] = None,
    require_tls: Optional[bool] = None,
) -> Tuple[Optional[str], Optional[str], Optional[str], bool]:
    ca = ca_file if ca_file is not None else (os.getenv("NATS_TLS_CA") or "").strip() or None
    cert = cert_file if cert_file is not None else (os.getenv("NATS_TLS_CERT") or "").strip() or None
    key = key_file if key_file is not None else (os.getenv("NATS_TLS_KEY") or "").strip() or None
    env_tls = _is_truthy(os.getenv("NATS_TLS_ENABLED"))
    must_tls = bool(require_tls) or env_tls or bool(ca) or bool(cert) or bool(key)
    return ca, cert, key, must_tls


def build_ssl_context(
    ca_file: Optional[str] = None,
    cert_file: Optional[str] = None,
    key_file: Optional[str] = None,
    require_tls: Optional[bool] = None,
) -> Optional[ssl.SSLContext]:
    """Construct a fail-closed TLS 1.3 SSLContext when TLS is configured, else None.

    Enforces:
      - TLSv1.3 minimum protocol version (blocks TLS 1.2 downgrade).
      - Mandatory CA verification (`CERT_REQUIRED`, `check_hostname = True`).
      - Symmetric mTLS client certificate + key pairing.
    """
    ca, cert, key, must_tls = _resolve_tls_inputs(
        ca_file=ca_file, cert_file=cert_file, key_file=key_file, require_tls=require_tls
    )
    if not must_tls:
        return None

    if not ca:
        raise KShieldNatsTlsError("NATS TLS is enabled/implied but NATS_TLS_CA is not configured.")
    ca_path = Path(ca)
    if not ca_path.is_file():
        raise KShieldNatsTlsError(f"NATS TLS CA file not found: {ca}")

    if bool(cert) != bool(key):
        raise KShieldNatsTlsError("NATS mTLS requires both NATS_TLS_CERT and NATS_TLS_KEY.")

    try:
        ctx = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH, cafile=str(ca_path))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
    except (ssl.SSLError, OSError, ValueError) as exc:
        raise KShieldNatsTlsError(f"Invalid NATS TLS CA configuration ({ca}): {exc}") from exc

    if cert and key:
        if not Path(cert).is_file():
            raise KShieldNatsTlsError(f"NATS mTLS client certificate not found: {cert}")
        if not Path(key).is_file():
            raise KShieldNatsTlsError(f"NATS mTLS client private key not found: {key}")
        try:
            ctx.load_cert_chain(certfile=cert, keyfile=key)
        except (ssl.SSLError, OSError) as exc:
            raise KShieldNatsTlsError(f"Failed to load NATS mTLS cert/key pair: {exc}") from exc

    return ctx


def resolve_servers(
    servers: Optional[Union[str, Iterable[str]]] = None,
    *,
    tls_enabled: bool = False,
) -> List[str]:
    """Resolve NATS server list and upgrade `nats://` -> `tls://` when TLS is active."""
    if servers is None:
        raw_env = (os.getenv("NATS_URL") or DEFAULT_NATS_URL).strip()
        raw_list = [s.strip() for s in raw_env.split(",") if s.strip()]
    elif isinstance(servers, str):
        raw_list = [s.strip() for s in servers.split(",") if s.strip()]
    else:
        raw_list = [str(s).strip() for s in servers if str(s).strip()]

    if not raw_list:
        raw_list = [DEFAULT_NATS_URL]

    if tls_enabled:
        return [
            ("tls://" + url[len("nats://") :]) if url.startswith("nats://") else url
            for url in raw_list
        ]
    return raw_list


async def connect_nats(
    servers: Optional[Union[str, Iterable[str]]] = None,
    *,
    name: Optional[str] = None,
    connect_timeout: float = 5.0,
    reconnect_time_wait: float = 2.0,
    max_reconnect_attempts: int = -1,
    require_tls: Optional[bool] = None,
    ca_file: Optional[str] = None,
    cert_file: Optional[str] = None,
    key_file: Optional[str] = None,
    tls_hostname: Optional[str] = None,
    **kwargs: Any,
):
    """Connect to NATS with optional fail-closed TLS 1.3 / mTLS."""
    import nats

    tls_ctx = build_ssl_context(
        ca_file=ca_file,
        cert_file=cert_file,
        key_file=key_file,
        require_tls=require_tls,
    )
    resolved = resolve_servers(servers, tls_enabled=tls_ctx is not None)
    opts: dict[str, Any] = {
        "servers": resolved,
        "connect_timeout": connect_timeout,
        "reconnect_time_wait": reconnect_time_wait,
        "max_reconnect_attempts": max_reconnect_attempts,
    }
    if name:
        opts["name"] = name
    if tls_ctx is not None:
        opts["tls"] = tls_ctx
        sni = tls_hostname or (os.getenv("NATS_TLS_SERVER_NAME") or "").strip() or None
        if sni:
            opts["tls_hostname"] = sni
    opts.update(kwargs)
    return await nats.connect(**opts)


async def publish_json(
    topic: str,
    payload: Any,
    *,
    servers: Optional[Union[str, Iterable[str]]] = None,
    name: str = "kshield-ephemeral-pub",
    connect_timeout: float = 3.0,
    require_tls: Optional[bool] = None,
    ca_file: Optional[str] = None,
    cert_file: Optional[str] = None,
    key_file: Optional[str] = None,
) -> None:
    """Publish a single JSON payload over NATS (TLS 1.3/mTLS aware) and close cleanly."""
    nc = await connect_nats(
        servers=servers,
        name=name,
        connect_timeout=connect_timeout,
        max_reconnect_attempts=1,
        require_tls=require_tls,
        ca_file=ca_file,
        cert_file=cert_file,
        key_file=key_file,
    )
    try:
        await nc.publish(topic, json.dumps(payload).encode("utf-8"))
        await nc.flush(timeout=connect_timeout)
    finally:
        await nc.close()
