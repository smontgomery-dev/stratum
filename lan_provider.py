"""LAN inference adapters. This module only lists models and requests text answers.

Callers enforce the organization, site, user and task policy, then pass only
approved messages and a short-lived connection dictionary. No model can invoke
a tool, choose the network destination, or authorize another request here.
"""

import ipaddress
import json
import re
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit

import httpx
from fastapi import HTTPException

# (model list, non-streaming chat)
PATHS = {
    "ollama": ("/api/tags", "/api/chat"),
    "openai": ("/v1/models", "/v1/chat/completions"),
    "openwebui": ("/api/models", "/api/chat/completions"),
}
# Loopback is allowed because Ollama listens only on 127.0.0.1 by default, which
# matters when Stratum runs as a Windows service or directly on the same host.
# Inside a container it reaches only that container. Link-local (cloud metadata),
# CGNAT and public addresses stay refused.
LAN = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "fc00::/7",
        "::1/128",
    )
)
MAX_BODY = 2 * 1024 * 1024
MAX_ANSWER = 40_000
_SLOTS = threading.BoundedSemaphore(4)  # per process, no unbounded inference queue


def _address(host):
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            addresses = [
                ipaddress.ip_address(row[4][0])
                for row in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            ]
        except (OSError, ValueError):
            raise HTTPException(
                422, "The AI server name could not be resolved"
            ) from None
    if not addresses or any(not any(ip in net for net in LAN) for ip in addresses):
        raise HTTPException(
            422, "Use a private LAN or loopback address for the AI server"
        )
    return str(addresses[0])


def _target(url, api):
    if api not in PATHS:
        raise HTTPException(422, "Choose a supported AI provider")
    url = url.strip()
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise HTTPException(422, "Invalid AI server address") from None
    if (
        not host
        or parts.scheme not in ("http", "https")
        or not url.isascii()
        or re.search(r"[\x00-\x20\x7f\\@?#%]", url)
        or port == 0
        or not re.fullmatch(
            r"(?:[a-zA-Z0-9_.-]+|\[[a-fA-F0-9:]+\])(?::\d+)?", parts.netloc
        )
    ):
        raise HTTPException(
            422,
            "Use an HTTP or HTTPS server address without credentials or query strings",
        )
    path = parts.path.rstrip("/")
    if not re.fullmatch(r"(?:/[A-Za-z0-9_~-][A-Za-z0-9_.~-]*)*", path):
        raise HTTPException(422, "Use a simple base path for the AI server")
    if api == "openwebui" and path.endswith("/api/v1"):
        path = path[:-7]
    else:
        path = path.removesuffix("/v1" if api == "openai" else "/api")
    # Normalize default ports and IPv6 spelling before comparing saved endpoints.
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        pass
    authority = f"[{host}]" if ":" in host else host
    if port and port != (443 if parts.scheme == "https" else 80):
        authority += f":{port}"
    return f"{parts.scheme}://{authority}{path}", _address(host)


def normalize_url(url: str, api: str) -> str:
    return _target(url, api)[0]


def validate_ca(ca):
    """Return a verifying TLS context. A configured private CA replaces system roots."""
    try:
        if ca and "PRIVATE KEY" in ca:
            raise ValueError
        return ssl.create_default_context(cadata=ca or None)
    except (ValueError, ssl.SSLError):
        raise HTTPException(422, "Enter a valid CA certificate in PEM format") from None


def _request(conn, transport, body=None):
    """A single DNS lookup per request. Connect to the vetted IP with original SNI."""
    base, address = _target(conn["url"], conn["api"])
    parts = urlsplit(base)
    route = PATHS[conn["api"]][int(body is not None)]
    endpoint = httpx.URL(base + route).copy_with(host=address)
    headers = {
        "Host": parts.netloc,
        "Accept": "application/json",
        "Accept-Encoding": "identity",
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
    key = conn.get("api_key")
    if key:
        if not re.fullmatch(r"[\x21-\x7e]+", key):
            raise HTTPException(422, "Invalid AI server API key format")
        headers["Authorization"] = "Bearer " + key
    timeout = conn.get("timeout", 300) if body is not None else 10
    deadline = time.monotonic() + timeout
    if not _SLOTS.acquire(blocking=False):
        raise HTTPException(503, "Stratum Intelligence is busy. Try again shortly.")
    try:
        with (
            httpx.Client(
                transport=transport,
                verify=validate_ca(conn.get("ca")),
                follow_redirects=False,
                trust_env=False,
                timeout=httpx.Timeout(timeout, connect=min(10, timeout)),
            ) as client,
            client.stream(
                "POST" if body is not None else "GET",
                endpoint,
                content=body,
                headers=headers,
                extensions={"sni_hostname": parts.hostname},
            ) as response,
        ):
            if response.status_code in (401, 403):
                raise HTTPException(502, "The AI server refused the API key")
            if response.status_code == 429:
                raise HTTPException(
                    503, "Stratum Intelligence is busy. Try again shortly."
                )
            if not response.is_success:
                raise HTTPException(
                    502, f"The AI server answered HTTP {response.status_code}"
                )
            if (
                response.headers.get("content-encoding", "identity").lower()
                != "identity"
            ):
                raise HTTPException(502, "The AI server must support uncompressed JSON")
            raw = bytearray()
            for chunk in response.iter_bytes():
                if time.monotonic() > deadline:
                    raise HTTPException(504, "The AI server did not answer in time")
                if len(raw) + len(chunk) > MAX_BODY:
                    raise HTTPException(502, "The AI server response was too large")
                raw.extend(chunk)
        return json.loads(raw)
    except httpx.TimeoutException:
        raise HTTPException(504, "The AI server did not answer in time") from None
    except httpx.HTTPError:
        raise HTTPException(
            502, "Could not reach the AI server. Check connectivity and TLS trust."
        ) from None
    except (ValueError, RecursionError):
        raise HTTPException(502, "The AI server did not return valid JSON") from None
    finally:
        _SLOTS.release()


def models(conn: dict, *, transport=None) -> list[str]:
    data = _request(conn, transport)
    if isinstance(data, dict):
        data = (
            data.get("models")
            if conn["api"] == "ollama"
            else data.get("data", data.get("models"))
        )
    if not isinstance(data, list):
        raise HTTPException(502, "The server did not answer with a model list")
    names = set()
    for row in data:
        if isinstance(row, dict):
            name = row.get("id") or row.get("name") or row.get("model")
            if (
                isinstance(name, str)
                and name.isprintable()
                and 0 < len(name.strip()) <= 200
            ):
                names.add(name.strip())
    if data and not names:
        raise HTTPException(502, "The server did not answer with a model list")
    return sorted(
        name for name in names if not name.lower().endswith(("-cloud", ":cloud"))
    )[:200]


def chat(conn: dict, messages: list[dict], *, transport=None) -> tuple[str, int]:
    if not messages or not all(
        m.get("role") in ("system", "user", "assistant")
        and isinstance(m.get("content"), str)
        for m in messages
    ):
        raise HTTPException(422, "Use text messages for local AI")
    body = {
        "model": conn["model"],
        "stream": False,
        "messages": [{"role": m["role"], "content": m["content"]} for m in messages],
    }
    if conn["api"] == "ollama":
        body["options"] = {"temperature": 0.2, "num_predict": 4096}
    else:
        body.update(temperature=0.2, max_tokens=4096)
    encoded = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()
    if len(encoded) > MAX_BODY:
        raise HTTPException(413, "The AI request is too large. Reduce the input data.")
    data = _request(conn, transport, encoded)
    try:
        row = data if conn["api"] == "ollama" else data["choices"][0]
        answer = row["message"]["content"]
        if not isinstance(answer, str):
            raise TypeError
    except (KeyError, TypeError, IndexError):
        raise HTTPException(502, "The AI server did not return a text answer") from None
    answer = re.sub(r"(?is)<think>.*?(?:</think>|\Z)", "", answer).strip()
    if not answer:
        raise HTTPException(502, "The AI server returned an empty answer")
    return answer[:MAX_ANSWER], len(encoded)
