"""No outbound traffic. All LAN names and provider responses are fixtures."""

import json
import ssl
import threading

import httpx
import pytest
from fastapi import HTTPException

import lan_provider as provider

CONN = {
    "url": "https://10.20.30.40:8443",
    "api": "openai",
    "api_key": "fixture-key",
    "timeout": 75,
    "model": "local:8b",
}
MESSAGES = [{"role": "user", "content": "Summary · test"}]


@pytest.fixture(autouse=True)
def no_dns(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected DNS request")

    monkeypatch.setattr(provider.socket, "getaddrinfo", forbidden)


@pytest.mark.parametrize(
    "url, expected",
    [
        ("http://127.0.0.1:11434", "http://127.0.0.1:11434"),
        ("https://[::1]/", "https://[::1]"),
    ],
)
def test_allows_loopback_for_same_host_ollama(url, expected):
    assert provider.normalize_url(url, "ollama") == expected


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254",
        "https://100.64.0.1",
        "https://172.32.0.1",
        "http://0.0.0.0",
        "https://192.0.2.1",
        "https://1.1.1.1",
        "http://[::]",
        "https://[fe80::1]",
        "https://[::ffff:127.0.0.1]",
        "http://[fd00::1]suffix",
        "http://10.0.0.1:0",
        "https://10.0.0.1:65536",
        "https://10.0.0.1:bad",
        "http://10.0.0.1#test",
        "https://10.0.0.1?token=x",
        "https://10.0.0.1/a/../v1",
        "https://10.0.0.1/%2f",
        "https://user:secret@10.0.0.1",
        "https://10.0.0.1\\other",
        "file:///tmp/data",
    ],
)
def test_requires_lan_address(url):
    with pytest.raises(HTTPException) as error:
        provider.normalize_url(url, "openai")
    assert error.value.status_code == 422


@pytest.mark.parametrize(
    ("api", "suffix", "list_path", "chat_path"),
    [
        ("ollama", "/api", "/api/tags", "/api/chat"),
        ("openwebui", "/api", "/api/models", "/api/chat/completions"),
        ("openai", "/v1", "/v1/models", "/v1/chat/completions"),
    ],
)
def test_native_models_and_chat(api, suffix, list_path, chat_path):
    conn = dict(CONN, api=api, url="http://[fd01::1]:11434/lan" + suffix + "/")
    assert provider.normalize_url(conn["url"], api) == "http://[fd01::1]:11434/lan"
    requests = []

    def handle(request):
        requests.append(request)
        assert request.headers["authorization"] == "Bearer fixture-key"
        assert request.headers["host"] == "[fd01::1]:11434"
        if request.method == "GET":
            assert request.url.path == "/lan" + list_path
            if api == "ollama":
                result = {"models": [{"name": "local:8b"}, {"name": "remote:cloud"}]}
            else:
                result = {
                    "data": [
                        {"id": "local:8b"},
                        {"id": "local:8b"},
                        {"id": "remote-cloud"},
                    ]
                }
        else:
            assert request.url.path == "/lan" + chat_path
            body = json.loads(request.content)
            assert body["model"] == "local:8b" and body["stream"] is False
            assert body["messages"] == MESSAGES and "tools" not in body
            assert "fixture-key" not in request.content.decode()
            message = {
                "message": {
                    "content": "<think>internal\nnotes</think>Result",
                    "thinking": "secret",
                }
            }
            if api == "ollama":
                assert body["options"]["num_predict"] == 4096
                assert "max_tokens" not in body
                result = message
            else:
                assert body["max_tokens"] == 4096
                result = {"choices": [message]}
        return httpx.Response(200, json=result)

    transport = httpx.MockTransport(handle)
    assert provider.models(conn, transport=transport) == ["local:8b"]
    answer, sent = provider.chat(
        conn, [dict(MESSAGES[0], tools=["ignored"])], transport=transport
    )
    assert answer == "Result"
    assert sent == len(requests[-1].content)
    assert len(requests) == 2


def test_single_resolution_preserves_host_and_sni(monkeypatch):
    calls = []
    conn = dict(CONN, url="https://ai.lan:8443", api_key="")

    lookup = provider.socket.getaddrinfo

    def resolve(host, *args, **kwargs):
        if host != "ai.lan":  # a probe another test left running
            return lookup(host, *args, **kwargs)
        calls.append(host)
        return [
            (None, None, None, "", (ip, 0))
            for ip in (["172.16.0.2"] if len(calls) == 1 else ["10.0.0.1", "1.1.1.1"])
        ]

    monkeypatch.setattr(provider.socket, "getaddrinfo", resolve)

    def handle(request):
        assert request.url.host == "172.16.0.2"
        assert request.headers["host"] == "ai.lan:8443"
        assert request.extensions["sni_hostname"] == "ai.lan"
        assert "authorization" not in request.headers
        return httpx.Response(200, json={"data": []})

    assert provider.models(conn, transport=httpx.MockTransport(handle)) == []
    assert calls == ["ai.lan"]
    with pytest.raises(HTTPException, match="private LAN"):
        provider.models(conn, transport=httpx.MockTransport(handle))


def test_tls_auth_and_error_boundaries(monkeypatch):
    context = provider.validate_ca(None)
    assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
    with pytest.raises(HTTPException, match="certificate"):
        provider.validate_ca("bad PEM")
    with pytest.raises(HTTPException, match="API key"):
        provider.models(
            dict(CONN, api_key="x\nsecret"),
            transport=httpx.MockTransport(lambda r: pytest.fail()),
        )

    for response in (
        httpx.Response(302, headers={"Location": "https://10.20.30.41"}),
        httpx.Response(401, text="fixture-key"),
        httpx.Response(200, text="fixture-key"),
        httpx.Response(200, json={"data": "fixture-key"}),
        httpx.Response(200, json={"data": [None]}),
    ):
        seen = []

        def handle(request, seen=seen, response=response):
            seen.append(request)
            return response

        with pytest.raises(HTTPException) as error:
            provider.models(CONN, transport=httpx.MockTransport(handle))
        assert len(seen) == 1
        assert "fixture-key" not in error.value.detail

    def timeout(request):
        raise httpx.ReadTimeout("fixture-key")

    with pytest.raises(HTTPException) as error:
        provider.models(CONN, transport=httpx.MockTransport(timeout))
    assert error.value.status_code == 504 and "fixture-key" not in error.value.detail
    monkeypatch.setattr(provider, "_SLOTS", threading.BoundedSemaphore(0))
    with pytest.raises(HTTPException) as error:
        provider.models(CONN, transport=httpx.MockTransport(timeout))
    assert error.value.status_code == 503


def test_text_only_bounded_answers(monkeypatch):
    for content in ("", None, {"tools": ["test"]}, "<think>unfinished"):
        response = httpx.Response(
            200, json={"choices": [{"message": {"content": content}}]}
        )
        with pytest.raises(HTTPException) as error:
            provider.chat(
                CONN,
                MESSAGES,
                transport=httpx.MockTransport(lambda r, response=response: response),
            )
        assert error.value.status_code == 502
    monkeypatch.setattr(provider, "MAX_BODY", 100)
    with pytest.raises(HTTPException) as error:
        provider.chat(
            CONN, MESSAGES, transport=httpx.MockTransport(lambda r: pytest.fail())
        )
    assert error.value.status_code == 413
    transport = httpx.MockTransport(lambda r: httpx.Response(200, content=b"x" * 101))
    with pytest.raises(HTTPException, match="too large"):
        provider.models(CONN, transport=transport)
