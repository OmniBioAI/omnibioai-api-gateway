"""Workbench is not offered through the generic /{service}/{path} route for now.

Requests are driven the way a real server delivers them: an ASGI scope whose
``path`` is the percent-decoded request target and whose ``raw_path`` is the
target as sent (as uvicorn builds it), and once end to end under a real
uvicorn server. httpx's in-process transport normalizes some spellings before
the app sees them, so it is not used for the refusal cases here.

Developer:
    Manish Kumar <manish@omnibioai.org>
"""
import asyncio
import socket
import threading
import time
from urllib.parse import unquote
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import uvicorn

import app.main as _main_mod

METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
PREFIXES = ("", "/_svc/gateway")

# Request targets as sent on the wire, relative to the gateway's root.
SPELLINGS = (
    "/workbench/plugins/example/",
    "/workbench/plugins/example/run/",
    "/workbench/plugins/example/run/?x=1",
    "/workbench/",
    "/workbench//plugins/example/run/",
    "/workbench/./plugins/example/run/",
    "/workbench/plugins/x/../example/run/",
    "/workbench/../workbench/plugins/example/run/",
    "/workbench/plugins%2Fexample%2Frun/",
    "/workbench/plugins%252Fexample%252Frun/",
    "/workbench/plugins%25252Fexample%25252Frun/",
    "/workbench/plugins/example/%2572un/",
    "/workbench/plugins/example/run",
    "/%77orkbench/plugins/example/run/",
    "/%2577orkbench/plugins/example/run/",
    "/workbench%2Fplugins/example/run/",
    "/workbench/api/v1/anything",
)


@pytest.fixture
def allow_all(valid_user):
    """A valid token that passes every gateway check, and an upstream that
    would answer 200 to anything: only the gateway itself can refuse."""
    forward = AsyncMock(return_value=(200, {"ok": True}))
    send = AsyncMock(side_effect=lambda *a, **k: httpx.Response(200, stream=httpx.ByteStream(b"{}")))
    with (
        patch.object(_main_mod.iam, "validate", AsyncMock(return_value=valid_user)),
        patch.object(_main_mod.policy, "evaluate", AsyncMock(return_value={"allowed": True})),
        patch.object(_main_mod.hpc, "evaluate", AsyncMock(return_value={"allow": True})),
        patch("app.routes.gateway.proxy.forward", forward),
        patch.object(httpx.AsyncClient, "send", send),
    ):
        yield forward, send


def _asgi(method, target, token=True, body=b""):
    """One request through the app with the scope uvicorn would build."""
    raw_path, _, query = target.encode("ascii").partition(b"?")
    headers = [(b"host", b"gateway.test"), (b"content-type", b"application/x-www-form-urlencoded"),
               (b"content-length", str(len(body)).encode())]
    if token:
        headers.append((b"authorization", b"Bearer token"))
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": method, "scheme": "http", "root_path": "",
        "path": unquote(raw_path.decode("ascii")), "raw_path": raw_path, "query_string": query,
        "headers": headers, "client": ("127.0.0.1", 50000), "server": ("gateway.test", 8000),
    }
    messages = [{"type": "http.request", "body": body, "more_body": False}]
    sent = []

    async def receive():
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    asyncio.run(_main_mod.app(scope, receive, send))
    return next(m["status"] for m in sent if m["type"] == "http.response.start")


@pytest.mark.parametrize("prefix", PREFIXES)
@pytest.mark.parametrize("target", SPELLINGS)
def test_workbench_is_refused_with_a_token(allow_all, prefix, target):
    forward, send = allow_all
    for method in METHODS:
        status = _asgi(method, prefix + target, body=b"a=1")
        assert 400 <= status < 500, (method, prefix + target, status)
    forward.assert_not_awaited()
    send.assert_not_awaited()


@pytest.mark.parametrize("prefix", PREFIXES)
@pytest.mark.parametrize("target", SPELLINGS)
def test_workbench_is_refused_without_a_token(allow_all, prefix, target):
    forward, send = allow_all
    for method in METHODS:
        status = _asgi(method, prefix + target, token=False, body=b"a=1")
        assert 400 <= status < 500, (method, prefix + target, status)
    forward.assert_not_awaited()
    send.assert_not_awaited()


@pytest.mark.parametrize("prefix", PREFIXES)
@pytest.mark.parametrize("service", ("tes", "toolserver", "model-registry", "rag"))
def test_other_services_are_still_forwarded(allow_all, prefix, service):
    forward, _ = allow_all
    for method in ("GET", "POST", "PUT", "DELETE"):
        assert _asgi(method, f"{prefix}/{service}/some/path") == 200, method
    assert forward.await_count == 4
    assert all(c.kwargs["url"].startswith(f"http://{service}:") for c in forward.await_args_list)


@pytest.mark.parametrize("prefix", PREFIXES)
def test_storage_still_reaches_workbench(allow_all, prefix):
    _, send = allow_all
    assert _asgi("GET", f"{prefix}/v1/storage/artifacts") == 200
    send.assert_awaited_once()
    assert str(send.await_args.args[0].url) == "http://workbench:8000/plugins/artifact_manager/artifacts"


def _raw_http(port, method, target):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(f"{method} {target} HTTP/1.1\r\nHost: gateway.test\r\n"
                     f"Authorization: Bearer token\r\nContent-Length: 0\r\n"
                     f"Connection: close\r\n\r\n".encode("ascii"))
        return int(sock.recv(64).split(b" ", 2)[1])


def test_under_real_uvicorn(allow_all):
    """The same refusals with uvicorn parsing the request line itself."""
    forward, send = allow_all
    server = uvicorn.Server(uvicorn.Config(_main_mod.app, host="127.0.0.1", port=0,
                                           lifespan="off", log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(200):
            if server.started:
                break
            time.sleep(0.02)
        port = server.servers[0].sockets[0].getsockname()[1]
        for prefix in PREFIXES:
            for target in SPELLINGS:
                for method in ("GET", "POST", "PUT", "DELETE"):
                    status = _raw_http(port, method, prefix + target)
                    assert 400 <= status < 500, (method, prefix + target, status)
        forward.assert_not_awaited()
        send.assert_not_awaited()
        assert _raw_http(port, "GET", "/tes/some/path") == 200
        assert forward.await_count == 1
    finally:
        server.should_exit = True
        thread.join(timeout=5)
