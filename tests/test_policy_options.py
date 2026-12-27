# SPDX-License-Identifier: MIT
# Copyright (c) 2026 viaGraph B.V. (Whisper Security)
"""What policy() and identity() send for the arguments they are given, and which they refuse.

These run against a small HTTP server on this machine, so they see every request that leaves the SDK.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from whisper_id import WhisperError, identity, policy

ADDRESS = "2a04:2a01:1::9"


@pytest.fixture
def sent(monkeypatch):
    """The queries that reached a control plane of our own."""
    queries = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            queries.append(json.loads(self.rfile.read(int(self.headers["Content-Length"])))["query"])
            data = b'{"ok": true, "result": {"columns": ["key", "value"], "rows": [["default", "deny"]]}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    monkeypatch.setenv("WHISPER_API_KEY", "whisper_live_TESTKEY")
    monkeypatch.setenv("WHISPER_CONTROL_URL", f"http://127.0.0.1:{httpd.server_port}/api/query")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    yield queries
    httpd.shutdown()
    httpd.server_close()


@pytest.mark.parametrize("given, args", [
    ({"block": "x.com"}, "block:['x.com']"),
    ({"allow": "z.com", "default": "deny"}, "allow:['z.com'],default:'deny'"),
    ({"block": ["x.com", "y.com"]}, "block:['x.com','y.com']"),
    ({"block": ("x.com",)}, "block:['x.com']"),
    ({"block": {"x.com": 1}.keys()}, "block:['x.com']"),
    ({"block": (n for n in ["x.com"])}, "block:['x.com']"),
    ({"allow": []}, "allow:[]"),
    ({}, ""),
])
def test_policy_sends(sent, given, args):
    policy(**given)
    assert sent == [f"CALL whisper.agents({{op:'policy', args:{{{args}}}}})"]


@pytest.mark.parametrize("value", ["", " ", b"x.com", {"x.com": 1}, 7, ["x.com", ""], ["x.com", None], [["x.com"]]], ids=repr)
@pytest.mark.parametrize("field", ["allow", "block"])
def test_policy_refuses(sent, field, value):
    with pytest.raises(WhisperError, match=f"{field}.*nothing was sent"):
        policy(**{field: value})
    assert sent == []


@pytest.mark.parametrize("named, given", [
    ("address", {"label": "scout", "address": ADDRESS}),
    ("label", {"release": True, "address": ADDRESS, "label": "scout"}),
    ("contact_email", {"release": True, "address": ADDRESS, "contact_email": "ops@acme.co"}),
    ("release", {"release": "false", "address": ADDRESS}),
])
def test_identity_refuses(sent, named, given):
    with pytest.raises(WhisperError, match=f"{named}.*nothing was sent"):
        identity(**given)
    assert sent == []


def test_identity_sends(sent):
    identity("scout", "ops@acme.co")
    identity(release=True, address=ADDRESS)
    identity(label="scout", release=None, address="")
    assert len(sent) == 3
