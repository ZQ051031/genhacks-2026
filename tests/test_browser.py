"""Exercise the real approval UI over Chrome's local DevTools socket."""

import base64
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
from contextlib import contextmanager
from pathlib import Path
from threading import Thread
from time import monotonic, sleep
from urllib.parse import urlsplit
from urllib.request import urlopen

import pytest

from patchpilot.web import make_server


class DevTools:
    def __init__(self, connection, wire, endpoint):
        self.connection, self.wire = connection, wire
        self.sequence = 0
        self.errors = {"console errors": [], "JavaScript exceptions": [], "browser log errors": []}
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        request = (f"GET {endpoint.path} HTTP/1.1\r\nHost: {endpoint.netloc}\r\n"
                   f"Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                   f"Sec-WebSocket-Key: {key}\r\n\r\n")
        connection.sendall(request.encode("ascii"))
        assert wire.readline().startswith(b"HTTP/1.1 101 ")
        headers = {}
        for line in iter(wire.readline, b"\r\n"):
            assert line, "Unexpected EOF during the DevTools handshake"
            name, value = line.split(b":", 1)
            headers[name.lower()] = value.strip()
        accept = hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        assert headers[b"sec-websocket-accept"] == base64.b64encode(accept)

    def send(self, opcode, body):
        size = len(body)
        if size < 126:
            length = bytes([size | 0x80])
        elif size < 65536:
            length = b"\xfe" + struct.pack("!H", size)
        else:
            length = b"\xff" + struct.pack("!Q", size)
        mask = os.urandom(4)
        masked = bytes(value ^ mask[i % 4] for i, value in enumerate(body))
        self.connection.sendall(bytes([0x80 | opcode]) + length + mask + masked)

    def receive(self):
        parts = []
        while True:
            first, length = self.wire.read(2)
            opcode = first & 0x0f
            assert not length & 0x80, "Unexpected masked frame from Chrome"
            if length >= 126:
                length = int.from_bytes(self.wire.read(2 if length == 126 else 8), "big")
            body = self.wire.read(length)
            assert len(body) == length, "Truncated frame from Chrome"
            if opcode == 9:
                self.send(10, body)
                continue
            assert opcode in (0, 1), f"Unexpected DevTools frame: {opcode}"
            parts.append(body)
            if first & 0x80:
                return json.loads(b"".join(parts))

    def call(self, method, **params):
        self.sequence += 1
        command = {"id": self.sequence, "method": method, "params": params}
        self.send(1, json.dumps(command).encode())
        while True:
            message = self.receive()
            if message.get("id") == self.sequence:
                return message
            event = message.get("method")
            detail = message.get("params", {})
            if event == "Runtime.consoleAPICalled" and detail["type"] in {"error", "assert"}:
                self.errors["console errors"].append(detail["type"])
            elif event == "Runtime.exceptionThrown":
                self.errors["JavaScript exceptions"].append(detail["exceptionDetails"]["text"])
            elif event == "Log.entryAdded" and detail["entry"]["level"] == "error":
                self.errors["browser log errors"].append(detail["entry"]["source"])

    def evaluate(self, expression, navigating=False):
        response = self.call("Runtime.evaluate", expression=expression, returnByValue=True)
        if "error" in response and navigating:
            message = response["error"]["message"]
            if "context" in message.lower():
                return None
        assert "error" not in response, response.get("error")
        result = response["result"]
        assert "exceptionDetails" not in result, result.get("exceptionDetails")
        return result["result"].get("value")

    def wait_for(self, expression):
        deadline = monotonic() + 10
        while monotonic() < deadline:
            if self.evaluate(expression, navigating=True):
                return
            sleep(0.05)
        pytest.fail(f"Chrome did not reach expected UI state: {expression}")


def chrome_binary():
    if override := os.environ.get("PATCHPILOT_CHROME"):
        return shutil.which(override)
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"):
        if binary := shutil.which(name):
            return binary
    return None


def test_chrome_binary_uses_override_then_path(monkeypatch):
    checked = []

    def which(name):
        checked.append(name)
        return {"custom-chrome": "/browser/custom-chrome", "chrome": "/browser/chrome"}.get(name)

    monkeypatch.setattr(shutil, "which", which)
    monkeypatch.setenv("PATCHPILOT_CHROME", "custom-chrome")
    assert chrome_binary() == "/browser/custom-chrome"
    assert checked == ["custom-chrome"]

    checked.clear()
    monkeypatch.delenv("PATCHPILOT_CHROME")
    assert chrome_binary() == "/browser/chrome"
    assert checked == ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"]


@contextmanager
def headless_chrome(binary, profile):
    with subprocess.Popen(
        [binary, "--headless", "--no-sandbox", "--disable-gpu", "--no-first-run",
         "--disable-background-networking", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
         "--remote-debugging-port=0",
         f"--user-data-dir={profile}", "about:blank"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ) as process:
        try:
            port_file = profile / "DevToolsActivePort"
            deadline = monotonic() + 10
            while not port_file.exists() and monotonic() < deadline:
                assert process.poll() is None, f"Chrome exited with {process.returncode}"
                sleep(0.05)
            assert port_file.exists(), "Chrome did not start DevTools"
            port = int(port_file.read_text().splitlines()[0])
            with urlopen(f"http://127.0.0.1:{port}/json/list", timeout=5) as response:
                tab = next(item for item in json.load(response) if item["type"] == "page")
            endpoint = urlsplit(tab["webSocketDebuggerUrl"])
            with socket.create_connection(("127.0.0.1", port), timeout=10) as connection:
                with connection.makefile("rb") as wire:
                    yield DevTools(connection, wire, endpoint)
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def test_headless_web_scan_approve_apply(tmp_path):
    binary = chrome_binary()
    if not binary:
        if os.environ.get("PATCHPILOT_CHROME"):
            pytest.fail("PATCHPILOT_CHROME does not name an executable Chrome binary")
        pytest.skip("Chrome or Chromium is not installed")

    fixture = Path(__file__).resolve().parents[1] / "examples" / "vulnerable-app"
    project = tmp_path / "demo"
    shutil.copytree(fixture, project)
    target = project / "app.py"
    initial = target.read_bytes()
    with make_server(tmp_path / "state", 0) as server, headless_chrome(binary, tmp_path / "profile") as browser:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for domain in ("Page", "Runtime", "Log"):
                assert "result" in browser.call(f"{domain}.enable")
            url = f"http://127.0.0.1:{server.server_address[1]}{server.access_path}/"
            assert "result" in browser.call("Page.navigate", url=url)
            browser.wait_for("document.querySelector('#source') !== null")
            browser.evaluate(f"document.querySelector('#source').value = {json.dumps(str(project))}")
            browser.evaluate("document.querySelector('form button').click()")
            browser.wait_for("document.querySelectorAll('article').length === 10")
            assert browser.evaluate("document.querySelector('#PP-002 h2').textContent.includes('SQL injection')")
            assert browser.evaluate("document.querySelector('#PP-002 pre').textContent.includes('SELECT name FROM users')")
            assert browser.evaluate("document.querySelector('#PP-002 button[value=apply]') === null")

            browser.evaluate("document.querySelector('#PP-002 button[value=approved]').click()")
            browser.wait_for("document.querySelector('#PP-002 button[value=apply]') !== null")
            assert target.read_bytes() == initial
            browser.evaluate("document.querySelector('#PP-002 button[value=apply]').click()")
            browser.wait_for("document.readyState === 'complete' && "
                             "document.querySelector('#PP-002 .badge:nth-child(2)')?.textContent === 'applied'")
            assert "WHERE name = ?" in target.read_text()
            assert target.read_bytes() != initial
            browser.evaluate("true")
            assert not any(browser.errors.values()), browser.errors
            print("Headless web flow: " + ", ".join(f"{len(events)} {kind}" for kind, events in browser.errors.items()))
        finally:
            server.shutdown()
            thread.join()
