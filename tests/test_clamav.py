from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app as nirantara


class FakeScannerSocket:
    def __init__(self, response: bytes):
        self.response = response
        self.sent = bytearray()
        self.timeout = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def sendall(self, data: bytes) -> None:
        self.sent.extend(data)

    def recv(self, size: int) -> bytes:
        return self.response


def test_clamav_is_fail_closed_when_not_configured(monkeypatch):
    monkeypatch.setattr(nirantara, "CLAMAV_HOST", "")

    state, detail = nirantara.clamav_scan(b"synthetic evidence")

    assert state == "PENDING_SCAN"
    assert "No antivirus scanner configured" in detail


def test_clamav_accepts_only_clean_verdict(monkeypatch):
    fake = FakeScannerSocket(b"stream: OK\x00")
    monkeypatch.setattr(nirantara, "CLAMAV_HOST", "scanner.internal")
    monkeypatch.setattr(nirantara, "CLAMAV_PORT", 3310)
    monkeypatch.setattr(nirantara.socket, "create_connection", lambda address, timeout: fake)

    state, detail = nirantara.clamav_scan(b"synthetic evidence")

    assert state == "VERIFIED_CLEAN"
    assert "OK" in detail
    assert fake.sent.startswith(b"zINSTREAM\x00")
    assert fake.sent.endswith(b"\x00\x00\x00\x00")


def test_clamav_rejects_detected_malware(monkeypatch):
    fake = FakeScannerSocket(b"stream: Eicar-Test-Signature FOUND\x00")
    monkeypatch.setattr(nirantara, "CLAMAV_HOST", "scanner.internal")
    monkeypatch.setattr(nirantara.socket, "create_connection", lambda address, timeout: fake)

    state, detail = nirantara.clamav_scan(b"synthetic evidence")

    assert state == "REJECTED"
    assert "FOUND" in detail


def test_clamav_scanner_failure_keeps_evidence_pending(monkeypatch):
    def unavailable(address, timeout):
        raise OSError("private scanner address")

    monkeypatch.setattr(nirantara, "CLAMAV_HOST", "scanner.internal")
    monkeypatch.setattr(nirantara.socket, "create_connection", unavailable)

    state, detail = nirantara.clamav_scan(b"synthetic evidence")

    assert state == "PENDING_SCAN"
    assert "Scanner unavailable: OSError" == detail

def test_clamav_does_not_treat_arbitrary_ok_substring_as_clean(monkeypatch):
    fake = FakeScannerSocket(b"stream: NOT OK\\x00")
    monkeypatch.setattr(nirantara, "CLAMAV_HOST", "scanner.internal")
    monkeypatch.setattr(nirantara.socket, "create_connection", lambda address, timeout: fake)

    state, detail = nirantara.clamav_scan(b"synthetic evidence")

    assert state == "PENDING_SCAN"
    assert detail == "stream: NOT OK"


def test_clamav_reads_a_fragmented_reply(monkeypatch):
    class FragmentedSocket(FakeScannerSocket):
        def __init__(self):
            super().__init__(b"")
            self.fragments = [b"stream: ", b"OK", b"\\x00"]

        def recv(self, size: int) -> bytes:
            return self.fragments.pop(0) if self.fragments else b""

    fake = FragmentedSocket()
    monkeypatch.setattr(nirantara, "CLAMAV_HOST", "scanner.internal")
    monkeypatch.setattr(nirantara.socket, "create_connection", lambda address, timeout: fake)

    state, detail = nirantara.clamav_scan(b"synthetic evidence")

    assert state == "VERIFIED_CLEAN"
    assert detail == "stream: OK"
