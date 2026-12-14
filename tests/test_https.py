"""The HTTPS example reports the selected group for this connection only."""

import importlib.util
import json
from pathlib import Path
import subprocess

import pytest


@pytest.fixture
def example():
    path = Path(__file__).resolve().parents[1] / "https" / "check.py"
    spec = importlib.util.spec_from_file_location("local_https", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("line,expected", [
    ("Negotiated TLS1.3 group: X25519MLKEM768", "X25519MLKEM768"),
    ("Peer Temp Key: X25519, 253 bits", "X25519"),
    ("Server Temp Key: X25519, 253 bits", "X25519"),
    ("Supported groups: X25519MLKEM768:X25519", None),
    ("", None),
])
def test_only_negotiated_group_counts(example, line, expected):
    report = f"Protocol version: TLSv1.3\nVerification: OK\n{line}\n"
    assert example.negotiated_group(report) == expected


@pytest.mark.parametrize("status,protocol", [
    ("OK", "TLSv1.2"), ("FAILED", "TLSv1.3"), ("", "TLSv1.3"),
])
def test_incomplete_evidence_does_not_confirm_hybrid(example, status, protocol):
    report = f"Protocol version: {protocol}\nVerification: {status}\nNegotiated TLS1.3 group: X25519MLKEM768\n"
    assert example.negotiated_group(report) is None


@pytest.mark.parametrize("exit_code,observed", [(0, "X25519"), (1, "unknown")])
def test_classical_selection_or_failed_handshake_is_not_a_hybrid_pass(
        example, monkeypatch, capsys, exit_code, observed):
    def client(*args, stdin):
        assert "-verify_return_error" in args
        assert args[args.index("-verify_hostname") + 1] == "localhost"
        assert args[args.index("-connect") + 1] == "127.0.0.1:443"
        assert stdin == b"test root"
        report = b"Protocol version: TLSv1.3\nVerification: OK\nPeer Temp Key: X25519, 253 bits\n"
        return subprocess.CompletedProcess(args, exit_code, stdout=b"", stderr=report)

    monkeypatch.setattr(example, "docker", client)
    assert not example.check_client("isolated", b"test root", "X25519MLKEM768:X25519", "X25519MLKEM768")
    assert json.loads(capsys.readouterr().out) == {
        "expected": "X25519MLKEM768", "negotiated": observed, "verified": False,
    }
