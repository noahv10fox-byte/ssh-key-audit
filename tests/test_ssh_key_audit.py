"""Tests for ssh-key-audit sshd_config, key and CLI checks."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from ssh_key_audit import __version__
from ssh_key_audit.cli import main
from ssh_key_audit.core import (
    AuditError,
    audit_authorized_keys,
    audit_file,
    audit_sshd_config,
    detect_kind,
    key_size,
    parse_authorized_key_line,
)


def ssh_string(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def mpint(number: int) -> bytes:
    bits = max(number.bit_length(), 1)
    raw = number.to_bytes((bits + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return ssh_string(raw)


def encode_blob(blob: bytes) -> str:
    return base64.b64encode(blob).decode()


def rsa_key(bits: int = 1024) -> str:
    modulus = (1 << (bits - 1)) | 1
    return encode_blob(ssh_string(b"ssh-rsa") + mpint(65537) + mpint(modulus))


def ed25519_key() -> str:
    return encode_blob(ssh_string(b"ssh-ed25519") + ssh_string(b"\x11" * 32))


def dsa_key(bits: int = 1024) -> str:
    prime = (1 << (bits - 1)) | 1
    blob = ssh_string(b"ssh-dss") + mpint(prime) + mpint(2) + mpint(2) + mpint(2)
    return encode_blob(blob)


def ecdsa_key(curve: str = "nistp256", key_type: str = "ecdsa-sha2-nistp256") -> str:
    blob = (
        ssh_string(key_type.encode())
        + ssh_string(curve.encode())
        + ssh_string(b"\x04" + b"\x01" * 64)
    )
    return encode_blob(blob)


def sk_key() -> str:
    blob = (
        ssh_string(b"sk-ssh-ed25519@openssh.com") + ssh_string(b"\x22" * 32) + ssh_string(b"ssh:")
    )
    return encode_blob(blob)


def codes(findings: list[Any]) -> list[str]:
    return [finding.code for finding in findings]


def test_sshd_weak_settings() -> None:
    text = "\n".join(
        [
            "# global settings",
            "Port 22",
            "PermitRootLogin yes",
            "PermitEmptyPasswords yes",
            "PasswordAuthentication yes",
            "KbdInteractiveAuthentication yes",
            "ChallengeResponseAuthentication yes",
            "PubkeyAuthentication no",
            "Ciphers aes256-ctr,aes128-cbc,3des-cbc",
            "MACs hmac-sha2-256,hmac-sha1 hmac-md5",
            "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1",
            "HostKeyAlgorithms ssh-ed25519,ssh-rsa",
            "MaxAuthTries 6",
            "X11Forwarding yes",
        ]
    )
    findings = audit_sshd_config(text)
    assert codes(findings) == [
        "permit_root_login",
        "permit_empty_passwords",
        "password_authentication",
        "keyboard_interactive_authentication",
        "keyboard_interactive_authentication",
        "pubkey_authentication_disabled",
        "weak_crypto",
        "weak_crypto",
        "weak_crypto",
        "weak_crypto",
        "max_auth_tries_high",
        "x11_forwarding",
    ]
    assert findings[0].severity == "high"
    assert findings[0].line == 3
    assert "PermitRootLogin is yes" in findings[0].message
    assert findings[1].severity == "critical"
    assert findings[1].line == 4
    assert findings[2].message == "PasswordAuthentication is yes"
    assert findings[3].line == 6
    assert "KbdInteractiveAuthentication is yes" in findings[3].message
    assert findings[4].line == 7
    assert "ChallengeResponseAuthentication is yes" in findings[4].message
    assert findings[5].message == "PubkeyAuthentication is no"
    assert "aes128-cbc, 3des-cbc" in findings[6].message
    assert "hmac-sha1, hmac-md5" in findings[7].message
    assert "diffie-hellman-group14-sha1" in findings[8].message
    assert "ssh-rsa" in findings[9].message
    assert findings[10].severity == "low"
    assert "MaxAuthTries is 6" in findings[10].message
    assert findings[11].message == "X11Forwarding is yes"


def test_sshd_good_config_has_no_findings() -> None:
    text = """
# hardened example
Port 22
PermitRootLogin prohibit-password
PermitRootLogin without-password
PermitEmptyPasswords no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com
KexAlgorithms curve25519-sha256
HostKeyAlgorithms ssh-ed25519
MaxAuthTries 3
X11Forwarding no
"""
    assert audit_sshd_config(text) == []


def test_sshd_match_blocks_and_malformed_values_are_ignored() -> None:
    text = """
PermitRootLogin no
MaxAuthTries notanumber
Match User backup
    PasswordAuthentication yes
    PermitRootLogin yes
    PermitEmptyPasswords yes
"""
    assert audit_sshd_config(text) == []


def test_sshd_comments_tabs_and_case() -> None:
    text = "# PasswordAuthentication yes\npasswordauthentication\tyes\npermitrootlogin YES\n"
    findings = audit_sshd_config(text)
    assert codes(findings) == ["password_authentication", "permit_root_login"]
    assert findings[0].line == 2
    assert findings[1].line == 3


def test_sshd_challenge_response_no_and_other_weak_ciphers() -> None:
    ciphers = (
        "arcfour,blowfish-cbc,cast128-cbc,arcfour128,arcfour256,"
        "aes192-cbc,aes256-cbc,rijndael-cbc@lysator.liu.se"
    )
    text = (
        f"\nCiphers {ciphers}\n"
        "MACs hmac-md5-96,hmac-sha1-96,umac-64@openssh.com,hmac-ripemd160\n"
        "KexAlgorithms diffie-hellman-group1-sha1\n"
        "HostKeyAlgorithms ssh-dss-cert-v01@openssh.com\n"
        "ChallengeResponseAuthentication no\n"
    )
    findings = audit_sshd_config(text)
    assert codes(findings) == ["weak_crypto"] * 4
    assert "arcfour" in findings[0].message
    assert "umac-64@openssh.com" in findings[1].message
    assert "diffie-hellman-group1-sha1" in findings[2].message
    assert "ssh-dss-cert-v01@openssh.com" in findings[3].message


def test_authorized_keys_mixed_keys() -> None:
    text = "\n".join(
        [
            "# keys",
            "",
            f'from="*.example.com",no-pty ssh-ed25519 {ed25519_key()} alice@host',
            f"ssh-rsa {rsa_key(1024)} old@host",
            f"ssh-rsa {rsa_key(2048)} medium@host",
            f"ssh-rsa {rsa_key(4096)} strong@host",
            f"ssh-dss {dsa_key()} dsa@host",
            f"ecdsa-sha2-nistp256 {ecdsa_key()} curve@host",
            f"sk-ssh-ed25519@openssh.com {sk_key()} fido@host",
        ]
    )
    findings = audit_authorized_keys(text)
    assert [(f.code, f.severity, f.line) for f in findings] == [
        ("weak_key_type", "medium", 4),
        ("weak_key_size", "high", 4),
        ("weak_key_type", "medium", 5),
        ("weak_key_type", "medium", 6),
        ("weak_key_type", "high", 7),
    ]
    assert findings[0].message.startswith("ssh-rsa uses SHA-1 signatures")
    assert findings[1].message == "RSA key is 1024 bits; minimum is 2048"
    assert findings[4].message == "ssh-dss (DSA) keys are deprecated and weak"


def test_authorized_keys_single_ed25519_key() -> None:
    assert audit_authorized_keys(f"ssh-ed25519 {ed25519_key()} user@host\n") == []
    assert audit_authorized_keys(f'from="10.0.0.1" ssh-rsa {rsa_key(2048)} user@host\n') != []


def test_authorized_keys_invalid_lines() -> None:
    truncated_blob = encode_blob(ssh_string(b"ssh-ed25519"))
    mismatched = ed25519_key()
    text = "\n".join(
        [
            "not a key",
            "ssh-rsa",
            f"ssh-ed25519 {truncated_blob}",
            f"ssh-ed25519 {rsa_key(1024)}",
            "ssh-ed25519 !!!notbase64",
            f'from="unterminated ssh-ed25519 {ed25519_key()}',
        ]
    )
    findings = audit_authorized_keys(text)
    assert [(finding.code, finding.line) for finding in findings] == [
        ("invalid_authorized_key", 1),
        ("invalid_authorized_key", 2),
        ("invalid_key", 3),
        ("invalid_key", 4),
        ("invalid_key", 5),
        ("invalid_authorized_key", 6),
    ]
    assert all(finding.severity == "medium" for finding in findings)

    def message(code: str, line: int) -> str:
        return next(f.message for f in findings if f.code == code and f.line == line)

    assert message("invalid_key", 3) == "cannot parse ssh-ed25519 key: truncated key data"
    assert "does not match" in message("invalid_key", 4)
    assert "not valid base64" in message("invalid_key", 5)
    assert "line is not an authorized key entry" in message("invalid_authorized_key", 6)
    assert mismatched


def test_parse_authorized_key_line() -> None:
    options, key_type, key_data = parse_authorized_key_line(
        f'command="echo hi",no-pty ssh-ed25519 {ed25519_key()} comment'
    )
    assert options == ["command=echo hi,no-pty"]
    assert key_type == "ssh-ed25519"
    assert key_data == ed25519_key()
    assert parse_authorized_key_line("") is None
    assert parse_authorized_key_line("ssh-ed25519") is None
    assert parse_authorized_key_line("ssh-foo AAAA") is None
    assert parse_authorized_key_line('command="open ssh-ed25519') is None


def test_key_size_parsing() -> None:
    assert key_size("ssh-rsa", rsa_key(1024)) == 1024
    assert key_size("ssh-rsa", rsa_key(2048)) == 2048
    assert key_size("ssh-dss", dsa_key()) == 1024
    assert key_size("ecdsa-sha2-nistp256", ecdsa_key()) == 256
    assert key_size("ecdsa-sha2-nistp384", ecdsa_key("nistp384", "ecdsa-sha2-nistp384")) == 384
    assert key_size("ecdsa-sha2-nistp521", ecdsa_key("nistp521", "ecdsa-sha2-nistp521")) == 521
    assert key_size("ssh-ed25519", ed25519_key()) == 256
    assert key_size("sk-ssh-ed25519@openssh.com", sk_key()) == 256
    other_blob = encode_blob(ssh_string(b"ssh-future") + ssh_string(b"x"))
    assert key_size("ssh-future", other_blob) is None


def test_key_size_errors() -> None:
    with pytest.raises(ValueError, match="not valid base64"):
        key_size("ssh-ed25519", "!!!")
    with pytest.raises(ValueError, match="key data is empty"):
        key_size("ssh-ed25519", "")
    with pytest.raises(ValueError, match="truncated key data"):
        key_size("ssh-ed25519", base64.b64encode(b"\x00\x00").decode())
    with pytest.raises(ValueError, match="does not match"):
        key_size("ssh-ed25519", rsa_key(1024))
    empty_modulus = encode_blob(ssh_string(b"ssh-rsa") + ssh_string(b"e") + ssh_string(b""))
    with pytest.raises(ValueError, match="RSA modulus is empty"):
        key_size("ssh-rsa", empty_modulus)
    empty_prime = encode_blob(ssh_string(b"ssh-dss") + ssh_string(b""))
    with pytest.raises(ValueError, match="DSA prime is empty"):
        key_size("ssh-dss", empty_prime)
    with pytest.raises(ValueError, match="unknown ECDSA curve"):
        key_size("ecdsa-sha2-nistp256", ecdsa_key("nistp192"))
    short_ecdsa = encode_blob(ssh_string(b"ecdsa-sha2-nistp256") + ssh_string(b"nistp256"))
    with pytest.raises(ValueError, match="truncated key data"):
        key_size("ecdsa-sha2-nistp256", short_ecdsa)
    truncated_ed = encode_blob(ssh_string(b"ssh-ed25519"))
    with pytest.raises(ValueError, match="truncated key data"):
        key_size("ssh-ed25519", truncated_ed)


def test_detect_kind() -> None:
    assert detect_kind("sshd_config", "") == "sshd"
    assert detect_kind("/etc/ssh/sshd_config.d/50.conf", "") == "sshd"
    assert detect_kind("authorized_keys", "") == "authorized_keys".replace("_", "-")
    assert detect_kind("id_ed25519.pub", "") == "authorized-keys"
    assert detect_kind("config.txt", "Port 22\nPermitRootLogin no\n") == "sshd"
    assert detect_kind("keys.txt", f"ssh-ed25519 {ed25519_key()} user@host\n") == "authorized-keys"
    with pytest.raises(AuditError, match="cannot detect file type"):
        detect_kind("notes.txt", "hello world\n")
    with pytest.raises(AuditError, match="cannot detect file type"):
        detect_kind("notes.txt", "")


def test_audit_file_overrides_and_errors(tmp_path: Path) -> None:
    keys = tmp_path / "notes.txt"
    keys.write_text(f"ssh-rsa {rsa_key(1024)} old@host\n", encoding="utf-8")
    assert codes(audit_file(str(keys))) == ["weak_key_size", "weak_key_type"]
    assert codes(audit_file(str(keys), "authorized-keys")) == ["weak_key_size", "weak_key_type"]
    sshd = tmp_path / "service.conf"
    sshd.write_text("PermitRootLogin yes\n", encoding="utf-8")
    assert codes(audit_file(str(sshd), "sshd")) == ["permit_root_login"]
    with pytest.raises(AuditError, match="unknown file type"):
        audit_file(str(keys), "bogus")
    with pytest.raises(AuditError, match="cannot read"):
        audit_file(str(tmp_path / "missing"))
    binary = tmp_path / "binary"
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(AuditError, match="cannot read"):
        audit_file(str(binary))


def test_cli_text_and_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sshd = tmp_path / "sshd_config"
    sshd.write_text("PermitRootLogin yes\nPasswordAuthentication yes\n", encoding="utf-8")
    keys = tmp_path / "authorized_keys"
    keys.write_text(f"ssh-rsa {rsa_key(1024)} old@host\nnot a key\n", encoding="utf-8")
    assert main([str(sshd), str(keys)]) == 1
    out = capsys.readouterr().out
    assert "Findings:" in out
    assert (
        f"  [high] permit_root_login {sshd}:1: PermitRootLogin is yes; "
        "root can log in directly" in out
    )
    assert f"  [high] weak_key_size {keys}:1: RSA key is 1024 bits; minimum is 2048" in out
    assert "Summary: 0 critical, 2 high, 3 medium, 0 low - 5 finding(s)" in out
    assert main([str(sshd), "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == 1
    assert payload["findings"][0] == {
        "code": "permit_root_login",
        "severity": "high",
        "file": str(sshd),
        "line": 1,
        "message": "PermitRootLogin is yes; root can log in directly",
    }
    assert payload["summary"] == {
        "critical": 0,
        "high": 1,
        "medium": 1,
        "low": 0,
        "total": 2,
    }


def test_cli_clean_and_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    clean = tmp_path / "sshd_config"
    clean.write_text(
        "PermitRootLogin prohibit-password\nPasswordAuthentication no\n", encoding="utf-8"
    )
    assert main([str(clean)]) == 0
    assert capsys.readouterr().out.strip() == "No findings."
    unknown = tmp_path / "notes.txt"
    unknown.write_text("hello\n", encoding="utf-8")
    assert main([str(unknown)]) == 2
    err = capsys.readouterr().err
    assert "ssh-key-audit: error:" in err
    assert "cannot detect file type" in err
    assert main([str(tmp_path / "missing")]) == 2
    assert "cannot read" in capsys.readouterr().err


def test_cli_type_override_and_version(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sshd = tmp_path / "config.notes"
    sshd.write_text("KbdInteractiveAuthentication yes\n", encoding="utf-8")
    assert main([str(sshd), "--type", "sshd"]) == 0
    assert "keyboard_interactive_authentication" in capsys.readouterr().out
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ == "0.1.0"
    assert "ssh-key-audit 0.1.0" in capsys.readouterr().out


def test_module_entry_point() -> None:
    root = Path(__file__).resolve().parent.parent
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    completed = subprocess.run(
        [sys.executable, "-m", "ssh_key_audit", "--version"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert completed.returncode == 0
    assert "ssh-key-audit 0.1.0" in completed.stdout
