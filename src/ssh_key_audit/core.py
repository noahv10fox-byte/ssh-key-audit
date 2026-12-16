"""Audit sshd_config and authorized_keys files offline."""

from __future__ import annotations

import base64
import binascii
import shlex
from dataclasses import dataclass
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
KEY_TYPES = frozenset(
    {
        "ssh-ed25519",
        "ssh-rsa",
        "ssh-dss",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    }
)
WEAK_CIPHERS = frozenset(
    {
        "3des-cbc",
        "aes128-cbc",
        "aes192-cbc",
        "aes256-cbc",
        "arcfour",
        "arcfour128",
        "arcfour256",
        "blowfish-cbc",
        "cast128-cbc",
        "rijndael-cbc@lysator.liu.se",
    }
)
WEAK_MACS = frozenset(
    {
        "hmac-md5",
        "hmac-md5-96",
        "hmac-sha1",
        "hmac-sha1-96",
        "umac-64@openssh.com",
        "hmac-ripemd160",
    }
)
WEAK_KEX = frozenset(
    {
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1",
    }
)
WEAK_HOSTKEY = frozenset(
    {
        "ssh-rsa",
        "ssh-dss",
        "ssh-rsa-cert-v01@openssh.com",
        "ssh-dss-cert-v01@openssh.com",
    }
)
WEAK_ALGORITHMS = {
    "ciphers": WEAK_CIPHERS,
    "macs": WEAK_MACS,
    "kexalgorithms": WEAK_KEX,
    "hostkeyalgorithms": WEAK_HOSTKEY,
}
SSHD_KEYWORDS = frozenset(
    {
        "addressfamily",
        "allowtcpforwarding",
        "allowusers",
        "authorizedkeysfile",
        "banner",
        "challengeresponseauthentication",
        "ciphers",
        "denyusers",
        "gatewayports",
        "hostkey",
        "hostkeyalgorithms",
        "include",
        "kbdinteractiveauthentication",
        "kexalgorithms",
        "listenaddress",
        "logingracetime",
        "macs",
        "match",
        "maxauthtries",
        "passwordauthentication",
        "permitemptypasswords",
        "permitrootlogin",
        "port",
        "pubkeyauthentication",
        "subsystem",
        "usepam",
        "x11forwarding",
    }
)


class AuditError(ValueError):
    """The input cannot be read or parsed as a supported file."""


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    file: str
    line: int
    message: str

    def location(self) -> str:
        return f"{self.file}:{self.line}"

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "message": self.message,
        }


def audit_sshd_config(text: str, filename: str = "sshd_config") -> list[Finding]:
    """Check global sshd_config directives; Match blocks are skipped."""
    findings: list[Finding] = []
    in_match = False
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        keyword = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ""
        if keyword == "match":
            in_match = True
            continue
        if in_match:
            continue
        lowered = value.lower()
        if keyword == "permitrootlogin":
            if lowered == "yes":
                findings.append(
                    Finding(
                        "permit_root_login",
                        "high",
                        filename,
                        number,
                        "PermitRootLogin is yes; root can log in directly",
                    )
                )
        elif keyword == "permitemptypasswords":
            if lowered == "yes":
                findings.append(
                    Finding(
                        "permit_empty_passwords",
                        "critical",
                        filename,
                        number,
                        "PermitEmptyPasswords is yes; accounts with empty passwords can log in",
                    )
                )
        elif keyword == "passwordauthentication":
            if lowered == "yes":
                findings.append(
                    Finding(
                        "password_authentication",
                        "medium",
                        filename,
                        number,
                        "PasswordAuthentication is yes",
                    )
                )
        elif keyword in ("kbdinteractiveauthentication", "challengeresponseauthentication"):
            if lowered == "yes":
                findings.append(
                    Finding(
                        "keyboard_interactive_authentication",
                        "medium",
                        filename,
                        number,
                        f"{parts[0]} is yes",
                    )
                )
        elif keyword == "pubkeyauthentication":
            if lowered == "no":
                findings.append(
                    Finding(
                        "pubkey_authentication_disabled",
                        "medium",
                        filename,
                        number,
                        "PubkeyAuthentication is no",
                    )
                )
        elif keyword in WEAK_ALGORITHMS:
            weak_table = WEAK_ALGORITHMS[keyword]
            algorithms = [item for chunk in value.split() for item in chunk.split(",") if item]
            weak = [item for item in algorithms if item.lower() in weak_table]
            if weak:
                findings.append(
                    Finding(
                        "weak_crypto",
                        "medium",
                        filename,
                        number,
                        f"{parts[0]} allows weak algorithms: {', '.join(weak)}",
                    )
                )
        elif keyword == "maxauthtries":
            try:
                attempts = int(value)
            except ValueError:
                continue
            if attempts > 4:
                findings.append(
                    Finding(
                        "max_auth_tries_high",
                        "low",
                        filename,
                        number,
                        f"MaxAuthTries is {attempts}; above 4",
                    )
                )
        elif keyword == "x11forwarding" and lowered == "yes":
            findings.append(
                Finding(
                    "x11_forwarding",
                    "low",
                    filename,
                    number,
                    "X11Forwarding is yes",
                )
            )
    return findings


def parse_authorized_key_line(line: str) -> tuple[list[str], str, str] | None:
    """Return (options, key_type, key_data) for one authorized_keys line."""
    try:
        tokens = shlex.split(line, posix=True)
    except ValueError:
        return None
    if len(tokens) < 2:
        return None
    for index, token in enumerate(tokens):
        if token in KEY_TYPES:
            if index + 1 >= len(tokens):
                return None
            return tokens[:index], token, tokens[index + 1]
    return None


def _read_string(blob: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(blob):
        raise ValueError("truncated key data")
    length = int.from_bytes(blob[offset : offset + 4], "big")
    end = offset + 4 + length
    if end > len(blob):
        raise ValueError("truncated key data")
    return blob[offset + 4 : end], end


def key_size(key_type: str, key_data: str) -> int | None:
    """Read the key size in bits from the OpenSSH public key blob."""
    try:
        blob = base64.b64decode(key_data.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ValueError("key data is not valid base64") from exc
    if not blob:
        raise ValueError("key data is empty")
    declared, offset = _read_string(blob, 0)
    declared_text = declared.decode("ascii", "replace")
    if declared_text != key_type:
        raise ValueError(f"key blob type {declared_text!r} does not match {key_type!r}")
    if key_type == "ssh-rsa":
        _, offset = _read_string(blob, offset)
        modulus, _ = _read_string(blob, offset)
        if not modulus:
            raise ValueError("RSA modulus is empty")
        return int.from_bytes(modulus, "big").bit_length()
    if key_type == "ssh-dss":
        prime, _ = _read_string(blob, offset)
        if not prime:
            raise ValueError("DSA prime is empty")
        return int.from_bytes(prime, "big").bit_length()
    if key_type.startswith("ecdsa-sha2-"):
        curve, offset = _read_string(blob, offset)
        _read_string(blob, offset)
        curve_name = curve.decode("ascii", "replace")
        bits = {"nistp256": 256, "nistp384": 384, "nistp521": 521}.get(curve_name)
        if bits is None:
            raise ValueError(f"unknown ECDSA curve {curve_name!r}")
        return bits
    if key_type == "ssh-ed25519":
        _read_string(blob, offset)
        return 256
    if key_type.startswith("sk-"):
        return 256
    return None


def audit_authorized_keys(text: str, filename: str = "authorized_keys") -> list[Finding]:
    """Check key types, key sizes and malformed lines in authorized_keys."""
    findings: list[Finding] = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parsed = parse_authorized_key_line(line)
        if parsed is None:
            findings.append(
                Finding(
                    "invalid_authorized_key",
                    "medium",
                    filename,
                    number,
                    "line is not an authorized key entry",
                )
            )
            continue
        _, key_type, key_data = parsed
        if key_type == "ssh-dss":
            findings.append(
                Finding(
                    "weak_key_type",
                    "high",
                    filename,
                    number,
                    "ssh-dss (DSA) keys are deprecated and weak",
                )
            )
        elif key_type == "ssh-rsa":
            findings.append(
                Finding(
                    "weak_key_type",
                    "medium",
                    filename,
                    number,
                    "ssh-rsa uses SHA-1 signatures; prefer ssh-ed25519 or rsa-sha2-*",
                )
            )
        try:
            bits = key_size(key_type, key_data)
        except ValueError as exc:
            findings.append(
                Finding(
                    "invalid_key",
                    "medium",
                    filename,
                    number,
                    f"cannot parse {key_type} key: {exc}",
                )
            )
            continue
        if key_type == "ssh-rsa" and bits is not None and bits < 2048:
            findings.append(
                Finding(
                    "weak_key_size",
                    "high",
                    filename,
                    number,
                    f"RSA key is {bits} bits; minimum is 2048",
                )
            )
    return findings


def _looks_like_sshd(text: str) -> bool:
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        keyword = line.split(None, 1)[0].lower()
        if keyword in SSHD_KEYWORDS:
            return True
    return False


def _looks_like_authorized_keys(text: str) -> bool:
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if parse_authorized_key_line(line) is not None:
            return True
    return False


def detect_kind(path: str, text: str) -> str:
    """Guess whether a file is an sshd_config or an authorized_keys file."""
    name = Path(path).name.lower()
    if "authorized_keys" in path.lower() or name.endswith(".pub"):
        return "authorized-keys"
    if name.startswith("sshd") or "sshd_config" in path.lower():
        return "sshd"
    if _looks_like_sshd(text):
        return "sshd"
    if _looks_like_authorized_keys(text):
        return "authorized-keys"
    raise AuditError(f"cannot detect file type of {path}; use --type")


def audit_text(text: str, kind: str, filename: str) -> list[Finding]:
    """Run the checks for an explicit kind and sort the findings."""
    if kind == "sshd":
        findings = audit_sshd_config(text, filename)
    elif kind == "authorized-keys":
        findings = audit_authorized_keys(text, filename)
    else:
        raise AuditError(f"unknown file type: {kind}")
    findings.sort(
        key=lambda finding: (
            SEVERITY_RANK[finding.severity],
            finding.file,
            finding.line,
            finding.code,
        )
    )
    return findings


def audit_file(path: str, kind: str = "auto") -> list[Finding]:
    """Read a file, detect its type when needed and audit it."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AuditError(f"cannot read {path}: {exc}") from exc
    chosen = detect_kind(path, text) if kind == "auto" else kind
    if chosen not in ("sshd", "authorized-keys"):
        raise AuditError(f"unknown file type: {chosen}")
    return audit_text(text, chosen, path)
