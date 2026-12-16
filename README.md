# ssh-key-audit

Audit OpenSSH server configuration and authorized keys offline: weak sshd
settings, deprecated key types, short RSA keys and malformed key lines.

## Install

```console
$ python -m pip install -e .
$ ssh-key-audit --version
ssh-key-audit 0.1.0
```

Python 3.10 or newer. Uses only the standard library.

## Usage

```console
$ ssh-key-audit [--type auto|sshd|authorized-keys] [--format text|json] FILE ...
```

Example with the included `examples/sshd_config`:

```console
$ ssh-key-audit examples/sshd_config
Findings:
  [high] permit_root_login examples/sshd_config:3: PermitRootLogin is yes; root can log in directly
  [medium] password_authentication examples/sshd_config:4: PasswordAuthentication is yes
  [medium] weak_crypto examples/sshd_config:7: Ciphers allows weak algorithms: aes128-cbc
  [medium] weak_crypto examples/sshd_config:8: MACs allows weak algorithms: hmac-sha1
  [medium] weak_crypto examples/sshd_config:9: KexAlgorithms allows weak algorithms: diffie-hellman-group14-sha1
  [low] max_auth_tries_high examples/sshd_config:11: MaxAuthTries is 6; above 4

Summary: 0 critical, 1 high, 4 medium, 1 low - 6 finding(s)
```

`Match User backup` and the lines after it are ignored for global checks, so
the `PasswordAuthentication yes` inside the `Match` block is not reported.

Example with `examples/authorized_keys` (one 1024-bit RSA key and one Ed25519
key):

```console
$ ssh-key-audit examples/authorized_keys
Findings:
  [high] weak_key_size examples/authorized_keys:2: RSA key is 1024 bits; minimum is 2048
  [medium] weak_key_type examples/authorized_keys:2: ssh-rsa uses SHA-1 signatures; prefer ssh-ed25519 or rsa-sha2-*

Summary: 0 critical, 1 high, 1 medium, 0 low - 2 finding(s)
```

Both commands exit with 1 because they found high findings. A clean file
prints `No findings.` and exits 0.

`--format json` prints one object:

```json
{
  "schema_version": 1,
  "findings": [
    {
      "code": "permit_root_login",
      "severity": "high",
      "file": "examples/sshd_config",
      "line": 3,
      "message": "PermitRootLogin is yes; root can log in directly"
    }
  ],
  "summary": {"critical": 0, "high": 1, "medium": 4, "low": 1, "total": 6}
}
```

File type detection uses the name (`authorized_keys`, `*.pub`,
`*sshd_config*`, `sshd*`) and then the content. Use `--type` for other names.

## Checks

### sshd_config

| Code | Severity | Condition |
| --- | --- | --- |
| `permit_empty_passwords` | critical | `PermitEmptyPasswords yes` |
| `permit_root_login` | high | `PermitRootLogin yes` |
| `password_authentication` | medium | `PasswordAuthentication yes` |
| `keyboard_interactive_authentication` | medium | `KbdInteractiveAuthentication yes` or `ChallengeResponseAuthentication yes` |
| `pubkey_authentication_disabled` | medium | `PubkeyAuthentication no` |
| `weak_crypto` | medium | `Ciphers`, `MACs`, `KexAlgorithms` or `HostKeyAlgorithms` lists a weak algorithm |
| `max_auth_tries_high` | low | `MaxAuthTries` is a number above 4 |
| `x11_forwarding` | low | `X11Forwarding yes` |

Weak algorithms include `aes*-cbc`, `3des-cbc`, `arcfour*`, `blowfish-cbc`,
`cast128-cbc`, `rijndael-cbc@lysator.liu.se`, `hmac-md5*`, `hmac-sha1*`,
`umac-64*`, `hmac-ripemd160*`, `diffie-hellman-group1-sha1`,
`diffie-hellman-group14-sha1`, `ssh-dss*` and `ssh-rsa*`.

### authorized_keys

| Code | Severity | Condition |
| --- | --- | --- |
| `weak_key_type` | high | `ssh-dss` (DSA) key. |
| `weak_key_type` | medium | `ssh-rsa` key (SHA-1 signature type). |
| `weak_key_size` | high | RSA modulus below 2048 bits. |
| `invalid_authorized_key` | medium | Line is not a comment, blank or valid key entry. |
| `invalid_key` | medium | Key data is invalid base64, truncated, has the wrong key type or an unknown curve. |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | All files were read and have no critical or high findings. |
| `1` | At least one critical or high finding. |
| `2` | Unreadable file, unknown file type, or invalid arguments. |

## Limits

- `sshd_config` checks are line based. Every global directive line with a
  risky value is reported, even when a later line overrides it; OpenSSH's
  first-obtained-value rule is not simulated.
- Everything after a `Match` line is skipped, and `Include` files are not
  followed.
- Only the directives in the table are checked. `AllowUsers`, `ListenAddress`,
  authentication methods, `ForceCommand`, `AllowTcpForwarding` and other
  settings are not evaluated.
- Key checks cover `ssh-rsa`, `ssh-dss`, `ecdsa-sha2-*` (curves `nistp256`,
  `nistp384`, `nistp521`), `ssh-ed25519` and `sk-ssh-ed25519@openssh.com`
  (reported as 256 bits). Other key types skip size checks.
- RSA keys with `ssh-rsa` are flagged even when the client and server could
  negotiate `rsa-sha2-*`; the check is based on the key type string only.
- Key size comes from the decoded public key blob. The tool does not verify
  key validity, primality, certificates, revocation, file permissions or
  key ownership, and it does not check authorized_keys options.
- The tool is static and offline. It does not connect to a server or call
  `sshd -T`.
- JSON output uses `schema_version` 1; new keys may be added without removing
  or renaming existing keys.

## Development

```console
$ python -m pip install -e ".[dev]"
$ ruff check .
$ ruff format --check .
$ mypy src
$ pytest --cov=ssh_key_audit --cov-fail-under=85
```

CI runs these checks with Python 3.10, 3.11 and 3.12. The `Release` workflow
checks the tag against `pyproject.toml`, builds the wheel and sdist, and
creates the GitHub release.

## License

MIT. See [LICENSE](LICENSE).
