# Changelog

## [0.1.0] - 2026-12-16

### Added
- `ssh-key-audit` command for `sshd_config`, `authorized_keys` and `.pub` files.
- sshd_config checks: root login, empty passwords, password and keyboard
  authentication, pubkey disabled, weak ciphers/MACs/KEX/host key algorithms,
  high `MaxAuthTries` and X11 forwarding.
- authorized_keys checks: key type (RSA SHA-1, DSA), RSA size below 2048 bits,
  malformed lines and unreadable key blobs.
- Text and JSON output with `schema_version` 1.
