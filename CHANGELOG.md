# Changelog

Copyright (C) 2026 Andrii Petrenko — licensed under [URJPL v1.0](LicenseEN.md)

All notable changes to this project will be documented here.  
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [Unreleased]

### Added

#### Peer name from RouterOS comment (`;;; text`)
- `parse_ros_records` now captures `;;; text` lines from `print detail` output as a `comment` field on the record. Both standalone lines (`;;; Andrii-iPhone`) and inline forms (` 0 R ;;; Andrii-iPhone`) are handled.
- `import` and `pull` fall back to the `comment` field as the peer name when a peer has no `name` set on the router. Peers with neither a name nor a comment are still skipped.

#### Mandatory pre-shared key on `create`
- Every new peer now receives a WireGuard pre-shared key (PSK) — 32 cryptographically random bytes, base64-encoded.
- The PSK is pushed to the router as `preshared-key`, stored in the client JSON as `preshared_key`, and included in exported `.conf` files and QR codes as `PresharedKey` in the `[Peer]` section.
- Provides an additional layer of symmetric encryption on top of the Diffie-Hellman handshake (post-quantum resistance).

#### Split-tunnel network configuration
- `init` — new `--split-networks` option (also prompted interactively). Accepts a comma-separated list of networks (e.g. `10.0.0.0/8,192.168.1.0/24`) and stores them in `config.json` as `wireguard.split_networks`.
- `import` — same `--split-networks` option, stored identically.
- `config-file` — new `-s / --split-tunnel` flag. When set, replaces `AllowedIPs` in the generated `.conf` with the networks stored in `config.json`. Exits with a clear error if no `split_networks` is configured.
- `qrcode` — new `--split-tunnel` flag with the same behaviour as `config-file --split-tunnel`.

### Changed

- `build_wg_config` accepts an optional `override_allowed` parameter; callers can pass any `AllowedIPs` string without modifying the stored client record.
- `config.json` gains a `split_networks` key under `wireguard` (written by `init` and `import`; `null` when full-tunnel is the default).
- Client JSON records gain a `preshared_key` field (written by `create`; empty string for peers imported via `pull` or `import` since the router does not expose PSKs in `print detail`).

---

## [1.0.0] — Initial release

### Added

- **`init`** — interactive first-time setup: SSH credentials, WireGuard interface, endpoint, subnet, DNS. Fetches server public key from router.
- **`import`** — single-command bootstrap from an existing router config. Auto-detects subnet from the router's WG IP, calculates next free IP index, imports all peers.
- **`pull`** — download peers from the router into local storage. Supports `--update` (merge) and `--refresh-server-key`.
- **`create`** — generate a WireGuard keypair locally, add the peer to the router, save client JSON and private key file.
- **`delete`** — remove a peer from the router and/or local storage.
- **`edit`** — update per-client settings (DNS, AllowedIPs, keepalive) locally and/or `allowed-address` on the router.
- **`change-key`** — rotate a client keypair: generates new keys locally, pushes the new public key to the router.
- **`config-file`** — export a standard `.conf` WireGuard file for a client.
- **`qrcode`** — render the client config as an ASCII QR code in the terminal or save as PNG.
- **`list`** — list all WireGuard peers on the router with local-record indicator.
- **`status`** — print saved router/server settings and a summary of all local clients.
- **`backup`** — full server snapshot: RSC restore script + JSON data file. Includes interface private key (via `print detail show-sensitive`), IP addresses, and per-peer traffic counters. `--no-private-keys` for a shareable copy; `--show-sensitive` to print keys to stdout.
- Global connection overrides (`--host`, `--port`, `--user`, `--password`, `--key`) and matching environment variables (`MIKROTIK_HOST`, etc.).
- `--debug` flag for verbose SSH tracing (commands, raw output, full tracebacks, Paramiko transport log).
- Local data stored in `~/.mikrotik-wg/` with `0600`/`0700` permissions on key files.
- X25519 keypair generation using the `cryptography` library.
- Optional QR PNG output via `qrcode` + `pillow`.
