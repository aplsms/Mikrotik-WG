# MikroTik WireGuard Manager

A Python CLI tool to manage WireGuard peers on a MikroTik router via SSH.  
Client keys and configurations are stored locally; the router is updated over SSH using RouterOS commands.

---

## Requirements

| Requirement | Minimum version |
|---|---|
| Python | 3.8 |
| RouterOS | 7.1 (WireGuard support) |
| MikroTik SSH | enabled (`/ip/ssh` on the router) |

---

## Installation

```bash
# Clone the repo
git clone https://github.com/aplsms/Mikrotik-WG.git
cd Mikrotik-WG

# Create and activate a virtual environment (recommended)
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

Make the script executable (optional):

```bash
chmod +x wg_mikrotik.py
```

---

## Router prerequisites

WireGuard must already be configured on the router before using this tool.  
The minimal setup on RouterOS 7:

```routeros
# Create WireGuard interface
/interface wireguard
add name=wg0 listen-port=51820

# Assign an IP to the router side of the tunnel
/ip address
add address=10.10.0.1/24 interface=wg0

# Allow WireGuard traffic through the firewall (adjust to your policy)
/ip firewall filter
add chain=input protocol=udp dst-port=51820 action=accept comment="WireGuard"
```

The server's public key is read automatically during `init`.

---

## Quick start

### First-time setup

```bash
python3 wg_mikrotik.py init
```

You will be prompted for:

| Prompt | Example |
|---|---|
| Router host / IP | `192.168.88.1` |
| SSH port | `22` |
| SSH username | `admin` |
| SSH password | *(your password)* |
| SSH key path | *(leave empty for password auth)* |
| WireGuard interface name | `wg0` |
| Server public endpoint | `vpn.example.com:51820` |
| Client address subnet | `10.10.0.0/24` |
| DNS server(s) for clients | `1.1.1.1` |
| Split-tunnel networks | `10.0.0.0/8,192.168.1.0/24` *(leave empty for full-tunnel)* |
| Home networks | `192.168.1.0/24,10.0.0.0/8` *(leave empty to skip)* |

On success the server's public key is fetched from the router and everything is saved to `~/.mikrotik-wg/config.json`.

### Create your first client

```bash
python3 wg_mikrotik.py create phone1
```

A keypair **and a WireGuard pre-shared key** are generated automatically and pushed to the router.

### Get the config on the device

```bash
# Terminal QR code — scan with the WireGuard app
python3 wg_mikrotik.py qrcode phone1

# Home-networks-only tunnel (routes only your LAN/home CIDRs via VPN)
python3 wg_mikrotik.py qrcode phone1 --home
python3 wg_mikrotik.py config-file phone1 --home

# Full tunnel (explicit 0.0.0.0/0 override)
python3 wg_mikrotik.py config-file phone1 --full-tunnel

# Split-tunnel config (uses split_networks stored in config.json)
python3 wg_mikrotik.py config-file phone1 --split-tunnel
python3 wg_mikrotik.py qrcode phone1 --split-tunnel
```

---

## Commands

All commands accept global connection overrides (see [Connection options](#connection-options)).

### `init` — first-time setup

```sh
python3 wg_mikrotik.py init [OPTIONS]
```

Connects to the router, reads the server public key, and saves the local configuration file.  
All options are prompted interactively if not passed as flags.

| Option | Default | Description |
|---|---|---|
| `--split-networks` | *(empty)* | Comma-separated networks for split-tunnel configs (e.g. `10.0.0.0/8,192.168.1.0/24`). Used by `--split-tunnel`. |
| `--home-networks` | *(empty)* | Comma-separated LAN/home CIDRs (e.g. `192.168.1.0/24`). Used by `--home`. Leave empty to skip. |

> Use `import` instead of `init` if the router already has a running WireGuard setup — it auto-detects the subnet and imports all peers in one step.

---

### `import` — bootstrap from existing router config

```sh
python3 wg_mikrotik.py import [OPTIONS]
```

A single-command alternative to `init` + `pull` for routers that already have WireGuard configured. It:

1. Connects to the router (prompts for credentials if not provided via global flags)
2. Lists WireGuard interfaces and selects one (auto-selects if only one exists)
3. Reads the server public key and listen port
4. Detects the client subnet from the IP address assigned to the WireGuard interface on the router
5. Calculates the next free client IP based on peers already present
6. Saves `config.json`
7. Imports all peers as local records

| Option | Description |
|---|---|
| `-i / --interface` | WireGuard interface to import (prompted if multiple exist) |
| `-e / --endpoint` | Public endpoint `host:port` — cannot be auto-detected, prompted if omitted |
| `--dns` | Default DNS for generated client configs (default `1.1.1.1`) |
| `--split-networks` | Comma-separated networks for split-tunnel configs (stored in `config.json`) |
| `--home-networks` | Comma-separated LAN/home CIDRs (stored in `config.json`) |
| `--no-peers` | Import interface settings only, skip peers |
| `-u / --update-peers` | Overwrite existing local peer records with router data |
| `--force` | Overwrite an existing `config.json` |

**Peer name from RouterOS comment:**  
If a peer has no `name` set but has a RouterOS comment (e.g. `;;; Andrii-iPhone`), the comment text is used as the peer name automatically. This applies to both `import` and `pull`.

**Example — first-time setup on a machine that has never run this tool:**

```bash
python3 wg_mikrotik.py --host 192.168.88.1 --user admin import \
  --home-networks "192.168.1.0/24"
# prompts: SSH password, endpoint, then imports everything
```

**Example — re-import after router reconfiguration:**

```bash
python3 wg_mikrotik.py import --force --update-peers
```

Since MikroTik never stores client private keys, imported peers have an empty `private_key`.  
Use `change-key <name>` to generate a new keypair and push the public key to the router.

---

### `status` — local summary

```sh
python3 wg_mikrotik.py status
```

Prints the saved router/WireGuard settings and a table of all locally stored clients.  
`home_networks` and `split_networks` are shown when configured.  
Clients imported without a private key are flagged as `no private key`.

---

### `list` — router peer list

```sh
python3 wg_mikrotik.py list [-i INTERFACE]
```

Fetches all WireGuard peers from the router and shows whether each one has a matching local record.

| Column | Description |
|---|---|
| `#` | RouterOS index |
| `Name` | Peer name on the router |
| `Allowed Address` | Client IP (`allowed-address` on router) |
| `Interface` | WireGuard interface |
| `Key (first 20)` | Truncated public key |
| `Local` | `yes` if a local config exists |

---

### `pull` — import peers from router

```sh
python3 wg_mikrotik.py pull [NAME] [-i INTERFACE] [-u] [--refresh-server-key]
```

Downloads peers from the router and creates local records for any that are missing.  
Pass an optional `NAME` to pull only that single peer; omit it to pull all peers on the interface.

| Option | Effect |
|---|---|
| `NAME` | Optional peer name — pull only this peer |
| `-i / --interface` | Limit to one WireGuard interface |
| `-u / --update` | Merge router data into existing local records (preserves private key) |
| `--refresh-server-key` | Re-read the server public key and update `config.json` |

**Peer identification:**  
Peers are matched to local records by **public key** (primary identifier).  
Name is used as a fallback only when the key is not yet known locally.  
This means a peer renamed on the router is still matched correctly — only the `name` field inside the local JSON is updated, no duplicate record is created.

Output per peer:

```
  [import] phone1                 IP=10.10.0.2  (no private key — use change-key to rotate)
  [skip]   laptop                 (exists locally — use --update to overwrite)
  [update] desktop                IP=10.10.0.4  (public-key updated)

Done: 1 imported, 1 updated, 1 skipped.
```

__Important:__ MikroTik never stores client private keys.  
Peers imported via `pull` have `"imported": true` and an empty `private_key`.  
Use `change-key <name>` to generate a new keypair and push the public key to the router.

---

### `push` — push local client to router

```sh
python3 wg_mikrotik.py push NAME
```

Pushes a single locally stored client configuration to the router.

- **Peer already exists** — updates `public-key`, `allowed-address`, and `preshared-key` on the router peer.
- **Peer missing** — creates it on the router with all fields from the local record.

Peer lookup on the router uses the **public key** as the primary identifier (name as fallback), so the command works correctly even if the peer was renamed on the router.

Typical use cases:

```bash
# Re-push after a local edit
python3 wg_mikrotik.py push laptop

# Restore a peer that was accidentally removed from the router
python3 wg_mikrotik.py push phone1
```

---

### `show` — client details

```sh
python3 wg_mikrotik.py show NAME [--secret]
```

Prints full details of a locally stored client.

| Option | Description |
|---|---|
| `--secret` | Also print the private key and preshared key (hidden by default) |

```bash
# Normal output — sensitive keys hidden
python3 wg_mikrotik.py show phone1

# Reveal private key and preshared key
python3 wg_mikrotik.py show phone1 --secret
```

---

### `create` — add a new client

```sh
python3 wg_mikrotik.py create NAME [OPTIONS]
```

| Option | Default | Description |
|---|---|---|
| `-i / --interface` | configured interface | WireGuard interface on router |
| `--ip` | auto-assigned | Fixed client IP address |
| `--allowed-ips` | `0.0.0.0/0, ::/0` | What the client routes through the VPN |
| `--dns` | from global config | DNS override for this client |
| `--keepalive` | `25` | `PersistentKeepalive` in seconds |

IP addresses are allocated sequentially from the configured subnet.  
The counter is stored in `config.json` (`next_ip_index`) and never reuses released IPs.

__Pre-shared key (PSK):__ every new peer automatically gets a WireGuard pre-shared key.  
It is generated locally, stored in the client JSON as `preshared_key`, pushed to the router as `preshared-key`, and included in exported `.conf` files and QR codes as `PresharedKey`.  
The PSK provides an extra layer of symmetric encryption on top of the standard Diffie-Hellman handshake (post-quantum resistance).

---

### `delete` — remove a client

```sh
python3 wg_mikrotik.py delete NAME [-y] [--local-only]
```

| Option | Description |
|---|---|
| `-y / --yes` | Skip the confirmation prompt |
| `--local-only` | Delete local files only; leave the router peer intact |

---

### `edit` — modify client settings

```sh
python3 wg_mikrotik.py edit NAME [OPTIONS]
```

| Option | Scope | Description |
|---|---|---|
| `--dns TEXT` | local | Change DNS server in the client config |
| `--allowed-ips TEXT` | local | Change `AllowedIPs` in the client config |
| `--keepalive INT` | local | Change `PersistentKeepalive` |
| `--router-allowed TEXT` | router | Update `allowed-address` on the router peer |

---

### `change-key` — rotate client keypair and PSK

```sh
python3 wg_mikrotik.py change-key NAME
```

1. Generates a new X25519 keypair locally.
2. Generates a new pre-shared key.
3. Pushes both the new public key and new PSK to the router peer in a single command.
4. Saves all updated keys to the local record and `~/.mikrotik-wg/keys/<name>.key`.

After running this command the client device must receive the new config via `config-file` or `qrcode`.  
This is also the way to activate an imported peer that was created without a private key.

---

### `config-file` — export `.conf` file

```sh
python3 wg_mikrotik.py config-file NAME [-o OUTPUT] [--stdout] [--home|--full-tunnel|--split-tunnel]
```

Writes a standard WireGuard configuration file.

| Option | Description |
|---|---|
| `-o / --output` | Output file path (default: `<name>.conf`) |
| `--stdout` | Print to stdout instead of writing a file |
| `--home` | Set `AllowedIPs` to `home_networks` from `config.json` |
| `--full-tunnel` | Set `AllowedIPs` to `0.0.0.0/0, ::/0` (explicit override) |
| `-s / --split-tunnel` | Set `AllowedIPs` to `split_networks` from `config.json` |

`--home`, `--full-tunnel`, and `--split-tunnel` are mutually exclusive.  
Without any flag, the client's stored `allowed_ips` is used (default `0.0.0.0/0, ::/0`).

Full-tunnel output (default):

```ini
[Interface]
PrivateKey = <client private key>
Address = 10.10.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = <server public key>
PresharedKey = <pre-shared key>
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.com:51820
PersistentKeepalive = 25
```

Home-networks output (`--home`, using `home_networks` from `config.json`):

```ini
[Peer]
PublicKey = <server public key>
PresharedKey = <pre-shared key>
AllowedIPs = 192.168.1.0/24, 10.0.0.0/8
Endpoint = vpn.example.com:51820
PersistentKeepalive = 25
```

Each tunnel mode flag requires the corresponding field to be set in `config.json` (via `init` or `import`). The command exits with an error if the required field is missing.

---

### `qrcode` — show QR code

```sh
python3 wg_mikrotik.py qrcode NAME [-s OUTPUT.png] [--home|--full-tunnel|--split-tunnel]
```

| Option | Description |
|---|---|
| `-s / --save` | Save as PNG image (requires `pillow`) |
| `--home` | Use `home_networks` from `config.json` as `AllowedIPs` |
| `--full-tunnel` | Use `0.0.0.0/0, ::/0` as `AllowedIPs` (explicit override) |
| `--split-tunnel` | Use `split_networks` from `config.json` as `AllowedIPs` |

`--home`, `--full-tunnel`, and `--split-tunnel` are mutually exclusive — same behaviour as `config-file`.

Without `--save`, prints an ASCII QR code in the terminal — scan directly with the WireGuard mobile app.

---

### `backup` — full server config backup

```sh
python3 wg_mikrotik.py backup [-o OUTPUT.rsc] [--no-private-keys] [--show-sensitive]
```

Fetches a complete WireGuard server snapshot and saves two files:

| File | Content |
|---|---|
| `backup_YYYYMMDD_HHMMSS.rsc` | RouterOS restore script (see below) |
| `backup_YYYYMMDD_HHMMSS.json` | Structured data with all fields + per-peer traffic counters |

Default location: `~/.mikrotik-wg/backups/`.

**What is backed up:**

| Source command | Data captured |
|---|---|
| `/interface/wireguard/print detail` | Interface name, listen port, MTU, **private key**, **public key** |
| `/ip/address/print detail where interface=wg0` | IP address assigned to the WG interface |
| `/interface/wireguard/export compact` | RSC `add` commands for the interface (without private key) |
| `/interface/wireguard/peers/export compact` | RSC `add` commands for all peers |
| `/interface/wireguard/peers/print detail` | Per-peer rx/tx bytes and last-handshake timestamp |

RouterOS `export` intentionally omits private keys. The backup reads the private key via
`print detail` and appends a `/interface/wireguard/set … private-key="…"` command to the RSC
so the router can be fully restored from the file alone.

**RSC file structure:**

```routeros
# MikroTik WireGuard backup
# Router     : 192.168.88.1
# Identity   : my-router
# Date       : 20240101_120000
# Interface  : wg0
# !!! SENSITIVE — contains server private key — store securely !!!

# ── WireGuard interface ──────────────────────────────────────────
/interface/wireguard
add listen-port=51820 mtu=1420 name=wg0

# ── Restore private key (run after the interface is created) ─────
/interface/wireguard/set [find name=wg0] private-key="<private-key>"

# ── WireGuard interface IP address ────────────────────────────────
/ip/address/add address=10.10.0.1/24 interface=wg0 network=10.10.0.0

# ── Peers ─────────────────────────────────────────────────────────
/interface/wireguard/peers
add allowed-address=10.10.0.2/32 interface=wg0 name=phone1 public-key="..."
```

__`--no-private-keys`__ — omits the `set private-key` line from the RSC and sets
`private_key: ""` in the JSON. Use this for a backup you can share or commit to version control.

**`--show-sensitive`** — after saving the files, prints the server keys and address to stdout:

```
────────────────────────────────────────────────────────────
  SENSITIVE SERVER KEYS
────────────────────────────────────────────────────────────
  Interface   : wg0
  Listen port : 51820
  Address     : 10.10.0.1/24
  Public key  : <server public key>
  Private key : <server private key>

────────────────────────────────────────────────────────────
```

Can be combined with `--no-private-keys` — the private key field will show `(omitted)` in that case.

---

## Connection options

Every command that connects to the router accepts these global options (or environment variables):

| Flag | Env var | Description |
|---|---|---|
| `--host` | `MIKROTIK_HOST` | Router hostname or IP |
| `--port` | `MIKROTIK_PORT` | SSH port (default `22`) |
| `--user` | `MIKROTIK_USER` | SSH username |
| `--password` | `MIKROTIK_PASSWORD` | SSH password |
| `--key` | `MIKROTIK_KEY` | Path to SSH private key file |
| `--debug` | `MIKROTIK_DEBUG` | Enable debug output (see below) |

Flags override the saved `config.json` values for that single invocation.

```bash
# Use a different router for one command
python3 wg_mikrotik.py --host 10.0.0.1 --user admin list
```

### `--debug` — verbose SSH tracing

```bash
python3 wg_mikrotik.py --debug list
# or permanently via env var:
export MIKROTIK_DEBUG=1
```

With `--debug` enabled each SSH interaction is printed to **stderr**:

```
[ssh] connecting  admin@192.168.88.1:22  auth=password
[ssh] connected
[ssh] → /interface/wireguard/peers/print detail
[ssh] ←  0   name="phone1" interface=wg0 public-key="abc..." allowed-address=10.10.0.2/32
[ssh] disconnected
```

Paramiko's own transport-level log is also enabled, which shows negotiated ciphers, host key fingerprints, and authentication steps — useful when diagnosing connection failures.

Exceptions that would normally print a short error message will also show a **full traceback** so you can see exactly where in the code the failure occurred.

### SSH key authentication

```bash
# Generate a key pair (if you don't have one)
ssh-keygen -t ed25519 -f ~/.ssh/mikrotik

# Upload public key to the router
/user/ssh-keys/import public-key-file=mikrotik.pub user=admin

# Use during init or as a flag
python3 wg_mikrotik.py init --ssh-key ~/.ssh/mikrotik
```

---

## Local data directory

All data is stored in `~/.mikrotik-wg/` and is **never committed to git** (see `.gitignore`).

```
~/.mikrotik-wg/
├── config.json          # Router connection + WireGuard server settings
├── clients/
│   ├── phone1.json      # Per-client: IP, keys, PSK, options
│   └── laptop.json
├── keys/                # chmod 700
│   ├── phone1.key       # Private key, chmod 600
│   └── laptop.key
└── backups/
    ├── backup_20240101_120000.rsc
    └── backup_20240101_120000.json
```

### `config.json` structure

```json
{
  "router": {
    "host": "192.168.88.1",
    "port": 22,
    "username": "admin",
    "password": "secret",
    "ssh_key": null
  },
  "wireguard": {
    "interface": "wg0",
    "endpoint": "vpn.example.com:51820",
    "public_key": "<server public key>",
    "dns": "1.1.1.1",
    "subnet": "10.10.0.0/24",
    "next_ip_index": 3,
    "split_networks": null,
    "home_networks": "192.168.1.0/24,10.0.0.0/8"
  }
}
```

- `password` and `ssh_key` are mutually exclusive — set one, leave the other `null`.
- `split_networks` is `null` when not configured. Set via `init --split-networks` or `import --split-networks`; used by `--split-tunnel`.
- `home_networks` is `null` when not configured. Set via `init --home-networks` or `import --home-networks`; used by `--home`.

### Client record structure (`clients/<name>.json`)

```json
{
  "name": "phone1",
  "interface": "wg0",
  "ip": "10.10.0.2",
  "public_key": "<client public key>",
  "private_key": "<client private key>",
  "preshared_key": "<pre-shared key>",
  "allowed_ips": "0.0.0.0/0, ::/0",
  "dns": null,
  "keepalive": 25,
  "created": "2024-01-01T12:00:00.000000",
  "imported": true,
  "pull_updated": "...",
  "key_rotated": "..."
}
```

`preshared_key` is generated automatically for every peer created with `create` and rotated by `change-key`.  
Peers imported via `pull` or `import` will have an empty `preshared_key` (the router does not expose PSKs via `print detail`).

---

## Common workflows

### Onboard a new device

```bash
python3 wg_mikrotik.py create laptop --dns "1.1.1.1, 8.8.8.8"
python3 wg_mikrotik.py qrcode laptop                   # full-tunnel, scan on mobile
python3 wg_mikrotik.py qrcode laptop --home            # home-networks-only QR code
python3 wg_mikrotik.py config-file laptop --home       # home-networks-only .conf
python3 wg_mikrotik.py config-file laptop --full-tunnel # explicit 0.0.0.0/0 .conf
```

### Bootstrap from a router that already has WireGuard running

```bash
# Single command — auto-detects subnet, imports all peers
python3 wg_mikrotik.py --host 192.168.88.1 --user admin import \
  --home-networks "192.168.1.0/24,10.0.0.0/8" \
  --split-networks "10.0.0.0/8,192.168.88.0/24"

# For each imported peer without a private key:
python3 wg_mikrotik.py change-key phone1   # generate new keypair + PSK, push to router
python3 wg_mikrotik.py qrcode phone1       # send new config to device
```

### Pull a single peer from the router

```bash
# Sync only one peer
python3 wg_mikrotik.py pull phone1

# Overwrite local record with router data
python3 wg_mikrotik.py pull phone1 --update
```

### Restore a peer that was removed from the router

```bash
# Push local record back to the router
python3 wg_mikrotik.py push phone1
```

### Sync after manual router changes

```bash
# Re-import everything (overwrites config + peers)
python3 wg_mikrotik.py import --force --update-peers

# Or just sync peers into an already-initialised setup
python3 wg_mikrotik.py pull --update --refresh-server-key
```

### Rotate a compromised key

```bash
# Rotates keypair AND preshared key, updates both on the router
python3 wg_mikrotik.py change-key laptop
python3 wg_mikrotik.py config-file laptop -o laptop-new.conf
```

### Inspect sensitive keys

```bash
python3 wg_mikrotik.py show phone1 --secret
```

### Regular backup

```bash
python3 wg_mikrotik.py backup
# Files saved to ~/.mikrotik-wg/backups/
```

---

## Security notes

- **Private keys** are stored in `~/.mikrotik-wg/keys/` with `0600` permissions.  
   The `keys/` directory itself is `0700`.
- **Pre-shared keys** are generated for every new peer and rotated by `change-key`.  
   They are stored in the client JSON and included in exported `.conf` files and QR codes. Treat them with the same care as private keys.
- `config.json` contains the router password in plaintext — secure the `~/.mikrotik-wg/` directory  
   or use SSH key authentication and leave `password` as `null`.
- The entire `~/.mikrotik-wg/` directory is excluded from git via `.gitignore`.
- Exported `.conf` files and QR images are also excluded.
- MikroTik never stores client private keys — only public keys and PSKs are on the router.

---

## Dependencies

| Package | Purpose |
|---|---|
| `click` | CLI framework |
| `paramiko` | SSH connection to the router |
| `cryptography` | X25519 keypair generation |
| `qrcode` | QR code generation |
| `pillow` | PNG image output for QR codes (optional) |

---

## License

Copyright (C) 2026 Andrii Petrenko

This project is distributed under the **Ukrainian Restricted Jurisdictions Public License (URJPL) v1.0**, based on the principles of GNU LGPL v2.1 with additional jurisdictional restrictions.

> **WARNING:** Use of this software in the territory of the **Russian Federation**, the **People's Republic of China**, and the **Islamic Republic of Iran** is **STRICTLY PROHIBITED**.

Full license text: [English](LicenseEN.md) · [Українська](LicenseUA.md)

*Glory to Ukraine! 🇺🇦*
