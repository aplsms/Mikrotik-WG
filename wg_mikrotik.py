#!/usr/bin/env python3
"""
MikroTik WireGuard Manager
Manage WireGuard peers on a MikroTik router via SSH.

Data is stored in ~/.mikrotik-wg/
  config.json      — router connection + WG server settings
  clients/{n}.json — per-client metadata, IP, keys
  keys/{n}.key     — private keys (mode 0600)
  backups/         — router export files

Copyright (C) 2026 Andrii Petrenko <aplsms@gmail.com>

This program is free software distributed under the terms of the
Ukrainian Restricted Jurisdictions Public License (URJPL) v1.0.

WARNING: Use of this program in the territory of the Russian Federation,
the People's Republic of China, and the Islamic Republic of Iran is STRICTLY PROHIBITED.

Full license text: see LicenseEN.md (English) or LicenseUA.md (Ukrainian)
"""

import base64
import datetime
import ipaddress
import json
import re
import secrets
import sys
import traceback
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import click
import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

try:
    import qrcode as qrcode_lib
except ImportError:
    qrcode_lib = None

__version__ = "1.0.0"

DATA_DIR    = Path.home() / ".mikrotik-wg"
CONFIG_FILE = DATA_DIR / "config.json"
CLIENTS_DIR = DATA_DIR / "clients"
KEYS_DIR    = DATA_DIR / "keys"
BACKUPS_DIR = DATA_DIR / "backups"

ANSI_ESC = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')


# ── Helpers ────────────────────────────────────────────────────────────────────

def ensure_dirs() -> None:
    for d in [DATA_DIR, CLIENTS_DIR, KEYS_DIR, BACKUPS_DIR]:
        d.mkdir(parents=True, exist_ok=True)
    KEYS_DIR.chmod(0o700)


def load_config() -> Dict:
    if not CONFIG_FILE.exists():
        click.echo("No config found. Run:  wg-mikrotik init", err=True)
        sys.exit(1)
    return json.loads(CONFIG_FILE.read_text())


def save_config(config: Dict) -> None:
    ensure_dirs()
    CONFIG_FILE.write_text(json.dumps(config, indent=2))


def generate_psk() -> str:
    """Return a WireGuard pre-shared key (32 random bytes, base64-encoded)."""
    return base64.b64encode(secrets.token_bytes(32)).decode()


def generate_keypair() -> Tuple[str, str]:
    """Return (private_key_b64, public_key_b64) using X25519."""
    priv = X25519PrivateKey.generate()
    priv_b = priv.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    pub_b = priv.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return base64.b64encode(priv_b).decode(), base64.b64encode(pub_b).decode()


def clean(text: str) -> str:
    return ANSI_ESC.sub('', text).replace('\r\n', '\n').replace('\r', '\n')


def parse_ros_records(output: str) -> List[Dict[str, str]]:
    """
    Parse RouterOS 'print detail' output into a list of dicts.
    A new record starts with optional flag chars followed by a decimal index.
    ';;; text' lines (standalone or inline) are stored as the 'comment' field.
    """
    output = clean(output)
    records: List[Dict[str, str]] = []
    current: Optional[Dict[str, str]] = None
    pending_comment: Optional[str] = None

    for raw_line in output.splitlines():
        line = raw_line.rstrip()
        if not line or line.startswith('Flags:'):
            continue

        stripped = line.lstrip()
        if stripped.startswith(';;;'):
            pending_comment = stripped[3:].strip()
            continue

        m = re.match(r'^[A-Z\s]*?(\d+)\s+(.*)', line)
        if m:
            if current is not None:
                records.append(current)
            current = {'_idx': m.group(1)}
            if pending_comment is not None:
                current.setdefault('comment', pending_comment)
                pending_comment = None
            rest = m.group(2)
            # ;;; may also appear inline after the index / flag chars
            if ';;;' in rest:
                cmt_idx = rest.index(';;;')
                current.setdefault('comment', rest[cmt_idx + 3:].strip())
                rest = rest[:cmt_idx]
        else:
            rest = stripped
            if current is None:
                continue

        for kv in re.finditer(r'([\w-]+)="([^"]*)"', rest):
            current[kv.group(1)] = kv.group(2)
        for kv in re.finditer(r'([\w-]+)=([^\s"]+)', rest):
            if kv.group(1) not in current:
                current[kv.group(1)] = kv.group(2)

    if current:
        records.append(current)
    return records


def build_wg_config(client: Dict, server: Dict,
                    override_allowed: Optional[str] = None) -> str:
    dns        = client.get('dns') or server.get('dns', '1.1.1.1')
    keepalive  = client.get('keepalive', 25)
    allowed    = override_allowed or client.get('allowed_ips', '0.0.0.0/0, ::/0')
    psk        = client.get('preshared_key', '')
    psk_line   = f"PresharedKey = {psk}\n" if psk else ''
    return (
        f"[Interface]\n"
        f"PrivateKey = {client['private_key']}\n"
        f"Address = {client['ip']}/32\n"
        f"DNS = {dns}\n\n"
        f"[Peer]\n"
        f"PublicKey = {server['public_key']}\n"
        f"{psk_line}"
        f"AllowedIPs = {allowed}\n"
        f"Endpoint = {server['endpoint']}\n"
        f"PersistentKeepalive = {keepalive}\n"
    )


def resolve_allowed_override(server: Dict,
                             home: bool,
                             split_tunnel: bool,
                             full_tunnel: bool) -> Optional[str]:
    """Return the AllowedIPs override string, or None to use the client default."""
    if sum([home, split_tunnel, full_tunnel]) > 1:
        click.echo("Use only one of --home, --split-tunnel, --full-tunnel.", err=True)
        sys.exit(1)
    if home:
        val = server.get('home_networks')
        if not val:
            click.echo("No home_networks configured. Run init or import with --home-networks.", err=True)
            sys.exit(1)
        return val
    if split_tunnel:
        val = server.get('split_networks')
        if not val:
            click.echo("No split_networks configured. Run init or import with --split-networks.", err=True)
            sys.exit(1)
        return val
    if full_tunnel:
        return '0.0.0.0/0, ::/0'
    return None


# ── SSH ────────────────────────────────────────────────────────────────────────

class RouterSSH:
    def __init__(self, host: str, port: int, username: str,
                 password: Optional[str], key_path: Optional[str],
                 debug: bool = False):
        self.host     = host
        self.port     = port
        self.username = username
        self.password = password
        self.key_path = key_path
        self.debug    = debug
        self._client: Optional[paramiko.SSHClient] = None

    def _dbg(self, *parts: str) -> None:
        click.echo('  '.join(parts), err=True)

    def connect(self) -> None:
        auth = f"key={self.key_path}" if self.key_path else "password"
        if self.debug:
            self._dbg(f"[ssh] connecting  {self.username}@{self.host}:{self.port}  auth={auth}")
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        if self.debug:
            import logging
            logging.getLogger('paramiko').setLevel(logging.DEBUG)
            logging.basicConfig(level=logging.DEBUG,
                                format='  [paramiko] %(message)s',
                                stream=sys.stderr)
        kwargs: Dict = dict(
            hostname=self.host, port=self.port, username=self.username,
            look_for_keys=False, allow_agent=False, timeout=15,
        )
        if self.key_path:
            kwargs['key_filename'] = self.key_path
        if self.password:
            kwargs['password'] = self.password
        c.connect(**kwargs)
        self._client = c
        if self.debug:
            self._dbg("[ssh] connected")

    def run(self, cmd: str) -> str:
        assert self._client, "Not connected"
        if self.debug:
            self._dbg(f"[ssh] → {cmd}")
        _, stdout, stderr = self._client.exec_command(cmd, timeout=30)
        out = clean(stdout.read().decode('utf-8', errors='replace'))
        err = clean(stderr.read().decode('utf-8', errors='replace'))
        if self.debug:
            for line in out.splitlines():
                self._dbg(f"[ssh] ← {line}")
            if err.strip():
                for line in err.strip().splitlines():
                    self._dbg(f"[ssh] ERR {line}")
        if err.strip() and not out.strip():
            raise RuntimeError(err.strip())
        return out

    def close(self) -> None:
        if self._client:
            if self.debug:
                self._dbg("[ssh] disconnected")
            self._client.close()
            self._client = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *_):
        self.close()


def make_ssh(ctx: click.Context) -> RouterSSH:
    cfg = load_config()['router']
    ov  = ctx.obj.get('overrides', {})
    return RouterSSH(
        host=ov.get('host', cfg['host']),
        port=ov.get('port', cfg.get('port', 22)),
        username=ov.get('user', cfg['username']),
        password=ov.get('password', cfg.get('password')),
        key_path=ov.get('key', cfg.get('ssh_key')),
        debug=ctx.obj.get('debug', False),
    )


def find_peer(ssh: RouterSSH, name: str, pubkey: Optional[str] = None) -> Optional[Dict]:
    """Return the first matching peer record from the router, or None.

    Public key is the primary identifier; name is a fallback for peers whose
    key is not yet known (e.g. freshly imported records with empty public_key).
    """
    if pubkey:
        records = parse_ros_records(
            ssh.run(f'/interface/wireguard/peers/print detail where public-key="{pubkey}"')
        )
        if records:
            return records[0]
    records = parse_ros_records(
        ssh.run(f'/interface/wireguard/peers/print detail where name="{name}"')
    )
    if records:
        return records[0]
    return None


# ── CLI ────────────────────────────────────────────────────────────────────────

@click.group()
@click.version_option(__version__)
@click.option('--host',     envvar='MIKROTIK_HOST',     default=None, help='Override router host')
@click.option('--port',     envvar='MIKROTIK_PORT',     default=None, type=int)
@click.option('--user',     envvar='MIKROTIK_USER',     default=None)
@click.option('--password', envvar='MIKROTIK_PASSWORD', default=None)
@click.option('--key',      envvar='MIKROTIK_KEY',      default=None, help='SSH private key file')
@click.option('--debug',    is_flag=True, envvar='MIKROTIK_DEBUG',
              help='Print SSH commands, raw output, and full tracebacks.')
@click.pass_context
def cli(ctx, host, port, user, password, key, debug):
    """MikroTik WireGuard Manager — manage WireGuard peers via SSH."""
    ctx.ensure_object(dict)
    ctx.obj['debug']     = debug
    ctx.obj['overrides'] = {k: v for k, v in
                             dict(host=host, port=port, user=user,
                                  password=password, key=key).items()
                             if v is not None}


# ── init ───────────────────────────────────────────────────────────────────────

@cli.command()
@click.option('--host',        prompt='Router host / IP')
@click.option('--port',        default=22,      prompt='SSH port')
@click.option('--user',        default='admin', prompt='SSH username')
@click.option('--password',    default='',      prompt='SSH password',    hide_input=True)
@click.option('--ssh-key',     default='',      prompt='SSH key path     (leave empty for password auth)')
@click.option('--interface',   default='wg0',   prompt='WireGuard interface name on router')
@click.option('--endpoint',                     prompt='Server public endpoint (host:port, e.g. vpn.example.com:51820)')
@click.option('--subnet',          default='10.10.0.0/24', prompt='Client address subnet')
@click.option('--dns',             default='1.1.1.1',      prompt='DNS server(s) for clients')
@click.option('--split-networks',  default='',
              prompt='Split-tunnel networks (comma-separated, leave empty for full-tunnel)',
              help='Networks routed via VPN for split-tunnel configs (e.g. 10.0.0.0/8,192.168.1.0/24)')
@click.option('--home-networks',   default='',
              prompt='Home networks (comma-separated, leave empty to skip)',
              help='LAN/home CIDRs routed via VPN for home-only configs (e.g. 192.168.1.0/24,10.0.0.0/8)')
@click.pass_context
def init(ctx, host, port, user, password, ssh_key, interface, endpoint, subnet, dns, split_networks, home_networks):
    """Initialize local config and fetch server public key from router."""
    ensure_dirs()
    debug = ctx.obj.get('debug', False)

    ssh = RouterSSH(host=host, port=port, username=user,
                    password=password or None, key_path=ssh_key or None,
                    debug=debug)
    click.echo("Connecting to router…")
    try:
        with ssh as s:
            out = s.run('/interface/wireguard/print detail')
    except Exception as exc:
        click.echo(f"Connection failed: {exc}", err=True)
        if debug:
            traceback.print_exc()
        sys.exit(1)

    ifaces = parse_ros_records(out)
    wg_if  = next((i for i in ifaces if i.get('name') == interface), None)
    if not wg_if:
        names = [i.get('name', '?') for i in ifaces]
        click.echo(f"Interface '{interface}' not found. Available: {', '.join(names) or 'none'}", err=True)
        sys.exit(1)

    server_pubkey = wg_if.get('public-key', '')
    click.echo(f"Server public key: {server_pubkey}")

    try:
        net = ipaddress.IPv4Network(subnet, strict=False)
    except ValueError as exc:
        click.echo(f"Invalid subnet: {exc}", err=True)
        sys.exit(1)

    config = {
        'router': {
            'host': host, 'port': port, 'username': user,
            'password': password or None,
            'ssh_key':  ssh_key  or None,
        },
        'wireguard': {
            'interface':      interface,
            'endpoint':       endpoint,
            'public_key':     server_pubkey,
            'dns':            dns,
            'subnet':         str(net),
            'next_ip_index':  1,
            'split_networks': split_networks.strip() or None,
            'home_networks':  home_networks.strip()  or None,
        },
    }
    save_config(config)
    click.echo(f"Config saved → {CONFIG_FILE}")


# ── import ─────────────────────────────────────────────────────────────────────

@cli.command('import')
@click.option('--interface', '-i', default=None,
              help='WireGuard interface to import (auto-selected if only one exists)')
@click.option('--endpoint',  '-e', default=None,
              help='Public endpoint host:port — cannot be auto-detected, prompted if omitted')
@click.option('--dns',       default='1.1.1.1', show_default=True,
              help='Default DNS written into generated client configs')
@click.option('--no-peers',  is_flag=True, help='Import interface settings only, skip peers')
@click.option('--update-peers', '-u', is_flag=True,
              help='Overwrite existing local peer records with router data')
@click.option('--force',          is_flag=True,
              help='Overwrite existing config.json if it already exists')
@click.option('--split-networks', default=None,
              help='Networks routed via VPN for split-tunnel configs (e.g. 10.0.0.0/8,192.168.1.0/24)')
@click.option('--home-networks',  default=None,
              help='LAN/home CIDRs routed via VPN for home-only configs (e.g. 192.168.1.0/24,10.0.0.0/8)')
@click.pass_context
def import_config(ctx, interface, endpoint, dns, no_peers, update_peers, force, split_networks, home_networks):
    """Bootstrap local config by reading everything from the router.

    Connects to the router, reads the WireGuard interface (public key,
    listen port), detects the client subnet from the router's WG IP address,
    and imports all peers — all in one step without needing a prior 'init'.

    The server's public endpoint (hostname:port visible from the internet)
    cannot be read from the router and will be prompted for if not supplied
    via --endpoint.

    If config.json already exists use --force to overwrite it, or run
    'pull' to sync peers only.
    """
    debug = ctx.obj.get('debug', False)

    if CONFIG_FILE.exists() and not force:
        click.echo(
            f"Config already exists at {CONFIG_FILE}\n"
            "Use --force to overwrite, or 'pull' to sync peers only.",
            err=True,
        )
        sys.exit(1)

    ensure_dirs()

    # Build SSH credentials from global overrides or prompt
    ov       = ctx.obj.get('overrides', {})
    host     = ov.get('host')     or click.prompt('Router host / IP')
    port     = ov.get('port')     or click.prompt('SSH port', default=22, type=int)
    username = ov.get('user')     or click.prompt('SSH username', default='admin')
    password_raw = ov.get('password') or click.prompt('SSH password', default='', hide_input=True)
    key_path_raw = ov.get('key')  or click.prompt('SSH key path (leave empty for password auth)', default='')
    password = password_raw or None
    key_path = key_path_raw or None

    ssh = RouterSSH(host=host, port=port, username=username,
                    password=password, key_path=key_path, debug=debug)

    click.echo("Connecting to router…")
    try:
        ssh.connect()
    except Exception as exc:
        click.echo(f"Connection failed: {exc}", err=True)
        if debug:
            traceback.print_exc()
        sys.exit(1)

    try:
        # ── 1. WireGuard interfaces ────────────────────────────────────────────
        ifaces = parse_ros_records(ssh.run('/interface/wireguard/print detail'))

        if not ifaces:
            click.echo("No WireGuard interfaces found on router.", err=True)
            sys.exit(1)

        if interface:
            wg_if = next((i for i in ifaces if i.get('name') == interface), None)
            if not wg_if:
                names = [i.get('name', '?') for i in ifaces]
                click.echo(f"Interface '{interface}' not found. Available: {', '.join(names)}", err=True)
                sys.exit(1)
        elif len(ifaces) == 1:
            wg_if     = ifaces[0]
            interface = wg_if.get('name', 'wg0')
            click.echo(f"Interface   : {interface}")
        else:
            names = [i.get('name', '?') for i in ifaces]
            click.echo("WireGuard interfaces on router: " + ', '.join(names))
            interface = click.prompt('Interface to manage', default=names[0])
            wg_if = next((i for i in ifaces if i.get('name') == interface), None)
            if not wg_if:
                click.echo(f"Interface '{interface}' not found.", err=True)
                sys.exit(1)

        server_pubkey = wg_if.get('public-key', '')
        listen_port   = wg_if.get('listen-port', '51820')
        click.echo(f"Public key  : {server_pubkey}")
        click.echo(f"Listen port : {listen_port}")

        # ── 2. Detect subnet from the router's own WG address ─────────────────
        addr_records = parse_ros_records(
            ssh.run(f'/ip/address/print detail where interface={interface}')
        )

        subnet    = None
        router_ip = None
        if addr_records:
            raw = addr_records[0].get('address', '')   # e.g. "10.10.0.1/24"
            try:
                iface_ip  = ipaddress.IPv4Interface(raw)
                router_ip = str(iface_ip.ip)
                subnet    = str(iface_ip.network)      # "10.10.0.0/24"
                click.echo(f"Router WG IP: {router_ip}")
                click.echo(f"Subnet      : {subnet}")
            except ValueError:
                click.echo(f"Could not parse address '{raw}'", err=True)

        if not subnet:
            subnet = click.prompt('Client subnet (could not auto-detect)', default='10.10.0.0/24')

        # ── 3. Endpoint ────────────────────────────────────────────────────────
        if not endpoint:
            endpoint = click.prompt('Server public endpoint', default=f'{host}:{listen_port}')

        # ── 4. Peers ───────────────────────────────────────────────────────────
        peers: List[Dict] = []
        if not no_peers:
            peers = parse_ros_records(
                ssh.run(f'/interface/wireguard/peers/print detail where interface={interface}')
            )
            click.echo(f"Peers found : {len(peers)}")

    finally:
        ssh.close()

    # ── 5. Calculate next_ip_index ─────────────────────────────────────────────
    net   = ipaddress.IPv4Network(subnet, strict=False)
    hosts = list(net.hosts())

    used: set = set()
    if router_ip:
        try:
            used.add(hosts.index(ipaddress.IPv4Address(router_ip)))
        except (ValueError, IndexError):
            pass
    for p in peers:
        raw = p.get('allowed-address') or p.get('allowed-addresses', '')
        ip_str = raw.split('/')[0].strip() if raw else ''
        if ip_str:
            try:
                used.add(hosts.index(ipaddress.IPv4Address(ip_str)))
            except (ValueError, IndexError):
                pass

    next_idx = 1
    while next_idx in used and next_idx < len(hosts):
        next_idx += 1

    # ── 6. Save config ─────────────────────────────────────────────────────────
    config = {
        'router': {
            'host':     host,
            'port':     port,
            'username': username,
            'password': password,
            'ssh_key':  key_path,
        },
        'wireguard': {
            'interface':      interface,
            'endpoint':       endpoint,
            'public_key':     server_pubkey,
            'dns':            dns,
            'subnet':         subnet,
            'next_ip_index':  next_idx,
            'split_networks': (split_networks or '').strip() or None,
            'home_networks':  (home_networks  or '').strip() or None,
        },
    }
    save_config(config)
    click.echo(f"\nConfig saved → {CONFIG_FILE}")
    if next_idx < len(hosts):
        click.echo(f"Next client IP: {hosts[next_idx]}")

    if no_peers or not peers:
        click.echo("Done. No peers imported.")
        return

    # ── 7. Import peers ────────────────────────────────────────────────────────
    click.echo(f"\nImporting peers…")
    n_imported = n_updated = n_skipped = 0

    for peer in peers:
        name     = peer.get('name', '').strip() or peer.get('comment', '').strip()
        pubkey   = peer.get('public-key', '')
        raw_addr = peer.get('allowed-address') or peer.get('allowed-addresses', '')
        ip       = raw_addr.split('/')[0].strip() if raw_addr else ''

        if not name:
            click.echo(f"  [skip] Unnamed peer  key={pubkey[:20]}…")
            n_skipped += 1
            continue

        cf = CLIENTS_DIR / f"{name}.json"

        if cf.exists() and not update_peers:
            click.echo(f"  [skip]   {name:<22} (exists locally — use --update-peers to overwrite)")
            n_skipped += 1
            continue

        if cf.exists():
            d       = json.loads(cf.read_text())
            changed = []
            if pubkey and d.get('public_key') != pubkey:
                d['public_key'] = pubkey;  changed.append('public-key')
            if ip and d.get('ip') != ip:
                d['ip'] = ip;              changed.append('ip')
            d['interface']    = interface
            d['pull_updated'] = datetime.datetime.now().isoformat()
            cf.write_text(json.dumps(d, indent=2))
            label = f"({', '.join(changed)} updated)" if changed else "(no changes)"
            click.echo(f"  [update] {name:<22}  IP={ip}  {label}")
            n_updated += 1
        else:
            cf.write_text(json.dumps({
                'name':        name,
                'interface':   interface,
                'ip':          ip,
                'public_key':  pubkey,
                'private_key': '',
                'allowed_ips': '0.0.0.0/0, ::/0',
                'dns':         None,
                'keepalive':   25,
                'created':     datetime.datetime.now().isoformat(),
                'imported':    True,
            }, indent=2))
            click.echo(f"  [import] {name:<22}  IP={ip}  (no private key)")
            n_imported += 1

    click.echo()
    click.echo(f"Done: {n_imported} imported, {n_updated} updated, {n_skipped} skipped.")
    if n_imported:
        click.echo("Tip: use  change-key <name>  to assign a fresh keypair to imported peers.")


# ── status ─────────────────────────────────────────────────────────────────────

@cli.command()
def status():
    """Show local config and stored client summary."""
    config  = load_config()
    r, w    = config['router'], config['wireguard']
    clients = sorted(CLIENTS_DIR.glob('*.json'))

    click.echo(f"Router        : {r['host']}:{r.get('port', 22)}")
    click.echo(f"Interface     : {w['interface']}")
    click.echo(f"Endpoint      : {w['endpoint']}")
    click.echo(f"Subnet        : {w['subnet']}")
    click.echo(f"Server key    : {w.get('public_key', 'unknown')}")
    if w.get('home_networks'):
        click.echo(f"Home networks : {w['home_networks']}")
    if w.get('split_networks'):
        click.echo(f"Split networks: {w['split_networks']}")
    click.echo(f"Clients       : {len(clients)}")

    if clients:
        click.echo()
        click.echo(f"  {'Name':<22} {'IP':<16} {'Created':<12} Notes")
        click.echo(f"  {'-'*22} {'-'*16} {'-'*12} {'-'*20}")
        for f in clients:
            d = json.loads(f.read_text())
            notes = 'no private key' if d.get('imported') and not d.get('private_key') else ''
            click.echo(f"  {d['name']:<22} {d['ip']:<16} {d.get('created','')[:10]:<12} {notes}")


# ── list ───────────────────────────────────────────────────────────────────────

@cli.command('list')
@click.option('--interface', '-i', default=None, help='Filter by interface (default: all)')
@click.pass_context
def list_peers(ctx, interface):
    """List WireGuard peers on the router."""
    with make_ssh(ctx) as ssh:
        out = ssh.run('/interface/wireguard/peers/print detail')
    peers = parse_ros_records(out)

    if not peers:
        click.echo("No peers found on router.")
        return

    local: Dict[str, Dict] = {
        json.loads(f.read_text()).get('public_key', ''): json.loads(f.read_text())
        for f in CLIENTS_DIR.glob('*.json')
    }

    click.echo(f"\n{'#':<4} {'Name':<22} {'Allowed Address':<20} {'Interface':<12} {'Key (first 20)':<22} Local")
    click.echo("─" * 88)
    for p in peers:
        if interface and p.get('interface') != interface:
            continue
        pk    = p.get('public-key', '')
        short = (pk[:18] + '…') if len(pk) > 18 else pk
        click.echo(
            f"{p.get('_idx','?'):<4} "
            f"{p.get('name','—'):<22} "
            f"{p.get('allowed-address', p.get('allowed-addresses','?')):<20} "
            f"{p.get('interface','?'):<12} "
            f"{short:<22} "
            f"{'yes' if pk in local else '—'}"
        )


# ── pull ───────────────────────────────────────────────────────────────────────

@cli.command()
@click.argument('name', default=None, required=False)
@click.option('--interface', '-i', default=None,
              help='Limit to one WireGuard interface (default: configured interface)')
@click.option('--update', '-u', is_flag=True,
              help='Overwrite existing local records with router data')
@click.option('--refresh-server-key', is_flag=True,
              help='Re-fetch the server public key and update local config')
@click.pass_context
def pull(ctx, name, interface, update, refresh_server_key):
    """Download peers from the router into local storage.

    Pass an optional NAME to pull only that single peer.
    Without NAME all peers on the interface are pulled.
    Peers that already have a local record are skipped unless --update is given.
    Private keys are never stored on the router, so imported records are marked
    with  "imported": true  and have an empty private_key field.
    Use  change-key <name>  to rotate to a freshly generated keypair.
    """
    config   = load_config()
    wg_cfg   = config['wireguard']
    wg_iface = interface or wg_cfg['interface']

    with make_ssh(ctx) as ssh:
        if refresh_server_key:
            iface_out = ssh.run(f'/interface/wireguard/print detail where name="{wg_iface}"')
            ifaces    = parse_ros_records(iface_out)
            if ifaces:
                new_key = ifaces[0].get('public-key', '')
                if new_key and new_key != wg_cfg.get('public_key'):
                    config['wireguard']['public_key'] = new_key
                    save_config(config)
                    wg_cfg = config['wireguard']
                    click.echo(f"Server public key refreshed: {new_key}")
                else:
                    click.echo("Server public key unchanged.")
            else:
                click.echo(f"Interface '{wg_iface}' not found on router.", err=True)

        if name:
            peers_out = ssh.run(
                f'/interface/wireguard/peers/print detail where name="{name}"'
            )
        else:
            peers_out = ssh.run('/interface/wireguard/peers/print detail')

    peers = parse_ros_records(peers_out)
    peers = [p for p in peers if p.get('interface') == wg_iface]

    if not peers:
        if name:
            click.echo(f"Peer '{name}' not found on router interface '{wg_iface}'.", err=True)
            sys.exit(1)
        click.echo(f"No peers found on interface '{wg_iface}'.")
        return

    # Build pubkey → local file index so peers are matched by key, not name
    local_by_key: Dict[str, Path] = {}
    for f in CLIENTS_DIR.glob('*.json'):
        pk = json.loads(f.read_text()).get('public_key', '')
        if pk:
            local_by_key[pk] = f

    n_imported = n_updated = n_skipped = 0

    for peer in peers:
        peer_name = peer.get('name', '').strip() or peer.get(';;;', '').strip()
        pubkey    = peer.get('public-key', '')
        raw_addr  = peer.get('allowed-address') or peer.get('allowed-addresses', '')
        ip        = raw_addr.split('/')[0].strip() if raw_addr else ''

        # Resolve local file: public key is the primary identifier, name is the fallback
        cf = local_by_key.get(pubkey) or (CLIENTS_DIR / f"{peer_name}.json" if peer_name else None)

        if cf is None:
            click.echo(f"  [skip] Peer has no name and no public key — cannot store.")
            n_skipped += 1
            continue

        if cf.exists() and not update:
            label = peer_name or pubkey[:20]
            click.echo(f"  [skip]   {label:<22} (exists locally — use --update to overwrite)")
            n_skipped += 1
            continue

        if cf.exists():
            # Merge: preserve private_key and user settings, refresh router-side fields
            d = json.loads(cf.read_text())
            changed = []
            if pubkey and d.get('public_key') != pubkey:
                d['public_key'] = pubkey
                changed.append('public-key')
            if ip and d.get('ip') != ip:
                d['ip'] = ip
                changed.append('ip')
            if peer_name and d.get('name') != peer_name:
                d['name'] = peer_name
                changed.append('name')
            d['interface']    = wg_iface
            d['pull_updated'] = datetime.datetime.now().isoformat()
            cf.write_text(json.dumps(d, indent=2))
            label = f"({', '.join(changed)} updated)" if changed else "(no changes)"
            click.echo(f"  [update] {peer_name or pubkey[:20]:<22}  IP={ip}  {label}")
            n_updated += 1
        else:
            if not peer_name:
                click.echo(f"  [skip] Unnamed peer key={pubkey[:20]}… — cannot create local record without a name")
                n_skipped += 1
                continue
            cf.write_text(json.dumps({
                'name':        peer_name,
                'interface':   wg_iface,
                'ip':          ip,
                'public_key':  pubkey,
                'private_key': '',
                'allowed_ips': '0.0.0.0/0, ::/0',
                'dns':         None,
                'keepalive':   25,
                'created':     datetime.datetime.now().isoformat(),
                'imported':    True,
            }, indent=2))
            click.echo(f"  [import] {peer_name:<22}  IP={ip}  (no private key — use change-key to rotate)")
            n_imported += 1

    click.echo()
    click.echo(f"Done: {n_imported} imported, {n_updated} updated, {n_skipped} skipped.")
    if n_imported:
        click.echo("Tip: use  change-key <name>  to assign a fresh keypair to any imported peer.")


# ── push ───────────────────────────────────────────────────────────────────────

@cli.command()
@click.argument('name')
@click.pass_context
def push(ctx, name):
    """Push a single local client configuration to the router.

    If the peer already exists on the router its public key, preshared key,
    and allowed-address are updated to match the local record.  If it does not
    exist yet it is created.
    """
    cf = CLIENTS_DIR / f"{name}.json"
    if not cf.exists():
        click.echo(f"Client '{name}' not found locally.", err=True)
        sys.exit(1)

    d        = json.loads(cf.read_text())
    pubkey   = d.get('public_key', '')
    psk      = d.get('preshared_key', '')
    client_ip = d.get('ip', '')

    if not pubkey:
        click.echo(f"Client '{name}' has no public key — run change-key first.", err=True)
        sys.exit(1)
    if not client_ip:
        click.echo(f"Client '{name}' has no IP address.", err=True)
        sys.exit(1)

    config   = load_config()
    wg_iface = d.get('interface') or config['wireguard']['interface']

    with make_ssh(ctx) as ssh:
        peer = find_peer(ssh, name, pubkey)
        if peer:
            cmd = (
                f'/interface/wireguard/peers/set numbers={peer["_idx"]} '
                f'public-key="{pubkey}" '
                f'allowed-address={client_ip}/32'
            )
            if psk:
                cmd += f' preshared-key="{psk}"'
            ssh.run(cmd)
            click.echo(f"Updated peer '{name}' on router  (IP={client_ip})")
        else:
            cmd = (
                f'/interface/wireguard/peers/add '
                f'interface={wg_iface} '
                f'name="{name}" '
                f'public-key="{pubkey}" '
                f'allowed-address={client_ip}/32'
            )
            if psk:
                cmd += f' preshared-key="{psk}"'
            ssh.run(cmd)
            click.echo(f"Added peer '{name}' to router  (IP={client_ip})")


# ── show ───────────────────────────────────────────────────────────────────────

@cli.command()
@click.argument('name')
@click.option('--secret', is_flag=True, help='Also show private key and preshared key.')
def show(name, secret):
    """Show full details for a locally stored client."""
    cf = CLIENTS_DIR / f"{name}.json"
    if not cf.exists():
        click.echo(f"Client '{name}' not found locally.", err=True)
        sys.exit(1)
    d = json.loads(cf.read_text())
    config = load_config()
    dns = d.get('dns') or config['wireguard'].get('dns', '1.1.1.1')

    click.echo(f"Name        : {d['name']}")
    click.echo(f"IP          : {d['ip']}/32")
    click.echo(f"Interface   : {d['interface']}")
    click.echo(f"Public key  : {d['public_key']}")
    if secret:
        priv = d.get('private_key') or '(not stored)'
        psk  = d.get('preshared_key') or '(not stored)'
        click.echo(f"Private key : {priv}")
        click.echo(f"Preshared   : {psk}")
    click.echo(f"AllowedIPs  : {d.get('allowed_ips','0.0.0.0/0, ::/0')}")
    click.echo(f"DNS         : {dns}")
    click.echo(f"Keepalive   : {d.get('keepalive', 25)}")
    click.echo(f"Created     : {d.get('created','?')}")
    if d.get('imported'):
        has_key = bool(d.get('private_key'))
        click.echo(f"Imported    : yes {'(private key available)' if has_key else '(no private key — use change-key)'}")
    if d.get('pull_updated'):
        click.echo(f"Pull sync   : {d['pull_updated']}")
    if d.get('key_rotated'):
        click.echo(f"Key rotated : {d['key_rotated']}")


# ── create ─────────────────────────────────────────────────────────────────────

@cli.command()
@click.argument('name')
@click.option('--interface',   '-i', default=None)
@click.option('--ip',                default=None,               help='Assign specific IP (auto if omitted)')
@click.option('--allowed-ips',       default='0.0.0.0/0, ::/0', show_default=True,
              help='AllowedIPs in client config (split-tunnel or full-tunnel)')
@click.option('--dns',               default=None,               help='Override DNS for this client')
@click.option('--keepalive',         default=25, show_default=True, type=int)
@click.pass_context
def create(ctx, name, interface, ip, allowed_ips, dns, keepalive):
    """Create a new WireGuard client and add the peer to the router."""
    ensure_dirs()

    if not re.match(r'^[\w-]+$', name):
        click.echo("Name must contain only letters, digits, hyphens, underscores.", err=True)
        sys.exit(1)

    cf = CLIENTS_DIR / f"{name}.json"
    if cf.exists():
        click.echo(f"Client '{name}' already exists locally.", err=True)
        sys.exit(1)

    config  = load_config()
    wg_cfg  = config['wireguard']
    wg_iface = interface or wg_cfg['interface']

    if not ip:
        net   = ipaddress.IPv4Network(wg_cfg['subnet'], strict=False)
        hosts = list(net.hosts())
        idx   = wg_cfg.get('next_ip_index', 1)
        if idx >= len(hosts):
            click.echo("Subnet exhausted — no free IPs.", err=True)
            sys.exit(1)
        client_ip = str(hosts[idx])
        config['wireguard']['next_ip_index'] = idx + 1
    else:
        client_ip = ip

    private_key, public_key = generate_keypair()
    preshared_key = generate_psk()

    with make_ssh(ctx) as ssh:
        if parse_ros_records(ssh.run(f'/interface/wireguard/peers/print detail where name="{name}"')):
            click.echo(f"Peer '{name}' already exists on router.", err=True)
            sys.exit(1)
        ssh.run(
            f'/interface/wireguard/peers/add '
            f'interface={wg_iface} '
            f'name="{name}" '
            f'public-key="{public_key}" '
            f'preshared-key="{preshared_key}" '
            f'allowed-address={client_ip}/32'
        )

    save_config(config)

    client_data = {
        'name':          name,
        'interface':     wg_iface,
        'ip':            client_ip,
        'public_key':    public_key,
        'private_key':   private_key,
        'preshared_key': preshared_key,
        'allowed_ips':   allowed_ips,
        'dns':           dns,
        'keepalive':     keepalive,
        'created':     datetime.datetime.now().isoformat(),
    }
    cf.write_text(json.dumps(client_data, indent=2))

    kf = KEYS_DIR / f"{name}.key"
    kf.write_text(private_key)
    kf.chmod(0o600)

    click.echo(f"Created peer '{name}'  IP={client_ip}")
    click.echo(f"Config  → {cf}")
    click.echo(f"Run 'wg-mikrotik config-file {name}' or 'wg-mikrotik qrcode {name}'")


# ── delete ─────────────────────────────────────────────────────────────────────

@cli.command()
@click.argument('name')
@click.option('-y', '--yes',        is_flag=True, help='Skip confirmation')
@click.option('--local-only',       is_flag=True, help='Remove local files only, keep router peer')
@click.pass_context
def delete(ctx, name, yes, local_only):
    """Delete a WireGuard peer from the router and local storage."""
    if not yes:
        click.confirm(f"Delete peer '{name}'?", abort=True)

    cf     = CLIENTS_DIR / f"{name}.json"
    pubkey = json.loads(cf.read_text()).get('public_key') if cf.exists() else None

    if not local_only:
        with make_ssh(ctx) as ssh:
            peer = find_peer(ssh, name, pubkey)
            if peer:
                ssh.run(f'/interface/wireguard/peers/remove numbers={peer["_idx"]}')
                click.echo("Removed peer from router.")
            else:
                click.echo("Peer not found on router (already removed?).")

    for path in [cf, KEYS_DIR / f"{name}.key"]:
        if path.exists():
            path.unlink()
            click.echo(f"Deleted {path.name}")


# ── edit ───────────────────────────────────────────────────────────────────────

@cli.command()
@click.argument('name')
@click.option('--dns',            default=None, help='Update DNS (local config)')
@click.option('--allowed-ips',    default=None, help='Update AllowedIPs in client config')
@click.option('--keepalive',      default=None, type=int)
@click.option('--router-allowed', default=None,
              help='Update allowed-address on router peer (e.g. 10.0.0.2/32)')
@click.pass_context
def edit(ctx, name, dns, allowed_ips, keepalive, router_allowed):
    """Edit client settings (local and/or router)."""
    cf = CLIENTS_DIR / f"{name}.json"
    if not cf.exists():
        click.echo(f"Client '{name}' not found locally.", err=True)
        sys.exit(1)

    d = json.loads(cf.read_text())

    if router_allowed:
        with make_ssh(ctx) as ssh:
            peer = find_peer(ssh, name, d.get('public_key'))
            if not peer:
                click.echo(f"Peer '{name}' not found on router.", err=True)
                sys.exit(1)
            ssh.run(f'/interface/wireguard/peers/set numbers={peer["_idx"]} '
                    f'allowed-address={router_allowed}')
            click.echo(f"Router allowed-address → {router_allowed}")

    changed = False
    if dns         is not None: d['dns']         = dns;         changed = True
    if allowed_ips is not None: d['allowed_ips'] = allowed_ips; changed = True
    if keepalive   is not None: d['keepalive']   = keepalive;   changed = True

    if changed or router_allowed:
        cf.write_text(json.dumps(d, indent=2))
        click.echo(f"Updated config for '{name}'.")
    else:
        click.echo("No changes. Use --dns / --allowed-ips / --keepalive / --router-allowed.")


# ── change-key ─────────────────────────────────────────────────────────────────

@cli.command('change-key')
@click.argument('name')
@click.pass_context
def change_key(ctx, name):
    """Regenerate client keypair and preshared key, update all keys on the router."""
    cf = CLIENTS_DIR / f"{name}.json"
    if not cf.exists():
        click.echo(f"Client '{name}' not found locally.", err=True)
        sys.exit(1)

    d = json.loads(cf.read_text())
    new_priv, new_pub = generate_keypair()
    new_psk = generate_psk()

    with make_ssh(ctx) as ssh:
        peer = find_peer(ssh, name, d.get('public_key'))
        if not peer:
            click.echo(f"Peer '{name}' not found on router.", err=True)
            sys.exit(1)
        ssh.run(f'/interface/wireguard/peers/set numbers={peer["_idx"]} '
                f'public-key="{new_pub}" '
                f'preshared-key="{new_psk}"')

    d['private_key']   = new_priv
    d['public_key']    = new_pub
    d['preshared_key'] = new_psk
    d['key_rotated']   = datetime.datetime.now().isoformat()
    cf.write_text(json.dumps(d, indent=2))

    kf = KEYS_DIR / f"{name}.key"
    kf.write_text(new_priv)
    kf.chmod(0o600)

    click.echo(f"Keys rotated for '{name}'.")
    click.echo(f"New public key: {new_pub}")
    click.echo("Redistribute the config (config-file / qrcode) to the client device.")


# ── config-file ────────────────────────────────────────────────────────────────

@cli.command('config-file')
@click.argument('name')
@click.option('--output',       '-o', default=None, help='Output path (default: {name}.conf)')
@click.option('--stdout',             is_flag=True,  help='Print to stdout instead of file')
@click.option('--home',               is_flag=True,
              help='Set AllowedIPs to home_networks from config (home-only tunnel)')
@click.option('--full-tunnel',        is_flag=True,
              help='Set AllowedIPs to 0.0.0.0/0, ::/0 regardless of client default')
@click.option('--split-tunnel', '-s', is_flag=True,
              help='Set AllowedIPs to split_networks from config')
@click.pass_context
def config_file(ctx, name, output, stdout, home, full_tunnel, split_tunnel):
    """Export a standard WireGuard .conf file for a client."""
    cf = CLIENTS_DIR / f"{name}.json"
    if not cf.exists():
        click.echo(f"Client '{name}' not found locally.", err=True)
        sys.exit(1)

    d      = json.loads(cf.read_text())
    server = load_config()['wireguard']
    override = resolve_allowed_override(server, home, split_tunnel, full_tunnel)
    text = build_wg_config(d, server, override_allowed=override)

    if stdout:
        click.echo(text, nl=False)
        return

    out = Path(output or f"{name}.conf")
    out.write_text(text)
    click.echo(f"Written → {out}")


# ── qrcode ─────────────────────────────────────────────────────────────────────

@cli.command()
@click.argument('name')
@click.option('--save',         '-s', default=None, help='Save QR code as PNG image')
@click.option('--home',               is_flag=True,
              help='Set AllowedIPs to home_networks from config (home-only tunnel)')
@click.option('--full-tunnel',        is_flag=True,
              help='Set AllowedIPs to 0.0.0.0/0, ::/0 regardless of client default')
@click.option('--split-tunnel', is_flag=True,
              help='Set AllowedIPs to split_networks from config')
@click.pass_context
def qrcode(ctx, name, save, home, full_tunnel, split_tunnel):
    """Display QR code for a client config in the terminal (or save as PNG)."""
    if qrcode_lib is None:
        click.echo("qrcode package not installed.  Run:  pip install qrcode[pil]", err=True)
        sys.exit(1)

    cf = CLIENTS_DIR / f"{name}.json"
    if not cf.exists():
        click.echo(f"Client '{name}' not found locally.", err=True)
        sys.exit(1)

    d      = json.loads(cf.read_text())
    server = load_config()['wireguard']
    override = resolve_allowed_override(server, home, split_tunnel, full_tunnel)
    text = build_wg_config(d, server, override_allowed=override)

    qr = qrcode_lib.QRCode(error_correction=qrcode_lib.constants.ERROR_CORRECT_L)
    qr.add_data(text)
    qr.make(fit=True)

    if save:
        try:
            img = qr.make_image(fill_color='black', back_color='white')
            img.save(save)
            click.echo(f"QR code saved → {save}")
        except Exception as exc:
            click.echo(f"Could not save image ({exc}).  Try: pip install pillow", err=True)
            sys.exit(1)
    else:
        qr.print_ascii(invert=True)


# ── backup ─────────────────────────────────────────────────────────────────────

@cli.command()
@click.option('--output', '-o', default=None,
              help='Output .rsc path (default: auto-named in backups/)')
@click.option('--no-private-keys', is_flag=True,
              help='Omit server private key — safe to share, but cannot fully restore WireGuard')
@click.option('--show-sensitive', is_flag=True,
              help='Print private and public keys to stdout after saving the backup')
@click.pass_context
def backup(ctx, output, no_private_keys, show_sensitive):
    """Backup full WireGuard server configuration from the router.

    Fetches interface settings (including private and public keys),
    IP address assignments, and all peer configurations.

    Two files are written for every backup:
      .rsc  — RouterOS script that restores the complete setup
      .json — structured data including per-peer traffic counters

    RouterOS export commands intentionally omit private keys, so the private
    key is read separately via 'print detail' and appended as a 'set' command
    in the RSC.  Use --no-private-keys for a shareable / auditable copy.
    """
    config   = load_config()
    wg_iface = config['wireguard']['interface']
    ts       = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')

    with make_ssh(ctx) as ssh:
        try:
            identity = clean(ssh.run('/system/identity/print')).strip()
        except Exception:
            identity = config['router']['host']

        # Full interface details — the only source that includes private-key
        iface_detail = ssh.run('/interface/wireguard/print detail show-sensitive')
        # Standard compact export (no private key — used as the RSC base)
        wg_export    = ssh.run('/interface/wireguard/export compact')
        # Peer RSC export
        peers_export = ssh.run('/interface/wireguard/peers/export compact')
        # Full peer details (includes rx / tx / last-handshake)
        peers_detail = ssh.run('/interface/wireguard/peers/print detail')
        # IP addresses assigned to WireGuard interfaces
        addr_detail  = ssh.run(f'/ip/address/print detail where interface={wg_iface}')

    # ── parse ──────────────────────────────────────────────────────────────────
    ifaces = parse_ros_records(iface_detail)
    peers  = parse_ros_records(peers_detail)
    addrs  = parse_ros_records(addr_detail)

    # Build structured interface data and private-key restoration commands
    iface_data:       List[Dict] = []
    privkey_set_cmds: List[str]  = []

    for iface in ifaces:
        name        = iface.get('name', '')
        private_key = iface.get('private-key', '')
        public_key  = iface.get('public-key',  '')
        listen_port = iface.get('listen-port', '')
        mtu         = iface.get('mtu', '1420')

        iface_data.append({
            'name':        name,
            'listen_port': listen_port,
            'mtu':         mtu,
            'public_key':  public_key,
            'private_key': '' if no_private_keys else private_key,
        })

        if private_key and not no_private_keys:
            privkey_set_cmds.append(
                f'/interface/wireguard/set [find name={name}] private-key="{private_key}"'
            )

    # IP address add commands for the RSC
    addr_data: List[Dict] = []
    addr_cmds: List[str]  = []

    for addr in addrs:
        address   = addr.get('address', '')
        interface = addr.get('interface', wg_iface)
        network   = addr.get('network', '')
        addr_data.append({'address': address, 'interface': interface})
        if address:
            line = f'/ip/address/add address={address} interface={interface}'
            if network:
                line += f' network={network}'
            addr_cmds.append(line)

    # Full peer records for JSON
    peer_data: List[Dict] = [
        {
            'name':            p.get('name', ''),
            'interface':       p.get('interface', ''),
            'public_key':      p.get('public-key', ''),
            'allowed_address': p.get('allowed-address', p.get('allowed-addresses', '')),
            'endpoint':        p.get('endpoint-address', ''),
            'endpoint_port':   p.get('endpoint-port', ''),
            'last_handshake':  p.get('last-handshake', ''),
            'rx_bytes':        p.get('rx', ''),
            'tx_bytes':        p.get('tx', ''),
        }
        for p in peers
    ]

    # ── build RSC ──────────────────────────────────────────────────────────────
    sensitive_warn = (
        '# !!! SENSITIVE — contains server private key — store securely !!!\n'
        if not no_private_keys else
        '# (private keys omitted — use without --no-private-keys for a full backup)\n'
    )

    rsc_sections = [
        f"# MikroTik WireGuard backup\n"
        f"# Router     : {config['router']['host']}\n"
        f"# Identity   : {identity}\n"
        f"# Date       : {ts}\n"
        f"# Interface  : {wg_iface}\n"
        f"{sensitive_warn}\n",

        f"# ── WireGuard interface ──────────────────────────────────────────────\n"
        f"{wg_export.strip()}\n",
    ]

    if privkey_set_cmds:
        rsc_sections.append(
            f"\n# ── Restore private key (run after the interface is created) ─────────\n"
            + '\n'.join(privkey_set_cmds) + '\n'
        )

    if addr_cmds:
        rsc_sections.append(
            f"\n# ── WireGuard interface IP address ───────────────────────────────────\n"
            + '\n'.join(addr_cmds) + '\n'
        )

    rsc_sections.append(
        f"\n# ── Peers ───────────────────────────────────────────────────────────\n"
        f"{peers_export.strip()}\n"
    )

    rsc = '\n'.join(rsc_sections)

    # ── write files ────────────────────────────────────────────────────────────
    rsc_path  = Path(output or BACKUPS_DIR / f"backup_{ts}.rsc")
    json_path = rsc_path.with_suffix('.json')

    rsc_path.write_text(rsc)
    click.echo(f"RSC  → {rsc_path}")

    json_path.write_text(json.dumps({
        'timestamp':        ts,
        'router':           config['router']['host'],
        'identity':         identity,
        'interfaces':       iface_data,
        'addresses':        addr_data,
        'peers':            peer_data,
        'private_keys_included': not no_private_keys,
        'export_rsc':       rsc,
    }, indent=2))
    click.echo(f"JSON → {json_path}")

    if not no_private_keys:
        click.echo("Note: backup contains server private key — store it securely.")

    if show_sensitive:
        click.echo()
        click.echo("─" * 60)
        click.echo("  SENSITIVE SERVER KEYS")
        click.echo("─" * 60)
        for iface in iface_data:
            click.echo(f"  Interface   : {iface['name']}")
            click.echo(f"  Listen port : {iface['listen_port']}")
            for addr in addr_data:
                if addr.get('interface') == iface['name']:
                    click.echo(f"  Address     : {addr['address']}")
            click.echo(f"  Public key  : {iface['public_key']}")
            if no_private_keys:
                click.echo(f"  Private key : (omitted — backup was created with --no-private-keys)")
            else:
                click.echo(f"  Private key : {iface['private_key']}")
            click.echo()
        click.echo("─" * 60)


# ── entry point ────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    ensure_dirs()
    cli(obj={})
