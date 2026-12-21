#!/usr/bin/env python3
"""Pure configuration builders. No remote code, shell interpolation or private-key output."""
import argparse
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
from urllib.parse import quote, urlencode
import uuid

VERSION = "26.11.9"
# Safe documentation values only. Installation always requires explicit parameters.
DEFAULTS = dict(domain="vpn.example.com", inbound_ip="192.0.2.10",
                outbound_ip="192.0.2.11", port=443, fallback_port=26869)


def validate_ports(primary, backup, fallback=26869):
    if (type(primary) is not int or type(backup) is not int or primary == backup
            or not 1 <= primary <= 65535 or not 0 <= backup <= 65535
            or any(port in (22, 80, fallback, 26870) for port in (primary, backup))):
        raise ValueError('Invalid or conflicting VPN ports.')


def validate(settings):
    domain = settings["domain"]
    if len(domain) > 253 or not re.fullmatch(
        r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", domain
    ):
        raise ValueError("Use a lower-case ASCII DNS name (punycode if needed).")
    for name in ("inbound_ip", "outbound_ip"):
        ipaddress.IPv4Address(settings[name])
    if settings["inbound_ip"] == settings["outbound_ip"]:
        raise ValueError("Inbound and outbound IPs must differ for this deployment.")
    fallback = settings['fallback_port']
    if type(fallback) is not int or not 1024 <= fallback <= 65535 or fallback == 26870:
        raise ValueError('Invalid fallback port.')
    validate_ports(settings['port'], settings.get('backup_port', 0), fallback)
    if settings.get("fingerprint", "firefox") not in ("chrome", "firefox"):
        raise ValueError("Unsupported fingerprint.")
    if "panel_path" in settings and not re.fullmatch(r"/manage-[0-9a-f]{32}", settings["panel_path"]):
        raise ValueError("Invalid panel path.")
    if 'panel_newyear' in settings and type(settings['panel_newyear']) is not bool:
        raise ValueError('Invalid panel appearance setting.')
    if type(settings.get('block_torrents', False)) is not bool:
        raise ValueError('Invalid torrent policy.')
    return settings


def validate_credentials(value):
    uuid.UUID(value["uuid"])
    for key in ("private_key", "public_key"):
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", value[key]):
            raise ValueError("Invalid X25519 key.")
        if len(base64.urlsafe_b64decode(value[key] + "=")) != 32:
            raise ValueError("Invalid X25519 key length.")
    if not re.fullmatch(r"[0-9a-f]{16}", value["short_id"]):
        raise ValueError("Invalid REALITY shortId.")
    if not re.fullmatch(r"/[A-Za-z0-9/_-]{1,160}", value["path"]):
        raise ValueError("Invalid XHTTP path.")
    return value


def new_credentials(xray):
    output = subprocess.check_output([str(xray), "x25519"], text=True)
    pairs = dict(line.split(":", 1) for line in output.splitlines() if ":" in line)
    pairs = {k.strip().lower().replace(" ", ""): v.strip() for k, v in pairs.items()}
    return validate_credentials(dict(
        uuid=str(uuid.uuid4()), private_key=pairs.get("privatekey", ""),
        public_key=pairs.get("password(publickey)", pairs.get("password", pairs.get("publickey", ""))),
        short_id=secrets.token_hex(8), path="/api/v2/session/" + secrets.token_hex(16)))


def server_config(settings, credentials, clients=None, stats_address='/run/xray-stats/api.sock'):
    s, c = validate(settings), validate_credentials(credentials)
    ids = [c["uuid"]] if clients is None else [str(uuid.UUID(v["id"])) for v in clients if v["active"]]
    result = {
        "stats": {},
        "api": {"tag": "stats-api", "listen": stats_address, "services": ["StatsService"]},
        "policy": {"levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True, "statsUserOnline": True}}},
        "log": {"access": "none", "loglevel": "warning"},
        "inbounds": [{"tag": "vless-xhttp", "listen": s["inbound_ip"],
            "port": s["port"], "protocol": "vless",
            "settings": {"clients": [{"id": value, "email": value} for value in ids], "decryption": "none"},
            "streamSettings": {"network": "xhttp", "security": "reality",
                "realitySettings": {"show": False, "target": f"127.0.0.1:{s['fallback_port']}",
                    "xver": 1, "serverNames": [s["domain"]],
                    "privateKey": c["private_key"], "shortIds": [c["short_id"]]},
                "xhttpSettings": {"path": c["path"], "mode": "auto"}},
            "sniffing": {"enabled": False}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom",
            "sendThrough": s["outbound_ip"],
            "streamSettings": {"sockopt": {"domainStrategy": "UseIPv4"}}}],
    }

    # One inbound, one tag and one set of authenticated user counters and rules.
    if s.get('backup_port'):
        result['inbounds'][0]['port'] = f"{s['port']},{s['backup_port']}"

    # Match the authenticated public inbound before any speed route. An
    # exception falls through to its normal rate limit, never straight to direct.
    rules = []
    blocked = []
    if s.get('block_torrents'):
        exempt = {v['id'] for v in clients or [] if v.get('allow_torrents') is True}
        blocked = [key for key in ids if key not in exempt]
        if blocked:
            result['inbounds'][0]['sniffing'] = dict(enabled=True, destOverride=[], routeOnly=True)
            rules.append(dict(inboundTag=['vless-xhttp'], user=blocked,
                              protocol=['bittorrent'], outboundTag='block-bittorrent',
                              webhook=dict(url='/run/vless-events/block.sock', deduplication=0)))

    # Unlimited keys retain the original freedom route and never enter the relay.
    limited = [v for v in clients or [] if v['active'] and speed_limit(v)]
    if limited:
        internal = []
        for i, client in enumerate(limited):
            # Private one-hop tokens are independent of all exported client IDs.
            token = str(uuid.uuid4())
            internal.append(dict(id=token))
            tag = f"limit-{i}-{speed_limit(client)}"
            result['outbounds'].append(dict(tag=tag, protocol='vless',
                settings=dict(address='127.0.0.1', port=26870, id=token, encryption='none')))
            rules.append(dict(inboundTag=['vless-xhttp'], user=[client['id']], outboundTag=tag))
        result['inbounds'].append(dict(tag='limit-return', listen='/run/xray-stats/limit.sock',
            protocol='vless', settings=dict(clients=internal, decryption='none')))
    if blocked:
        result['outbounds'].append(dict(tag='block-bittorrent', protocol='blackhole'))
    if s.get('panel_path') and 443 not in (s['port'], s.get('backup_port')):
        # Keep HTTPS on the original origin without accepting ANY VPN user on 443.
        # The normal REALITY fallback supplies the same PROXY header to Nginx.
        result['inbounds'].append(dict(result['inbounds'][0], tag='panel-https', port=443,
            settings=dict(clients=[], decryption='none'), sniffing=dict(enabled=False)))
    if rules:
        result['routing'] = dict(rules=rules)
    return result


def speed_limit(client):
    value = client.get('limit_mbps', 0)
    if type(value) is not int or not 0 <= value <= 10000:
        raise ValueError('Invalid speed limit.')
    return value


def connection_port(settings, backup):
    if backup and not settings.get('backup_port'):
        raise ValueError('Backup disabled.')
    return settings['backup_port'] if backup else settings['port']


def client_config(settings, credentials, socks_port=10808, address=None, *, backup=False):
    s, c = validate(settings), validate_credentials(credentials)
    return {"log": {"access": "none", "loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"protocol": "vless", "settings": {"vnext": [{
            "address": address or s["domain"], "port": connection_port(s, backup),
            "users": [{"id": c["uuid"], "encryption": "none"}]}]},
            "streamSettings": {"network": "xhttp", "security": "reality",
                "realitySettings": {"serverName": s["domain"], "fingerprint": s.get("fingerprint", "firefox"),
                    "publicKey": c["public_key"], "shortId": c["short_id"]},
                "xhttpSettings": {"path": c["path"], "mode": "auto"}}}]}


def client_url(settings, credentials, name="HAPP-XHTTP", *, backup=False):
    s, c = validate(settings), validate_credentials(credentials)
    params = {"encryption": "none", "security": "reality", "sni": s["domain"],
        "fp": s.get("fingerprint", "firefox"), "pbk": c["public_key"], "sid": c["short_id"],
        "type": "xhttp", "path": c["path"], "mode": "auto"}
    port = connection_port(s, backup)
    if backup:
        name = f'{name} · Резерв {port}'
    return f"vless://{c['uuid']}@{s['domain']}:{port}?{urlencode(params)}#{quote(name, safe='')}"


def nginx_config(settings, tls=False):
    s = validate(settings)
    domain, inbound, fallback = s["domain"], s["inbound_ip"], s["fallback_port"]
    # Pasted HTML is untrusted content on the panel's hostname. sandbox gives it
    # an opaque origin; scripts/forms/connects/frames are disabled on cover URLs.
    cover = '''charset utf-8;
        add_header Content-Security-Policy "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data: https:; font-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" always;
        add_header X-Content-Type-Options nosniff always;
        add_header Referrer-Policy no-referrer always;
        try_files $uri $uri/ =404;'''
    text = f"""# Managed by vless-optimized. HTTP-01 renewal never takes over port 443.
server {{
    listen {inbound}:80 default_server;
    server_name _;
    return 404;
}}
server {{
    listen {inbound}:80;
    server_name {domain};
    root /var/www/vless-cover;
    location ^~ /.well-known/acme-challenge/ {{ try_files $uri =404; }}
    location / {{ {cover} }}
}}
"""
    if tls:
        panel = ""
        if s.get("panel_path"):
            p = s["panel_path"]
            panel = f"""
    location = {p} {{
        access_log off;
        if ($proxy_protocol_server_port != 443) {{ return 404; }}
        return 302 {p}/;
    }}
    location ^~ {p}/ {{
        if ($proxy_protocol_server_port != 443) {{ return 404; }}
        access_log off;
        client_max_body_size 800k;
        limit_req zone=vless_panel burst=20 nodelay;
        proxy_pass http://unix:/run/vless-panel/http.sock;
        proxy_set_header Host {domain};
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For "";
        proxy_set_header X-Forwarded-SSL "";
        proxy_set_header X-Forwarded-Protocol "";
        proxy_set_header Forwarded "";
        proxy_http_version 1.0;
        proxy_request_buffering on;
        proxy_set_header Connection "";
        proxy_read_timeout 60s;
    }}
"""
            text = "limit_req_zone $binary_remote_addr zone=vless_panel:10m rate=2r/s;\n" + text
        text += f"""server {{
    listen 127.0.0.1:{fallback} ssl http2 proxy_protocol default_server;
    server_name _;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_reject_handshake on;
}}
server {{
    listen 127.0.0.1:{fallback} ssl http2 proxy_protocol;
    server_name {domain};
    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_certificate /etc/letsencrypt/live/{domain}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/{domain}/privkey.pem;
    ssl_session_cache shared:VLESS:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;
    root /var/www/vless-cover;
    index index.html;
    {panel}
    location / {{ {cover} }}
}}
"""
    return text


def write(path, value, private=True):
    path = Path(path)
    data = value if isinstance(value, (str, bytes)) else json.dumps(value, indent=2) + "\n"
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data if isinstance(data, bytes) else data.encode('utf-8'))
            file.flush()
            os.fsync(file.fileno())
        if os.name != "nt":
            os.chmod(temporary, 0o600 if private else 0o644)
        os.replace(temporary, path)
        if os.name == 'posix':
            directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["settings", "credentials", "render", "http"])
    parser.add_argument("--settings", required=True)
    parser.add_argument("--credentials")
    parser.add_argument("--output")
    parser.add_argument("--xray")
    parser.add_argument("--domain")
    parser.add_argument("--inbound")
    parser.add_argument("--outbound")
    args = parser.parse_args()
    if args.command == "settings":
        if not all((args.domain, args.inbound, args.outbound)):
            parser.error("settings requires --domain, --inbound and --outbound")
        write(args.settings, validate(dict(DEFAULTS, domain=args.domain, inbound_ip=args.inbound,
              outbound_ip=args.outbound, fingerprint="chrome", panel_path="/manage-" + secrets.token_hex(16))))
        return
    s = validate(json.loads(Path(args.settings).read_text(encoding="utf-8")))
    if args.command == "http":
        write(args.output, nginx_config(s))
        return
    path = Path(args.credentials)
    if args.command == "credentials":
        if path.exists():
            validate_credentials(json.loads(path.read_text(encoding="utf-8")))
        else:
            write(path, new_credentials(args.xray))
        return
    c = validate_credentials(json.loads(path.read_text(encoding="utf-8")))
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    clients_path = Path(args.settings).with_name("clients.json")
    clients = json.loads(clients_path.read_text(encoding="utf-8")) if clients_path.exists() else None
    write(out / "config.json", server_config(s, c, clients))
    write(out / "client.json", client_config(s, c))
    write(out / "client.txt", client_url(s, c) + "\n")
    write(out / "nginx.conf", nginx_config(s, tls=True))


if __name__ == "__main__":
    main()
