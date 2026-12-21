import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import probe
from config import DEFAULTS, client_config, client_url, new_credentials, nginx_config, server_config, validate

XRAY = os.environ.get("XRAY_TEST_BIN")


class ConfigTests(unittest.TestCase):
    def test_rejects_nginx_injection(self):
        for domain in ("example.com; return 200;", "example.com\n}", "-example.com", "a..com"):
            with self.subTest(domain=domain), self.assertRaises(ValueError):
                validate(dict(DEFAULTS, domain=domain))

    def test_rejects_conflicting_ports_and_ips(self):
        for changes in (dict(fallback_port=443), dict(fallback_port=80),
                        dict(outbound_ip=DEFAULTS["inbound_ip"]), dict(inbound_ip="999.1.1.1")):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate(dict(DEFAULTS, **changes))

    @unittest.skipUnless(XRAY, "Set XRAY_TEST_BIN to a real Xray binary")
    def test_real_core_and_credential_reuse(self):
        c = new_credentials(XRAY)
        with tempfile.TemporaryDirectory() as work:
            work = Path(work)
            settings = work / "settings.json"
            credentials = work / "credentials.json"
            settings.write_text(json.dumps(DEFAULTS))
            credentials.write_text(json.dumps(c))
            before = credentials.read_bytes()
            subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] / "config.py"),
                "credentials", "--settings", str(settings), "--credentials", str(credentials),
                "--xray", XRAY], check=True)
            self.assertEqual(before, credentials.read_bytes())
            for cfg in (server_config(DEFAULTS, c), client_config(DEFAULTS, c)):
                path = work / "config.json"
                path.write_text(json.dumps(cfg))
                result = subprocess.run([XRAY, "run", "-test", "-config", str(path)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    @unittest.skipUnless(XRAY, "Set XRAY_TEST_BIN")
    def test_link_roundtrip(self):
        c = new_credentials(XRAY)
        link = urlsplit(client_url(DEFAULTS, c))
        params = parse_qs(link.query)
        self.assertEqual(link.username, c["uuid"])
        self.assertEqual(params["path"], [c["path"]])
        self.assertEqual(params["pbk"], [c["public_key"]])
        self.assertNotIn("extra", params)

    def test_port_validation_and_panel_separation(self):
        for port, backup in [(0, 0), (False, 0), (22, 0), (80, 443), (26869, 0), (443, 26870),
                             (443, '48000'), (443, None), (65536, 0), (443, -1), (443, 443)]:
            with self.assertRaises(ValueError):
                validate(dict(DEFAULTS, port=port, backup_port=backup))
        for port in (1, 53, 443, 65535):
            validate(dict(DEFAULTS, port=port))
        credentials = dict(uuid='11111111-1111-4111-8111-111111111111', private_key='A'*43,
                           public_key='B'*43, short_id='1234567890abcdef', path='/test-path')
        s = dict(DEFAULTS, panel_path='/manage-'+'a'*32, backup_port=62443)
        link = client_url(DEFAULTS, credentials)
        self.assertEqual(client_url(s, credentials), link)
        with self.assertRaises(ValueError):
            client_url(DEFAULTS, credentials, backup=True)
        other = urlsplit(client_url(s, credentials, backup=True))
        self.assertEqual(other.port, 62443)
        self.assertEqual(other.username, urlsplit(link).username)
        self.assertEqual(other.query, urlsplit(link).query)
        self.assertEqual(client_config(s, credentials, backup=True)['outbounds'][0]['settings']['vnext'][0]['port'], 62443)
        cfg = server_config(s, credentials)
        self.assertEqual(len(cfg['inbounds']), 1)
        self.assertEqual(cfg['inbounds'][0]['port'], '443,62443')
        moved = dict(s, port=48000)
        self.assertEqual(nginx_config(s, True), nginx_config(moved, True))
        self.assertIn('$proxy_protocol_server_port != 443', nginx_config(moved, True))
        panel = server_config(moved, credentials)['inbounds'][-1]
        self.assertEqual((panel['port'], panel['settings']['clients']), (443, []))

    def test_large_download_fallback_stays_in_tunnel(self):
        with patch('probe.fetch_archive', side_effect=[(False, 'cut'), (True, 'verified')]) as fetch:
            probe.large_download(1080, '192.0.2.11', 62443)
        self.assertEqual(fetch.call_count, 2)
        for call, source in zip(fetch.call_args_list, probe.DOWNLOADS):
            self.assertEqual(call.args[0], source)
            self.assertEqual(call.args[1], ['--noproxy', '', '--proxy', 'socks5h://127.0.0.1:1080'])

    def test_direct_transfer_never_substitutes_for_vpn(self):
        for direct, reason in [(True, 'direct download'), (False, 'unverified')]:
            attempts = [(False, 'cut')] * 2 + [(direct, 'check')] * 2
            with patch('probe.fetch_archive', side_effect=attempts) as fetch:
                with self.assertRaisesRegex(RuntimeError, reason):
                    probe.large_download(1080, '192.0.2.11', 443)
                self.assertEqual(fetch.call_args_list[2].args[1], ['--noproxy', '*', '--interface', '192.0.2.11'])

    def test_no_tls_required_for_bootstrap(self):
        config = nginx_config(DEFAULTS)
        self.assertNotIn("ssl_certificate", config)
        self.assertIn("/.well-known/acme-challenge/", config)


if __name__ == "__main__":
    unittest.main()
