"""Local recovery reuse, cellular discovery and embedded-app identity handoff."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import socket
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import helpers
from siboot import app, catalog, companion, crypto, state, triple, update
from siboot.device import session
from test_siboot import Afc, record

SPEC = importlib.util.spec_from_file_location("triple_entry", Path(helpers.ROOT) / "triple-entry.py")
ENTRY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ENTRY)


class Recovery(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "LiveContainer-triple-local.zip"
        self.private = self.root / "private"
        env = patch.dict(os.environ, {"SIBOOT_HOME": str(self.private), "SIBOOT_TRIPLE": "1"})
        env.start()
        self.addCleanup(env.stop)

    def bundle(self, ipa=b"test ipa", engine=b"test engine", bad_hash=False):
        spec = lambda data: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        manifest = {"kind": "livecontainer-sidestore-sideinstaller", "host": {"build": "20261204.106"},
                    "resources": {ENTRY.IPA: spec(ipa)}, "ashell": {"engine": spec(engine)}}
        if bad_hash:
            manifest["resources"][ENTRY.IPA]["sha256"] = "0" * 64
        with zipfile.ZipFile(self.source, "w") as archive:
            archive.writestr(ENTRY.PREFIX + "manifest.json", json.dumps(manifest))
            archive.writestr(ENTRY.PREFIX + ENTRY.IPA, ipa)
            archive.writestr(ENTRY.PREFIX + ENTRY.ENGINE, engine)

    def test_repeated_zip_uses_private_cache_and_keeps_credentials(self):
        self.bundle()
        self.private.mkdir()
        credentials = self.private / "signing-key.der"
        credentials.write_bytes(b"existing key")
        first = ENTRY.prepare(self.source, self.private)
        ipa, engine = Path(first["ipa"]), Path(first["engine"])
        stamps = [path.stat().st_mtime_ns for path in (ipa, engine, self.source)]
        second = ENTRY.prepare(self.source, self.private)
        self.assertEqual(first, second)
        self.assertEqual(stamps, [path.stat().st_mtime_ns for path in (ipa, engine, self.source)])
        self.assertEqual(credentials.read_bytes(), b"existing key")
        self.assertEqual({p.name for p in self.root.iterdir()}, {self.source.name, "private"})

    def test_corrupt_update_keeps_previous_ipa(self):
        self.bundle()
        previous = ENTRY.prepare(self.source, self.private)
        self.bundle(ipa=b"bad new ipa", bad_hash=True)
        with self.assertRaisesRegex(ValueError, "校验失败"):
            ENTRY.prepare(self.source, self.private)
        self.assertEqual(Path(previous["ipa"]).read_bytes(), b"test ipa")
        self.assertFalse(list(self.private.rglob("*.pending")))

    def test_three_app_selection_never_downloads_upstream_double_package(self):
        self.bundle()
        prepared = ENTRY.prepare(self.source, self.private)
        with patch.object(catalog, "client", side_effect=AssertionError("network not expected")):
            release = catalog.latest(catalog.LIVECONTAINER, catalog.STABLE, "27.0")
            result = catalog.download(catalog.LIVECONTAINER, catalog.STABLE, release, "unused", lambda *a: None)
            self.assertEqual(result, prepared["ipa"])
            self.assertEqual(catalog.channels(catalog.LIVECONTAINER), [catalog.STABLE])
            self.assertEqual(app.App().snapshot()["choice"]["build"], catalog.LIVECONTAINER)
            with self.assertRaisesRegex(RuntimeError, "完整 ZIP"):
                update.run(lambda message: None)


class Cellular(unittest.TestCase):
    def test_session_that_finishes_after_timeout_is_closed(self):
        proceed, closed = threading.Event(), threading.Event()
        def connect():
            proceed.wait(2)
            return SimpleNamespace(close=closed.set)
        try:
            with self.assertRaises(session.NoRoute):
                app._bounded(connect, 0.01, "timeout", dispose=lambda value: value.close())
        finally:
            proceed.set()
        self.assertTrue(closed.wait(1), "A late connection was leaked")

    def test_bad_tunnel_handshake_closes_both_connections(self):
        control_closed, socket_closed = threading.Event(), threading.Event()
        control = SimpleNamespace(create_tcp_listener=lambda: 50000, psk=b"test", close=control_closed.set)
        sock = SimpleNamespace(setsockopt=lambda *a: None, settimeout=lambda value: None, close=socket_closed.set)
        reader = SimpleNamespace(read=lambda: b"not-a-CDTunnel-answer")
        writer = SimpleNamespace(write=lambda data: None)
        with patch.object(session, "endpoint", return_value=("127.0.0.1", 49152)), \
                patch.object(session.rppairing.Control, "open", return_value=control), \
                patch.object(session.socket, "create_connection", return_value=sock), \
                patch.object(session.tls_psk, "connect", return_value=(reader, writer)):
            with self.assertRaises(session.OpenError):
                session.Tunnel(None)
        self.assertTrue(control_closed.is_set() and socket_closed.is_set())

    def test_cellular_route_uses_the_actual_vpn(self):
        with patch.object(session, "override_endpoint", return_value=None), \
                patch.object(session.netinfo, "links", return_value=SimpleNamespace(mobile_only=True, summary=lambda: "cellular")), \
                patch.object(session, "vpn_up", return_value=True), \
                patch.object(session, "loopback_kind", side_effect=[session.LOCALDEVVPN, session.WIREGUARD]):
            self.assertEqual(session.route(), session.MOBILE_DATA)
            self.assertEqual(session.route(), session.MOBILE_DATA_WIREGUARD)

    def test_silent_saved_port_does_not_block_rediscovery(self):
        with patch.object(session, "override_endpoint", return_value=None), \
                patch.object(session, "_saved_port", return_value=54000), \
                patch.object(session, "knock", return_value=session.SILENT), \
                patch.object(session, "scan_ports", return_value=55001) as scan, \
                patch.object(state, "write_private"):
            self.assertEqual(session.endpoint(), (session.LOOPBACK, 55001))
            scan.assert_called_once()

    def test_scan_ignores_other_services_and_bounds_cancellation(self):
        calls = []
        def knock(host, port, answer, connect_timeout):
            calls.append((port, connect_timeout))
            return session.ANSWERED if port == 55003 else session.CLOSED
        with patch.object(session, "knock", side_effect=knock):
            self.assertEqual(session.scan_ports("127.0.0.1", range(55000, 55020), 1), 55003)
            stop = threading.Event()
            stop.set()
            before = len(calls)
            self.assertIsNone(session.scan_ports("127.0.0.1", range(55000, 65536), 1, stop))
            self.assertEqual(len(calls), before)
        self.assertTrue(all(timeout <= 0.35 for _, timeout in calls))


class Handoff(unittest.TestCase):
    def test_matching_key_reuses_even_a_certificate_without_machine_id(self):
        ident, _, _ = helpers.identity()
        found = companion.matching([{"certContent": ident.leaf, "serialNumber": "ABC"}], ident.key)
        self.assertIsNotNone(found)
        self.assertEqual(found.machine_id, "")
        other, _, _ = helpers.identity()
        self.assertIsNone(companion.matching([{"certContent": ident.leaf}], other.key))

    def test_takeover_is_repeated_only_when_certificate_changes(self):
        cert = type("Cert", (), {"serial": "first", "machine_id": ""})()
        prefs = {"menuAnisetteURL": "https://selected.example", "unrelated": 123}
        companion.store_preferences(prefs, cert)
        self.assertEqual(prefs["LCCombinedBootstrapCertificatePassword"], "")
        prefs.pop("LCCombinedBootstrapPending")
        companion.store_preferences(prefs, cert)
        self.assertNotIn("LCCombinedBootstrapPending", prefs)
        self.assertNotIn("LCCombinedBootstrapCertificatePassword", prefs)
        cert.serial = "second"
        companion.store_preferences(prefs, cert)
        self.assertTrue(prefs["LCCombinedBootstrapPending"])
        self.assertEqual(prefs["menuAnisetteURL"], "https://selected.example")
        self.assertEqual(prefs["unrelated"], 123)

    def test_bad_preferences_are_not_replaced(self):
        files = {"/prefs": b"broken plist"}
        afc = Afc(files)
        with self.assertRaises(plistlib.InvalidFileException):
            companion.update_preferences(afc, "/prefs", lambda d: d.update(a=1))
        self.assertEqual(files, {"/prefs": b"broken plist"})

    def test_three_apps_receive_the_same_pairing_and_private_key(self):
        ident, _, _ = helpers.identity()
        cert = type("Cert", (), {"key": ident.key, "serial": "CERT", "machine_id": ""})()
        prefix = "Payload/LiveContainer.app"
        with tempfile.TemporaryDirectory() as directory:
            ipa = Path(directory) / "app.ipa"
            with zipfile.ZipFile(ipa, "w") as archive:
                archive.writestr(prefix + "/Frameworks/SideInstallerApp.framework/Info.plist",
                                 plistlib.dumps({"CFBundleIdentifier": companion.INSTALLER}))
            prepared = type("Prepared", (), {"source": str(ipa), "executable": prefix + "/LiveContainer",
                                              "bundle_id": companion.HOST + ".TEAM123456"})()
            support = companion.INSTALLER_HOME + "/Library/Application Support/"
            files = {support + "combined_pairing_file.plist": b"stale"}
            class AtomicAfc(Afc):
                def rename(self, source, destination):
                    self.files[destination] = self.files.pop(source)
            afc = AtomicAfc(files)
            pairing = record()
            with patch.object(companion.services, "app_container", return_value=afc):
                companion.hand_over(None, prepared, pairing, "fixture@example.test", cert)
            self.assertEqual(files[support + "rp_pairing_file.plist"], pairing.remote_only_xml())
            self.assertEqual(files[support + "isideload/" + companion.account_path("fixture@example.test")],
                             crypto.rsa_to_der(ident.key))
            self.assertNotIn(support + "combined_pairing_file.plist", files)
            self.assertTrue(plistlib.loads(files[companion.STORE_PREFS])["LCCombinedBootstrapPending"])
            self.assertFalse(any(".pending-" in name for name in files))


if __name__ == "__main__":
    unittest.main()
