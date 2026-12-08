"""siboot's own: what the Install tab installs (catalog), how each app is
signed (install), what it's handed (handoff), Tools › Sources, the page's
server, and an install run through its eight steps with the iPhone and Apple
stood in for. The Rust build's tests, ported, and more.

    python3 -I tests/test_siboot.py"""

import base64
import contextlib
import datetime
import hashlib
import http.server
import io
import json
import os
import plistlib
import socket
import sys
import threading
import time
import unittest
import zipfile
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402
from helpers import identity, macho, make_ipa, scratch  # noqa: E402
from siboot import app as app_mod, catalog, handoff, http as http_mod, install, main, sources, state, web  # noqa: E402
from siboot.apple import portal  # noqa: E402
from siboot.device import services  # noqa: E402
from siboot.pairing import identity as pairing_identity  # noqa: E402
from siboot.sign import bundle, p12  # noqa: E402

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402


def info(bid, exe, extra=None):
    d = {"CFBundleIdentifier": bid, "CFBundleExecutable": exe, "CFBundleName": exe,
         "CFBundleShortVersionString": "1.0"}
    d.update(extra or {})
    return plistlib.dumps(d)


def record():
    return pairing_identity.PairingRecord(pairing_identity.HostIdentity.generate(), pairing_identity.Peer(
        "00008140-TEST", "11111111-2222-3333-4444-555555555555", "Test iPhone", "iPhone17,1", bytes(16), bytes(32)))


class Server:
    """A local web server answering from `routes` {path: (status, headers, body)}."""

    def __init__(self, routes):
        self.routes, self.hits = routes, []
        owner = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def answer(self, body=True):
                owner.hits.append(self.path)
                status, headers, data = owner.routes.get(self.path, (404, {}, b""))
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if body:
                    self.wfile.write(data)

            def do_GET(self):
                self.answer()

            def do_HEAD(self):
                self.answer(False)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def ipa_bytes(bid="com.example.app", extra_files=()):
    path = os.path.join(scratch("ipa"), "a.ipa")
    make_ipa(path, [("Payload/A.app/Info.plist", info(bid, "A"), 0o644), ("Payload/A.app/A", macho(0x8000), 0o755)]
             + list(extra_files))
    with open(path, "rb") as f:
        return f.read()


# ---------------------------------------------------------------- catalog

class Catalog(unittest.TestCase):
    def test_tags_and_versions(self):
        self.assertEqual(catalog.tag_of("https://github.com/x/y/releases/download/v2.2.0/SideInstaller.ipa"), "v2.2.0")
        self.assertEqual(catalog.tag_of("https://github.com/x/y/releases/tag/0.7.0-alpha"), "0.7.0-alpha")
        self.assertIsNone(catalog.tag_of("https://github.com/x/y/releases/latest"))
        self.assertEqual(catalog.upload_id(
            "https://release-assets.githubusercontent.com/github-production-release-asset/1/abc-def?sp=r"), "abc-def")
        self.assertEqual(catalog.version_numbers("v0.2.0"), [0, 2, 0])
        self.assertEqual(catalog.version_numbers("2.3rc"), [2, 3])
        self.assertTrue(catalog.madeira_stable("v0.2.0") and catalog.madeira_stable("0.10.1"))
        for tag in ("v0.1.3", "v0.2.0-beta", "nightly"):
            self.assertFalse(catalog.madeira_stable(tag), tag)
        self.assertTrue(catalog.at_least([27, 2], [17, 4]) and not catalog.at_least([2, 2, 9], [2, 3]))

    def test_builds_are_recognized_by_their_bundle_id(self):
        r = catalog.recognize
        self.assertEqual(r("com.SideStore.SideStore", False), catalog.SIDESTORE)
        self.assertEqual(r("com.SideStore.SideStore.ABCDE12345", False), catalog.SIDESTORE)
        self.assertEqual(r("com.kdt.livecontainer", True), catalog.LIVECONTAINER)
        self.assertIsNone(r("com.kdt.livecontainer", False))
        self.assertEqual(r("com.willfaust.madeora", False), catalog.MADEIRA)
        self.assertEqual(r("com.rileytestut.AltStore", False), catalog.ALTSTORE)
        self.assertIsNone(r("com.rileytestut.AltStore.Beta", False))
        self.assertEqual(r("com.frizzlem.sideinstaller", False), catalog.SIDEINSTALLER)
        self.assertIsNone(r("com.example.app", False))
        self.assertEqual(catalog.channels(catalog.MADEIRA), [catalog.NIGHTLY])
        self.assertEqual(os.path.basename(catalog.kept_path(catalog.SIDESTORE, catalog.NIGHTLY)), "SideStore-nightly.ipa")
        self.assertEqual(os.path.basename(catalog.kept_path(catalog.ALTSTORE, catalog.STABLE, "2.3.3")),
                         "AltStore (2.3.3).ipa")

    def test_redirects_are_read_not_followed(self):
        s = Server({"/r": (302, {"Location": "/x/releases/download/v1.2/A.ipa"}, b""), "/missing": (404, {}, b"")})
        try:
            self.assertEqual(catalog.redirect_of(s.url + "/r"), "https://github.com/x/releases/download/v1.2/A.ipa")
            with self.assertRaises(catalog.CatalogError) as e:
                catalog.redirect_of(s.url + "/missing")
            self.assertIn("404", str(e.exception))
            self.assertNotIn("/x/releases/download/v1.2/A.ipa", s.hits)
        finally:
            s.close()

    def test_downloads_are_checked_kept_and_reused(self):
        ipa = ipa_bytes("com.SideStore.SideStore")
        sha = hashlib.sha256(ipa).hexdigest()
        zipped = os.path.join(scratch("ci"), "build.zip")
        with zipfile.ZipFile(zipped, "w") as z:
            z.writestr("Madeira.ipa", ipa)
        with open(zipped, "rb") as f:
            ci = f.read()
        s = Server({"/a.ipa": (200, {}, ipa), "/page": (200, {}, b"<html>no</html>"),
                    "/ci.zip": (200, {}, ci)})
        try:
            dest = catalog.kept_path(catalog.SIDESTORE, catalog.STABLE)
            seen = []
            got = catalog.download(catalog.SIDESTORE, catalog.STABLE, catalog.Release("0.6.2", s.url + "/a.ipa", "v0.6.2", sha),
                                   dest, lambda done, total: seen.append((done, total)))
            self.assertEqual(got, dest)
            self.assertEqual(seen[-1], (len(ipa), len(ipa)))
            kept = catalog.kept(dest)
            self.assertEqual((kept["version"], kept["sha256"], kept["size"]), ("0.6.2", sha, len(ipa)))
            # The same release again: nothing is downloaded.
            hits = len(s.hits)
            catalog.download(catalog.SIDESTORE, catalog.STABLE, catalog.Release("0.6.2", s.url + "/a.ipa", "v0.6.2"),
                             dest, lambda d, t: None)
            self.assertEqual(len(s.hits), hits)
            self.assertIn(("SideStore.ipa", "0.6.2"), [(os.path.basename(p), k["version"]) for p, k in catalog.all_kept()])
            # A SHA-256 that isn't the file's, or an error page, is refused and leaves nothing.
            other = catalog.kept_path(catalog.SIDESTORE, catalog.NIGHTLY)
            with self.assertRaises(catalog.CatalogError):
                catalog.download(catalog.SIDESTORE, catalog.NIGHTLY, catalog.Release("n", s.url + "/a.ipa", "k", "0" * 64),
                                 other, lambda d, t: None)
            with self.assertRaises(catalog.CatalogError) as e:
                catalog.download(catalog.SIDESTORE, catalog.NIGHTLY, catalog.Release("n", s.url + "/page", "k2"),
                                 other, lambda d, t: None)
            self.assertIn("isn't an IPA", str(e.exception))
            self.assertFalse(os.path.exists(other))
            # A CI build: the zip's SHA-256 checked, the IPA inside kept.
            madeira = catalog.kept_path(catalog.MADEIRA, catalog.NIGHTLY)
            catalog.download(catalog.MADEIRA, catalog.NIGHTLY, catalog.Release(
                "abcdef1", s.url + "/ci.zip", hashlib.sha256(ci).hexdigest(), hashlib.sha256(ci).hexdigest(), True),
                madeira, lambda d, t: None)
            with open(madeira, "rb") as f:
                self.assertEqual(f.read(), ipa)
            catalog.delete_kept("SideStore.ipa")
            self.assertFalse(os.path.exists(dest) or os.path.exists(dest[:-4] + ".json"))
            with self.assertRaises(catalog.CatalogError):
                catalog.delete_kept("../x.ipa")
        finally:
            s.close()


# ---------------------------------------------------------------- install

class FakePortal:
    """The developer portal as a free team's: App IDs made on request, a
    group, a profile whose entitlements and dates are Apple's."""

    def __init__(self, cert, refuse_memory=False):
        self.cert, self.refuse_memory = cert, refuse_memory
        self.calls = []
        self.listed = []

    def certificates(self, team):
        """listAllDevelopmentCerts' dictionaries."""
        self.calls.append(("certificates", team))
        return self.listed

    def add_app_id(self, team, identifier, name):
        self.calls.append(("add_app_id", identifier))
        return portal.AppId("ID-" + identifier, identifier, name, {}, 0)

    def add_capability(self, team, app, capability):
        self.calls.append(("add_capability", app.identifier, capability))
        if self.refuse_memory:
            raise portal.PortalError("not for you")

    def group_id(self, team, group):
        self.calls.append(("group_id", group))
        return "GRP-" + group

    def assign_group(self, team, app, group_id):
        self.calls.append(("assign_group", app.identifier, group_id))
        return True

    def profile(self, team, app):
        p = {"Entitlements": {"application-identifier": "%s.%s" % (team, app.identifier), "get-task-allow": True},
             "ExpirationDate": datetime.datetime(2030, 1, 2, 3, 4, 5), "DeveloperCertificates": [self.cert.der]}
        return b"cms-head" + plistlib.dumps(p) + b"cms-tail"


class Install(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ident, key_path, cert_path = identity()
        cls.cert = portal.DevCert(ident.leaf, ident.key, "SERIAL123456", "MACHINE-ID")
        cls.chain = install.chain
        install.chain = lambda leaf: []         # a test certificate chains to no Apple CA

    @classmethod
    def tearDownClass(cls):
        install.chain = cls.chain

    def test_extensions_go_under_the_app(self):
        self.assertEqual(install.new_identifier("com.SideStore.SideStore", "T1"), "com.SideStore.SideStore.T1")
        self.assertEqual(install.new_identifier("com.a.b.T1", "T1"), "com.a.b.T1")
        self.assertEqual(install.extension_identifier("com.a.b.Widget", "com.a.b", "com.a.b.T1"), "com.a.b.T1.Widget")
        self.assertEqual(install.extension_identifier("org.other.Widget", "com.a.b", "com.a.b.T1"), "com.a.b.T1.Widget")

    def test_the_pairing_is_sealed_for_altstore(self):
        sealed = install.seal_pairing(b"pairing", "MACHINE")
        self.assertEqual(len(sealed), 12 + 7 + 16)
        opened = AESGCM(hashlib.sha256(b"MACHINE").digest()).decrypt(sealed[:12], sealed[12:], None)
        self.assertEqual(opened, b"pairing")

    def test_every_apple_certificate_chains_to_a_root(self):
        from siboot import der
        for name in install.INTERMEDIATES:
            i = der.cert_info(install._cert(name))
            self.assertTrue(any(der.cert_info(install._cert(r)).subject == i.issuer for r in install.ROOTS), name)
        self.assertEqual(install.date(0), "1970-01-01")

    def sign(self, files, build=None, refuse_memory=False, team_free=True, app_ids=()):
        src = os.path.join(scratch("in"), "in.ipa")
        make_ipa(src, files)
        fake = FakePortal(self.cert, refuse_memory)
        team = portal.Team("TEAM123456", "Test", "", team_free)
        ctx = install.Context(fake, team, "00008140-TEST", "Test iPhone", lambda *a: None, lambda t: None,
                              lambda t, p: None)
        sh = install.Shared(self.cert, list(app_ids))
        self.record = record()
        prepared = install.sign(ctx, sh, src, build, self.record)
        with zipfile.ZipFile(prepared.ipa) as z:
            out = {n: z.read(n) for n in z.namelist()}
        return prepared, fake, out

    def test_sidestore_is_set_up_as_altserver_does(self):
        prepared, fake, out = self.sign([
            ("Payload/SideStore.app/Info.plist", info("com.SideStore.SideStore", "SideStore"), 0o644),
            ("Payload/SideStore.app/SideStore", macho(0x8000), 0o755),
            ("Payload/SideStore.app/PlugIns/W.appex/Info.plist", info("com.SideStore.SideStore.Widget", "W"), 0o644),
            ("Payload/SideStore.app/PlugIns/W.appex/W", macho(0x8000), 0o755)])
        self.assertEqual((prepared.bundle_id, prepared.build), ("com.SideStore.SideStore.TEAM123456", catalog.SIDESTORE))
        self.assertEqual(prepared.expires, int(datetime.datetime(2030, 1, 2, 3, 4, 5,
                                                                 tzinfo=datetime.timezone.utc).timestamp()))
        # One App ID; no Increased Memory Limit for a store that renews its own; its group.
        self.assertEqual([c for c in fake.calls if c[0] == "add_app_id"], [("add_app_id", "com.SideStore.SideStore.TEAM123456")])
        self.assertFalse(any(c[0] == "add_capability" for c in fake.calls))
        self.assertIn(("group_id", "group.com.SideStore.SideStore.TEAM123456"), fake.calls)
        main = plistlib.loads(out["Payload/SideStore.app/Info.plist"])
        widget = plistlib.loads(out["Payload/SideStore.app/PlugIns/W.appex/Info.plist"])
        self.assertEqual(main["CFBundleIdentifier"], "com.SideStore.SideStore.TEAM123456")
        self.assertEqual(widget["CFBundleIdentifier"], "com.SideStore.SideStore.TEAM123456.Widget")
        self.assertEqual(main["ALTAppGroups"], ["group.com.SideStore.SideStore.TEAM123456"])
        self.assertEqual(widget["ALTAppGroups"], ["group.com.SideStore.SideStore.TEAM123456"])
        self.assertEqual(main["ALTCertificateID"], "SERIAL123456")
        cert, _ = p12.open_p12(out["Payload/SideStore.app/ALTCertificate.p12"], "MACHINE-ID")
        self.assertEqual(cert, self.cert.der)

    def test_altstore_gets_its_device_and_the_sealed_pairing(self):
        _, _, out = self.sign([("Payload/AltStore.app/Info.plist", info("com.rileytestut.AltStore", "AltStore"), 0o644),
                               ("Payload/AltStore.app/AltStore", macho(0x8000), 0o755)])
        main = plistlib.loads(out["Payload/AltStore.app/Info.plist"])
        self.assertEqual(main["ALTDeviceID"], "00008140-TEST")
        sealed = out["Payload/AltStore.app/ALTPairingFile.dat"]
        opened = AESGCM(hashlib.sha256(b"MACHINE-ID").digest()).decrypt(sealed[:12], sealed[12:], None)
        self.assertEqual(opened, self.record.remote_only_xml())

    def test_livecontainer_with_sidestore_inside(self):
        prepared, fake, out = self.sign([
            ("Payload/LiveContainer.app/Info.plist", info("com.kdt.livecontainer", "LiveContainer"), 0o644),
            ("Payload/LiveContainer.app/LiveContainer", macho(0x8000), 0o755),
            ("Payload/LiveContainer.app/Frameworks/SideStore.framework/Info.plist",
             info("com.SideStore.SideStore", "SideStore"), 0o644),
            ("Payload/LiveContainer.app/Frameworks/SideStore.framework/SideStore", macho(0x8000), 0o755)])
        self.assertEqual(prepared.build, catalog.LIVECONTAINER)
        self.assertEqual(prepared.sidestore_executable, "Payload/LiveContainer.app/Frameworks/SideStore.framework/SideStore")
        self.assertIn(("group_id", "group.com.SideStore.SideStore.TEAM123456"), fake.calls)
        fw = plistlib.loads(out["Payload/LiveContainer.app/Frameworks/SideStore.framework/Info.plist"])
        self.assertEqual(fw["ALTCertificateID"], "SERIAL123456")
        self.assertIn("Payload/LiveContainer.app/Frameworks/SideStore.framework/ALTCertificate.p12", out)
        self.assertNotIn("ALTCertificateID", plistlib.loads(out["Payload/LiveContainer.app/Info.plist"]))

    def test_madeira_needs_increased_memory_and_no_group(self):
        files = [("Payload/Madeira.app/Info.plist", info("com.willfaust.madeora", "Madeira"), 0o644),
                 ("Payload/Madeira.app/Madeira", macho(0x8000), 0o755)]
        _, fake, _ = self.sign(files)
        self.assertIn(("add_capability", "com.willfaust.madeora.TEAM123456", "INCREASED_MEMORY_LIMIT"), fake.calls)
        self.assertFalse(any(c[0] == "group_id" for c in fake.calls))
        with self.assertRaises(install.InstallError) as e:
            self.sign(files, refuse_memory=True)
        self.assertIn("Increased Memory Limit", str(e.exception))
        # Another app goes on without it.
        prepared, _, _ = self.sign([("Payload/A.app/Info.plist", info("com.example.a", "A"), 0o644),
                                    ("Payload/A.app/A", macho(0x8000), 0o755)], refuse_memory=True)
        self.assertEqual(prepared.bundle_id, "com.example.a.TEAM123456")

    def test_a_free_team_out_of_app_ids(self):
        full = [portal.AppId(str(n), "com.x%d.TEAM123456" % n, "X", {}, 1900000000 + n) for n in range(10)]
        with self.assertRaises(install.InstallError) as e:
            self.sign([("Payload/A.app/Info.plist", info("com.example.a", "A"), 0o644),
                       ("Payload/A.app/A", macho(0x8000), 0o755)], app_ids=full)
        self.assertIn("all 10 App IDs", str(e.exception))
        self.assertIsNotNone(app_mod.sign_failure(e.exception).guide)
        sh = install.Shared(self.cert, full[:7])
        team = portal.Team("TEAM123456", "Test", "", True)
        self.assertEqual(install.app_id_cost(sh, "com.example.a", team), (1, 3, 1900000000))
        self.assertIsNone(install.app_id_cost(sh, "com.x1", team))
        self.assertIsNone(install.app_id_cost(sh, "com.example.a", portal.Team("T", "", "", False)))


# ---------------------------------------------------------------- handoff

class Afc:
    """An app's container in memory, as house_arrest vends it."""

    def __init__(self, files):
        self.files = files

    def mkdir(self, path):
        pass

    def remove(self, path):
        self.files.pop(path, None)

    def write_file(self, path, f, total, progress=None):
        self.files[path] = f.read(total)

    def read_file(self, path, limit):
        if path not in self.files:
            raise services.ServiceError("AFC error 8")
        return self.files[path]

    def close(self):
        pass


def sign_in():
    return handoff.SignIn("a@b.c", "000123-45-6789", "ABCDE12345", "tok", 1900000000, b"\x01\x02\x03", "MACHINE-ID",
                          bytes([7] * 16), bytes([9] * 40), ["https://ani.example", "http://insecure.example"])


class Handoff(unittest.TestCase):
    def setUp(self):
        self.containers = {}
        self.vend = services.app_container
        services.app_container = lambda session, bid, documents: Afc(self.containers.setdefault((bid, documents), {}))

    def tearDown(self):
        services.app_container = self.vend

    def test_sidestore_gets_its_certificate_and_its_anisette(self):
        j = json.loads(handoff.account_config(sign_in()))
        self.assertEqual((j["version"], j["certificateData"], j["certificatePassword"]), ("2.0", "AQID", "MACHINE-ID"))
        self.assertEqual(base64.b64decode(j["anisetteIdentifier"]), bytes([7] * 16))
        self.assertNotIn("password", j)
        prefs = {"menuAnisetteURL": "https://ani.sidestore.io",
                 "customAnisetteClientInfo": "<MacBookPro18,3> <macOS;26.6;25F84>"}
        self.assertEqual(len(handoff.sidestore_anisette(prefs)), 4)
        self.assertEqual(prefs["menuAnisetteURL"], handoff.SIDESTORE_SERVER)
        self.assertEqual(handoff.sidestore_anisette(prefs), [], "a second pass changes nothing")
        self.assertTrue(handoff.keeps_client_info("<MacBookPro16,1> <Mac OS X;10.15.7;19H2>"))
        self.assertFalse(handoff.keeps_client_info("<MacBookPro13,3> <Mac OS X;10.12.6;16G29>"))

    def test_madeira_gets_only_https_servers(self):
        d = handoff.madeira_signing(sign_in())
        self.assertEqual(d["teamID"], "ABCDE12345")
        self.assertEqual(len(d["anisetteIdentifier"]), 16)
        self.assertEqual(d["anisetteServers"], ["https://ani.example"])
        self.assertEqual(d["tokenExpires"], datetime.datetime(2030, 3, 17, 17, 46, 40))
        plistlib.dumps(d, fmt=plistlib.FMT_XML)
        insecure = sign_in()
        insecure.anisette_servers.reverse()
        self.assertIsNone(handoff.madeira_signing(insecure), "the server in use must be https")

    def test_apps_are_matched_by_name_and_stikdebug_by_bundle(self):
        app = lambda bid, name: {"CFBundleIdentifier": bid, "CFBundleDisplayName": name}
        apps = [app("com.SideStore.SideStore.T", "SideStore"), app("com.stik.stikdebug.T", "StikDebug"),
                app("com.example.x", "Feather"), app("com.other", "Notes")]
        self.assertEqual([t.name for t, _, _ in handoff.match_targets(apps)], ["SideStore", "Feather", "StikDebug (Sideloaded)"])
        self.assertEqual(handoff.vended("Documents/pairingFile.plist", False), "/pairingFile.plist")
        self.assertIsNone(handoff.vended("Library/x.plist", False))

    def test_sidestore_hand_over(self):
        rec = record()
        signed = handoff.Signed({})
        handed = handoff.hand_over(None, catalog.SIDESTORE, "com.SideStore.SideStore.T", rec, signed, sign_in())
        files = self.containers[("com.SideStore.SideStore.T", False)]
        rp = rec.remote_only_xml()
        self.assertEqual(files["/Documents/ALTPairingFile.mobiledevicepairing"], rp)
        self.assertEqual(files["/Documents/PairingFile_RemoteRP.plist"], rp)
        prefs = plistlib.loads(files["/Library/Preferences/com.SideStore.SideStore.T.plist"])
        self.assertEqual((prefs["isPairingReset"], prefs["activePairingProtocol"]), (False, "rppairing"))
        self.assertEqual(prefs["menuAnisetteURL"], handoff.SIDESTORE_SERVER)
        self.assertEqual(json.loads(files["/Documents/Account.sideconf"])["email"], "a@b.c")
        self.assertTrue(handed.pairing and handed.certificate)

    def test_livecontainer_and_a_prompting_sidestore(self):
        src = os.path.join(scratch("lc"), "lc.ipa")
        make_ipa(src, [("Payload/L.app/Frameworks/SideStore.framework/SideStore", b"..acctFileChecksum..", 0o755)])
        signed = handoff.Signed({}, src, "Payload/L.app/Frameworks/SideStore.framework/SideStore")
        self.assertTrue(signed.executable_contains(handoff.PROMPTING_IMPORTER))
        handed = handoff.hand_over(None, catalog.LIVECONTAINER, "com.kdt.livecontainer.T", record(), signed, sign_in())
        files = self.containers[("com.kdt.livecontainer.T", False)]
        self.assertIn("/Documents/SideStore/Documents/PairingFile_RemoteRP.plist", files)
        self.assertIn("/Documents/SideStore/Library/Preferences/com.SideStore.SideStore.plist", files)
        self.assertNotIn("/Documents/SideStore/Documents/Account.sideconf", files)
        self.assertFalse(handed.certificate)
        self.assertEqual(handed.notes, ["This SideStore signs itself at its first sign-in."])

    def test_sideinstaller_madeira_and_altstore(self):
        rec = record()
        handoff.hand_over(None, catalog.SIDEINSTALLER, "com.frizzlem.sideinstaller.T", rec, handoff.Signed({}))
        files = self.containers[("com.frizzlem.sideinstaller.T", False)]
        self.assertEqual(files["/Library/Application Support/rp_pairing_file.plist"], rec.remote_only_xml())
        self.assertEqual(plistlib.loads(files["/Library/Preferences/com.frizzlem.sideinstaller.T.plist"])
                         ["importedPairingFileName"], "siboot.plist")
        handed = handoff.hand_over(None, catalog.MADEIRA, "com.willfaust.madeora.T", rec,
                                   handoff.Signed({handoff.MADEIRA_SIGNING_KEY: 1}), sign_in())
        files = self.containers[("com.willfaust.madeora.T", False)]
        self.assertIn("/Documents/StikJIT/pairingFile.plist", files)
        account = plistlib.loads(files["/Library/Application Support/SigningAccount.plist"])
        self.assertEqual(account["token"], "tok")
        self.assertTrue(handed.sign_in)
        handed = handoff.hand_over(None, catalog.MADEIRA, "com.willfaust.madeora.U", rec, handoff.Signed({}), sign_in())
        self.assertEqual(handed.notes, ["This Madeira can't refresh itself. Refresh it from My apps."])
        handoff.hand_over(None, catalog.ALTSTORE, "com.rileytestut.AltStore.T", rec, handoff.Signed({}))
        self.assertIn("/Documents/ALTPairingFile.plist", self.containers[("com.rileytestut.AltStore.T", False)])


# ---------------------------------------------------------------- sources

SRC = {"url": "https://s", "name": "S", "error": ""}


class Sources(unittest.TestCase):
    def test_parses_versions_and_legacy(self):
        doc = {"name": "Demo", "apps": [
            {"name": "A", "bundleIdentifier": "a.b", "versions": [{"version": "2", "downloadURL": "https://x/a.ipa", "size": 5}]},
            {"name": "B", "bundleIdentifier": "c.d", "version": "1", "downloadURL": "https://x/b.ipa"},
            {"name": "C", "bundleIdentifier": ""}]}
        name, apps = sources.parse_source(doc, SRC)
        self.assertEqual(name, "Demo")
        self.assertEqual(len(apps), 2)
        self.assertEqual(apps[0]["versions"][0]["version"], "2")
        self.assertEqual(apps[1]["versions"][0]["url"], "https://x/b.ipa")

    def test_beta_tracks(self):
        doc = {"apps": [{"name": "S", "bundleIdentifier": "s",
                         "versions": [{"version": "0.6.4", "downloadURL": "https://x/s.ipa"}],
                         "releaseChannels": [
                             {"track": "nightly", "releases": [{"version": "0.7.0-2", "downloadURL": "https://x/n.ipa"}]},
                             {"track": "Alpha", "releases": [{"version": "0.7.0-1", "downloadURL": "https://x/a.ipa"}]},
                             {"track": "stable", "releases": [{"version": "0.6.4", "downloadURL": "https://x/s.ipa"}]},
                             {"track": "empty", "releases": []}]},
                        {"name": "T", "bundleIdentifier": "t", "releaseChannels": [
                            {"track": "stable", "releases": [{"version": "1", "downloadURL": "https://x/t.ipa"}]}]}]}
        _, apps = sources.parse_source(doc, SRC)
        self.assertEqual([(v["channel"], v["version"]) for v in apps[0]["versions"]],
                         [("", "0.6.4"), ("nightly", "0.7.0-2"), ("alpha", "0.7.0-1")])
        self.assertTrue(not apps[0]["versions"][0]["warning"] and apps[0]["versions"][1]["warning"])
        self.assertEqual(apps[1]["versions"][0]["channel"], "")

    def test_screenshots_in_every_format(self):
        doc = {"apps": [
            {"name": "A", "bundleIdentifier": "a", "downloadURL": "https://x/a.ipa",
             "screenshots": ["https://s/1.png", {"imageURL": "https://s/2.png", "width": 1, "height": 2}]},
            {"name": "B", "bundleIdentifier": "b", "downloadURL": "https://x/b.ipa",
             "screenshots": {"ipad": [{"imageURL": "https://s/pad.png"}], "iphone": ["https://s/phone.png"]}},
            {"name": "C", "bundleIdentifier": "c", "downloadURL": "https://x/c.ipa", "category": "Games",
             "screenshotURLs": ["https://s/old.png", "file:///etc/passwd"]}]}
        _, apps = sources.parse_source(doc, SRC)
        self.assertEqual(apps[0]["screenshots"], ["https://s/1.png", "https://s/2.png"])
        self.assertEqual(apps[1]["screenshots"], ["https://s/phone.png", "https://s/pad.png"])
        self.assertEqual((apps[2]["screenshots"], apps[2]["category"]), (["https://s/old.png"], "games"))

    def test_a_lost_connection_is_tried_again(self):
        listener = socket.create_server(("127.0.0.1", 0))
        port = listener.getsockname()[1]

        def serve():
            first, _ = listener.accept()
            first.close()
            second, _ = listener.accept()
            second.recv(1024)
            second.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            second.close()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        started = time.monotonic()
        r = sources.get(http_mod.Client(timeout=10), "http://127.0.0.1:%d/apps.json" % port, "application/json")
        self.assertEqual(r.status, 200)
        self.assertGreaterEqual(time.monotonic() - started, 1)
        t.join(5)
        listener.close()
        closed = socket.create_server(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        with self.assertRaises(http_mod.HttpError) as e:
            sources.get(http_mod.Client(timeout=10), "http://127.0.0.1:%d/" % port, "application/json")
        self.assertIn("refused", str(e.exception))

    def test_frizzlems_source_comes_first_and_stays(self):
        sources.save_sources([{"url": "https://other", "name": "Other"}, {"url": sources.BUILT_IN, "name": "x"}])
        listed = sources.sources()
        self.assertEqual([s["url"] for s in listed], [sources.BUILT_IN, "https://other"])
        self.assertEqual([s["name"] for s in sources.suggested(listed)], ["SideStore", "AltStore", "LiveContainer + SideStore"])


# ---------------------------------------------------------------- the page

class Page(unittest.TestCase):
    def test_loopback_page_does_not_require_dns(self):
        with patch("socket.getfqdn", side_effect=AssertionError("DNS must not be used")):
            server = web.Server(("127.0.0.1", 0), web.Handler)
        try:
            self.assertEqual(server.server_name, "127.0.0.1")
            self.assertGreater(server.server_port, 0)
        finally:
            server.server_close()

    @classmethod
    def setUpClass(cls):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            os.environ["SIBOOT_DEVICE"] = "127.0.0.1:%d" % s.getsockname()[1]   # no iPhone, no network
        cls.app = app_mod.App()
        cls.key = os.urandom(16).hex()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            cls.port = s.getsockname()[1]
        cls.quits = []
        cls.web = web.Web(cls.app, cls.port, cls.key, lambda: cls.quits.append(1))
        cls.web.start()

    @classmethod
    def tearDownClass(cls):
        cls.web.stop()
        os.environ.pop("SIBOOT_DEVICE", None)

    def request(self, method, path, body=None, headers=None):
        c = http_mod.Client(timeout=10, fresh=True)
        r = c.request(method, "http://127.0.0.1:%d%s" % (self.port, path), headers=headers or {}, body=body, follow=False)
        return r.status, r.headers, r.read()

    def action(self, **r):
        _, _, body = self.request("POST", "/%s/api/action" % self.key, json.dumps(r).encode(),
                                  {"Content-Type": "application/json", "Origin": "http://127.0.0.1:%d" % self.port})
        return json.loads(body)

    def test_sidestores_answer_is_read(self):
        data = bytes(i * 7 % 256 for i in range(300))
        b64 = base64.b64encode(data).decode()
        encoded = b64.replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
        self.assertEqual(web.certificate_link("data=%s&password=A1&B2" % encoded), (data, "A1&B2"))
        self.assertEqual(web.certificate_link("data=" + b64), (data, ""))
        self.assertIsNone(web.certificate_link("password=x"))
        self.assertIsNone(web.certificate_link("data=%%%"))
        self.assertEqual(web.percent_decode("a%2Bb%zz%4"), b"a+b%zz%4")

    def test_the_page_sets_text_never_markup(self):
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        for risky in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(risky, page)
        for name in web.ART:
            with open(os.path.join(helpers.ROOT, "siboot", "assets", name + ".png"), "rb") as f:
                self.assertTrue(f.read(4) == b"\x89PNG", name)
            self.assertIn(name, page, "%s is unused" % name)

    def test_the_key_the_host_and_the_origin(self):
        status, headers, page = self.request("GET", "/%s/" % self.key)
        self.assertEqual(status, 200)
        self.assertIn(b"siboot", page)
        self.assertIn("frame-ancestors 'none'", headers.get("Content-Security-Policy"))
        self.assertEqual(self.request("GET", "/%s" % self.key)[0], 301)
        self.assertEqual(self.request("GET", "/%s/" % ("0" * 32))[0], 404)
        with socket.create_connection(("127.0.0.1", self.port)) as s:      # a name that isn't the loopback's
            s.sendall(("GET /%s/ HTTP/1.0\r\nHost: evil.example:%d\r\n\r\n" % (self.key, self.port)).encode())
            self.assertTrue(s.recv(64).startswith(b"HTTP/1.0 403"))
        self.assertEqual(self.request("POST", "/%s/api/action" % self.key, b'{"action":"check"}',
                                      {"Content-Type": "application/json", "Origin": "https://evil.example"})[0], 403)
        self.assertEqual(self.request("POST", "/%s/api/action" % self.key, b'{"action":"check"}',
                                      {"Content-Type": "text/plain"})[0], 404)
        self.assertEqual(self.request("GET", "/%s/assets/SibootLogo.png" % self.key)[2][:4], b"\x89PNG")
        self.assertEqual(self.request("GET", "/%s/assets/../web.py" % self.key)[0], 404)
        ping = json.loads(self.request("GET", "/%s/api/ping" % self.key)[2])
        self.assertTrue(ping["siboot"] is True and ping["boot"] == app_mod.boot_id())

    def test_the_state_never_carries_a_password(self):
        s = json.loads(self.request("GET", "/%s/api/state" % self.key)[2])
        for k in ("device", "account", "choice", "builds", "run", "installed", "downloads", "anisette_servers"):
            self.assertIn(k, s)
        self.assertEqual([b["key"] for b in s["builds"]], list(catalog.ALL))
        self.assertEqual(len(s["run"]["steps"]), 8)

    def test_actions(self):
        self.assertEqual(self.action(action="nope")["ok"], False)
        self.assertEqual(self.action(action="open_url", url="file:///etc/passwd"),
                         {"ok": False, "message": "siboot doesn't open that link."})
        self.assertEqual(self.action(action="choose", build="sidestore", channel="nightly"), {"ok": True})
        self.assertEqual(self.app.snapshot()["choice"]["channel"], "nightly")
        self.assertEqual(self.action(action="choose", build="altstore", channel="nightly"), {"ok": True})
        self.assertEqual(self.app.snapshot()["choice"], {"build": "altstore", "channel": "stable", "version": None})
        # The install waits at its start, so the second finds siboot busy
        # however soon the first would fail (no iPhone here; after the other
        # tests, before the second request).
        go, first = threading.Event(), self.app.install_run

        def held(c, custom):
            go.wait(10)
            return first(c, custom)
        self.app.install_run = held
        try:
            r = self.action(action="install")
            self.assertTrue(r["ok"])
            r = self.action(action="install")
            self.assertEqual(r, {"ok": False, "message": app_mod.BUSY})
            self.action(action="cancel")
            self.assertEqual(self.app.snapshot()["run"]["error"], "Install cancelled.")
        finally:
            go.set()
            del self.app.install_run
        for _ in range(100):
            if not self.app.busy():
                break
            time.sleep(0.1)
        self.assertEqual(self.action(action="save_file", name="../evil.sh", data="AAAA")["ok"], False)
        saved = self.action(action="save_file", name="rp_pairing_file.plist", data=base64.b64encode(b"<plist/>").decode())
        self.assertTrue(saved["ok"])
        with open(os.path.join(state.exports(), "rp_pairing_file.plist"), "rb") as f:
            self.assertEqual(f.read(), b"<plist/>")

    def test_an_ipa_from_files(self):
        url = "/%s/api/upload" % self.key
        o = {"Origin": "http://127.0.0.1:%d" % self.port, "Content-Type": "application/octet-stream"}
        r = json.loads(self.request("POST", url, b"not a zip at all", o)[2])
        self.assertEqual(r, {"ok": False, "message": "That file isn't an IPA."})
        r = json.loads(self.request("POST", url, ipa_bytes("com.SideStore.SideStore"), o)[2])
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["custom"]["bundle_id"], r["custom"]["recognized"]), ("com.SideStore.SideStore", "sidestore"))
        self.assertEqual(self.app.snapshot()["choice"]["build"], "custom")

    def test_sidestores_certificate_link_answers_with_a_page(self):
        status, _, page = self.request("GET", "/%s/certificate?data=nothing" % self.key)
        self.assertEqual(status, 200)
        self.assertIn(b"Go back to a-Shell", page)
        for _ in range(50):
            if self.app.snapshot()["task"]:
                break
            time.sleep(0.05)
        self.assertEqual(self.app.snapshot()["task"]["error"], "SideStore's answer carried no certificate siboot can read.")
        link = web.sidestore_certificate_link(self.web)
        self.assertTrue(link.startswith("sidestore://certificate?callback_template=http%3A%2F%2F127.0.0.1%3A"))
        self.assertIn("%24%28BASE64_CERT%29", link)


# ---------------------------------------------------------------- the install run

class Session:
    udid, properties = "00008140-TEST", {}

    def close(self):
        pass


class Run(unittest.TestCase):
    """An install through its eight steps: the iPhone, Apple and the download
    stood in for; siboot's popups answered as the page would."""

    def setUp(self):
        self.saved = {}

        def patch(owner, name, value):
            self.saved[(owner, name)] = getattr(owner, name)
            setattr(owner, name, value)

        self.patch = patch
        self.rec = record()
        self.ipa = os.path.join(scratch("dl"), "SideStore.ipa")
        with open(self.ipa, "wb") as f:
            f.write(ipa_bytes("com.SideStore.SideStore"))
        patch(app_mod.session_mod, "route", lambda: None)
        patch(app_mod.flow, "load_record", lambda: self.rec)
        patch(app_mod.App, "device", lambda a: Session())
        patch(app_mod.App, "apple", lambda a: (None, None))
        patch(app_mod.App, "team", lambda a, apple: portal.Team("TEAM123456", "Test", "", True))
        patch(app_mod.App, "sign_in_handoff", lambda a, apple, team, cert: None)
        patch(catalog, "latest", lambda build, channel, ios: catalog.Release("0.6.2", "https://x", "v0.6.2"))
        patch(catalog, "download", lambda build, channel, release, dest, progress: self.ipa)
        cert = portal.DevCert(b"der", None, "SERIAL", "MID")
        patch(install, "shared", lambda ctx: install.Shared(cert, []))
        self.signed = []
        patch(install, "sign", lambda ctx, sh, ipa, build, rec: self.signed.append((ipa, build)) or install.Prepared(
            ipa=ipa, source=ipa, bundle_id="com.SideStore.SideStore.TEAM123456", original_id="com.SideStore.SideStore",
            name="SideStore", version="0.6.2", build=catalog.SIDESTORE, expires=1900000000, cert_serial="SERIAL",
            info={}, executable="Payload/A.app/A", sidestore_executable=None))
        patch(install, "install", lambda session, prepared, status: status("Uploading", 50))
        self.handed = []
        patch(handoff, "hand_over", lambda *a: self.handed.append(a[1:3]) or handoff.Handed())
        install.save([])

    def tearDown(self):
        for (owner, name), value in self.saved.items():
            setattr(owner, name, value)

    def wait(self, siboot, cond, what):
        for _ in range(200):
            if cond(siboot.snapshot()):
                return
            time.sleep(0.05)
        self.fail("timed out: " + what)

    def test_sidestore_through_eight_steps(self):
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        run = siboot.snapshot()["run"]
        self.assertEqual(run["error"], "")
        self.assertEqual([s["state"] for s in run["steps"]], ["done"] * 8)
        self.assertEqual(run["done"], {"title": "SideStore is installed", "notes": [], "trust": True,
                                       "open": "sidestore://", "lc_certificate": None})
        self.assertEqual(self.signed, [(self.ipa, catalog.SIDESTORE)])
        self.assertEqual(self.handed, [(catalog.SIDESTORE, "com.SideStore.SideStore.TEAM123456")])
        kept = install.installed()
        self.assertEqual([(e.bundle_id, e.build, e.ipa, e.cert_serial) for e in kept],
                         [("com.SideStore.SideStore.TEAM123456", "sidestore", self.ipa, "SERIAL")])
        self.assertFalse(siboot.busy())

    def test_where_github_is_blocked_the_ipa_comes_first(self):
        routes = iter([app_mod.session_mod.NO_VPN, None])
        self.patch(app_mod.session_mod, "route", lambda: next(routes))
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        self.wait(siboot, lambda s: s["question"], "Connect LocalDevVPN")
        s = siboot.snapshot()
        self.assertEqual((s["question"]["kind"], s["question"]["title"]), ("guide", "Connect LocalDevVPN"))
        steps = {x["key"]: x["state"] for x in s["run"]["steps"]}
        self.assertEqual((steps["network"], steps["download"]), ("waiting", "done"))
        siboot.answer(s["question"]["id"], True)
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        self.assertEqual(siboot.snapshot()["run"]["error"], "")

    def test_a_download_that_breaks_before_localdevvpn_is_tried_again(self):
        routes = iter([app_mod.session_mod.NO_VPN, None])
        self.patch(app_mod.session_mod, "route", lambda: next(routes))
        tries = []

        def download(build, channel, release, dest, progress):
            tries.append(dest)
            if len(tries) == 1:
                raise catalog.CatalogError("The download broke off: reset")
            return self.ipa

        self.patch(catalog, "download", download)
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        self.wait(siboot, lambda s: s["question"], "Connect LocalDevVPN")
        s = siboot.snapshot()
        self.assertEqual({x["key"]: x["state"] for x in s["run"]["steps"]}["download"], "pending")
        siboot.answer(s["question"]["id"], True)
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        self.assertEqual((siboot.snapshot()["run"]["error"], len(tries)), ("", 2))

    def test_a_custom_ipa_asks_for_an_app_id_and_is_kept_by_its_name(self):
        siboot = app_mod.App()
        d = catalog.downloads_dir()
        os.makedirs(d, exist_ok=True)
        custom = os.path.join(d, "Custom.ipa")
        with open(custom, "wb") as f:
            f.write(ipa_bytes("com.example.mine"))
        siboot.set_custom(custom)
        self.patch(install, "sign", lambda ctx, sh, ipa, build, rec: install.Prepared(
            ipa=ipa, source=ipa, bundle_id="com.example.mine.TEAM123456", original_id="com.example.mine", name="A",
            version="1.0", build=None, expires=0, cert_serial="SERIAL", info={}, executable="", sidestore_executable=None))
        siboot.start_install()
        self.wait(siboot, lambda s: s["question"], "the App ID question")
        q = siboot.snapshot()["question"]
        self.assertEqual((q["kind"], q["title"], q["button"]), ("confirm", "Use an App ID?", "Install"))
        self.assertIn("uses 1 of your 10 App IDs left this week", q["message"])
        siboot.answer(q["id"], True)
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        run = siboot.snapshot()["run"]
        self.assertEqual((run["error"], run["done"]["title"], run["done"]["open"]), ("", "A is installed", None))
        kept = os.path.join(d, "Custom (com.example.mine).ipa")
        self.assertTrue(os.path.isfile(kept) and not os.path.exists(custom))
        self.assertEqual(install.installed()[0].ipa, kept)
        self.assertEqual(siboot.snapshot()["custom"]["path"], kept)
        self.assertIn("A", [x["name"] for x in siboot.snapshot()["downloads"]])
        self.assertEqual(self.handed, [])

    def test_cancel_while_a_popup_waits(self):
        self.patch(app_mod.App, "apple", lambda a: a.ask("signin", "Sign in") or (_ for _ in ()).throw(
            app_mod.Cancelled("Sign-in cancelled.")))
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        self.wait(siboot, lambda s: s["question"], "the sign-in popup")
        siboot.cancel_install()
        run = siboot.snapshot()["run"]
        self.assertEqual((run["running"], run["error"]), (False, "Install cancelled."))
        self.assertEqual({s["key"]: s["state"] for s in run["steps"]}["signin"], "pending")
        for _ in range(100):
            if not siboot.busy():
                break
            time.sleep(0.05)
        self.assertFalse(siboot.busy())
        self.assertEqual(siboot.snapshot()["run"]["error"], "Install cancelled.")
        self.assertEqual(self.signed, [])

    def test_a_shell_mini_is_named_as_the_iphone_names_it(self):
        from siboot import ashell, main
        saved = os.environ.get("APPNAME")
        try:
            os.environ["APPNAME"] = "a-Shell-mini"
            self.assertEqual(ashell.app_name(), "a-Shell mini")
            self.assertEqual(app_mod.App().snapshot()["app_name"], "a-Shell mini")
            lines = main.checklist()
            self.assertIn("   (when a-Shell mini asks)", lines)
            self.assertTrue(all(len(l) <= main.COLUMNS for l in lines), lines)
            os.environ["APPNAME"] = "a-Shell"
            self.assertEqual(ashell.app_name(), "a-Shell")
        finally:
            if saved is None:
                os.environ.pop("APPNAME", None)
            else:
                os.environ["APPNAME"] = saved

    def test_steps_and_guides(self):
        steps = app_mod.steps_for(catalog.SIDESTORE)
        self.assertEqual((len(steps), steps[4]["title"], steps[6]["title"]), (8, "Download SideStore", "Install SideStore"))
        self.assertEqual(app_mod.steps_for(catalog.CUSTOM)[4]["title"], "Use your imported IPA")
        self.assertEqual(app_mod.steps_for(catalog.LIVECONTAINER)[4]["title"], "Download SS + LiveContainer")
        self.assertEqual(app_mod.sign_failure(Exception("Your Apple ID has used all 10 App IDs")).guide["title"], "Out of App IDs")
        self.assertIsNotNone(app_mod.sign_failure(Exception("Apple refused: developer error 2160")).guide)
        self.assertIsNone(app_mod.sign_failure(Exception("something else")).guide)
        self.assertEqual(app_mod.livecontainer_certificate_url(b"\xfb\xff", "a b"),
                         "livecontainer://certificate?cert=%2B%2F8%3D&password=a%20b")


class Tools(unittest.TestCase):
    """The tools' tasks with the iPhone and Apple stood in for: My apps'
    refresh (a new profile, or signed again), the app list and its days,
    SideStore's certificate, the pairing written into apps, Developer Mode."""

    @classmethod
    def setUpClass(cls):
        ident, _, _ = identity()
        cls.cert = portal.DevCert(ident.leaf, ident.key, "SERIAL", "MID")

    def setUp(self):
        self.saved = {}

        def patch(owner, name, value):
            self.saved[(owner, name)] = getattr(owner, name)
            setattr(owner, name, value)

        self.patch = patch
        self.fake = FakePortal(self.cert)
        self.fake.app_ids = lambda team: [portal.AppId("A1", "com.example.quick.TEAM123456", "Quick", {}, 0)]
        self.fake.teams = lambda: [portal.Team("TEAM123456", "Test", "", True)]
        patch(app_mod.App, "device", lambda a: Session())
        patch(app_mod.App, "apple", lambda a: (None, None))
        patch(app_mod.App, "portal", lambda a, apple: self.fake)
        patch(app_mod.App, "team", lambda a, apple: portal.Team("TEAM123456", "Test", "", True))
        patch(install, "shared", lambda ctx: install.Shared(self.cert, ctx.portal.app_ids("TEAM123456")))
        self.on_device = ["com.example.quick.TEAM123456", "com.example.slow.TEAM123456"]
        patch(services, "installed_apps", lambda s: [
            {"CFBundleIdentifier": b, "CFBundleDisplayName": b.split(".")[2].title(), "ProfileValidated": True,
             "SignerIdentity": "Apple Development: Test", "Entitlements": {"application-identifier": "TEAM123456." + b,
                                                                            "get-task-allow": True}}
            for b in self.on_device] + [{"CFBundleIdentifier": "com.apple.store", "ProfileValidated": False}])
        self.profiles = []
        patch(services, "install_profile", lambda s, profile: self.profiles.append(profile))
        patch(services, "profiles", lambda s: [self.fake.profile("TEAM123456", portal.AppId(
            "A1", "com.example.quick.TEAM123456", "Q", {}, 0))])
        self.signed = []
        patch(install, "sign", lambda ctx, sh, ipa, build, rec: self.signed.append(ipa) or install.Prepared(
            ipa=ipa, source=ipa, bundle_id="com.example.slow.TEAM123456", original_id="com.example.slow", name="Slow",
            version="1", build=None, expires=1900000000, cert_serial="SERIAL", info={}, executable="",
            sidestore_executable=None))
        patch(install, "install", lambda session, prepared, status: None)
        ipa = os.path.join(scratch("kept"), "slow.ipa")
        with open(ipa, "wb") as f:
            f.write(b"PK")
        entry = lambda b, serial, path="": install.Installed(bundle_id=b, original_id=b.rsplit(".", 1)[0],
                                                             name=b.split(".")[2].title(), ipa=path, team="TEAM123456",
                                                             cert_serial=serial)
        install.save([entry("com.example.quick.TEAM123456", "SERIAL"), entry("com.example.slow.TEAM123456", "OLD", ipa),
                      entry("com.example.gone.TEAM123456", "SERIAL")])

    def tearDown(self):
        for (owner, name), value in self.saved.items():
            setattr(owner, name, value)

    def task(self, siboot, tool, job):
        self.assertTrue(siboot.spawn_task(tool, "t", job))
        for _ in range(200):
            t = siboot.snapshot()["task"]
            if t and not t["running"]:
                return t
            time.sleep(0.05)
        self.fail("the task didn't end")

    def test_refresh_all(self):
        siboot = app_mod.App()
        t = self.task(siboot, "apps", lambda a: a.refresh())
        self.assertEqual((t["error"], t["result"]), ("", "Refreshed Quick, Slow."))
        self.assertEqual(len(self.profiles), 1, "the quick refresh: a new profile, nothing signed")
        self.assertEqual(len(self.signed), 1, "the other one signed again from its IPA")
        kept = {e.bundle_id: e for e in install.installed()}
        self.assertNotIn("com.example.gone.TEAM123456", kept, "an app gone from the iPhone is forgotten")
        self.assertEqual(kept["com.example.quick.TEAM123456"].expires, 1893553445)
        self.assertEqual(kept["com.example.slow.TEAM123456"].cert_serial, "SERIAL")
        apps = {a["bundle_id"]: a for a in siboot.snapshot()["apps"]}
        self.assertEqual(sorted(apps), ["com.example.quick.TEAM123456", "com.example.slow.TEAM123456"])
        self.assertEqual(apps["com.example.quick.TEAM123456"]["expires"], 1893553445)
        self.assertTrue(apps["com.example.quick.TEAM123456"]["by_siboot"])

    def command(self, *argv):
        """`siboot …` as typed: (its answer, what it printed)."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main.main(list(argv))
        return code, out.getvalue()

    def test_siboot_refresh_without_siboot_running(self):
        """A Shortcut's `siboot refresh` with no siboot running: refreshed
        without the page, answered in one line."""
        try:
            os.remove(state.path("running"))
        except OSError:
            pass
        self.assertEqual(self.command("refresh"), (0, "Refreshed Quick, Slow.\n"))
        self.assertEqual(self.command("refresh", "com.example.quick.TEAM123456"), (0, "Refreshed Quick.\n"))
        self.assertEqual(self.command("refresh", "com.not.mine")[0], 1)
        self.assertEqual(self.command("refresh", "a", "b")[0], 2)

    def test_siboot_refresh_stops_at_a_question(self):
        """What only the page can answer (here, which team) is cancelled and said."""
        try:
            os.remove(state.path("running"))
        except OSError:
            pass

        def team(a, apple):
            a.choose("Which team signs?", "", ["One", "Two"])
            raise app_mod.Cancelled("Cancelled.")

        self.patch(app_mod.App, "team", team)
        self.assertEqual(self.command("refresh"), (1, "Can't refresh: Which team signs? needs an answer on siboot's "
                                                      "page. Type siboot, then refresh from My apps.\n"))

    def test_siboot_refresh_asks_the_running_siboot(self):
        """With siboot running (another window), that one refreshes; the
        command follows it to its answer."""
        siboot = app_mod.App()
        key = os.urandom(16).hex()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        server = web.Web(siboot, port, key, lambda: None)
        server.start()
        try:
            main.Running(port, key).save()
            self.assertEqual(self.command("refresh", "com.example.quick.TEAM123456"), (0, "Refreshed Quick.\n"))
            self.assertEqual(siboot.snapshot()["task"]["result"], "Refreshed Quick.")
            # Typed in siboot's own window: the same refresh, answered there too.
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                main.refresh_typed(siboot, main.Running(port, key), ["siboot", "refresh"])
                for _ in range(100):
                    if out.getvalue():
                        break
                    time.sleep(0.05)
            self.assertIn(out.getvalue(), ("Refreshed Quick, Slow.\n", "Refreshed Slow, Quick.\n"))
        finally:
            server.stop()
            os.remove(state.path("running"))

    def test_one_app_without_its_ipa(self):
        os.remove(install.installed()[1].ipa)
        siboot = app_mod.App()
        t = self.task(siboot, "apps", lambda a: a.refresh("com.example.slow.TEAM123456"))
        self.assertEqual(t["error"], "Refreshed 0 of 1. Slow: Slow: its IPA is gone; install it again from the Install tab")
        t = self.task(siboot, "apps", lambda a: a.refresh("com.not.mine"))
        self.assertIn("siboot didn't install this app", t["error"])

    def test_sidestores_certificate(self):
        password = "pw"
        data = p12.pkcs12(self.cert.der, self.cert.key, password, "SideStore")
        self.fake.certificate_list = lambda team, key=None: [portal.CertSummary("SERIALX", "SideStore", 0, True)]
        self.fake.certificate_with_key = lambda team, key: portal.Portal.certificate_with_key(self.fake, team, key)
        self.patch(portal, "signs_with", lambda key: False)
        used = []
        self.patch(portal, "use_key", lambda key: used.append(key))
        siboot = app_mod.App()
        self.assertTrue(siboot.spawn_task("certs", "Checking", lambda a: a.use_certificate(data, password)))
        for _ in range(100):
            q = siboot.snapshot()["question"]
            if q:
                break
            time.sleep(0.05)
        self.assertEqual((q["kind"], q["title"]), ("confirm", "Use SideStore's certificate?"))
        self.assertIn("“SideStore” (…ERIALX). Nothing is revoked.", q["message"])
        siboot.answer(q["id"], True)
        for _ in range(100):
            if not siboot.snapshot()["task"]["running"]:
                break
            time.sleep(0.05)
        self.assertEqual(siboot.snapshot()["task"]["result"], "siboot now signs with “SideStore”.")
        self.assertEqual(len(used), 1)
        with self.assertRaises(app_mod.Failure) as e:
            siboot.use_certificate(data, "wrong")
        self.assertIn("didn't open", str(e.exception))

    def sidestore_answer(self, data, password):
        """use_certificate as the /certificate link runs it: the popup's
        message, then the task's result once it's said yes to."""
        self.fake.certificate_list = lambda team, key=None: [portal.CertSummary("SERIALX", "SideStore", 0, True)]
        self.fake.certificate_with_key = lambda team, key: portal.Portal.certificate_with_key(self.fake, team, key)
        self.patch(portal, "signs_with", lambda key: False)
        self.patch(portal, "use_key", lambda key: None)
        siboot = app_mod.App()
        self.assertTrue(siboot.spawn_task("certs", "Checking", lambda a: a.use_certificate(data, password)))
        q = None
        for _ in range(100):
            q = siboot.snapshot()["question"]
            if q or not siboot.snapshot()["task"]["running"]:
                break
            time.sleep(0.05)
        if q:
            siboot.answer(q["id"], True)
        for _ in range(100):
            if not siboot.snapshot()["task"]["running"]:
                break
            time.sleep(0.05)
        t = siboot.snapshot()["task"]
        return t["result"] or t["error"]

    def test_sidestores_certificate_kept_from_altsign(self):
        """SideInstaller #130: SideStore 0.6.4 sends a certificate kept from
        0.5.x with its machine identifier, while AltSign wrote it with the
        empty password; the team isn't asked for its certificates then."""
        data = p12.pkcs12(self.cert.der, self.cert.key, "", "SideStore")
        self.assertEqual(self.sidestore_answer(data, "3A1F2C4B-MACHINE"), "siboot now signs with “SideStore”.")
        self.assertNotIn("certificates", [c[0] for c in self.fake.calls])

    def test_sidestores_certificate_with_another_certificates_id(self):
        """An archive whose password is the machine identifier (or serial)
        of one of the team's certificates, not the one SideStore sent."""
        for field, value in (("machineId", "OTHER-MACHINE-ID"), ("serialNumber", "5A3C9F01D2E4B6A8")):
            self.fake.listed = [{"machineId": "SENT-ID", "serialNumber": "1111"}, {field: value}]
            data = p12.pkcs12(self.cert.der, self.cert.key, value, "SideStore")
            self.assertEqual(self.sidestore_answer(data, "SENT-ID"), "siboot now signs with “SideStore”.")
        self.fake.listed = [{"machineId": "SENT-ID"}]
        data = p12.pkcs12(self.cert.der, self.cert.key, "nobody's", "SideStore")
        self.assertIn("didn't open", self.sidestore_answer(data, "SENT-ID"))

    def test_pairing_into_apps_and_developer_mode(self):
        self.on_device.append("com.example.feather")
        self.patch(services, "installed_apps", lambda s: [
            {"CFBundleIdentifier": "com.example.feather", "CFBundleDisplayName": "Feather"},
            {"CFBundleIdentifier": "com.other", "CFBundleDisplayName": "Notes"}])
        written = []
        self.patch(handoff, "write_into", lambda s, target, bid, rec: written.append((target.name, bid)))
        self.patch(app_mod.flow, "load_record", lambda: record())
        siboot = app_mod.App()
        t = self.task(siboot, "pairing", lambda a: a.load_targets())
        self.assertEqual(siboot.snapshot()["targets"], [{"target": "Feather", "bundle_id": "com.example.feather",
                                                         "name": "Feather"}])
        t = self.task(siboot, "pairing", lambda a: a.write_pairing())
        self.assertEqual((t["result"], written), ("Written to Feather. Reopen it to use it.",
                                                  [("Feather", "com.example.feather")]))
        asked = []
        self.patch(services, "developer_mode", lambda s: False)
        self.patch(services, "developer_mode_request", lambda s, action: asked.append(action))
        t = self.task(siboot, "settings", lambda a: a.developer_mode(False))
        self.assertEqual((t["result"], asked), ("Developer Mode is now in Settings › Privacy & Security.",
                                                [services.SHOW_DEVELOPER_MODE]))
        t = self.task(siboot, "jit", lambda a: a.load_jit_apps())
        self.assertEqual(siboot.snapshot()["jit_apps"], [])


if __name__ == "__main__":
    unittest.main()
