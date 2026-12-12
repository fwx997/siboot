"""The device connection: BariStore's XPC and JIT unit tests, TLS-PSK
against OpenSSL (both suites), and a stand-in for the device's RemotePairing
service: pair-verify with the saved record, createListener, the TLS-PSK
tunnel, CDTunnel, and the first packet of our TCP stack through it (a SYN to
the RSD port). A host the device does not know is NotPaired.

    python3 -I tests/test_device.py"""

import base64
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import unittest
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402,F401  (a scratch SIBOOT_HOME)
import mock_pairing_device  # noqa: E402
from siboot import crypto  # noqa: E402
from siboot.device import jit, rppairing, session, tls_psk, xpc  # noqa: E402
from siboot.pairing import identity, netinfo, tlv8  # noqa: E402


class Xpc(unittest.TestCase):
    """BariStore's src/device/xpc.rs tests."""

    def test_roundtrip(self):
        v = {"MessageType": "Handshake", "n": 7, "u": uuid.UUID(bytes=bytes([1]) * 16), "ok": True,
             "list": [xpc.I64(-3), b"\x01\x02\x03"], "empty": {}}
        self.assertEqual(xpc.decode_payload(xpc.encode_payload(v)), v)

    def test_file_transfer_is_encoded_as_idevice_does(self):
        out = xpc.encode_payload(xpc.FileTransfer(2, 0x1234))[8:]
        self.assertEqual(out[:4], struct.pack("<I", 0x1A000))
        self.assertEqual(out[4:12], struct.pack("<Q", 2))
        self.assertEqual(out[12:], xpc.encode_payload({"s": 0x1234})[8:])

    def test_ints(self):
        self.assertEqual(xpc.encode_payload(3)[8:12], struct.pack("<I", 0x4000))
        self.assertEqual(xpc.encode_payload(-1)[8:12], struct.pack("<I", 0x3000))
        self.assertEqual(xpc.encode_payload(True)[8:12], struct.pack("<I", 0x2000))


class Jit(unittest.TestCase):
    """BariStore's src/device/jit.rs tests."""

    def test_stop_reply_registers(self):
        stop = "T05thread:1a2b;name:main;00:0100000000000000;01:0040000000000000;10:0100000000000000;20:f0debc9a78563412;"
        self.assertEqual(jit.register(stop, "00"), 1)
        self.assertEqual(jit.register(stop, "01"), 0x4000)
        self.assertEqual(jit.register(stop, "10"), 1)
        self.assertEqual(jit.register(stop, "20"), 0x123456789ABCDEF0)
        self.assertEqual(jit.thread_of(stop), "1a2b")
        self.assertEqual(jit.le_hex(0x1234), "3412000000000000")

    def test_scripts_follow_stikdebug_assignments(self):
        self.assertEqual(jit.script_for("MeloNX"), jit.UNIVERSAL_JS)
        self.assertEqual(jit.script_for("UTM"), jit.LEGACY_JS)
        self.assertEqual(jit.script_for("Delta"), jit.DETACH)
        # Names without case and accents; LiveContainer serves the apps inside it.
        self.assertEqual(jit.script_for("MeloCafé"), jit.UNIVERSAL_JS)
        self.assertEqual(jit.script_for("henge"), jit.UNIVERSAL_JS)
        self.assertEqual(jit.script_for("LiveContainer", "com.kdt.livecontainer.ABCDE12345"), jit.UNIVERSAL_JS)


class FakeGdb:
    """debugserver as the served app sees it: scripted stops, memory with one
    instruction per stop's pc, and every packet siboot sent."""

    def __init__(self, stops, code):
        self.stops, self.code, self.sent = list(stops), code, []

    def command(self, packet, timeout=20):
        self.sent.append(packet)
        if packet == "c":
            return self.stops.pop(0)
        if packet.startswith("m"):
            return self.code[int(packet[1:].split(",")[0], 16)].to_bytes(4, "little").hex()
        if packet.startswith("_M"):
            return "7000000000"
        return "OK"

    def send_raw(self, data):
        self.sent += [p.split("#")[0] for p in data.decode().split("$") if p]

    def response(self, timeout=20):
        return "OK"


def stop(pc, x0=0, x1=0, x16=0, sig="05"):
    r = lambda n, v: "%s:%s;" % (n, jit.le_hex(v))
    return "T%sthread:1a;%s%s%s%s" % (sig, r("00", x0), r("01", x1), r("10", x16), r("20", pc))


BRK = lambda imm: 0xD4200000 | (imm << 5)


class Serve(unittest.TestCase):
    def test_universal(self):
        code = {0x100: BRK(0xF00D), 0x200: BRK(0xF00D), 0x300: 0xD503201F, 0x400: BRK(1), 0x500: BRK(0xF00D)}
        gdb = FakeGdb([stop(0x100, 0, 0x8000, 1),          # a region, allocated by debugserver
                       stop(0x200, 0x9000000, 0x4000, 1),  # a region at the app's address
                       stop(0x300, sig="0b"),             # a signal of the app's own
                       stop(0x400),                       # a brk of its own: its SIGTRAP goes back
                       stop(0x500, x16=0)], code)         # detach
        self.assertEqual(jit.serve(gdb, jit.UNIVERSAL_JS), "detached")
        sent = gdb.sent
        self.assertIn("_M8000,rx", sent)
        self.assertIn("M7000000000,1:69", sent)
        self.assertIn("M7000004000,1:69", sent)                   # one byte in each 16 KB page
        self.assertIn("P0=%s;thread:1a;" % jit.le_hex(0x7000000000), sent)
        self.assertIn("M9000000,1:69", sent)
        self.assertIn("vCont;S0b:1a", sent)
        self.assertIn("vCont;S05:1a", sent)
        self.assertNotIn("P20=%s;thread:1a;" % jit.le_hex(0x404), sent)
        self.assertIn("P20=%s;thread:1a;" % jit.le_hex(0x504), sent)

    def test_served_on_its_own_thread(self):
        # JIT's task ends once the app runs: its requests are answered on a thread that ends with the app's detach.
        closed = []
        conn = type("C", (), {"close": lambda self: closed.append(1)})()
        gdb = FakeGdb([stop(0x100, 0, 0x4000, 1), stop(0x200, x16=0)], {0x100: BRK(0xF00D), 0x200: BRK(0xF00D)})
        t = threading.Thread(target=jit._serve_on, args=(gdb, conn, jit.UNIVERSAL_JS, "App"))
        with jit._serving_lock:
            jit._serving.append(t)
        t.start()
        t.join(5)
        self.assertEqual(jit.serving(), [])
        self.assertEqual((gdb.sent[-1], closed), ("D", [1]))
        # A tunnel that goes ends the serving quietly, its connection closed.
        broken = FakeGdb([], {})
        jit._serve_on(broken, conn, jit.UNIVERSAL_JS, "App")
        self.assertEqual(closed, [1, 1])

    def test_the_app_quits(self):
        self.assertEqual(jit.serve(FakeGdb(["W00"], {}), jit.UNIVERSAL_JS), "ended")

    def test_legacy_one_region(self):
        gdb = FakeGdb([stop(0x100, 0x5000000, 0x4000)], {0x100: BRK(0x69)})
        self.assertEqual(jit.serve(gdb, jit.LEGACY_JS), "detached")
        self.assertIn("M5000000,1:69", gdb.sent)


class FakeReply:
    def __init__(self, status, body=b""):
        self.status, self.body = status, body

    @property
    def ok(self):
        return 200 <= self.status < 300

    def read(self):
        return self.body

    def content_length(self):
        return len(self.body)


class FakeMirrors:
    """raw.githubusercontent.com and jsDelivr, each answering as told."""

    def __init__(self, raw, jsdelivr):
        self.hosts = {"raw.githubusercontent.com": raw, "cdn.jsdelivr.net": jsdelivr}
        self.asked = []

    def answer(self, url):
        self.asked.append(url)
        reply = self.hosts[url.split("/")[2]]
        if isinstance(reply, Exception):
            raise reply
        return reply

    def get(self, url, timeout=None):
        return self.answer(url)

    def head(self, url):
        return self.answer(url)


class DiskImageMirrors(unittest.TestCase):
    """SideInstaller #179: GitHub answered 504, so jsDelivr's copy is used."""

    def setUp(self):
        self.name = "Test-%s.plist" % uuid.uuid4().hex

    def test_jsdelivr_when_github_fails(self):
        mirrors = FakeMirrors(raw=FakeReply(504), jsdelivr=FakeReply(200, b"manifest"))
        self.assertEqual(jit._fetch(mirrors, self.name), b"manifest")
        self.assertEqual([u.split("/")[2] for u in mirrors.asked], ["raw.githubusercontent.com", "cdn.jsdelivr.net"])
        self.assertTrue(mirrors.asked[1].startswith("https://cdn.jsdelivr.net/gh/doronz88/DeveloperDiskImage@main/"
                                                    "PersonalizedImages/Xcode_iOS_DDI_Cryptex/"))
        again = FakeMirrors(raw=FakeReply(504), jsdelivr=FakeReply(504))
        self.assertEqual(jit._fetch(again, self.name), b"manifest")
        self.assertEqual(again.asked, [])

    def test_github_first(self):
        mirrors = FakeMirrors(raw=FakeReply(200, b"from github"), jsdelivr=FakeReply(200, b"from jsdelivr"))
        self.assertEqual(jit._fetch(mirrors, self.name), b"from github")
        self.assertEqual(len(mirrors.asked), 1)

    def test_both_fail(self):
        from siboot import http
        mirrors = FakeMirrors(raw=FakeReply(504), jsdelivr=http.HttpError("timed out"))
        with self.assertRaises(jit.JitError) as e:
            jit._fetch(mirrors, self.name)
        self.assertIn("raw.githubusercontent.com: HTTP 504", str(e.exception))
        self.assertIn("cdn.jsdelivr.net: timed out", str(e.exception))

    def test_download_size_from_jsdelivr(self):
        from unittest import mock
        names = {key: "%s-%s" % (self.name, i) for i, key in enumerate(jit.PAYLOADS)}
        mirrors = FakeMirrors(raw=FakeReply(504), jsdelivr=FakeReply(200, b"12345"))
        with mock.patch.object(jit, "_manifest", lambda client: {}), \
                mock.patch.object(jit, "cryptex_identity", lambda manifest: {}), \
                mock.patch.object(jit, "_payload_name", lambda identity, key: names[key]):
            self.assertEqual(jit.ddi_download_size(mirrors), 5 * len(jit.PAYLOADS))
        self.assertEqual(len(mirrors.asked), 2 * len(jit.PAYLOADS))


def psk_server_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("PSK-AES256-CBC-SHA384:PSK-AES128-CBC-SHA")
    return ctx


class TlsPsk(unittest.TestCase):
    @unittest.skipUnless(subprocess.run(["which", "openssl"], capture_output=True).returncode == 0, "no openssl")
    def test_against_openssl_both_suites(self):
        psk = os.urandom(32)
        for cipher in ("PSK-AES256-CBC-SHA384", "PSK-AES128-CBC-SHA"):
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            with subprocess.Popen(["openssl", "s_server", "-accept", "127.0.0.1:%d" % port, "-nocert",
                                   "-psk", psk.hex(), "-cipher", cipher, "-tls1_2", "-quiet", "-naccept", "1"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as server:
                try:
                    for _ in range(50):
                        try:
                            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
                            break
                        except OSError:
                            time.sleep(0.1)
                    with sock:
                        reader, writer = tls_psk.connect(sock, psk)
                        writer.write(b"x" * 40000 + b"\n")
                        got = b""
                        while len(got) < 40001:
                            got += server.stdout.read1(65536)
                        self.assertEqual(got, b"x" * 40000 + b"\n")
                        server.stdin.write(b"hello back\n")
                        server.stdin.flush()
                        self.assertEqual(reader.read(), b"hello back\n")
                finally:
                    server.kill()

    def test_wrong_key_fails(self):
        a, b = socket.socketpair()
        ctx = psk_server_context()
        ctx.set_psk_server_callback(lambda identity: bytes(32))

        def serve():
            try:
                ctx.wrap_socket(b, server_side=True).recv(10)
            except (ssl.SSLError, OSError):
                pass

        threading.Thread(target=serve, daemon=True).start()
        with self.assertRaises(tls_psk.TlsError):
            tls_psk.connect(a, os.urandom(32))
        a.close()
        b.close()


RSD_PORT = 58783


class MockDevice(threading.Thread):
    """The device's RemotePairing service, as far as the tunnel's first packet."""

    def __init__(self, known_host_public):
        super().__init__(daemon=True)
        self.known = known_host_public
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.first_packet = None
        self.verified = False
        self.error = None

    def send(self, sock, message, seq):
        body = json.dumps({"message": message, "originatedBy": "device", "sequenceNumber": seq}).encode()
        sock.sendall(b"RPPairing" + len(body).to_bytes(2, "big") + body)

    def recv(self, sock):
        head = rppairing.read_exact(sock, 11)
        assert head[:9] == b"RPPairing"
        return json.loads(rppairing.read_exact(sock, int.from_bytes(head[9:], "big")))["message"]

    def pairing_data(self, sock, entries, seq):
        self.send(sock, {"plain": {"_0": {"event": {"_0": {"pairingData": {"_0": {
            "data": base64.b64encode(tlv8.encode(entries)).decode(), "kind": "verifyManualPairing"}}}}}}}, seq)

    def run(self):
        try:
            self.serve()
        except Exception as e:      # the test reports it
            self.error = e

    def serve(self):
        conn, _ = self.listener.accept()
        self.listener.close()
        hello = self.recv(conn)["plain"]["_0"]["request"]["_0"]["handshake"]["_0"]
        assert hello["wireProtocolVersion"] == rppairing.WIRE_VERSION and hello["hostOptions"]["attemptPairVerify"]
        self.send(conn, {"plain": {"_0": {"response": {"_1": {"handshake": {"_0": {
            "peerDeviceInfo": {"name": "Mock device"}}}}}}}}, 0)
        m1 = tlv8.decode(base64.b64decode(self.recv(conn)["plain"]["_0"]["event"]["_0"]["pairingData"]["_0"]["data"]))
        private, public = crypto.x25519_pair()
        shared = crypto.x25519_shared(private, m1[tlv8.PUBLIC_KEY])
        self.pairing_data(conn, [(tlv8.STATE, b"\x02"), (tlv8.PUBLIC_KEY, public)], 1)
        m3 = tlv8.decode(base64.b64decode(self.recv(conn)["plain"]["_0"]["event"]["_0"]["pairingData"]["_0"]["data"]))
        key = crypto.hkdf_sha512(shared, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info")
        inner = tlv8.decode(crypto.chacha_open(key, b"\0\0\0\0PV-Msg03", m3[tlv8.ENCRYPTED_DATA]))
        if not mock_pairing_device.ed25519_verify(self.known, inner[tlv8.SIGNATURE],
                                     m1[tlv8.PUBLIC_KEY] + inner[tlv8.IDENTIFIER] + public):
            self.pairing_data(conn, [(tlv8.STATE, b"\x04"), (tlv8.ERROR, b"\x02")], 2)
            self.recv(conn)         # pairVerifyFailed
            conn.close()
            return
        self.verified = True
        self.pairing_data(conn, [(tlv8.STATE, b"\x04")], 2)
        client = crypto.hkdf_sha512(shared, b"\0" * 64, b"ClientEncrypt-main")
        server = crypto.hkdf_sha512(shared, b"\0" * 64, b"ServerEncrypt-main")
        sealed = base64.b64decode(self.recv(conn)["streamEncrypted"]["_0"])
        nonce = bytes(12)
        request = json.loads(crypto.chacha_open(client, nonce, sealed))["request"]["_0"]["createListener"]
        assert base64.b64decode(request["key"]) == shared and request["transportProtocolType"] == "tcp"
        tunnel = socket.create_server(("127.0.0.1", 0))
        answer = {"response": {"_1": {"createListener": {"port": tunnel.getsockname()[1]}}}}
        self.send(conn, {"streamEncrypted": {"_0": base64.b64encode(
            crypto.chacha_seal(server, nonce, json.dumps(answer).encode())).decode()}}, 3)
        raw, _ = tunnel.accept()
        tunnel.close()
        ctx = psk_server_context()
        ctx.set_psk_server_callback(lambda identity: shared)
        tls = ctx.wrap_socket(raw, server_side=True)
        got = b""
        while len(got) < 10 or len(got) < 10 + int.from_bytes(got[8:10], "big"):
            got += tls.recv(4096)
        assert got[:8] == b"CDTunnel"
        asked = json.loads(got[10:10 + int.from_bytes(got[8:10], "big")])
        assert asked["type"] == "clientHandshakeRequest"
        reply = json.dumps({"clientParameters": {"address": "fd00::2", "mtu": 1280}, "serverAddress": "fd00::1",
                            "serverRSDPort": RSD_PORT, "type": "serverHandshakeResponse"}).encode()
        tls.sendall(b"CDTunnel" + len(reply).to_bytes(2, "big") + reply)
        packet = b""
        while len(packet) < 40 or len(packet) < 40 + int.from_bytes(packet[4:6], "big"):
            packet += tls.recv(4096)
        self.first_packet = packet
        time.sleep(0.5)
        tls.close()
        conn.close()


class Tunnel(unittest.TestCase):
    def setUp(self):
        self.record = identity.PairingRecord(identity.HostIdentity.generate(), identity.Peer(
            "00008140-MOCK", "11111111-2222-3333-4444-555555555555", "Mock device", "iPhone17,1", bytes(16),
            crypto.ed25519_public(os.urandom(32))))

    def device(self, known):
        d = MockDevice(known)
        d.start()
        os.environ["SIBOOT_DEVICE"] = "127.0.0.1:%d" % d.port
        return d

    def tearDown(self):
        os.environ.pop("SIBOOT_DEVICE", None)

    def test_pair_verify_tunnel_and_the_first_packet(self):
        d = self.device(self.record.host.public_key())
        t = session.Tunnel(self.record)
        try:
            self.assertEqual(t.rsd_port, RSD_PORT)
            threading.Thread(target=lambda: self.try_connect(t), daemon=True).start()
            for _ in range(100):
                if d.first_packet or d.error:
                    break
                time.sleep(0.05)
            self.assertIsNone(d.error)
            p = d.first_packet
            self.assertEqual(p[0] >> 4, 6)                                       # IPv6
            self.assertEqual(p[6], 6)                                            # TCP
            self.assertEqual(socket.inet_ntop(socket.AF_INET6, p[8:24]), "fd00::2")
            self.assertEqual(socket.inet_ntop(socket.AF_INET6, p[24:40]), "fd00::1")
            self.assertEqual(int.from_bytes(p[42:44], "big"), RSD_PORT)
            self.assertEqual(p[53] & 0x12, 0x02)                                # SYN, no ACK
        finally:
            t.close()

    @staticmethod
    def try_connect(t):
        try:
            t.stack.connect(RSD_PORT)
        except Exception:
            pass

    def test_a_host_the_device_does_not_know(self):
        d = self.device(crypto.ed25519_public(os.urandom(32)))
        with self.assertRaises(session.NotPaired):
            session.Tunnel(self.record)
        d.join(5)
        self.assertFalse(d.verified)
        self.assertIsNone(d.error)


# What `ifconfig` shows in a-Shell on an iPhone: Wi-Fi, mobile data (pdp_ip0
# up, not running), a loopback's utun (LocalDevVPN's), and Airplane Mode with
# only link-local addresses left.
LO = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
"""
WIFI = """en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet6 fe80::1c2b:3d4e:5f60:7182%en0 prefixlen 64 secured scopeid 0xb
\tinet 192.168.1.127 netmask 0xffffff00 broadcast 192.168.1.255
"""
EN0_OFF = """en0: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500
"""
PDP_V4 = """pdp_ip0: flags=8011<UP,POINTOPOINT,MULTICAST> mtu 1500
\tinet6 fe80::1c8e:aaaa:bbbb:cccc%pdp_ip0 prefixlen 64 scopeid 0x2
\tinet 10.98.76.54 --> 10.98.76.54 netmask 0xff000000
"""
PDP_V6 = """pdp_ip0: flags=8011<UP,POINTOPOINT,MULTICAST> mtu 1500
\tinet6 fe80::1c8e:aaaa:bbbb:cccc%pdp_ip0 prefixlen 64 scopeid 0x2
\tinet6 2607:fb90:1234:5678::1 prefixlen 64 autoconf secured
"""
PDP_AIRPLANE = """pdp_ip0: flags=8011<UP,POINTOPOINT,MULTICAST> mtu 1500
\tinet6 fe80::1c8e:aaaa:bbbb:cccc%pdp_ip0 prefixlen 64 scopeid 0x2
"""
PDP_DOWN = """pdp_ip1: flags=8010<POINTOPOINT,MULTICAST> mtu 1500
\tinet 10.1.1.1 --> 10.1.1.1 netmask 0xff000000
"""
VPN = """utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
\tinet 10.7.0.0 --> 10.7.0.1 netmask 0xffffff00
"""


class MobileData(unittest.TestCase):
    """Wi-Fi and mobile data read from `ifconfig`, the route check that says
    which, and a refused dial on mobile data that knocks on no other port."""

    def setUp(self):
        self.saved = []

    def patch(self, owner, name, value):
        self.saved.append((owner, name, getattr(owner, name)))
        setattr(owner, name, value)

    def tearDown(self):
        for owner, name, value in reversed(self.saved):
            setattr(owner, name, value)

    def links(self, *parts):
        return netinfo.links_of("".join(parts))

    def test_links(self):
        cases = [((LO, WIFI, PDP_V4, VPN), (True, True, False)),     # Wi-Fi and mobile data: Wi-Fi wins
                 ((LO, EN0_OFF, PDP_V4, VPN), (False, True, True)),  # mobile data alone
                 ((LO, EN0_OFF, PDP_V6, VPN), (False, True, True)),  # an IPv6-only carrier
                 ((LO, EN0_OFF, PDP_AIRPLANE, VPN), (False, False, False)),
                 ((LO, EN0_OFF, PDP_DOWN, VPN), (False, False, False)),
                 ((LO, WIFI, PDP_AIRPLANE), (True, False, False))]   # Airplane Mode, Wi-Fi on again
        for parts, (wifi, mobile, mobile_only) in cases:
            got = self.links(*parts)
            self.assertEqual((got.known, got.wifi, got.mobile, got.mobile_only), (True, wifi, mobile, mobile_only),
                             parts)
        self.assertTrue(self.links(LO, EN0_OFF, PDP_AIRPLANE, VPN).offline)
        self.assertEqual(self.links(LO, EN0_OFF, PDP_V4).summary(), "Wi-Fi off, mobile data on")
        nothing = netinfo.links_of("")
        self.assertEqual((nothing.known, nothing.mobile_only, nothing.offline), (False, False, False))

    def test_route(self):
        os.environ.pop("SIBOOT_DEVICE", None)
        now = {"ifconfig": LO + EN0_OFF + PDP_V4 + VPN, "vpn": True}
        self.patch(netinfo, "run_ifconfig", lambda: (now["ifconfig"], "test"))
        self.patch(session, "vpn_up", lambda tries=2, quiet=False: now["vpn"])
        self.assertEqual(session.route(), session.MOBILE_DATA)
        now["vpn"] = False
        self.assertEqual(session.route(), session.NO_VPN, "Loopback is asked for first")
        now.update(ifconfig=LO + EN0_OFF + PDP_AIRPLANE + VPN, vpn=True)
        self.assertIsNone(session.route(), "in Airplane Mode the loopback alone decides")
        now["ifconfig"] = LO + WIFI + PDP_V4 + VPN
        self.assertIsNone(session.route())
        now["ifconfig"] = ""
        self.assertIsNone(session.route(), "no ifconfig: the loopback alone decides, as before")

    def test_a_refused_dial_on_mobile_data_knocks_on_no_other_port(self):
        os.environ.pop("SIBOOT_DEVICE", None)
        knocked = []
        self.patch(session, "knock", lambda host, port, answer, connect_timeout=3: knocked.append(port) or session.CLOSED)
        self.patch(session, "_saved_port", lambda: None)
        self.patch(netinfo, "run_ifconfig", lambda: (LO + EN0_OFF + PDP_V4 + VPN, "test"))
        with self.assertRaises(session.RefusedOnMobileData) as raised:
            session.endpoint()
        self.assertEqual(knocked, [session.PAIRING_PORT])
        self.assertIsInstance(raised.exception, session.NoRoute)
        self.assertIn("Turn on Airplane Mode", str(raised.exception))
        # On Wi-Fi the other ports are knocked on, as before.
        self.patch(netinfo, "run_ifconfig", lambda: (LO + WIFI + VPN, "test"))
        self.patch(session, "knock", lambda host, port, answer, connect_timeout=3: knocked.append(port) or (
            session.ANSWERED if port == 49160 else session.CLOSED))
        self.patch(session.state, "write_private", lambda path, text: None)
        self.assertEqual(session.endpoint(), (session.LOOPBACK, 49160))


if __name__ == "__main__":
    unittest.main()
