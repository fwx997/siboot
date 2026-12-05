"""Pairing: the protocol against the rootshell build's Rust code (an
oracle binary built from the rootshell build's src/srp.rs, src/siphash.rs and
src/pairing/opack.rs: set ORACLE to it, else those tests skip), RFC vectors,
and a whole pairing: the announcement through the ways to a stand-in for
mDNSResponder on 127.0.0.1:5353, a mock device (tests/mock_pairing_device.py)
tapping it, the code, M1-M6, the pairing record, the goodbyes; and the
pairing flow around it (events, tries, the record saved) and siboot's task.

    python3 -I tests/test_pairing.py"""

import os
import plistlib
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import helpers  # noqa: E402,F401  (a scratch SIBOOT_HOME)
import mock_pairing_device as mock_device  # noqa: E402
from siboot import crypto, srp, state  # noqa: E402
from siboot.pairing import announcer, flow, identity, mdns, netinfo, opack, siphash, tlv8, ways  # noqa: E402

ORACLE = os.environ.get("ORACLE")
LOOP = {"wifi": {"iface": "lo", "addr": "127.0.0.1", "mask": "255.0.0.0", "broadcast": "127.255.255.255",
                 "ifindex": 1}, "vpn": None, "v6": None, "inets": [], "inet6s": []}


def oracle(*args):
    return subprocess.check_output([ORACLE, *args], text=True).split()


def wait(cond, what, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return
        time.sleep(0.05)
    raise AssertionError("timed out: " + what)


# On a Mac, mDNSResponder holds 5353: the announcements go to another port then
# (the code reads mdns.PORT as it sends), for the Responder below to get them.
MDNS_PORT = mdns.PORT
try:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as _probe:
        _probe.bind(("", mdns.PORT))
except OSError:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as _probe:
        _probe.bind(("127.0.0.1", 0))
        mdns.PORT = _probe.getsockname()[1]


class Responder(threading.Thread):
    """Gets what is sent to 127.0.0.1:5353, as mDNSResponder does."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("", mdns.PORT))
        self.sock.settimeout(0.2)
        self.heard = []
        self.stop = False

    def run(self):
        while not self.stop:
            try:
                self.heard.append(self.sock.recvfrom(9000)[0])
            except socket.timeout:
                continue
            except OSError:
                return

    def ttls(self, name):
        out = set()
        for p in list(self.heard):
            recs = mdns.parse(p)[2]
            if any(r[2] == mdns.TXT and ("name=%s" % name).encode() in r[5] for r in recs):
                out.add(recs[0][4])
        return out


class Protocol(unittest.TestCase):
    def test_tlv8(self):
        long = bytes([7]) * 600
        data = tlv8.encode([(tlv8.STATE, b"\x01"), (tlv8.PUBLIC_KEY, long), (tlv8.ERROR, b"")])
        self.assertEqual(len(data), 3 + (2 + 255) * 2 + (2 + 90) + 2)
        self.assertEqual(tlv8.decode(data)[tlv8.PUBLIC_KEY], long)

    def test_opack(self):
        value = {"altIRK": bytes(16), "name": "siboot", "count": 300, "small": 3, "flag": True, "long": "x" * 40}
        self.assertEqual(opack.decode(opack.encode(value)), value)
        ref = bytes([0xE2, 0x44]) + b"name" + bytes([0x46]) + b"iPhone" + bytes([0x45]) + b"model" + bytes([0xA1])
        self.assertEqual(opack.decode(ref), {"name": "iPhone", "model": "iPhone"})

    def test_siphash_vector(self):
        self.assertEqual(siphash.siphash24(bytes(range(16)), bytes(range(15))), 0xA129CA6149BE45E5)

    def test_srp_both_sides_agree(self):
        salt = os.urandom(16)
        x = srp.x_with_user(srp.PAIR_SETUP, salt, b"Pair-Setup", b"123456")
        server, client = srp.Server(srp.PAIR_SETUP, b"Pair-Setup", salt, x), srp.Client(srp.PAIR_SETUP)
        mine = client.process(b"Pair-Setup", salt, server.public(), x)
        self.assertEqual(mine.client_proof, server.process(client.public()).client_proof)

    def test_chacha_and_ed25519_vectors(self):
        key, nonce = bytes(range(0x80, 0xA0)), bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        plain = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
                 b"sunscreen would be it.")
        sealed = crypto.chacha_seal(key, nonce, plain, aad)
        self.assertEqual(sealed[-16:].hex(), "1ae10b594f09e26a7e902ecbd0600691")     # RFC 8439 2.8.2
        self.assertEqual(crypto.chacha_open(key, nonce, sealed, aad), plain)
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        public = crypto.ed25519_public(seed)                                          # RFC 8032 test 1
        self.assertEqual(public.hex(), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        self.assertEqual(crypto.ed25519_sign(seed, b"").hex()[:32], "e5564300c360ac729086e2cc806e828a")
        self.assertTrue(mock_device.ed25519_verify(public, crypto.ed25519_sign(seed, b"hello"), b"hello"))

    @unittest.skipUnless(ORACLE, "no oracle")
    def test_against_the_rust_code(self):
        salt = os.urandom(16)
        x = srp.x_with_user(srp.PAIR_SETUP, salt, b"Pair-Setup", b"04217")
        server = srp.Server(srp.PAIR_SETUP, b"Pair-Setup", salt, x)
        a_hex, m1_hex = oracle("client", salt.hex(), server.public().hex(), "04217")
        self.assertEqual(server.process(bytes.fromhex(a_hex)).client_proof.hex(), m1_hex)
        key = bytes(range(16))
        self.assertEqual("%016x" % siphash.siphash24(key, b"01234567"), oracle("siphash", key.hex(), "01234567")[0])
        value = {"altIRK": bytes([7]) * 16, "btAddr": "11:22:33:44:55:66", "count": 300, "small": 3,
                 "flag": True, "long": "x" * 40}
        self.assertEqual(opack.encode(value), bytes.fromhex(oracle("opack")[0]))

    def test_txt_keys(self):
        ident = identity.HostIdentity.generate()
        self.assertEqual([k for k, _ in ident.txt("siboot")],
                         ["name", "identifier", "authTag", "model", "flags", "ver", "minVer"])


class Pairing(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.responder = Responder()
        self.responder.start()
        self.states = []
        self.a = announcer.Announcer(self.dir, "siboot", ("uni-wifi", "bc-subnet", "uni6"), net_info=LOOP,
                                     on_state=lambda s, t: self.states.append((s, t)))

    def tearDown(self):
        self.a.stop()
        self.responder.stop = True
        self.responder.sock.close()

    def test_announce_tap_pair(self):
        self.assertTrue(self.a.start())
        self.assertEqual([w.id for w in self.a.ways], ["uni-wifi", "bc-subnet"])   # no IPv6 here
        wait(lambda: 120 in self.responder.ttls("siboot"), "the announcement")
        port = self.a.ann.port
        result = mock_device.pair("127.0.0.1", port, lambda: wait(lambda: self.a.code, "the code") or self.a.code)
        self.assertEqual(result["identifier"], self.a.identity.identifier)
        wait(lambda: self.a.state == "paired", "paired")
        self.a.wait(5)
        rec = plistlib.loads(self.a.record.to_xml())
        self.assertEqual((rec["identifier"], rec["peer_name"]), (self.a.identity.identifier, "Test device"))
        time.sleep(0.3)
        self.assertIn(0, self.responder.ttls("siboot"))                            # the goodbye
        self.assertFalse(os.path.exists(os.path.join(self.dir, "live.json")))
        self.assertEqual([s for s, _ in self.states], ["announcing", "connected", "code", "paired"])

    def test_wrong_code_then_a_new_one(self):
        self.a.start()
        d = mock_device.Device("127.0.0.1", self.a.ann.port)
        d.start()
        wait(lambda: self.a.code, "the code")
        self.assertIn("error", d.finish("000000" if self.a.code != "000000" else "111111"))
        d.close()
        mock_device.pair("127.0.0.1", self.a.ann.port, lambda: wait(lambda: self.a.tries == 2, "2nd") or self.a.code)
        wait(lambda: self.a.state == "paired", "paired")

    def test_every_pairing_has_a_new_identity(self):
        self.a.start()
        first = self.a.identity.identifier
        self.a.stop()
        b = announcer.Announcer(self.dir, net_info=LOOP)
        b.start()
        self.assertNotEqual(first, b.identity.identifier)
        b.stop()

    def test_a_name_left_announced_is_withdrawn_at_the_next_start(self):
        self.a.start()
        self.a.stop_flag.set()                  # as if a-Shell had been closed
        self.a.thread.join(5)
        self.a._remember()                      # its live.json stays
        self.responder.heard.clear()
        b = announcer.Announcer(self.dir, "Other", net_info=LOOP)
        b.sweep()
        self.assertIn(0, self.responder.ttls("siboot"))
        self.assertFalse(os.path.exists(os.path.join(self.dir, "live.json")))

    def test_no_wifi(self):
        a = announcer.Announcer(self.dir, net_info={"wifi": None})
        self.assertFalse(a.start())
        self.assertEqual(a.state, "failed")

    def made_again(self, port, listener, first_ways):
        """New sockets, the same name on the same port, and the device still pairs."""
        wait(lambda: self.a.listener is not listener, "the listener made again")
        self.assertEqual(self.a.ann.port, port)
        self.assertTrue(all(w.sock is None for w in first_ways))
        self.assertEqual([w.id for w in self.a.ways], ["uni-wifi", "bc-subnet"])
        result = mock_device.pair("127.0.0.1", port, lambda: wait(lambda: self.a.code, "the code") or self.a.code)
        self.assertEqual(result["identifier"], self.a.identity.identifier)
        wait(lambda: self.a.state == "paired", "paired")

    def test_sockets_made_again_after_a_suspension(self):
        """iOS stopped a-Shell (the Picture in Picture closed) and may have
        taken its sockets: on_suspend says how long, and they're made again."""
        clock = Clock()
        announcer.time = clock
        try:
            suspended = []
            self.a.on_suspend = suspended.append
            self.assertTrue(self.a.start())
            wait(lambda: 120 in self.responder.ttls("siboot"), "the announcement")
            port, listener, first = self.a.ann.port, self.a.listener, list(self.a.ways)
            clock.skew += 60
            wait(lambda: suspended, "the suspension")
            self.assertAlmostEqual(suspended[0], 60, delta=2)
            self.made_again(port, listener, first)
        finally:
            announcer.time = time

    def test_a_listener_ios_took_is_made_again(self):
        self.assertTrue(self.a.start())
        port, listener, first = self.a.ann.port, self.a.listener, list(self.a.ways)
        listener.close()
        self.made_again(port, listener, first)

    def test_sends_that_stop_getting_through_make_the_sockets_again(self):
        self.assertTrue(self.a.start())
        wait(lambda: self.a.sent_once, "a send")
        port, listener, first = self.a.ann.port, self.a.listener, list(self.a.ways)
        for w in first:
            w.sock.close()
        self.made_again(port, listener, first)


class Clock:
    """time for the announcer, `skew` seconds ahead: a suspension."""

    def __init__(self):
        self.skew = 0

    def time(self):
        return time.time() + self.skew

    def sleep(self, seconds):
        time.sleep(seconds)


class Flow(unittest.TestCase):
    """flow.run as the store runs it: events, the record saved and read back,
    a wrong code then the right one."""

    def setUp(self):
        self.responder = Responder()
        self.responder.start()
        self.discover = netinfo.discover
        netinfo.discover = lambda: LOOP
        try:
            os.remove(flow.record_path())
        except OSError:
            pass

    def tearDown(self):
        netinfo.discover = self.discover
        self.responder.stop = True
        self.responder.sock.close()

    def run_flow(self, device):
        events, out = [], {}

        def on_event(kind, value):
            events.append((kind, value))

        def target():
            try:
                out["record"] = flow.run(on_event)
            except flow.Failed as e:
                out["error"] = str(e)

        t = threading.Thread(target=target, daemon=True)
        t.start()
        wait(lambda: ("waiting", None) in events, "waiting")
        port = self.port_announced()
        device(port, events)
        t.join(15)
        return events, out

    def port_announced(self):
        wait(lambda: any(mdns.SRV in [r[2] for r in mdns.parse(p)[2]] for p in self.responder.heard), "the SRV")
        for p in self.responder.heard:
            for r in mdns.parse(p)[2]:
                if r[2] == mdns.SRV:
                    return int.from_bytes(r[5][4:6], "big")

    def test_pairs_and_saves_the_record(self):
        def device(port, events):
            mock_device.pair("127.0.0.1", port, lambda: wait(lambda: any(k == "code" for k, _ in events), "code")
                             or next(v for k, v in events if k == "code")[0])

        events, out = self.run_flow(device)
        self.assertNotIn("error", out)
        self.assertEqual([k for k, _ in events], ["waiting", "code", "paired"])
        self.assertEqual(events[-1], ("paired", "Test device"))
        saved = flow.load_record()
        self.assertEqual(saved.peer.name, "Test device")
        self.assertEqual(saved.to_xml(), out["record"].to_xml())
        self.assertEqual(oct(os.stat(flow.record_path()).st_mode & 0o777), "0o600")

    def test_wrong_code_then_the_new_one(self):
        def device(port, events):
            d = mock_device.Device("127.0.0.1", port)
            d.start()
            wait(lambda: any(k == "code" for k, _ in events), "code")
            code = next(v for k, v in events if k == "code")[0]
            self.assertIn("error", d.finish("000000" if code != "000000" else "111111"))
            d.close()
            wait(lambda: ("wrong", 2) in events, "wrong")
            mock_device.pair("127.0.0.1", port, lambda: wait(
                lambda: [v for k, v in events if k == "code"][-1][1] == 2, "the second code")
                or [v for k, v in events if k == "code"][-1][0])

        events, out = self.run_flow(device)
        self.assertNotIn("error", out)
        self.assertEqual([k for k, _ in events], ["waiting", "code", "wrong", "code", "paired"])

    def test_a_suspension_is_told(self):
        clock = Clock()
        announcer.time = clock
        # The iPhone connects once the listener is made again, as it would
        # after the new announcement: connecting while the old one closes is
        # reset.
        reopened, reopen = threading.Event(), announcer.Announcer._reopen

        def reopen_and_tell(ann):
            done = reopen(ann)
            if done:
                reopened.set()
            return done
        announcer.Announcer._reopen = reopen_and_tell
        try:
            def device(port, events):
                clock.skew += 45
                wait(lambda: any(k == "suspended" for k, _ in events), "the suspension")
                wait(reopened.is_set, "the sockets made again")
                mock_device.pair("127.0.0.1", port, lambda: wait(lambda: any(k == "code" for k, _ in events), "code")
                                 or next(v for k, v in events if k == "code")[0])

            events, out = self.run_flow(device)
        finally:
            announcer.time = time
            announcer.Announcer._reopen = reopen
        self.assertNotIn("error", out)
        self.assertEqual([k for k, _ in events], ["waiting", "suspended", "code", "paired"])
        # 45 s skipped, plus however long the watch took to see it.
        self.assertTrue(44 <= dict(events)["suspended"] < 60)

    def test_cancelled(self):
        cancel = threading.Event()
        out = {}

        def target():
            try:
                flow.run(lambda k, v: None, cancel)
            except flow.Failed as e:
                out["error"] = str(e)

        t = threading.Thread(target=target, daemon=True)
        t.start()
        self.port_announced()
        self.responder.heard.clear()
        cancel.set()
        t.join(5)
        self.assertEqual(out.get("error"), flow.CANCELLED)
        wait(lambda: 0 in self.responder.ttls("siboot"), "the goodbye")


class SibootTask(unittest.TestCase):
    """Pairing as Tools › Pairing starts it (siboot's task): its popup first,
    then the code in the page's state while the iPhone asks for it, gone
    after; the iPhone's name in the state."""

    def setUp(self):
        self.responder = Responder()
        self.responder.start()
        self.discover = netinfo.discover
        netinfo.discover = lambda: LOOP
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            os.environ["SIBOOT_DEVICE"] = "127.0.0.1:%d" % s.getsockname()[1]   # nothing answers there
        try:
            os.remove(flow.record_path())
        except OSError:
            pass

    def tearDown(self):
        netinfo.discover = self.discover
        os.environ.pop("SIBOOT_DEVICE", None)
        self.responder.stop = True
        self.responder.sock.close()

    def test_pair_task(self):
        from siboot import app as app_mod
        siboot = app_mod.App()
        self.assertTrue(siboot.spawn_task("pairing", "Pairing", lambda a: a.pair_again()))
        wait(lambda: (siboot.snapshot()["question"] or {}).get("kind") == "pairing", "the pairing popup")
        q = siboot.snapshot()["question"]
        self.assertEqual((q["title"], q["button"]), ("Pair this iPhone", "Start pairing"))
        self.assertTrue(siboot.answer(q["id"], True))
        wait(lambda: siboot.snapshot()["pairing"] is not None, "waiting for Settings")
        self.assertEqual(siboot.snapshot()["task"]["status"], "Waiting for Settings")
        port = Flow.port_announced(self)
        codes = []

        def code():
            wait(lambda: (siboot.snapshot()["pairing"] or {}).get("code"), "the code in the page's state")
            codes.append(siboot.snapshot()["pairing"]["code"])
            return codes[-1]

        mock_device.pair("127.0.0.1", port, code)
        wait(lambda: not siboot.snapshot()["task"]["running"], "the task's end", 30)
        snap = siboot.snapshot()
        self.assertEqual(snap["task"]["error"], "")
        self.assertEqual(snap["task"]["result"], "Paired with Test device.")
        self.assertEqual((snap["device"]["paired"], snap["device"]["name"]), (True, "Test device"))
        self.assertIsNone(snap["pairing"])
        self.assertEqual(len(codes[0]), 6)
        self.assertEqual(flow.load_record().peer.name, "Test device")

    def test_cancel_closes_the_popup_and_ends_the_task(self):
        from siboot import app as app_mod
        siboot = app_mod.App()
        self.assertTrue(siboot.spawn_task("pairing", "Pairing", lambda a: a.pair_again()))
        wait(lambda: siboot.snapshot()["question"], "the pairing popup")
        siboot.cancel_task()
        snap = siboot.snapshot()
        self.assertEqual((snap["task"]["running"], snap["task"]["error"], snap["question"]), (False, "Cancelled.", None))
        wait(lambda: not siboot.busy(), "the task's thread to end")
        self.assertEqual(siboot.snapshot()["task"]["error"], "Cancelled.")


class Ways(unittest.TestCase):
    def test_destinations(self):
        info = {"wifi": {"iface": "en0", "addr": "192.168.1.127", "broadcast": "192.168.1.255", "ifindex": 16},
                "v6": "fe80::1", "inet6s": [("en0", "fe80::1%en0"), ("en0", "2a02::99b"), ("pdp_ip0", "2a00::1")]}
        net = ways.Net(info)
        d = {w: ways.Way(net, w).destinations() for w in ways.WAYS}
        self.assertEqual(MDNS_PORT, 5353)
        port = mdns.PORT
        self.assertEqual(d["uni-wifi"], [("192.168.1.127", port)])
        self.assertEqual(d["bc-subnet"], [("192.168.1.255", port)])
        self.assertEqual(d["uni6"], [("fe80::1", port, 0, 16)])
        self.assertEqual(d["uni6-global"], [("2a02::99b", port, 0, 0)])


if __name__ == "__main__":
    unittest.main()
