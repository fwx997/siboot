"""siboot's WireGuard server (siboot/device/wireguard.py) against boringtun,
Cloudflare's WireGuard and what SideStore's em_proxy runs on, playing the
WireGuard app with SideStore.conf's keys (tests/peers/wgpeer): a packet for
10.7.0.1 comes back with the addresses swapped, a run of them arrives whole,
IPv6 is dropped, and the tunnel comes back after siboot or the app starts
again, or after iOS took siboot's socket. Build it with `cargo build
--release` in tests/peers/wgpeer and set WGPEER to the binary; without it
those skip. Also, without it: the keys, the loopback check
(session.tcp_echo), the port another app holds, and what route() says with
each app.

    python3 -I tests/test_wireguard.py"""

import base64
import os
import socket
import subprocess
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402,F401  (a scratch SIBOOT_HOME)
from siboot import crypto  # noqa: E402
from siboot.device import session, wireguard  # noqa: E402
from siboot.pairing import netinfo  # noqa: E402

WGPEER = os.environ.get("WGPEER")

LO = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
"""
EN0_OFF = """en0: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500
"""
WIFI = """en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.1.127 netmask 0xffffff00 broadcast 192.168.1.255
"""
PDP_V4 = """pdp_ip0: flags=8011<UP,POINTOPOINT,MULTICAST> mtu 1500
\tinet 10.98.76.54 --> 10.98.76.54 netmask 0xff000000
"""
# The tunnel each app makes: WireGuard with SideStore.conf (or Loopback.conf),
# another loopback app siboot can't name, LocalDevVPN.
WG_TUN = """utun5: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420
\tinet 10.7.0.10 --> 10.7.0.10 netmask 0xffffff00
"""
OTHER_TUN = """utun5: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 9000
\tinet 10.7.0.2 --> 10.7.0.2 netmask 0xffffff00
"""
LDV_TUN = """utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
\tinet 10.7.0.0 --> 10.7.0.1 netmask 0xffffff00
"""


def config_value(name):
    for line in wireguard.CONFIG.splitlines():
        key, _, value = line.partition("=")
        if key.strip() == name:
            return value.strip()
    raise KeyError(name)


class Keys(unittest.TestCase):
    def test_loopback_conf_pairs_with_the_server(self):
        """Loopback.conf's keys are the other half of the server's: the
        WireGuard app's public key is the one siboot expects, and siboot's
        public key is the one the file names."""
        _, client_public = crypto.x25519_private(base64.b64decode(config_value("PrivateKey")))
        _, server_public = crypto.x25519_private(wireguard.SERVER_PRIVATE)
        self.assertEqual(client_public, wireguard.CLIENT_PUBLIC)
        self.assertEqual(base64.b64encode(server_public).decode(), config_value("PublicKey"))
        self.assertEqual(config_value("AllowedIPs"), "10.7.0.1/32")
        self.assertEqual(config_value("Endpoint"), "%s:%d" % (wireguard.HOST, wireguard.PORT))
        self.assertEqual(netinfo.VPN_KINDS[config_value("Address").split("/")[0]], session.WIREGUARD)

    def test_noise_constants(self):
        """The handshake's first chaining key and hash, as boringtun has them."""
        self.assertEqual(wireguard.C0.hex(), "60e26daef327efc02ec335e2a025d2d016eb4206f87277f52d38d1988b78cd36")
        self.assertEqual(wireguard.H0.hex(), "2211b361081ac566691243db458ad5322d9c6c662293e8b70ee19c65ba079ef3")

    def test_write_config(self):
        folder = helpers.scratch("conf")
        path = wireguard.write_config(folder)
        self.assertEqual(os.path.basename(path), "Loopback.conf")
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), wireguard.CONFIG)


class Check(unittest.TestCase):
    """The loopback check and what route() says with each app."""

    def setUp(self):
        self.saved = []
        os.environ.pop("SIBOOT_DEVICE", None)

    def patch(self, owner, name, value):
        self.saved.append((owner, name, getattr(owner, name)))
        setattr(owner, name, value)

    def tearDown(self):
        for owner, name, value in reversed(self.saved):
            setattr(owner, name, value)

    def test_tcp_echo(self):
        """A connection that comes back to siboot's own listener from the
        address it was sent to counts; one that goes nowhere doesn't."""
        self.assertTrue(session.tcp_echo("127.0.0.1", 1.0))
        started = time.monotonic()
        self.assertFalse(session.tcp_echo("192.0.2.1", 0.3))        # TEST-NET-1: nothing there
        self.assertLess(time.monotonic() - started, 2)

    def test_vpn_of(self):
        for tun, kind in ((WG_TUN, "WireGuard"), (OTHER_TUN, None), (LDV_TUN, "LocalDevVPN")):
            vpn = netinfo.vpn_of(LO + WIFI + tun)
            self.assertEqual((vpn["iface"], vpn["kind"]), (tun.split(":")[0], kind))
        self.assertIsNone(netinfo.vpn_of(LO + WIFI))

    def test_route_on_mobile_data(self):
        """On mobile data alone, Mobile Data Mode is offered through
        LocalDevVPN (or another loopback app); through WireGuard, which stops
        in Airplane Mode, it isn't."""
        now = {"ifconfig": ""}
        self.patch(netinfo, "run_ifconfig", lambda: (now["ifconfig"], "test"))
        self.patch(session, "vpn_up", lambda tries=2, quiet=False: True)
        for tun, said in ((OTHER_TUN, session.MOBILE_DATA), (LDV_TUN, session.MOBILE_DATA),
                          (WG_TUN, session.MOBILE_DATA_WIREGUARD)):
            now["ifconfig"] = LO + EN0_OFF + PDP_V4 + tun
            self.assertEqual(session.route(), said, tun)
            now["ifconfig"] = LO + WIFI + PDP_V4 + tun
            self.assertIsNone(session.route(), tun)

    def test_route_when_another_app_holds_the_port(self):
        """WireGuard on and siboot's server without its port (SideStore or
        SideInstaller has it): that is said, not "Loopback isn't on"."""
        blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        blocker.bind(("127.0.0.1", 0))
        r = wireguard.Reflector(port=blocker.getsockname()[1])
        try:
            self.assertFalse(r.bind())
            self.assertIn("is taken", r.status()["error"])
            self.patch(wireguard, "_reflector", r)
            now = {"ifconfig": LO + WIFI + WG_TUN}
            self.patch(netinfo, "run_ifconfig", lambda: (now["ifconfig"], "test"))
            self.patch(session, "vpn_up", lambda tries=2, quiet=False: False)
            self.assertEqual(session.route(), session.WIREGUARD_TAKEN)
            now["ifconfig"] = LO + WIFI + OTHER_TUN
            self.assertEqual(session.route(), session.NO_VPN, "another loopback app doesn't need the port")
        finally:
            blocker.close()

    def test_the_port_comes_free(self):
        """Once the other app lets the port go, siboot's server takes it."""
        self.patch(wireguard, "BIND_RETRY", 0.1)
        blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        blocker.bind(("127.0.0.1", 0))
        r = wireguard.Reflector(port=blocker.getsockname()[1]).start()
        try:
            deadline = time.monotonic() + 3
            while not r.status()["error"] and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertFalse(r.status()["bound"])
            blocker.close()
            while not r.status()["bound"] and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual((r.status()["bound"], r.status()["error"]), (True, None))
        finally:
            r.stop()
            blocker.close()


@unittest.skipUnless(WGPEER, "WGPEER (tests/peers/wgpeer) not built")
class AgainstBoringtun(unittest.TestCase):
    def setUp(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.server = wireguard.Reflector(port=self.port).start()
        self.wait_bound(self.server)
        self.peer = subprocess.Popen([WGPEER, str(self.port)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     text=True)

    def tearDown(self):
        try:
            self.peer.stdin.write("quit\n")
            self.peer.stdin.flush()
        except OSError:
            pass
        self.peer.wait(5)
        self.peer.stdin.close()
        self.peer.stdout.close()
        self.server.stop()

    def wait_bound(self, server):
        deadline = time.monotonic() + 3
        while not server.status()["bound"]:
            self.assertLess(time.monotonic(), deadline, server.status())
            time.sleep(0.01)

    def say(self, line):
        self.peer.stdin.write(line + "\n")
        self.peer.stdin.flush()
        return self.peer.stdout.readline().split()

    def test_ping(self):
        self.assertEqual(self.say("ping 3000")[0], "ok")
        self.assertEqual(self.say("ping 3000")[0], "ok")
        self.assertEqual(len(self.server.sessions), 1)
        self.assertIsNotNone(self.server.status()["seen"])
        self.assertTrue(self.server.reflected >= 2)

    def test_a_run_of_packets_arrives_whole(self):
        self.assertEqual(self.say("bulk 3000 1420")[:2], ["ok", "3000"])
        self.assertEqual(self.say("bulk 200 60")[:2], ["ok", "200"])

    def test_ipv6_is_dropped(self):
        self.assertEqual(self.say("ping 3000")[0], "ok")
        self.assertEqual(self.say("v6"), ["dropped"])

    def test_siboot_starts_again(self):
        """siboot quit and started again while the app kept its keys: siboot
        shakes hands itself, so the app doesn't wait 15 seconds."""
        self.assertEqual(self.say("ping 3000")[0], "ok")
        self.server.stop()
        self.server = wireguard.Reflector(port=self.port).start()
        self.wait_bound(self.server)
        answer = self.say("ping 6000")
        self.assertEqual(answer[0], "ok")
        self.assertLess(int(answer[1]), 3000)

    def test_the_app_starts_again(self):
        self.assertEqual(self.say("ping 3000")[0], "ok")
        self.assertEqual(self.say("restart"), ["ok"])
        self.assertEqual(self.say("ping 3000")[0], "ok")
        self.assertEqual(len(self.server.sessions), 2)

    def test_ios_takes_the_socket(self):
        """Back from the background, the socket fails: siboot makes it again
        and keeps its keys."""
        self.assertEqual(self.say("ping 3000")[0], "ok")
        os.close(self.server.sock.detach())
        answer = self.say("ping 6000")
        self.assertEqual(answer[0], "ok")
        self.assertEqual(len(self.server.sessions), 1, "the same keys")


if __name__ == "__main__":
    unittest.main()
