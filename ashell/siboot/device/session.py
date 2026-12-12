"""One live connection to this device: control channel + TLS-PSK CDTunnel +
our TCP stack + RSD service map. The loopback hands every connection for
10.7.0.1 back to the device with source and destination swapped, so it
reaches the device's own RemotePairing service (port 49152, or another
dynamic port) from outside, as a computer's would. WireGuard does that
through siboot's own WireGuard server (wireguard.py), and LocalDevVPN, gone
from the App Store in December 2026, still does where it's installed.

a-Shell can run `ifconfig` whenever it likes, so Wi-Fi and mobile data are
read at every check (rootshell could only note them at the start; Open Minis
could not read them at all): on mobile data alone the loopback carries the
connection but iOS refuses every new one, so that is said at once, before any
port is knocked on. In Airplane Mode the device takes them again, which
Mobile Data Mode (app.py, mobiledata.py) has the user turn on. WireGuard
stops in Airplane Mode (the app pauses with no network), so Mobile Data Mode
works only through LocalDevVPN."""

import json
import os
import queue
import socket
import threading
import time
import uuid
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

from .. import state
from ..log import line as log
from ..pairing import netinfo
from . import rppairing, tls_psk, wireguard, xpc
from .tcp import Reassembler, Stack, TcpError

LOOPBACK = "10.7.0.1"
PAIRING_PORT = 49152

# The apps that loop 10.7.0.1 back to this iPhone.
WIREGUARD, LOCALDEVVPN = "WireGuard", "LocalDevVPN"

NO_VPN = "Loopback isn't on. Turn it on in WireGuard, then try again."
NO_ROUTE = "No connection to the device. Join Wi-Fi and turn on Loopback in WireGuard."
WIREGUARD_TAKEN = ("WireGuard is on, but another app answers it (SideStore or SideInstaller), so siboot can't. Close "
                   "that app: swipe it away in the App Switcher. Then try again.")
MOBILE_DATA = ("This iPhone is on mobile data, not Wi-Fi, and iOS doesn't accept new connections through the "
               "loopback then. Join Wi-Fi, or try Mobile Data Mode (beta) from siboot's page.")
MOBILE_DATA_WIREGUARD = ("This iPhone is on mobile data, not Wi-Fi, and iOS doesn't accept new connections through "
                         "the loopback then. Join Wi-Fi: WireGuard stops in Airplane Mode, so Mobile Data Mode "
                         "can't use it.")
REFUSED_ON_MOBILE_DATA = ("This iPhone is on mobile data, and iOS keeps its pairing port closed then, so %s:%d "
                          "refused the connection. Turn on Airplane Mode, keep Loopback on, then try again.")


class OpenError(Exception):
    pass


class NoRoute(OpenError):
    """The loopback doesn't answer, or the iPhone is on mobile data alone:
    the message says which."""


class RefusedOnMobileData(NoRoute):
    """The pairing port refused the dial while this iPhone was on mobile data
    alone: Airplane Mode, not another port, is what it takes."""


class NotPaired(OpenError):
    def __str__(self):
        return "this device no longer accepts siboot's pairing; pair again"


def host_uuid():
    """The host UUID every RemoteXPC handshake presents (fixed per install)."""
    try:
        return uuid.UUID(state.read_text("host-uuid").strip()).bytes
    except ValueError:
        u = uuid.uuid4()
        try:
            state.write_private(state.path("host-uuid"), str(u))
        except OSError:
            pass
        return u.bytes


def override_endpoint():
    """SIBOOT_DEVICE=host:port points at a mock device in tests."""
    v = os.environ.get("SIBOOT_DEVICE", "")
    host, _, port = v.rpartition(":")
    return (host, int(port)) if host and port.isdigit() else None


def tcp_echo(host, wait):
    """Whether a connection to host:P reaches siboot's own listener on P: the
    loopback hands every connection for 10.7.0.1 back to this device with
    the addresses swapped and the ports unchanged (LocalDevVPN's
    PacketTunnelProvider, read 2026-11-28; siboot's WireGuard server). Without it nothing answers. The
    connection taken has to come from `host`: on a network whose own
    10.7.0.1 answered, nothing reaches the listener."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dial = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("0.0.0.0", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        dial.settimeout(wait)
        try:
            dial.connect((host, port))
        except (socket.timeout, OSError):
            return False
        listener.settimeout(0.5)
        try:
            taken, peer = listener.accept()
        except (socket.timeout, OSError):
            return False
        taken.close()
        return peer[0] == host
    finally:
        dial.close()
        listener.close()


def vpn_up(tries=2, quiet=False):
    """Whether the loopback answers (a connection to 10.7.0.1 comes back).
    `quiet`: a miss isn't logged (a popup asks every second)."""
    # Two tries: back in the foreground, the first can go nowhere while the
    # VPN comes back (BariStore 1.1.0's logs). Through WireGuard the second
    # waits longer: the WireGuard app waits up to 5 s before it shakes hands
    # again with a server that hadn't answered (siboot not running yet).
    for at in range(tries):
        if at:
            time.sleep(0.3)
        wait = 5.0 if at and (netinfo.discover_vpn() or {}).get("kind") == WIREGUARD else 0.8
        try:
            if tcp_echo(LOOPBACK, wait):
                return True
            if not quiet:
                log("device: nothing came back from %s" % LOOPBACK)
        except OSError as e:
            if not quiet:
                log("device: %s: %s" % (LOOPBACK, e))
    return False


def loopback_kind():
    """Which app the loopback is: WIREGUARD when siboot's WireGuard server
    carried something lately, else by the address the tunnel has
    (Loopback.conf's is siboot's own; LocalDevVPN's are its defaults); None
    when it can't be told."""
    if wireguard.recently(15):
        return WIREGUARD
    vpn = netinfo.discover_vpn()
    return vpn["kind"] if vpn else None


def not_up_why():
    """Why the loopback doesn't answer: WIREGUARD_TAKEN when WireGuard is on
    but siboot's server hasn't its port (another app holds it), else
    NO_VPN."""
    held = wireguard.status()
    if held and held["error"] and (netinfo.discover_vpn() or {}).get("kind") == WIREGUARD:
        return WIREGUARD_TAKEN
    return NO_VPN


def route():
    """None when the device can be reached through the loopback, else why
    not: NO_VPN (WIREGUARD_TAKEN when WireGuard is on but another app holds
    its port), or MOBILE_DATA on mobile data without Wi-Fi (the loopback
    answers then too, but iOS refuses the dial; MOBILE_DATA_WIREGUARD through
    WireGuard, which Mobile Data Mode can't use). With neither Wi-Fi nor
    mobile data (Airplane Mode), the loopback alone decides."""
    if override_endpoint():
        return None
    if not vpn_up():
        return not_up_why()
    links = netinfo.links()
    if links.mobile_only:
        log("device: on mobile data, not Wi-Fi (%s)" % links.summary())
        return MOBILE_DATA_WIREGUARD if loopback_kind() == WIREGUARD else MOBILE_DATA
    return None


ANSWERED, CLOSED, SILENT = "answered", "closed", "silent"


def knock(host, port, answer, connect_timeout=3):
    """Does `port` answer an RPPairing handshake (the RemotePairing service)?
    ANSWERED; CLOSED (refused, or something else took it: look elsewhere);
    SILENT (nothing came back: the loopback is not carrying it)."""
    try:
        s = socket.create_connection((host, port), timeout=connect_timeout)
    except (ConnectionRefusedError, ConnectionResetError):
        return CLOSED
    except OSError:
        return SILENT
    try:
        s.sendall(rppairing.frame({"message": {"plain": {"_0": {"request": {"_0": {"handshake": {"_0": {
            "hostOptions": {"attemptPairVerify": True}, "wireProtocolVersion": rppairing.WIRE_VERSION}}}}}}},
            "originatedBy": "host", "sequenceNumber": 0}))
        s.settimeout(answer)
        return ANSWERED if rppairing.read_exact(s, 9) == b"RPPairing" else CLOSED
    except (OSError, rppairing.VerifyError):
        return CLOSED
    finally:
        s.close()


def _saved_port():
    try:
        p = int(state.read_text("device-port").strip())
        return p if p != PAIRING_PORT and 0 < p < 65536 else None
    except ValueError:
        return None


def endpoint(cancelled=None):
    """Find and verify the current service; a stale silent port is not fatal."""
    e = override_endpoint()
    if e:
        return e
    first = [p for p in (_saved_port(), PAIRING_PORT) if p]
    for port in first:
        k = knock(LOOPBACK, port, 1, connect_timeout=1)
        if k == ANSWERED:
            return LOOPBACK, port
        log("device: port %d is not ready; checking the current route" % port)
        links = netinfo.links()
        if k == CLOSED and links.mobile_only:
            if loopback_kind() == WIREGUARD:
                raise NoRoute(MOBILE_DATA_WIREGUARD)
            log("device: on mobile data, not Wi-Fi (%s): not knocking on the other ports" % links.summary())
            raise RefusedOnMobileData(REFUSED_ON_MOBILE_DATA % (LOOPBACK, port))
    log("device: %d is not the pairing service; knocking on the other dynamic ports" % PAIRING_PORT)
    ports = [p for p in range(PAIRING_PORT + 1, 65536) if p != 62078 and p not in first]
    found = scan_ports(LOOPBACK, ports, cancelled=cancelled)
    if found:
        log("device: the pairing service answers on %d" % found)
        try:
            state.write_private(state.path("device-port"), str(found))
        except OSError as error:
            log("device: could not remember the pairing port: %s" % error)
        return LOOPBACK, found
    raise OpenError("本机配对服务尚未响应，已停止查找并保留配对。请确认回环 VPN 已连接后重试。")


def scan_ports(host, ports, duration=60, cancelled=None):
    """Bounded discovery on either network, including a stale silent port."""
    deadline, remaining = time.monotonic() + duration, iter(ports)
    pool, pending = ThreadPoolExecutor(8), {}
    exhausted = False
    try:
        while time.monotonic() < deadline and not (cancelled and cancelled.is_set()):
            while len(pending) < 8 and not exhausted:
                port = next(remaining, None)
                if port is None:
                    exhausted = True
                    break
                pending[pool.submit(knock, host, port, 0.3, 0.35)] = port
                time.sleep(0.002)
            if not pending:
                return None
            done, _ = wait(pending, timeout=min(0.1, max(0, deadline - time.monotonic())),
                           return_when=FIRST_COMPLETED)
            for future in done:
                port = pending.pop(future)
                if future.result() == ANSWERED:
                    return port
    finally:
        for future in pending:
            future.cancel()
        pool.shutdown(wait=True, cancel_futures=True)
    return None


class Tunnel:
    """Pair-verify, createListener, TLS-PSK, CDTunnel, and our TCP stack on
    it."""

    def __init__(self, record, cancelled=None):
        host, pairing_port = endpoint(cancelled)
        try:
            self.control = rppairing.Control.open(host, pairing_port, record)
        except rppairing.NotPaired:
            raise NotPaired()
        except rppairing.VerifyError as e:
            if rppairing.NO_ANSWER in str(e):
                log("device: %s" % e)
                raise NoRoute(NO_ROUTE)
            raise OpenError("pair-verify: %s" % e)
        log("device: pair-verify ok")
        try:
            port = self.control.create_tcp_listener()
        except rppairing.VerifyError as e:
            self.control.close()
            raise OpenError("tunnel listener: %s" % e)
        try:
            self.sock = socket.create_connection((host, port), timeout=15)
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            reader, writer = tls_psk.connect(self.sock, self.control.psk)
        except (OSError, tls_psk.TlsError) as e:
            self.close()
            raise OpenError("tunnel port %d: %s" % (port, e))
        log("device: TLS-PSK tunnel up on port %d" % port)
        try:
            request = json.dumps({"mtu": 16000, "type": "clientHandshakeRequest"}, separators=(",", ":")).encode()
            writer.write(b"CDTunnel" + len(request).to_bytes(2, "big") + request)
            got = b""
            while True:
                got += reader.read()
                if len(got) >= 10:
                    if got[:8] != b"CDTunnel":
                        raise OpenError("CDTunnel answer without its magic")
                    n = int.from_bytes(got[8:10], "big")
                    if len(got) >= 10 + n:
                        info, rest = json.loads(got[10:10 + n]), got[10 + n:]
                        break
        except (tls_psk.TlsError, ValueError, OSError, OpenError) as e:
            self.close()
            raise OpenError("CDTunnel: %s" % e)

        def addr(v):
            try:
                return socket.inet_pton(socket.AF_INET6, str(v).split("/")[0])
            except (OSError, ValueError):
                return None

        client = addr((info.get("clientParameters") or {}).get("address"))
        server = addr(info.get("serverAddress"))
        try:
            rsd_port = int(info.get("serverRSDPort"))
        except (TypeError, ValueError):
            rsd_port = None
        if not client or not server or not rsd_port:
            self.close()
            raise OpenError("incomplete CDTunnel answer: %s" % json.dumps(info)[:300])
        mtu = (info.get("clientParameters") or {}).get("mtu") or 1280
        log("device: tunnel %s -> %s, RSD port %d, MTU %d" % (socket.inet_ntop(socket.AF_INET6, client),
                                                              socket.inet_ntop(socket.AF_INET6, server),
                                                              rsd_port, mtu))
        self.rsd_port = rsd_port
        self.sock.settimeout(None)
        self.outgoing = queue.Queue()
        self.stack = Stack(client, server, int(mtu), self.outgoing.put)
        self.closed = False
        threading.Thread(target=self._read, args=(reader, rest), daemon=True, name="tunnel-in").start()
        threading.Thread(target=self._write, args=(writer,), daemon=True, name="tunnel-out").start()

    def _read(self, reader, rest):
        assembler = Reassembler()
        for p in assembler.push(rest):
            self.stack.deliver(p)
        while True:
            try:
                data = reader.read()
            except tls_psk.TlsError as e:
                if not self.closed:
                    log("device: tunnel closed: %s" % e)
                self.stack.link_down("the tunnel closed: %s" % e)
                self.outgoing.put(None)
                return
            for p in assembler.push(data):
                self.stack.deliver(p)

    def _write(self, writer):
        while True:
            first = self.outgoing.get()
            if first is None:
                return
            batch = [first]
            size = len(first)
            while size < 256 * 1024:
                try:
                    p = self.outgoing.get_nowait()
                except queue.Empty:
                    break
                if p is None:
                    self.outgoing.put(None)
                    break
                batch.append(p)
                size += len(p)
            try:
                writer.write(b"".join(batch))
            except tls_psk.TlsError:
                return

    def close(self):
        self.closed = True
        if hasattr(self, "outgoing"):
            self.outgoing.put(None)
        for c in (getattr(self, "sock", None), getattr(self, "control", None)):
            if c is not None:
                try:
                    c.close()
                except OSError:
                    pass


class Session:
    def __init__(self, record, cancelled=None):
        self.tunnel = Tunnel(record, cancelled)
        try:
            self.discover()
        except OpenError:
            self.close()
            raise
        udid = self.properties.get("UniqueDeviceID")
        self.udid = udid if isinstance(udid, str) and udid else record.peer.udid

    def discover(self):
        """Asks RSD for the device's services, through this tunnel. Asked
        again after the developer disk image went on, the list has its
        services too: tunnels kept open (pymobiledevice3's tunneld) do so."""
        try:
            rsd = self.tunnel.stack.connect(self.tunnel.rsd_port)
            try:
                self.services, self.properties = xpc.rsd_handshake(rsd, host_uuid())
            finally:
                rsd.close()
        except (TcpError, xpc.XpcError, TimeoutError) as e:
            raise OpenError("RSD: %s" % e)
        log("device: RSD lists %d services" % len(self.services))

    def close(self):
        self.tunnel.close()

    def port(self, names):
        for name in names:
            if name in self.services:
                return self.services[name]
        raise OpenError("the device does not offer %s (Developer Mode off?)" % names[0])

    def connect(self, names):
        try:
            return self.tunnel.stack.connect(self.port(names))
        except TcpError as e:
            raise OpenError(str(e)) from e
