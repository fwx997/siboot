"""WireGuard's side of the loopback: siboot answers the WireGuard app at
127.0.0.1:51820 and hands every IPv4 packet for 10.7.0.1 back to this device
with its source and destination addresses swapped, ports unchanged. That's
what LocalDevVPN did inside its own tunnel, and what sing-box's
`loopback_address` does. WireGuard can't do it alone, so here siboot plays
the WireGuard server, as SideStore's em_proxy does.

The tunnel is SideStore's own (SideStore.conf: Address 10.7.0.10/24,
AllowedIPs 10.7.0.1/32, Endpoint 127.0.0.1:51820), with em_proxy's keys, so
the tunnel a SideStore user has already works too. siboot's Loopback.conf
leaves out SideStore's PersistentKeepalive: with nothing to answer, the
WireGuard app would keep trying every few seconds.

The protocol is the WireGuard paper's (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s,
no preshared key). siboot answers handshakes as the responder. It also starts
one itself when a packet comes for keys it doesn't know (siboot ran again
while WireGuard kept its session): the WireGuard app would otherwise wait 15
seconds before shaking hands again. Swapping two addresses changes neither
the IPv4 checksum nor TCP's or UDP's, so a packet goes back as it came.

iOS stops a-Shell in the background and can take its sockets: the socket is
made again the next time a read fails. If another app holds the port (SideStore,
or SideInstaller, which answer WireGuard the same way), siboot tries again
every few seconds and says so (`status`)."""

import base64
import hashlib
import hmac
import os
import socket
import struct
import threading
import time

from .. import crypto
from ..log import line as log

HOST, PORT = "127.0.0.1", 51820
# em_proxy's keys (SideStore/em_proxy, keys/): siboot is the server, the
# WireGuard app the client. Public on purpose: the tunnel only ever carries
# this device's own packets, from and to 127.0.0.1.
SERVER_PRIVATE = base64.b64decode("UI+sCDEketXDq6vOAidLe0mYiHogMh1TA2zg3CqlxEA=")
CLIENT_PUBLIC = base64.b64decode("ow01dGyrgRSrjln9bGb6fx0FwY5XKSVMTaoKQ2GDSkM=")
# What the WireGuard app imports. The keys are SideStore.conf's.
CONFIG_NAME = "Loopback.conf"
CONFIG = """[Interface]
PrivateKey = AIIeeUDvk3NeAFJ9BWCQvPJize/9WZibMnGJ/0rt5k4=
Address = 10.7.0.10/24

[Peer]
PublicKey = kHDoekeYhBvfW9a9UQ+UCmpbG423eejTjcjW+DT+JF0=
AllowedIPs = 10.7.0.1/32
Endpoint = 127.0.0.1:51820
"""

CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"
LABEL_MAC1 = b"mac1----"
PSK = bytes(32)
INITIATION, RESPONSE, COOKIE, DATA = 1, 2, 3, 4
TAI64_BASE = 0x400000000000000A

SESSION_LIFE = 300          # s: the WireGuard app makes new keys every 2 minutes
SESSIONS_KEPT = 16
INITIATE_EVERY = 2.0        # s between handshakes siboot starts itself
BIND_RETRY = 3.0            # s between tries while another app holds the port


def _hash(data):
    return hashlib.blake2s(data).digest()


def _mac(key, data):
    return hashlib.blake2s(data, key=key, digest_size=16).digest()


def _hmac(key, data):
    return hmac.new(key, data, hashlib.blake2s).digest()


def _kdf(key, data, n):
    t0 = _hmac(key, data)
    out, last = [], b""
    for i in range(1, n + 1):
        last = _hmac(t0, last + bytes((i,)))
        out.append(last)
    return out


def _nonce(counter):
    return b"\0\0\0\0" + struct.pack("<Q", counter)


def _seal(key, plain, ad):
    return crypto.chacha(key).encrypt(_nonce(0), plain, ad)


def _open(key, sealed, ad):
    return crypto.chacha(key).decrypt(_nonce(0), sealed, ad)


def tai64n(now=None):
    now = time.time() if now is None else now
    secs = int(now)
    return struct.pack(">QI", TAI64_BASE + secs, int((now - secs) * 1e9))


C0 = _hash(CONSTRUCTION)
H0 = _hash(C0 + IDENTIFIER)


class Session:
    """One set of transport keys, under the index siboot gave it."""

    __slots__ = ("peer", "send", "recv", "counter", "created")

    def __init__(self, peer, send_key, recv_key):
        self.peer = peer
        self.send = crypto.chacha(send_key)
        self.recv = crypto.chacha(recv_key)
        self.counter = 0
        self.created = time.monotonic()

    def seal(self, plain):
        """A transport message for `plain` (b"" is a keepalive)."""
        n = self.counter
        self.counter += 1
        return b"\x04\0\0\0" + self.peer + struct.pack("<Q", n) + self.send.encrypt(_nonce(n), plain, None)


class Reflector:
    """The WireGuard server: `start` runs it on a thread of its own."""

    def __init__(self, host=HOST, port=PORT, private=SERVER_PRIVATE, peer=CLIENT_PUBLIC):
        self.address = (host, port)
        self.static, self.static_public = crypto.x25519_private(private)
        self.peer = peer
        self.static_dh = crypto.x25519_shared(self.static, peer)
        self.mac1_in = _hash(LABEL_MAC1 + self.static_public)     # on what comes to siboot
        self.mac1_out = _hash(LABEL_MAC1 + peer)                  # on what siboot sends
        self.h_as_responder = _hash(H0 + self.static_public)
        self.h_as_initiator = _hash(H0 + peer)
        self.sessions = {}
        self.pending = None           # siboot's own handshake: (index, ck, h, ephemeral, endpoint, sent)
        self.last_timestamp = b""
        self.sock = None
        self.error = None             # why the port isn't siboot's
        self.seen = 0.0               # monotonic time of the last packet that decrypted
        self.reflected = 0
        self.stop_event = threading.Event()
        self.thread = None
        self.lock = threading.Lock()

    # ------------------------------------------------------------ running

    def start(self):
        if self.thread is None:
            self.thread = threading.Thread(target=self.run, daemon=True, name="wireguard")
            self.thread.start()
        return self

    def stop(self):
        """Lets the port go (the build after an update binds it again)."""
        self.stop_event.set()
        self._close()
        if self.thread is not None and self.thread is not threading.current_thread():
            self.thread.join(2)

    def bind(self):
        """Whether the port is siboot's now."""
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
            try:
                s.setsockopt(socket.SOL_SOCKET, opt, 4 << 20)
            except OSError:
                pass
        try:
            s.bind(self.address)
        except OSError as e:
            s.close()
            why = "%s:%d is taken: %s" % (self.address[0], self.address[1], e.strerror or e)
            if why != self.error:
                log("wireguard: %s" % why)
            with self.lock:
                self.error = why
            return False
        s.settimeout(1.0)
        with self.lock:
            if self.error:
                log("wireguard: answering at %s:%d" % self.address)
            self.sock, self.error = s, None
        return True

    def _close(self):
        with self.lock:
            s, self.sock = self.sock, None
        if s is not None:
            # shutdown wakes the read waiting on it, so the port is free at once.
            for f in (lambda: s.shutdown(socket.SHUT_RDWR), s.close):
                try:
                    f()
                except OSError:
                    pass

    def run(self):
        while not self.stop_event.is_set():
            if self.sock is None and not self.bind():
                self.stop_event.wait(BIND_RETRY)
                continue
            s = self.sock
            if s is None:
                continue
            try:
                data, endpoint = s.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError as e:
                if self.stop_event.is_set():
                    return
                # Back from the background, iOS may have taken the socket.
                log("wireguard: the socket failed (%s); making it again" % (e.strerror or e))
                self._close()
                time.sleep(0.2)
                continue
            try:
                self.handle(data, endpoint)
            except OSError as e:
                log("wireguard: couldn't answer %s:%d: %s" % (endpoint[0], endpoint[1], e.strerror or e))
            except Exception as e:                      # never the thread's end
                log("wireguard: %s: %s" % (type(e).__name__, e))
        self._close()

    def status(self):
        """{bound, error, seen}: `seen`, seconds since a WireGuard packet last
        came in, or None."""
        with self.lock:
            return {"bound": self.sock is not None, "error": self.error,
                    "seen": time.monotonic() - self.seen if self.seen else None}

    def send(self, data, endpoint):
        s = self.sock
        if s is not None:
            s.sendto(data, endpoint)

    # ------------------------------------------------------------ messages

    def handle(self, data, endpoint):
        if len(data) < 4 or data[1:4] != b"\0\0\0":
            return
        kind = data[0]
        if kind == DATA:
            self.on_data(data, endpoint)
        elif kind == INITIATION and len(data) == 148:
            self.on_initiation(data, endpoint)
        elif kind == RESPONSE and len(data) == 92:
            self.on_response(data, endpoint)
        # A cookie reply (the app under load) is passed over: siboot's next try comes soon enough.

    def _index(self):
        while True:
            i = os.urandom(4)
            if i not in self.sessions and not (self.pending and self.pending[0] == i):
                return i

    def _keep(self, index, session):
        now = time.monotonic()
        for k in [k for k, v in self.sessions.items() if now - v.created > SESSION_LIFE]:
            del self.sessions[k]
        while len(self.sessions) >= SESSIONS_KEPT:
            del self.sessions[min(self.sessions, key=lambda k: self.sessions[k].created)]
        self.sessions[index] = session

    def on_initiation(self, m, endpoint):
        """The WireGuard app's handshake: answered, and the keys kept."""
        if not hmac.compare_digest(_mac(self.mac1_in, m[:116]), m[116:132]):
            return
        sender, e_i = m[4:8], m[8:40]
        ck = _kdf(C0, e_i, 1)[0]
        h = _hash(self.h_as_responder + e_i)
        ck, k = _kdf(ck, crypto.x25519_shared(self.static, e_i), 2)
        try:
            s_i = _open(k, m[40:88], h)
        except Exception:
            return
        if not hmac.compare_digest(s_i, self.peer):
            return
        h = _hash(h + m[40:88])
        ck, k = _kdf(ck, self.static_dh, 2)
        try:
            stamp = _open(k, m[88:116], h)
        except Exception:
            return
        h = _hash(h + m[88:116])
        if stamp <= self.last_timestamp:
            return                    # replayed
        self.last_timestamp = stamp

        ephemeral, e_r = crypto.x25519_pair()
        ck = _kdf(ck, e_r, 1)[0]
        h = _hash(h + e_r)
        ck = _kdf(ck, crypto.x25519_shared(ephemeral, e_i), 1)[0]
        ck = _kdf(ck, crypto.x25519_shared(ephemeral, s_i), 1)[0]
        ck, tau, k = _kdf(ck, PSK, 3)
        h = _hash(h + tau)
        empty = _seal(k, b"", h)
        index = self._index()
        msg = b"\x02\0\0\0" + index + sender + e_r + empty
        msg += _mac(self.mac1_out, msg) + bytes(16)
        t_recv, t_send = _kdf(ck, b"", 2)
        self._keep(index, Session(sender, t_send, t_recv))
        self.send(msg, endpoint)

    def initiate(self, endpoint):
        """siboot's own handshake, for a packet under keys it doesn't know."""
        now = time.monotonic()
        if self.pending and now - self.pending[5] < INITIATE_EVERY:
            return
        ephemeral, e_i = crypto.x25519_pair()
        ck = _kdf(C0, e_i, 1)[0]
        h = _hash(self.h_as_initiator + e_i)
        ck, k = _kdf(ck, crypto.x25519_shared(ephemeral, self.peer), 2)
        static = _seal(k, self.static_public, h)
        h = _hash(h + static)
        ck, k = _kdf(ck, self.static_dh, 2)
        stamp = _seal(k, tai64n(), h)
        h = _hash(h + stamp)
        index = self._index()
        msg = b"\x01\0\0\0" + index + e_i + static + stamp
        msg += _mac(self.mac1_out, msg) + bytes(16)
        self.pending = (index, ck, h, ephemeral, endpoint, now)
        log("wireguard: a packet under keys siboot doesn't have; shaking hands again")
        self.send(msg, endpoint)

    def on_response(self, m, endpoint):
        """The answer to siboot's own handshake: a keepalive confirms the keys."""
        p = self.pending
        if p is None or m[8:12] != p[0] or not hmac.compare_digest(_mac(self.mac1_in, m[:60]), m[60:76]):
            return
        index, ck, h, ephemeral, _, _ = p
        e_r = m[12:44]
        ck = _kdf(ck, e_r, 1)[0]
        h = _hash(h + e_r)
        ck = _kdf(ck, crypto.x25519_shared(ephemeral, e_r), 1)[0]
        ck = _kdf(ck, crypto.x25519_shared(self.static, e_r), 1)[0]
        ck, tau, k = _kdf(ck, PSK, 3)
        h = _hash(h + tau)
        try:
            _open(k, m[44:60], h)
        except Exception:
            return
        self.pending = None
        t_send, t_recv = _kdf(ck, b"", 2)
        session = Session(m[4:8], t_send, t_recv)
        self._keep(index, session)
        self.send(session.seal(b""), endpoint)

    def on_data(self, m, endpoint):
        if len(m) < 32:
            return
        session = self.sessions.get(m[4:8])
        if session is None:
            self.initiate(endpoint)
            return
        try:
            plain = session.recv.decrypt(b"\0\0\0\0" + m[8:16], m[16:], None)
        except Exception:
            return
        self.seen = time.monotonic()
        if len(plain) < 20 or plain[0] >> 4 != 4:
            return                    # a keepalive, or not IPv4
        p = bytearray(plain)
        p[12:16], p[16:20] = plain[16:20], plain[12:16]
        self.reflected += 1
        self.send(session.seal(bytes(p)), endpoint)


_reflector = None
_start_lock = threading.Lock()


def start():
    """The reflector of this run, started once."""
    global _reflector
    with _start_lock:
        if _reflector is None:
            _reflector = Reflector().start()
        return _reflector


def stop():
    global _reflector
    with _start_lock:
        r, _reflector = _reflector, None
    if r is not None:
        r.stop()


def status():
    """The reflector's `status`, or None when it isn't running (tests, a
    computer)."""
    r = _reflector
    return r.status() if r is not None else None


def recently(within):
    """Whether WireGuard brought a packet in the last `within` seconds."""
    s = status()
    return bool(s and s["seen"] is not None and s["seen"] <= within)


def write_config(folder):
    """Loopback.conf in `folder` (the Files app's siboot folder), for the
    WireGuard app to import. Its path."""
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, CONFIG_NAME)
    with open(path, "w", encoding="utf-8") as f:
        f.write(CONFIG)
    return path
