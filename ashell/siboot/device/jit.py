"""JIT for apps signed with get-task-allow (every app siboot installs),
the way StikDebug does it over the same pairing and LocalDevVPN:

1. The Developer Disk Image: on iOS 26.4+ a cryptex, installed through
   cryptexd (`com.apple.security.cryptexd.remote`) with a Cryptex1 ticket
   Apple's TSS signs for this device. The files come from
   doronz88/DeveloperDiskImage, as StikDebug downloads them: from
   raw.githubusercontent.com, or jsDelivr's copy when GitHub doesn't answer
   (SideInstaller #179, an HTTP 504), as it doesn't where it's blocked.
2. The app is launched (stopped, when it asks for JIT itself) through
   CoreDevice's app service.
3. debugserver (`com.apple.internal.dt.remote.debugproxy`, there once the
   image is installed) attaches. Apps that ask for JIT pages the iOS 26 way
   (`brk #0xf00d`, StikDebug's universal.js, or the older `brk #0x69`,
   legacy.js) are served until they detach; any other app is detached at
   once, which is all JIT needed before iOS 26.

Protocols read from jkcoxson/idevice (MIT): cryptexd, tss, core_device
app_service, debug_proxy. Script behaviour from StikDebug (AGPL), not code."""

import os
import plistlib
import threading
import uuid

from .. import http, state
from ..log import line as log
from .xpc import I64, FileTransfer, RemoteXpc

DDI_PATH = "PersonalizedImages/Xcode_iOS_DDI_Cryptex"
# Each file is under jsDelivr's 20 MB limit for GitHub files.
DDI_MIRRORS = ("https://raw.githubusercontent.com/doronz88/DeveloperDiskImage/main",
               "https://cdn.jsdelivr.net/gh/doronz88/DeveloperDiskImage@main")
TSS_URL = "http://gs.apple.com/TSS/controller?action=2"
CRYPTEXD = "com.apple.security.cryptexd.remote"
APP_SERVICE = "com.apple.coredevice.appservice"
DEBUG_PROXY = "com.apple.internal.dt.remote.debugproxy"
DDI_IDENTIFIER = "com.apple.MobileAsset.DDI"
# The four payloads a cryptex install pushes besides the ticket.
PAYLOADS = ("Cryptex1,GenericDmg", "Cryptex1,GenericTrustCache", "Cryptex1,CryptexInfoPlist",
            "Cryptex1,GenericVolume")
# Apps StikDebug serves with universal.js (they ask for JIT through brk;
# StikDebug/SUPPORTED_APPS.md, read 2026-12-01, and main's list).
UNIVERSAL = ("Amethyst", "Andarium", "MeloNX", "XeniOS", "MeloCafe", "Manic EMU", "DukeX", "TachyonU", "touchHLE",
             "HyperHLE", "Applesauce", "RPCS3", "AetherPS4", "Husk", "Utsuro", "Henge")
# Apps StikDebug serves with legacy.js (one `brk #0x69` region request).
LEGACY = ("UTM", "DolphiniOS", "Flycast", "ARMSX2 iOS")
# LiveContainer runs its apps in its own process: an emulator inside it asks
# for JIT through LiveContainer's, which StikDebug then serves with
# universal.js (SUPPORTED_APPS.md: "assign the script indicated below").
# Attaching and detaching only, as BariStore did, left them without JIT
# (BariStore 1.2.4-alpha.1: Henge and AetherPS4 in LiveContainer).
SERVED_HOSTS = ("com.kdt.livecontainer",)


class JitError(Exception):
    pass


def ddi_urls(name):
    """Where a disk image file comes from, in the order tried."""
    return ["%s/%s/%s" % (mirror, DDI_PATH, name) for mirror in DDI_MIRRORS]


def _d(v, *path):
    for p in path:
        v = v.get(p) if isinstance(v, dict) else None
    return v


# --- cryptexd -----------------------------------------------------------------------

def cryptexd(session, routine, argv, files=()):
    """One cryptexd routine on its own connection (the daemon serves one each)."""
    conn = session.connect((CRYPTEXD,))
    try:
        x = RemoteXpc.connect(conn)
        x.send({"routine": routine, "argv": argv}, True)
        for id, data in files:
            x.send_file(id, data)
        reply = x.recv()
    finally:
        conn.close()
    if not isinstance(reply, dict):
        raise JitError("cryptexd answered without a dictionary")
    err = reply.get("cferr")
    if isinstance(err, dict):
        raise JitError("cryptexd %s: %s" % (routine, _d(err, "cferr_userinfo", "NSLocalizedDescription") or "error"))
    code = reply.get("error")
    if code not in (0, None):
        raise JitError("cryptexd %s failed (errno %s)" % (routine, code))
    return reply.get("argv")


def ddi_installed(session):
    argv = cryptexd(session, "copy-installed", {})
    listed = _d(argv, "remote-cryptex-array")
    return any(_d(c, "remote-cryptex-identifier") == DDI_IDENTIFIER for c in listed or [])


def cryptex_identity(manifest):
    """The build identity whose variant is the developer disk image cryptex."""
    for i in manifest.get("BuildIdentities") or []:
        variant = _d(i, "Info", "Variant")
        if isinstance(variant, str) and variant.endswith("Developer Disk Image Cryptex"):
            return i
    raise JitError("the disk image's BuildManifest has no cryptex identity")


def _payload_name(identity, key):
    name = _d(identity, "Manifest", key, "Info", "Path")
    return name if isinstance(name, str) else None


def _number(v, key):
    if isinstance(v, bool):
        raise JitError("%s is not a number" % key)
    if isinstance(v, int):
        if v < 0:
            raise JitError("%s is negative" % key)
        return v
    if isinstance(v, str):
        try:
            return int(v[2:], 16) if v.startswith("0x") else int(v)
        except ValueError:
            raise JitError("%s: %s" % (key, v))
    raise JitError("the cryptex identity has no %s" % key)


def _manifest(client):
    path = os.path.join(state.path("ddi"), "BuildManifest.plist")
    try:
        with open(path, "rb") as f:
            data = f.read()
        if data:
            return plistlib.loads(data)
    except (OSError, plistlib.InvalidFileException):
        pass
    return plistlib.loads(_fetch(client, "BuildManifest.plist"))


def ddi_download_size(client):
    """How many bytes the disk image still needs to download (0 when it is
    kept already): the manifest, then the size each payload's server gives."""
    d = state.path("ddi")
    try:
        identity = cryptex_identity(_manifest(client))
    except (http.HttpError, plistlib.InvalidFileException) as e:
        raise JitError("disk image: %s" % e) from e
    total = 0
    for key in PAYLOADS:
        name = _payload_name(identity, key)
        if not name:
            continue
        p = os.path.join(d, name)
        if os.path.exists(p) and os.path.getsize(p) > 0:
            continue
        for url in ddi_urls(name):
            try:
                r = client.head(url)
                r.read()
            except http.HttpError:
                continue
            if r.ok:
                total += r.content_length() or 0
                break
    return total


def _fetch(client, name):
    """A disk image file, downloaded once and kept in ~/.siboot/ddi."""
    d = state.path("ddi")
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, name)
    try:
        with open(path, "rb") as f:
            data = f.read()
        if data:
            return data
    except OSError:
        pass
    failed = []
    for url in ddi_urls(name):
        host = url.split("/")[2]
        try:
            r = client.get(url, timeout=900)
            if not r.ok:
                r.read()
                failed.append("%s: HTTP %d" % (host, r.status))
                continue
            data = r.read()
        except http.HttpError as e:
            failed.append("%s: %s" % (host, e))
            continue
        if data:
            break
        failed.append("%s: empty" % host)
    else:
        raise JitError("disk image download failed (%s): %s" % (name, "; ".join(failed)))
    if failed:
        log("jit: %s came from jsDelivr (%s)" % (name, "; ".join(failed)))
    tmp = path + ".part"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
    return data


def _ddi_files(client, progress):
    progress("Downloading the developer disk image")
    identity = cryptex_identity(plistlib.loads(_fetch(client, "BuildManifest.plist")))
    payloads = []
    for key in PAYLOADS:
        name = _payload_name(identity, key)
        if not name:
            raise JitError("the manifest names no file for %s" % key)
        payloads.append(_fetch(client, name))
    return identity, payloads


def cryptex_ticket(client, identity, chip, nonce):
    """Apple's Cryptex1 ticket for this device and nonce (TSS)."""
    req = {"@HostPlatformInfo": "mac", "@VersionInfo": "libauthinstall-1033.0.2",
           "@UUID": str(uuid.uuid4()).upper(), "@Cryptex1,Ticket": True,
           "Cryptex1,ChipID": _number(identity.get("Cryptex1,ChipID"), "Cryptex1,ChipID"),
           "Cryptex1,ProductClass": _number(identity.get("Cryptex1,ProductClass"), "Cryptex1,ProductClass")}
    for key in ("Cryptex1,Type", "Cryptex1,SubType", "Cryptex1,UseProductClass", "Cryptex1,NonceDomain",
                "Cryptex1,Version", "Cryptex1,PreauthorizationVersion"):
        if key not in identity:
            raise JitError("the cryptex identity has no %s" % key)
        req[key] = identity[key]
    req["Cryptex1,Nonce"] = nonce
    production = chip.get("img4_chip_cpro")
    if not isinstance(production, (bool, int)):
        raise JitError("the device did not say whether it is a production device")
    req["Cryptex1,ProductionMode"] = bool(production)

    def field(k):
        v = chip.get(k)
        if not isinstance(v, int):
            raise JitError("the device sent no %s" % k)
        return v

    req["Cryptex1,UDID"] = field("img4_chip_chip").to_bytes(8, "big") + field("img4_chip_ecid").to_bytes(8, "big")
    req["Cryptex1,UniqueTagList"] = b""
    for key, entry in (identity.get("Manifest") or {}).items():
        if key.startswith("Cryptex1,") and isinstance(entry, dict) and _d(entry, "Info", "Personalize") is True \
                and "Digest" in entry:
            req[key] = {"Digest": entry["Digest"]}
    try:
        r = client.post(TSS_URL, headers={"Cache-Control": "no-cache", "Content-type": 'text/xml; charset="utf-8"',
                                          "User-Agent": "InetURL/1.0"},
                        body=plistlib.dumps(req, fmt=plistlib.FMT_XML), timeout=60)
        text = r.text()
    except http.HttpError as e:
        raise JitError("Apple's signing server: %s" % e) from e
    if "REQUEST_STRING=" not in text:
        raise JitError("Apple's signing server refused the disk image (%s)" % text.split("&REQUEST_STRING=")[0][:200])
    try:
        reply = plistlib.loads(text.split("REQUEST_STRING=", 1)[1].encode())
    except Exception as e:
        raise JitError("TSS answer: %s" % e) from e
    ticket = reply.get("Cryptex1,Ticket") or reply.get("ApImg4Ticket")
    if not isinstance(ticket, bytes):
        raise JitError("Apple's answer has no Cryptex1 ticket")
    return ticket


def ensure_ddi(session, client, progress):
    """Installs the developer disk image unless it already is. True when it
    was installed now (the RSD service list then needs a fresh session)."""
    if ddi_installed(session):
        return False
    identity, payloads = _ddi_files(client, progress)
    progress("Asking Apple to sign the disk image for this device")
    chip = cryptexd(session, "read-personalization-id", {})
    if not isinstance(chip, dict):
        raise JitError("cryptexd sent no personalization identifiers")
    domain = _number(identity.get("Cryptex1,NonceDomain"), "Cryptex1,NonceDomain")
    blob = _d(cryptexd(session, "get-nonce", {"nonce-domain-handle": domain}), "nonce")
    # A 2-byte lead, the nonce, then its length as little-endian u32.
    if not isinstance(blob, bytes) or len(blob) < 6:
        raise JitError("cryptexd sent a malformed nonce")
    n = int.from_bytes(blob[-4:], "little")
    if 2 + n > len(blob):
        raise JitError("cryptexd sent a malformed nonce")
    ticket = cryptex_ticket(client, identity, chip, blob[2:2 + n])
    progress("Installing the developer disk image")

    def need(k):
        if k not in identity:
            raise JitError("the cryptex identity has no %s" % k)
        return identity[k]

    properties = {"Cryptex1,UseProductClass": need("Cryptex1,UseProductClass"), "MountedCryptex": False,
                  "Cryptex1,SubType": _number(need("Cryptex1,SubType"), "Cryptex1,SubType"),
                  "Cryptex1,NonceDomain": domain, "Cryptex1,Version": need("Cryptex1,Version"),
                  "Cryptex1,PreauthVersion": need("Cryptex1,PreauthorizationVersion")}
    # image, trustcache, ticket, info, volume hash: transfer ids 1-5.
    files = [payloads[0], payloads[1], ticket, payloads[2], payloads[3]]
    argv = {"auth": 0, "client-version": 3, "cryptex1-properties": properties, "image-type-index": I64(10),
            "nonce-persistence": 1, "persistence": 2}
    for i, key in enumerate(("image", "trustcache", "im4m", "info", "volumehash")):
        argv[key] = FileTransfer(i + 1, len(files[i]))
    cryptexd(session, "install", argv, [(i + 1, f) for i, f in enumerate(files)])
    log("jit: developer disk image installed")
    return True


# --- app service ----------------------------------------------------------------------

def launch(session, bundle_id, stopped):
    """Launches the app, stopped at its first instruction when `stopped`
    (apps served through brk must not run before the debugger is there); its
    pid."""
    conn = session.connect((APP_SERVICE,))
    try:
        x = RemoteXpc.connect(conn)
        version = {"originalComponentsCount": I64(2), "components": [629, 3], "stringValue": "629.3"}
        request = {
            "CoreDevice.CoreDeviceDDIProtocolVersion": I64(0),
            "CoreDevice.action": {},
            "CoreDevice.coreDeviceVersion": version,
            "CoreDevice.deviceIdentifier": str(uuid.uuid4()),
            "CoreDevice.featureIdentifier": "com.apple.coredevice.feature.launchapplication",
            "CoreDevice.input": {
                "applicationSpecifier": {"bundleIdentifier": {"_0": bundle_id}},
                "options": {"arguments": [], "environmentVariables": {}, "standardIOUsesPseudoterminals": True,
                            "startStopped": stopped, "terminateExisting": True, "user": {"active": True},
                            "platformSpecificOptions": plistlib.dumps({}, fmt=plistlib.FMT_XML)},
                "standardIOIdentifiers": {}},
            "CoreDevice.invocationIdentifier": str(uuid.uuid4()),
        }
        x.send(request, True)
        reply = x.recv()
    finally:
        conn.close()
    output = _d(reply, "CoreDevice.output")
    if not isinstance(output, dict):
        raise JitError("the device did not launch the app: %r" % (_d(reply, "CoreDevice.error"),))
    pid = _d(output, "processToken", "processIdentifier")
    if not isinstance(pid, int):
        raise JitError("the launch answer has no process id")
    return pid


# --- debugserver -------------------------------------------------------------------------

class Gdb:
    """GDB remote serial protocol to debugserver, acknowledgements off."""

    def __init__(self, conn):
        self.conn, self.ack = conn, True

    def _byte(self, timeout=20):
        return self.conn.read_exact(1, timeout)[0]

    def send_raw(self, data):
        self.conn.write_all(data)

    def command(self, packet, timeout=20):
        self.send_raw(b"$%s#%02x" % (packet.encode(), sum(packet.encode()) & 0xFF))
        return self.response(timeout)

    def response(self, timeout=20):
        """One reply packet, with run-length encoding and escapes undone."""
        while self._byte(timeout) != ord("$"):
            pass
        out = bytearray()
        while True:
            b = self._byte(timeout)
            if b == ord("#"):
                break
            if b == ord("}"):
                out.append(self._byte(timeout) ^ 0x20)
            elif b == ord("*"):
                n = max(self._byte(timeout) - 29, 0)
                if out:
                    out += bytes((out[-1],)) * n
            else:
                out.append(b)
        self._byte(timeout)
        self._byte(timeout)
        if self.ack:
            self.send_raw(b"+")
        return out.decode("utf-8", "replace")


def register(stop, number):
    """A register from a stop reply ("…;10:0011223344556677;…"), little-endian hex."""
    key = ";%s:" % number
    at = stop.find(key)
    if at >= 0:
        at += len(key)
    elif stop.startswith(number + ":"):
        at = len(number) + 1
    else:
        return None
    try:
        return int.from_bytes(bytes.fromhex(stop[at:at + 16]), "little") if len(stop) >= at + 16 else None
    except ValueError:
        return None


def thread_of(stop):
    at = stop.find("thread:")
    return stop[at + 7:].split(";")[0] if at >= 0 else None


def le_hex(v):
    return (v & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little").hex()


def prepare_region(gdb, start, size):
    """Writes one byte to every 16 KiB page of the region, which makes the
    pages usable for JIT (StikDebug's prepare_memory_region)."""
    page = 16384
    pages = list(range((size + page - 1) // page))
    for at in range(0, len(pages), 128):
        batch = pages[at:at + 128]
        out = b""
        for p in batch:
            packet = ("M%x,1:69" % (start + p * page)).encode()
            out += b"$%s#%02x" % (packet, sum(packet) & 0xFF)
        gdb.send_raw(out)
        for _ in batch:
            gdb.response()


DETACH, UNIVERSAL_JS, LEGACY_JS = "detach", "universal", "legacy"


SCRIPTS = (DETACH, UNIVERSAL_JS, LEGACY_JS)


def _plain(name):
    """A name compared without case and accents ("MeloCafé" is "melocafe")."""
    import unicodedata
    return "".join(c for c in unicodedata.normalize("NFKD", name) if not unicodedata.combining(c)).casefold().strip()


def script_for(name, bundle_id=""):
    if bundle_id.startswith(SERVED_HOSTS):
        return UNIVERSAL_JS
    if _plain(name) in {_plain(n) for n in UNIVERSAL}:
        return UNIVERSAL_JS
    if _plain(name) in {_plain(n) for n in LEGACY}:
        return LEGACY_JS
    return DETACH


def serve(gdb, script):
    """Serves the app's JIT requests until it detaches (or the one legacy one):
    "detached", or "ended" when the app quit meanwhile."""
    served = 0
    while True:
        stop = gdb.command("c", timeout=24 * 3600)
        tid, pc = thread_of(stop), register(stop, "20")
        if tid is None or pc is None:
            if stop.startswith(("W", "X")):
                return "ended"
            continue
        word = gdb.command("m%x,4" % pc)
        try:
            insn = int.from_bytes(bytes.fromhex(word[:8]), "little")
        except ValueError:
            insn = 0
        immediate = (insn >> 5) & 0xFFFF
        ours = insn & 0xFFE0001F == 0xD4200000 and (
            (script == LEGACY_JS and immediate == 0x69) or (script == UNIVERSAL_JS and immediate in (0xF00D, 0x69, 0x68)))
        if not ours:
            # Not a request: the signal goes back to the app, as without a
            # debugger (a brk of its own included: kept, it would trap again
            # at once, forever).
            if len(stop) >= 3:
                gdb.command("vCont;S%s:%s" % (stop[1:3], tid))
            continue
        x0, x1, x16 = (register(stop, r) or 0 for r in ("00", "01", "10"))
        skip = "P20=%s;thread:%s;" % (le_hex(pc + 4), tid)     # moves the thread past the brk
        if script == LEGACY_JS and immediate == 0x69:
            prepare_region(gdb, x0, x1)
            gdb.command(skip)
            return "detached"
        if script == UNIVERSAL_JS and immediate == 0xF00D:
            gdb.command(skip)
            if x16 == 0:
                return "detached"
            if x16 == 1 and (x0 or x1):
                page = x0
                if page == 0:
                    r = gdb.command("_M%x,rx" % x1)
                    try:
                        page = int(r.strip(), 16)
                    except ValueError:
                        raise JitError("no RX memory: %s" % r)
                prepare_region(gdb, page, x1)
                gdb.command("P0=%s;thread:%s;" % (le_hex(page), tid))
                served += 1
                log("jit: region %d ready at %#x (%d bytes)" % (served, page, x1))
            elif x16 == 2:
                log("jit: the app sent a script of its own (StikDebug's script engine): not run")
            elif x16 != 1:
                log("jit: command %d is unknown" % x16)
        elif script == UNIVERSAL_JS and immediate == 0x69:
            gdb.command(skip)
            gdb.command("P0=%s;thread:%s;" % (le_hex(0xE0000069), tid))
        elif script == UNIVERSAL_JS and immediate == 0x68:
            # A script of the app's own for StikDebug's JavaScript engine (brk
            # #0x68, or command 2): siboot runs none; the app goes on.
            gdb.command(skip)
            log("jit: the app sent a script of its own (StikDebug's script engine): not run")


_serving = []
_serving_lock = threading.Lock()


def serving():
    """The apps siboot serves now: threads that end when theirs detaches or
    quits (`siboot` waits for them before it exits)."""
    with _serving_lock:
        _serving[:] = [t for t in _serving if t.is_alive()]
        return list(_serving)


def _serve_on(gdb, conn, script, name):
    try:
        how = serve(gdb, script)
        if how != "ended":
            gdb.command("D")
        log("jit: %s %s" % (name, how))
    except Exception as e:
        # The tunnel went (a-Shell stopped in the background, another
        # pairing): the app runs on with what it was given.
        log("jit: serving %s ended: %s" % (name, e))
    finally:
        conn.close()


def enable(session, bundle_id, name, progress, script=None):
    """Enables JIT for `bundle_id` (`name`: its display name) and starts it;
    `script` (DETACH, UNIVERSAL_JS, LEGACY_JS) chosen by the user, else from
    StikDebug's lists. A served app is served on a thread of its own: the
    task ends once the app runs, as StikDebug does (BariStore 1.2.4-alpha.2: "JIT
    aktifleştirilsin yeter", no Picture in Picture for it). Apps ask for their
    JIT memory as they start, then detach; while a-Shell is stopped in the
    background, a request waits until it runs again."""
    script = script if script in SCRIPTS else script_for(name, bundle_id)
    log("jit: %s with %s" % (bundle_id, script))
    progress("Starting %s" % name)
    # An app that is only attached and detached starts running: one started
    # stopped stayed frozen after the detach (BariStore's tests: JITProbe hung).
    pid = launch(session, bundle_id, script != DETACH)
    log("jit: %s launched as pid %d" % (bundle_id, pid))
    progress("Attaching the debugger")
    conn = session.connect((DEBUG_PROXY,))
    handed = False
    try:
        gdb = Gdb(conn)
        try:
            gdb.send_raw(b"++")
            if gdb.command("QStartNoAckMode") == "OK":
                gdb.ack = False
            attach = gdb.command("vAttach;%x" % pid)
        except TimeoutError:
            raise JitError("debugserver did not answer")
        if attach.startswith("E"):
            raise JitError("debugserver could not attach (%s)." % attach)
        if script == DETACH:
            # Attach and detach is all JIT took before iOS 26. On iPhones with
            # TXM it only marks the app as debugged: memory becomes executable
            # only through the brk requests apps made for iOS 26 send.
            try:
                gdb.command("D")
            except (TimeoutError, OSError):
                pass
        else:
            t = threading.Thread(target=_serve_on, args=(gdb, conn, script, name), daemon=True,
                                 name="jit-%s" % bundle_id)
            with _serving_lock:
                _serving.append(t)
            t.start()
            handed = True
    finally:
        if not handed:
            conn.close()
    return "%s started with JIT." % name
