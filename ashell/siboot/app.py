"""siboot while it runs: SideInstaller's app, served as a page. The state the
page shows, the install run with SideInstaller's eight steps, the one tool
task at a time, the popups it asks through, and the device and Apple
sessions it keeps between them (BariStore's app is the model).

Each install or tool task runs on a thread of its own. Python can't stop a
thread from outside, so Cancel ends the run on the page at once and the
thread stops at its next step, question or download piece."""

import base64
import os
import threading
import time
import traceback

from . import VERSION, ashell, catalog, companion, handoff, held, install, loopback, mobiledata, sources, state, triple
from .apple import anisette, gsa, portal as portal_mod
from .device import jit, services, session as session_mod, tcp, tls_psk, xpc
from .log import line as log
from .pairing import flow, netinfo
from .sign import bundle, p12

# SideInstaller's eight steps, as its Install tab names them.
STEPS = ("network", "pair", "connect", "signin", "download", "sign", "install", "finish")
PENDING, ACTIVE, WAITING, DONE, FAILED = "pending", "active", "waiting", "done", "failed"

DEVMODE_OFF = "Developer Mode is off."
NO_DEVICE = "This iPhone isn't paired yet. Pair it in Tools › Pairing."
BUSY = "siboot is busy. Try again when it’s done."
PAIRING_NEEDS_WIFI = ("Pairing needs Wi-Fi: siboot shows itself to Settings over Wi-Fi. Join Wi-Fi and pair once; "
                      "after that, Mobile Data Mode (beta) works on mobile data.")
# Under the Turn on Loopback popup while nothing answers.
WAITING_LOOPBACK = "Waiting for Loopback…"


def route_guide(why):
    """An install's guide for a route check that failed (session.route)."""
    if why == session_mod.MOBILE_DATA_WIREGUARD:
        return {"title": "Join Wi-Fi", "action": None, "steps": [
            "Join Wi-Fi: WireGuard stops in Airplane Mode, so Mobile Data Mode can't use it.", "Tap Install again."]}
    if why == session_mod.WIREGUARD_TAKEN:
        return {"title": "Close the other app", "action": None, "steps": [
            "Swipe SideStore and SideInstaller away in the App Switcher.", "Tap Install again."]}
    return {"title": "Turn on Loopback", "action": ["Set up Loopback", "loopback"], "steps": [
        "Join Wi-Fi.", "Turn on Loopback in WireGuard.", "Tap Install again."]}


class Failure(Exception):
    """A task's end, in words for the page, with SideInstaller's guide for it
    when there's one ({title, steps, action: [label, what] or None})."""

    def __init__(self, message, guide=None):
        super().__init__(message)
        self.guide = guide


class Cancelled(Failure):
    pass


class NotPairedYet(Exception):
    pass


def _bounded(f, secs, why, dispose=None):
    """f() on a thread of its own, at most `secs` seconds: after a-Shell was
    in the background, a tunnel iOS took away may never answer."""
    out = {}
    guard, expired = threading.Lock(), threading.Event()

    def run():
        try:
            value = f()
        except BaseException as e:
            with guard:
                out["error"] = e
            return
        with guard:
            late = expired.is_set()
            if not late:
                out["value"] = value
        if late and dispose is not None:
            dispose(value)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(secs)
    with guard:
        if not out:
            expired.set()
            raise session_mod.NoRoute(why)
    if "error" in out:
        raise out["error"]
    return out.get("value")


def words(e):
    """An exception in words for the page; one siboot didn't expect is
    logged with where it happened."""
    known = (Failure, NotPairedYet, gsa.LoginError, portal_mod.PortalError, install.InstallError,
             catalog.CatalogError, session_mod.OpenError, bundle.BundleError, p12.P12Error, jit.JitError,
             services.ServiceError, tcp.TcpError, xpc.XpcError, tls_psk.TlsError, RuntimeError, ValueError, OSError,
             TimeoutError)
    if isinstance(e, known):
        return str(e) or type(e).__name__
    log("crashed:\n%s" % "".join(traceback.format_exception(type(e), e, e.__traceback__)))
    return "siboot failed: %s: %s" % (type(e).__name__, e)


BOOT = os.urandom(6).hex()


def boot_id():
    """This run's id: the page reloads when it changes (a new siboot)."""
    return BOOT


def _text(d, k):
    v = d.get(k) if isinstance(d, dict) else None
    return v if isinstance(v, str) else ""


def display_name(d):
    """An installed app's name as its Home Screen shows it."""
    return _text(d, "CFBundleDisplayName") or _text(d, "CFBundleName") or _text(d, "CFBundleIdentifier")


def steps_for(build):
    name = catalog.SHORT[build]
    titles = {"network": "Connect the VPN", "pair": "Get pairing file", "connect": "Open the device link",
              "signin": "Sign in to Apple ID", "download": "Use your imported IPA" if build == catalog.CUSTOM
              else "Download %s" % name, "sign": "Sign the app",
              "install": "Install it" if build == catalog.CUSTOM else "Install %s" % name, "finish": "Finish setup"}
    return [{"key": k, "title": titles[k], "state": PENDING} for k in STEPS]


def sign_failure(e):
    """A signing failure, with SideInstaller's guide for it when there's one."""
    m = str(e).lower()
    if "app id" in m and ("all 10" in m or "no app id left" in m):
        guide = {"title": "Out of App IDs", "action": None, "steps": [
            "A free Apple ID gets 10 App IDs a week, one per app.", "Wait for one to expire, or use another Apple ID."]}
    elif "1102" in m:
        guide = {"title": "Apple won't sign for this Apple ID", "action": None, "steps": [
            "Apple's developer services aren't available to this Apple ID.", "Use another Apple ID."]}
    elif "2160" in m:
        guide = {"title": "Verify the Apple ID's email", "action": None, "steps": [
            "Verify your email at account.apple.com.", "Then install again."]}
    elif "register this iphone" in m or "8220" in m:
        guide = {"title": "Apple wouldn't register this iPhone", "action": None, "steps": [
            "A team can register 100 devices a year.", "Try again later, or use another Apple ID."]}
    else:
        guide = None
    return Failure(str(e), guide)


def day(unix):
    return time.strftime("%Y-%m-%d", time.gmtime(unix))


def saved_team():
    """The team saved for the signed-in Apple ID: (id, name, free or None)."""
    lines = [l.strip() for l in state.read_text("team").splitlines()]
    if not lines or not lines[0]:
        return None
    kind = lines[2] if len(lines) > 2 else ""
    return lines[0], lines[1] if len(lines) > 1 else "", True if kind == "free" else False if kind == "paid" else None


def sources_updates(listed, entries):
    """Updates the sources offer for apps siboot installed."""
    out = []
    for e in entries:
        app = next((a for a in listed if a["bundle_id"] == e.original_id), None)
        newest = next((v for v in app["versions"] if not v["channel"]), None) if app else None
        if newest is None:
            continue
        have, offered = catalog.version_numbers(e.version), catalog.version_numbers(newest["version"])
        if offered and offered > have:
            out.append({"bundle_id": e.bundle_id, "key": app["key"], "name": app["name"],
                        "version": newest["version"]})
    return out


def percent_encode(text):
    safe = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    return "".join(chr(b) if chr(b) in safe else "%%%02X" % b for b in text.encode())


def livecontainer_certificate_url(data, password):
    """LiveContainer's certificate import (its `livecontainer://certificate`
    link, SideStore's export callback): the .p12 and its password, which it
    keeps for its JIT-less mode."""
    return "livecontainer://certificate?cert=%s&password=%s" % (percent_encode(base64.b64encode(data).decode()),
                                                                percent_encode(password))


class App:
    def __init__(self):
        self.lock = threading.RLock()
        self.busy_lock = threading.Lock()
        self.session_lock = threading.Lock()
        self.apple_lock = threading.Lock()
        self.session = None
        self.apple_pair = None      # (GrandSlam, Account)
        self.answers = {}           # question id -> [Event, answer]
        self.job = 0                # which install or task runs: a cancelled one ends without a word
        self.current = None         # its Cancel (an Event), which its thread also has in `local`
        self.local = threading.local()
        self.hidden_at = 0.0        # when the page last went hidden (wall time): another app came in front
        self.on_updated = None      # set by main: siboot starts again into a new build
        self.headless = False       # `siboot refresh` with no page to answer on (main)
        self.mobile = mobiledata.Mode(self, Cancelled)
        self.i = {
            "device": {"paired": False, "name": "", "udid": "", "model": "", "ios": "", "devmode": None,
                       "vpn": None, "via": None, "mobile": None},
            "mobile": {"on": False, "connecting": False, "note": False},
            "account": {"email": "", "team": "", "team_name": "", "free": None},
            "choice": None, "custom": None, "run": self._run(triple.default_build()), "task": None,
            "question": None, "next_id": 0, "pairing": None, "versions": None, "madeira_stable": None,
            "apps": None, "certs": None, "targets": None, "app_ids": None, "jit_apps": None,
            "catalog": sources.cached_catalog(), "sources": sources.sources(), "refreshing": False,
        }
        record = flow.load_record()
        if record is not None:
            self.i["device"].update(paired=True, udid=record.peer.udid, name=record.peer.name,
                                    model=record.peer.model)
        account = gsa.Account.load()
        if account is not None:
            self.i["account"]["email"] = account.email
        team = saved_team()
        if team:
            self.i["account"].update(team=team[0], team_name=team[1], free=team[2])
        try:
            os.remove(install.signed_path())
        except OSError:
            pass

    @staticmethod
    def _run(build):
        return {"build": "", "name": "", "running": False, "steps": steps_for(build), "status": "",
                "progress": None, "error": "", "guide": None, "done": None}

    # ------------------------------------------------------------ the page

    def snapshot(self):
        entries = install.installed()
        downloads = [{"file": os.path.basename(p), "name": k.get("name") or catalog.NAMES[k["build"]],
                      "channel": k.get("channel"),
                      "version": k.get("version"), "size": k.get("size")} for p, k in catalog.all_kept()]
        with self.lock:
            i = self.i
            choice = i["choice"] or {"build": triple.default_build(), "channel": catalog.STABLE, "version": None}
            builds = [{"key": b, "name": catalog.NAMES[b], "short": catalog.SHORT[b],
                       "channels": catalog.channels(b, i["madeira_stable"] is True)} for b in catalog.ALL]
            if triple.active():
                builds = [dict(b, name="LiveContainer + SideStore + SideInstaller", short="三合一")
                          if b["key"] == catalog.LIVECONTAINER else b for b in builds]
            versions = None
            if i["versions"] is not None:
                key, listed = i["versions"]
                versions = {"key": key, "list": [r.json() for r in listed]} if isinstance(listed, list) else \
                    {"key": key, "error": listed}
            return {
                "version": VERSION, "app_name": ashell.app_name(), "boot": boot_id(), "device": dict(i["device"]),
                "triple": triple.active(),
                "account": dict(i["account"]),
                "choice": dict(choice, version=choice["version"].json() if choice["version"] else None),
                "builds": builds, "custom": i["custom"], "run": i["run"], "task": i["task"],
                "question": i["question"], "pairing": i["pairing"], "versions": versions, "apps": i["apps"],
                "certs": i["certs"], "targets": i["targets"], "app_ids": i["app_ids"], "jit_apps": i["jit_apps"],
                "sources": i["sources"], "suggested": sources.suggested(i["sources"]), "catalog": i["catalog"],
                "refreshing": i["refreshing"], "updates": sources_updates(i["catalog"], entries),
                "installed": [e.json() for e in entries], "downloads": downloads,
                "anisette": anisette.chosen() or "", "anisette_servers": anisette.SERVERS,
                "mobile": dict(i["mobile"]), "loopback": loopback.info(),
            }

    # ------------------------------------------------------------ popups

    def ask(self, kind, title, message="", options=(), steps=(), notes=(), button="", email="", **extra):
        """Shows a popup and waits for its answer (None: closed or cancelled).
        `extra`: more for the page to draw it with."""
        event = threading.Event()
        with self.lock:
            if self.stopped():
                return None
            self.i["next_id"] += 1
            qid = self.i["next_id"]
            self.answers[qid] = [event, None]
            self.i["question"] = dict({"id": qid, "kind": kind, "title": title, "message": message,
                                       "options": list(options), "steps": list(steps), "notes": list(notes),
                                       "button": button, "email": email}, **extra)
        event.wait()
        with self.lock:
            answer = self.answers.pop(qid, [None, None])[1]
            if self.i["question"] and self.i["question"]["id"] == qid:
                self.i["question"] = None
        return answer

    def hold(self, fields, poll, cancelled, every=0.4):
        """Shows Mobile Data Mode's popup `fields` (a question of kind
        "mobile") until `poll()` says True: it closes by itself, as the user
        does what it says. A string `poll()` says is what it still waits
        for, shown under it. Its Cancel (or the run's or the task's) raises
        Cancelled(`cancelled`)."""
        event = threading.Event()
        with self.lock:
            if self.stopped():
                raise Cancelled(cancelled)
            self.i["next_id"] += 1
            qid = self.i["next_id"]
            self.answers[qid] = [event, None]
            self.i["question"] = dict({"id": qid, "kind": "mobile", "title": "", "message": "", "options": [],
                                       "steps": [], "notes": [], "button": "", "email": "", "waiting": None},
                                      **fields)
        try:
            while True:
                now = poll()
                if now is True:
                    return
                with self.lock:
                    q = self.i["question"]
                    if q and q["id"] == qid:
                        q["waiting"] = now
                if event.wait(every) or self.stopped():
                    raise Cancelled(cancelled)
        finally:
            with self.lock:
                self.answers.pop(qid, None)
                if self.i["question"] and self.i["question"]["id"] == qid:
                    self.i["question"] = None

    def answer(self, qid, value):
        with self.lock:
            slot = self.answers.get(qid)
            if slot is None:
                return False
            slot[1] = value
            slot[0].set()
            return True

    def _close_questions(self):
        """Every waiting popup answered with None (a cancel)."""
        with self.lock:
            for slot in self.answers.values():
                slot[1] = None
                slot[0].set()
            self.i["question"] = None

    def choose(self, title, message, options):
        v = self.ask("choice", title, message, options)
        return v if isinstance(v, str) else None

    def confirm(self, title, message, button):
        return self.ask("confirm", title, message, button=button) is True

    def guide(self, title, steps, notes, button):
        return self.ask("guide", title, steps=steps, notes=notes, button=button) is True

    # ------------------------------------------------------------ tasks

    def busy(self):
        if self.busy_lock.acquire(blocking=False):
            self.busy_lock.release()
            return False
        return True

    def note_failure(self, tool, title, error):
        """A tool's failure that came without a task to show it in (SideStore's
        answer while siboot was busy): shown unless a task is running."""
        log("%s: %s" % (tool, error))
        with self.lock:
            if not (self.i["task"] and self.i["task"]["running"]):
                self.i["task"] = {"tool": tool, "title": title, "status": "", "progress": None, "running": False,
                                  "error": error, "result": ""}

    def stopped(self):
        """Whether the install or task of this thread was cancelled."""
        cancel = getattr(self.local, "cancel", None)
        return cancel is not None and cancel.is_set()

    def check_cancel(self):
        if self.stopped():
            raise Cancelled("Cancelled.")

    def show(self, text):
        """The run's or task's status line, whatever happened to it."""
        with self.lock:
            if self.i["run"]["running"]:
                self.i["run"].update(status=text, progress=None)
            elif self.i["task"] is not None:
                self.i["task"].update(status=text, progress=None)

    def status(self, text):
        """The status line; a cancelled run's or task's thread stops here."""
        self.check_cancel()
        self.show(text)

    def progress(self, text, pct):
        self.check_cancel()
        with self.lock:
            if self.i["run"]["running"]:
                self.i["run"].update(status=text, progress=min(int(pct), 100))
            elif self.i["task"] is not None:
                self.i["task"].update(status=text, progress=min(int(pct), 100))

    def _start(self):
        """Takes the busy lock for a new install or task: (its number, its
        Cancel), or None while another runs."""
        if not self.busy_lock.acquire(blocking=False):
            return None
        with self.lock:
            self.job += 1
            self.current = threading.Event()
            return self.job, self.current

    def spawn_task(self, tool, title, job, quiet=False):
        """Runs `job(app)` as the one tool task; its message or error ends it.
        False when siboot is busy. `quiet`: the page's own load as a tool's
        page opens, which never asks for Mobile Data Mode, and on mobile data
        alone ends without a word."""
        started_job = self._start()
        if started_job is None:
            return False
        number, cancel = started_job
        with self.lock:
            self.i["task"] = {"tool": tool, "title": title, "status": "", "progress": None, "running": True,
                              "error": "", "result": ""}

        def run():
            started = time.time()
            self.local.cancel = cancel
            mobile = self.mobile.begin(title, quiet)
            try:
                log("task: %s" % title)
                result, error = self._call(job)
                self.mobile.finish(mobile)
                hold = held.last()
                if error and hold and hold.at > started:
                    error = "%s iOS stopped %s for %d s meanwhile. %s" % (error, ashell.app_name(), hold.secs, held.WHY)
                with self.lock:
                    if self.job != number or cancel.is_set():
                        log("task: ended after its cancel: %s" % title)
                        return
                    if error and mobile.skipped:
                        log("task: not run on mobile data: %s" % title)
                        if self.i["task"] and self.i["task"]["title"] == title:
                            self.i["task"] = None
                        return
                    t = self.i["task"] or {}
                    t.update(running=False, progress=None)
                    if error is None:
                        log("task: done: %s" % (result or ""))
                        t["result"] = result or ""
                    else:
                        log("task: failed: %s" % error)
                        t["error"] = error
                    self.i["task"] = t
            finally:
                triple.cleanup_signed()
                self.busy_lock.release()

        threading.Thread(target=run, daemon=True, name="task").start()
        return True

    def _call(self, job):
        """(result, None) or (None, error in words)."""
        try:
            return job(self), None
        except Exception as e:
            return None, words(e)

    def cancel_task(self):
        """Stops the tool task that runs (a pairing waiting for Settings, JIT
        serving an app, a download), as Cancel stops an install."""
        with self.lock:
            t = self.i["task"]
            if t and t["running"]:
                log("task: cancelled: %s" % t["title"])
                t.update(running=False, progress=None, error="Cancelled.")
                if self.current is not None:
                    self.current.set()
            if not self.i["run"]["running"]:
                self.i["pairing"] = None
        if not self.i["run"]["running"]:
            self._close_questions()

    def dismiss(self):
        with self.lock:
            if self.i["task"] and not self.i["task"]["running"]:
                self.i["task"] = None
            r = self.i["run"]
            if not r["running"] and (r["done"] or r["error"]):
                self.i["run"] = self._run(catalog.from_key(r["build"]) or catalog.SIDEINSTALLER)

    # ------------------------------------------------------------ the device

    def check_network(self):
        """The header's tunnel dot: Wi-Fi and Loopback checked in the
        background, unless an install or a task is using them."""
        if self.busy():
            return

        threading.Thread(target=lambda: self.note_route(session_mod.route()), daemon=True, name="route").start()

    def note_route(self, why):
        """What a route check found, for the header and Tools: whether the
        loopback answers, and through which app (`via`). It answers on
        mobile data too, where only Mobile Data Mode opens a tunnel (not
        through WireGuard, which stops in Airplane Mode)."""
        up = why in (None, session_mod.MOBILE_DATA, session_mod.MOBILE_DATA_WIREGUARD)
        via = session_mod.loopback_kind() if up and not session_mod.override_endpoint() else None
        with self.lock:
            self.i["device"].update(vpn=up, via=via, mobile=why == session_mod.MOBILE_DATA)
        return why

    def check_route(self):
        why = self.note_route(session_mod.route())
        if why:
            raise session_mod.NoRoute(why)

    def check_loopback(self):
        """Turn on Loopback's Check again: one quick try, then the whole
        route check when it answers. Why not, or None."""
        if not session_mod.override_endpoint() and not session_mod.vpn_up(tries=1, quiet=True):
            return self.note_route(session_mod.not_up_why())
        return self.note_route(session_mod.route())

    def snapshot_device(self):
        with self.lock:
            return dict(self.i["device"])

    def wait_for_loopback(self, cancelled):
        """The Turn on Loopback popup (WireGuard) until the
        loopback answers: it closes by itself once the user turned it on and
        came back. Under it, what it still waits for. Its Cancel raises
        Cancelled(`cancelled`)."""
        log("device: Loopback isn't on; showing how to turn it on")
        started = time.monotonic()

        def poll():
            if session_mod.vpn_up(tries=1, quiet=True):
                log("device: Loopback answers, after %.0f s (%s)" % (time.monotonic() - started,
                                                                     session_mod.loopback_kind() or "an app siboot can't tell"))
                return True
            why = session_mod.not_up_why()
            return WAITING_LOOPBACK if why == session_mod.NO_VPN else why

        self.hold(dict(kind="loopback", title="Turn on Loopback"), poll, cancelled)

    def ensure_loopback(self):
        """Before a new tunnel, in what the user started: the Turn on
        Loopback popup while the loopback doesn't answer. Elsewhere (a page's
        own load, `siboot refresh` without the page) the route check says
        so instead."""
        if session_mod.override_endpoint() or not self.mobile.can_ask():
            return
        if session_mod.vpn_up():
            return
        self.wait_for_loopback(self.mobile.action().cancelled)

    def device(self):
        """A live session (reused while it answers), or why there's none. On
        mobile data alone, a new one asks for Mobile Data Mode first."""
        with self.session_lock:
            s = self.session
            kept = False
            if s is not None:
                try:
                    dm = _bounded(lambda: services.developer_mode(s), 10, session_mod.NO_ROUTE)
                    with self.lock:
                        self.i["device"]["devmode"] = dm
                    return s
                except Exception:
                    log("device: the kept tunnel doesn't answer; opening a new one")
                    s.close()
                    self.session = None
                    kept = True
            record = flow.load_record()
            if record is None:
                raise NotPairedYet(NO_DEVICE)
            for attempt in (1, 2):
                self.ensure_loopback()
                self.mobile.prepare(again=kept and attempt == 1 and self.mobile.on)
                try:
                    self.check_route()
                    cancelled = getattr(self.local, "cancel", None)
                    s = _bounded(lambda: session_mod.Session(record, cancelled), 90, session_mod.NO_ROUTE,
                                 dispose=lambda value: value.close())
                except session_mod.RefusedOnMobileData:
                    # Mobile data came back between the check and the dial.
                    self.mobile.dial_ended(False)
                    if attempt == 2 or not self.mobile.on or not self.mobile.can_ask():
                        raise
                    log("Mobile Data Mode: the dial was refused on mobile data; asking for Airplane Mode again")
                    continue
                except BaseException:
                    self.mobile.dial_ended(False)
                    raise
                self.mobile.dial_ended(True)
                break
            try:
                values = services.device_values(s)
            except Exception:
                values = {}
            try:
                dm = services.developer_mode(s)
            except Exception:
                dm = None

            def field(k, rsd):
                for v in (values.get(k), s.properties.get(rsd)):
                    if isinstance(v, str) and v:
                        return v
                return ""

            with self.lock:
                d = self.i["device"]
                d.update(devmode=dm, paired=True, udid=field("UniqueDeviceID", "UniqueDeviceID") or s.udid,
                         name=field("DeviceName", "DeviceName") or record.peer.name,
                         model=field("ProductType", "ProductType") or record.peer.model,
                         ios=field("ProductVersion", "OSVersion"))
            self.session = s
            return s

    def drop_session(self):
        with self.session_lock:
            if self.session is not None:
                self.session.close()
            self.session = None

    def device_for_tool(self):
        """The device for a tool: a pairing is needed already."""
        try:
            return self.device()
        except session_mod.NotPaired:
            raise Failure(NO_DEVICE)

    def pairing_network(self):
        """Pairing needs Wi-Fi, mobile data or not: siboot announces itself to
        Settings at the Wi-Fi address. A stand-in iPhone (SIBOOT_DEVICE)
        passes, as it passes the route check."""
        if session_mod.override_endpoint():
            return
        links = netinfo.links()
        if links.known and not links.wifi:
            log("pairing: not on Wi-Fi (%s)" % links.summary())
            raise Failure(PAIRING_NEEDS_WIFI, {"title": "Pairing needs Wi-Fi", "action": None, "steps": [
                "Join Wi-Fi and keep Loopback on.", "Try again. siboot pairs this iPhone once; after that, "
                "Mobile Data Mode (beta) works on mobile data."]})

    def pair_now(self):
        """A new pairing: announced to Settings, the code shown when it asks
        (on the page, and in the Picture in Picture that keeps a-Shell
        running behind Settings)."""
        self.pairing_network()
        go = self.ask("pairing", "Pair this iPhone", button="Start pairing", steps=[
            "Tap Start pairing, then open Settings › Privacy & Security › Developer Mode.",
            "Tap Pair with siboot at the bottom.",
            "Enter your passcode, then siboot's code.",
            "Come back to %s." % ashell.app_name()], notes=[
            "No Developer Mode in Settings? It appears once pairing starts.",
            "A Picture in Picture keeps siboot running while you're in Settings, and shows the code."]) is True
        if not go:
            raise Cancelled("Pairing cancelled.")

        def on_event(kind, value):
            # Called from the announcer's threads: shown, never raised from.
            if kind == "waiting":
                with self.lock:
                    self.i["pairing"] = {"code": None}
                self.show("Waiting for Settings")
            elif kind == "code":
                code, attempt = value
                with self.lock:
                    self.i["pairing"] = {"code": code}
                self.show("Enter the new code in Settings" if attempt > 1 else "Enter the code in Settings")
            elif kind == "wrong":
                with self.lock:
                    self.i["pairing"] = {"code": None}
                self.show("Wrong code. Tap Pair with siboot again for a new one (%d tries left)." % value)
            elif kind == "suspended":
                # The Picture in Picture was closed (or never played): the page says why Settings showed nothing.
                with self.lock:
                    if self.i["pairing"] is not None:
                        self.i["pairing"] = dict(self.i["pairing"], stopped=value)
            elif kind == "paired":
                self.show("Paired with %s" % value)

        try:
            record = flow.run(on_event, getattr(self.local, "cancel", None))
        except flow.Failed as e:
            raise Cancelled(str(e)) if str(e) == flow.CANCELLED else Failure(str(e))
        finally:
            with self.lock:
                self.i["pairing"] = None
        self.drop_session()
        with self.lock:
            self.i["device"].update(paired=True, udid=record.peer.udid, name=record.peer.name,
                                    model=record.peer.model)
            self.i["targets"] = None
        return record

    # ------------------------------------------------------------ Apple

    def apple(self):
        """The signed-in Apple ID: kept while its token lasts, the saved one
        renewed without a password, else a sign-in popup."""
        self.mobile.require_internet("apple")
        with self.apple_lock:
            if self.apple_pair and self.apple_pair[1].token_fresh():
                return self.apple_pair
            saved = gsa.Account.load()
            if saved is not None:
                self.status("Signing in with the saved sign-in")
                try:
                    self.apple_pair = gsa.resume()
                    return self.apple_pair
                except Exception as e:
                    log("apple: the saved sign-in didn't work (%s); asking for the password" % e)
            answer = self.ask("signin", "Sign in with your Apple ID", "Your password goes only to Apple and is "
                              "never saved.", email=saved.email if saved else "")
            if not isinstance(answer, dict):
                raise Cancelled("Sign-in cancelled.")
            email = str(answer.get("email") or "").strip().lower()
            password = str(answer.get("password") or "")
            if not email or not password:
                raise Cancelled("Sign-in cancelled.")

            def ask_code(prompt):
                v = self.ask("code", "Verification code", prompt.message,
                             ["%s\t%s" % (value, label) for value, label in prompt.options])
                return v if isinstance(v, str) else None

            try:
                gs, account = gsa.login(email, password, ask_code, self.status, sources.client())
            except gsa.Cancelled:
                raise Cancelled("Sign-in cancelled.")
            try:
                account.save()
            except OSError as e:
                raise Failure("Signed in, but the sign-in couldn't be kept: %s" % e)
            with self.lock:
                self.i["account"]["email"] = account.email
            self.apple_pair = (gs, account)
            return self.apple_pair

    def portal(self, apple):
        return portal_mod.Portal(apple[0], apple[1])

    def team(self, apple):
        """The team that signs: saved, or asked once when Apple lists several."""
        saved = saved_team()
        if saved and saved[2] is not None:
            return portal_mod.Team(saved[0], saved[1], "", saved[2])
        self.status("Reading your developer teams")
        teams = self.portal(apple).teams()
        if not teams:
            raise Failure("This Apple ID has no developer team.")
        team = teams[0]
        if len(teams) > 1:
            labels = ["%s · %s (%s)" % ("Free" if t.free else "Paid", t.name, t.id) for t in teams]
            pick = self.choose("Which team signs?", "Free teams' apps last 7 days, paid teams' a year.", labels)
            if pick not in labels:
                raise Cancelled("Cancelled.")
            team = teams[labels.index(pick)]
        try:
            state.write_private(state.path("team"), "%s\n%s\n%s" % (team.id, team.name, "free" if team.free else "paid"))
        except OSError:
            pass
        with self.lock:
            self.i["account"].update(team=team.id, team_name=team.name, free=team.free)
        return team

    def sign_in_handoff(self, apple, team, cert):
        """What SideStore and Madeira take over with a sign-in."""
        gs, account = apple
        with gs.anisette_lock:
            a = gs.anisette
            identifier, adi_pb, server = a.keychain_id, a.adi_pb, a.server
        if not adi_pb:
            return None
        servers = [server] + [s for s in anisette.SERVERS if s != server and "win." not in s]
        try:
            data = p12.pkcs12(cert.der, cert.key, cert.machine_id, "siboot")
        except Exception as e:
            log("handoff: no .p12 for the sign-in: %s" % e)
            return None
        return handoff.SignIn(account.email, account.adsid, team.id, account.xcode_token,
                              account.xcode_expiry_ms // 1000, data, cert.machine_id, identifier, adi_pb, servers)

    def context(self, apple, team):
        with self.lock:
            udid, name = self.i["device"]["udid"], self.i["device"]["name"] or "iPhone"
        return install.Context(self.portal(apple), team, udid, name, self.choose, self.status, self.progress)

    # ------------------------------------------------------------ Install

    def choose_build(self, build, channel):
        with self.lock:
            offered = catalog.channels(build, self.i["madeira_stable"] is True)
            channel = channel if channel in offered else offered[0]
            self.i["choice"] = {"build": build, "channel": channel, "version": None}
            self.i["versions"] = None
            if not self.i["run"]["running"]:
                self.i["run"] = self._run(build)
        if build == catalog.MADEIRA:
            def ask_github():
                released = catalog.madeira_stable_released()
                with self.lock:
                    self.i["madeira_stable"] = released
            threading.Thread(target=ask_github, daemon=True).start()

    def choose_version(self, index):
        with self.lock:
            picked = None
            if index is not None and self.i["versions"] and isinstance(self.i["versions"][1], list):
                listed = self.i["versions"][1]
                picked = listed[index] if 0 <= index < len(listed) else None
            if self.i["choice"]:
                self.i["choice"]["version"] = picked

    def _choice(self):
        with self.lock:
            return dict(self.i["choice"] or {"build": triple.default_build(), "channel": catalog.STABLE,
                                             "version": None})

    def load_versions(self):
        c = self._choice()
        with self.lock:
            ios = self.i["device"]["ios"] or "27.0"
            self.i["versions"] = None
        key = "%s|%s" % (c["build"], c["channel"])

        def load():
            try:
                listed = catalog.versions(c["build"], c["channel"], ios)
            except catalog.CatalogError as e:
                listed = str(e)
            with self.lock:
                self.i["versions"] = (key, listed)

        threading.Thread(target=load, daemon=True, name="versions").start()

    def set_custom(self, path):
        """Keeps an IPA the page sent (downloads/Custom.ipa) as Custom."""
        peek = bundle.peek(path)
        names = bundle.names(path)
        sidestore_inside = any("/Frameworks/SideStoreApp.framework/" in n or "/Frameworks/SideStore.framework/" in n
                               for n in names)
        custom = {"path": path, "name": peek.name, "bundle_id": peek.id, "version": peek.version,
                  "size": os.path.getsize(path), "recognized": catalog.recognize(peek.id, sidestore_inside)}
        with self.lock:
            self.i["custom"] = custom
            self.i["choice"] = {"build": catalog.CUSTOM, "channel": catalog.STABLE, "version": None}
        return custom

    def _downloaded_custom(self, url, sha256=""):
        """`url` downloaded as downloads/Custom.ipa, checked to be an IPA (and
        against `sha256` when given), and kept as Custom."""
        self.mobile.require_internet("download")
        d = catalog.downloads_dir()
        os.makedirs(d, exist_ok=True)
        dest = os.path.join(d, "Custom.ipa")
        part = os.path.join(d, "Custom.part")
        _, sha = catalog.fetch(url, part, lambda done, total: self.progress(
            "Downloading %d of %d MB" % (done // 1000000, total // 1000000), done * 100 // max(total, 1)))
        if sha256 and sha256.lower() != sha:
            os.remove(part)
            raise Failure("The download doesn't match its source's checksum.")
        if not catalog.is_zip(part):
            os.remove(part)
            raise Failure("That link isn't an IPA.")
        os.replace(part, dest)
        return self.set_custom(dest)

    def custom_from_link(self, url):
        if not url.startswith(("https://", "http://")):
            raise Failure("Paste the IPA's full https:// link.")
        custom = self._downloaded_custom(url)
        return "%s is ready to install." % (custom["name"] or "The IPA")

    def keep_custom(self, prepared):
        """A custom IPA once installed, kept under a name of its own: the next
        one picked would take downloads/Custom.ipa's place, and a refresh that
        signs the app again needs this one. Listed with the other downloads."""
        with self.lock:
            src = self.i["custom"]["path"] if self.i["custom"] else ""
        dest = os.path.join(catalog.downloads_dir(), "Custom (%s).ipa" % prepared.original_id.replace("/", "-"))
        if not src or not os.path.isfile(src):
            return src
        if os.path.abspath(src) != os.path.abspath(dest):
            try:
                os.replace(src, dest)
            except OSError as e:
                log("install: %s stays at %s (%s)" % (prepared.name, src, e))
                return src
            with self.lock:
                if self.i["custom"] and self.i["custom"]["path"] == src:
                    self.i["custom"]["path"] = dest
        catalog.keep_info(dest, {"build": catalog.CUSTOM, "channel": catalog.STABLE, "version": prepared.version,
                                 "key": "", "size": os.path.getsize(dest), "sha256": "", "name": prepared.name})
        return dest

    def set_step(self, key, st):
        with self.lock:
            for s in self.i["run"]["steps"]:
                if s["key"] == key:
                    s["state"] = st

    def start_install(self):
        c = self._choice()
        with self.lock:
            custom = self.i["custom"]
        if c["build"] == catalog.CUSTOM and custom is None:
            raise Failure("Choose an IPA first.")
        started_job = self._start()
        if started_job is None:
            raise Failure(BUSY)
        number, cancel = started_job
        name = custom["name"] if c["build"] == catalog.CUSTOM else catalog.SHORT[c["build"]]
        with self.lock:
            self.i["run"] = dict(self._run(c["build"]), build=c["build"], name=name, running=True)
            self.i["task"] = None

        def run():
            self.local.cancel = cancel
            mobile = self.mobile.begin("Install", cancelled="Install cancelled.")
            try:
                try:
                    done, error, guide = self.install_run(c, custom), None, None
                except Failure as e:
                    done, error, guide = None, str(e), e.guide
                except Exception as e:
                    done, error, guide = None, words(e), None
                self.mobile.finish(mobile)
                with self.lock:
                    if self.job != number or cancel.is_set():
                        log("install: ended after its cancel")
                        return
                    r = self.i["run"]
                    r.update(running=False, progress=None)
                    if error is None:
                        log("install: done: %s" % done["title"])
                        r["done"] = done
                    else:
                        log("install: stopped: %s" % error)
                        # A cancel (a popup closed) isn't a failure: the step is left undone.
                        st = PENDING if error.endswith("cancelled.") else FAILED
                        for s in r["steps"]:
                            if s["state"] in (ACTIVE, WAITING):
                                s["state"] = st
                                break
                        r["error"], r["guide"] = error, guide
                    self.i["question"], self.i["pairing"] = None, None
            finally:
                triple.cleanup_signed()
                self.busy_lock.release()

        threading.Thread(target=run, daemon=True, name="install").start()

    def cancel_install(self):
        with self.lock:
            r = self.i["run"]
            if r["running"]:
                r.update(running=False, progress=None, error="Install cancelled.")
                for s in r["steps"]:
                    if s["state"] in (ACTIVE, WAITING):
                        s["state"] = PENDING
                if self.current is not None:
                    self.current.set()
            self.i["pairing"] = None
        self._close_questions()
        log("install: cancelled")

    def get_build(self, build, c, ios):
        """The IPA of one of SideInstaller's builds: the newest (or the version
        picked under Advanced), downloaded unless it's kept already. When the
        newest can't be asked for (GitHub blocked, or no internet), the copy
        kept from an earlier install is installed. (path, Release or None)"""
        self.mobile.require_internet("download")
        ios = ios or "27.0"
        self.status("Finding the newest %s" % catalog.NAMES[build])
        release = c["version"]
        if release is None:
            try:
                release = catalog.latest(build, c["channel"], ios)
            except catalog.CatalogError as e:
                kept = catalog.kept_path(build, c["channel"])
                k = catalog.kept(kept)
                if k:
                    log("install: %s; installing the kept %s %s" % (e, catalog.NAMES[build], k.get("version")))
                    return kept, None
                raise Failure("%s Where GitHub is blocked: turn Loopback off, connect the VPN that reaches "
                              "GitHub, and tap Install. siboot gets %s first, then asks for Loopback."
                              % (e, catalog.SHORT[build]))
        dest = catalog.kept_path(build, c["channel"], c["version"].version if c["version"] else None)
        name = catalog.SHORT[build]
        path = catalog.download(build, c["channel"], release, dest, lambda done, total: self.progress(
            "Downloading %s · %d of %d MB" % (name, done // 1000000, total // 1000000), done * 100 // max(total, 1)))
        return path, release

    def install_run(self, c, custom):
        build = c["build"]

        # 1 · Turn on Loopback (WireGuard, or LocalDevVPN where it's
        # still installed). Where GitHub is blocked it's reached only
        # through another VPN, and iOS runs one VPN at a time: while
        # Loopback isn't on, the IPA is got first (step 5, early), then
        # Loopback is asked for.
        self.set_step("network", ACTIVE)
        self.status("正在检查本机回环连接")
        asked, early = False, None
        while True:
            why = self.note_route(session_mod.route())
            # On mobile data alone, step 3 asks whether to use Mobile Data Mode.
            if why is None or why == session_mod.MOBILE_DATA:
                break
            if why in (session_mod.NO_VPN, session_mod.WIREGUARD_TAKEN) and not asked:
                asked = True
                if build != catalog.CUSTOM:
                    self.set_step("download", ACTIVE)
                    with self.lock:
                        ios = self.i["device"]["ios"]
                    try:
                        early = self.get_build(build, c, ios)
                        self.set_step("download", DONE)
                    except Cancelled:
                        raise
                    except Exception as e:
                        # Tried again at step 5, once Loopback is on.
                        log("install: no download before Loopback: %s" % words(e))
                        self.set_step("download", PENDING)
                self.set_step("network", WAITING)
                self.wait_for_loopback("Install cancelled.")
                self.set_step("network", ACTIVE)
                continue
            raise Failure(why, route_guide(why))
        self.set_step("network", DONE)

        # 2 · Get pairing file, 3 · Open the device link.
        paired_now = False
        while True:
            if flow.load_record() is None:
                self.set_step("pair", WAITING)
                self.pair_now()
                paired_now = True
            self.set_step("pair", DONE)
            self.set_step("connect", ACTIVE)
            self.status("Opening the device link")
            # An iPhone paired just now starts its pairing service then: looked for again a few times.
            last = None
            for attempt in range(3 if paired_now else 1):
                if attempt:
                    time.sleep(3)
                    self.check_cancel()
                try:
                    s = self.device()
                    last = None
                    break
                except (session_mod.OpenError, NotPairedYet) as e:
                    last = e
            if last is None:
                session = s
                break
            if isinstance(last, session_mod.NotPaired) and not paired_now:
                log("install: the iPhone no longer takes the saved pairing; pairing again")
                try:
                    os.remove(flow.record_path())
                except OSError:
                    pass
                self.set_step("connect", PENDING)
                continue
            if isinstance(last, session_mod.NoRoute):
                raise Failure(str(last))
            raise Failure("Couldn't reach this iPhone (%s). Check Loopback and try again." % last)
        with self.lock:
            devmode, ios = self.i["device"]["devmode"], self.i["device"]["ios"]
        if devmode is False:
            raise Failure(DEVMODE_OFF, {"title": "Turn on Developer Mode", "action": [
                "Show Developer Mode in Settings", "devmode_show"], "steps": [
                "Turn on Settings › Privacy & Security › Developer Mode.",
                "The iPhone restarts. Unlock it and tap Turn On.",
                "Type siboot in %s and install again." % ashell.app_name()]})
        need = catalog.minimum_ios(build)
        have = catalog.version_numbers(ios)
        if need and have and have[0] < need:
            raise Failure("%s needs iOS %d or later." % (catalog.NAMES[build], need))
        self.set_step("connect", DONE)

        # 4 · Sign in to Apple ID.
        self.set_step("signin", ACTIVE)
        self.mobile.require_internet("install")
        apple = self.apple()
        team = self.team(apple)
        self.set_step("signin", DONE)

        # 5 · Download (done already when it came before Loopback).
        self.set_step("download", ACTIVE)
        if build == catalog.CUSTOM:
            ipa, release = custom["path"], None
        elif early is not None:
            ipa, release = early
        else:
            ipa, release = self.get_build(build, c, ios)
        self.set_step("download", DONE)

        # 6 · Sign the app.
        self.set_step("sign", ACTIVE)
        record = flow.load_record()
        ctx = self.context(apple, team)
        if triple.active():
            companion.prepare_identity(ctx, session, apple[1].email)
        try:
            sh = install.shared(ctx)
        except (install.InstallError, portal_mod.PortalError) as e:
            raise sign_failure(e)
        known = (custom or {}).get("recognized") if build == catalog.CUSTOM else build
        if build == catalog.CUSTOM:
            cost = install.app_id_cost(sh, custom["bundle_id"], team)
            if cost:
                new, left, nxt = cost
                self.set_step("sign", WAITING)
                when = " Another frees up on %s." % day(nxt) if nxt else ""
                if not self.confirm("Use an App ID?", "%s uses %d of your %d App IDs left this week.%s" % (
                        custom["name"], new, left, when), "Install"):
                    raise Cancelled("Install cancelled.")
                self.set_step("sign", ACTIVE)
        try:
            prepared = install.sign(ctx, sh, ipa, known, record)
        except (install.InstallError, portal_mod.PortalError, bundle.BundleError, p12.P12Error) as e:
            raise sign_failure(e)
        self.set_step("sign", DONE)

        # 7 · Install.
        self.set_step("install", ACTIVE)
        self.check_cancel()
        try:
            install.install(session, prepared, lambda stage, pct: self.progress(
                "%s %d%%" % ("Uploading" if stage == "Uploading" else "Installing", pct), pct))
        except install.InstallError as e:
            raise Failure(str(e))
        self.set_step("install", DONE)

        # 8 · Finish setup.
        self.set_step("finish", ACTIVE)
        self.status("Handing over the pairing")
        notes = []
        if triple.active():
            companion.hand_over(session, prepared, record, apple[1].email, sh.cert)
        if prepared.build and record is not None:
            sign_in = self.sign_in_handoff(apple, team, sh.cert) if prepared.build in (
                catalog.SIDESTORE, catalog.LIVECONTAINER, catalog.MADEIRA) else None
            signed = handoff.Signed(prepared.info, prepared.source,
                                    prepared.sidestore_executable or prepared.executable)
            try:
                notes += handoff.hand_over(session, prepared.build, prepared.bundle_id, record, signed,
                                           sign_in).notes
            except Exception as e:
                if prepared.build in (catalog.SIDESTORE, catalog.LIVECONTAINER):
                    raise Failure("%s is installed, but couldn't be given the pairing file (%s). Write it from "
                                  "Tools › Pairing." % (prepared.name, e))
                notes.append("Couldn't give %s the pairing file (%s)." % (prepared.name, e))
        if prepared.watch_apps:
            notes.append("Its Apple Watch app was left out: a sideloaded app can't put one on the Watch.")
        if build == catalog.CUSTOM:
            ipa = self.keep_custom(prepared)
        first = all(e.team != team.id for e in install.installed())
        install.remember(install.Installed(
            bundle_id=prepared.bundle_id, original_id=prepared.original_id, name=prepared.name,
            version=prepared.version, build=prepared.build or "", channel=c["channel"], ipa=ipa, team=team.id,
            cert_serial=prepared.cert_serial, expires=prepared.expires, installed_at=install.now()))
        with self.lock:
            self.i["apps"] = self.i["targets"] = self.i["jit_apps"] = None
        self.set_step("finish", DONE)
        if release is not None:
            log("install: %s %s installed as %s" % (catalog.NAMES[build], release.version, prepared.bundle_id))
        lc_certificate = None
        if prepared.build == catalog.LIVECONTAINER or prepared.original_id == "com.kdt.livecontainer":
            try:
                lc_certificate = livecontainer_certificate_url(
                    p12.pkcs12(sh.cert.der, sh.cert.key, sh.cert.machine_id, "siboot"), sh.cert.machine_id)
            except Exception as e:
                log("install: no certificate link for LiveContainer: %s" % e)
        return {"title": "%s is installed" % prepared.name, "notes": notes, "trust": first,
                "open": catalog.URL_SCHEMES.get(prepared.build) if prepared.build else None,
                "lc_certificate": lc_certificate}

    # ------------------------------------------------------------ Tools

    def load_apps(self):
        """Tools › Sideloaded apps: apps installed with a profile, each with the
        profile that expires last. My apps shows the ones siboot installed
        (`by_siboot`), which can all be refreshed: a new profile needs no IPA,
        and signing again uses the one siboot kept."""
        s = self.device_for_tool()
        self.status("Reading the iPhone's apps and profiles")
        apps = services.installed_apps(s)
        try:
            profiles = [bundle.profile_plist(p) for p in services.profiles(s)]
        except Exception as e:
            log("apps: no profiles (%s)" % e)
            profiles = []
        kept = install.installed()
        listed = []
        for a in apps:
            if a.get("ProfileValidated") is not True or _text(a, "SignerIdentity") == \
                    "Apple iPhone OS Application Signing":
                continue
            bid = _text(a, "CFBundleIdentifier")
            app_id = _text(a.get("Entitlements"), "application-identifier")
            expires = 0
            for p in profiles:
                pid = _text(p.get("Entitlements"), "application-identifier")
                if pid and (pid == app_id or pid.endswith("." + bid) or (pid.endswith("*") and
                                                                         app_id.startswith(pid[:-1]))):
                    expires = max(expires, install._unix(p.get("ExpirationDate")))
            record = next((e for e in kept if e.bundle_id == bid), None)
            listed.append({"bundle_id": bid, "name": display_name(a), "version": _text(a, "CFBundleShortVersionString"),
                           "app_id": app_id, "expires": expires, "refreshable": record is not None,
                           "by_siboot": record is not None, "build": record.build if record else "",
                           "original_id": record.original_id if record else ""})
        listed.sort(key=lambda a: (a["expires"], a["name"]))
        with self.lock:
            self.i["apps"] = listed
        return ""

    def refresh(self, only=None):
        """Refreshes apps siboot installed: a new profile when it's signed with
        the certificate siboot signs with, else signed and installed again
        from the IPA it was installed from."""
        entries = [e for e in install.installed() if only is None or e.bundle_id == only]
        if not entries:
            raise Failure("siboot didn't install this app, so it has no IPA to sign it again from." if only else
                          "siboot hasn't installed an app yet: there's nothing to refresh.")
        session = self.device_for_tool()
        self.mobile.require_internet("refresh")
        apple = self.apple()
        team = self.team(apple)
        ctx = self.context(apple, team)
        sh = install.shared(ctx)
        try:
            on_device = [_text(a, "CFBundleIdentifier") for a in services.installed_apps(session)]
        except Exception:
            on_device = []
        done, failed = [], []
        record = flow.load_record()
        for entry in entries:
            if on_device and entry.bundle_id not in on_device:
                log("refresh: %s is gone from the iPhone; forgetting it" % entry.bundle_id)
                install.save([e for e in install.installed() if e.bundle_id != entry.bundle_id])
                continue
            self.status("Refreshing %s" % entry.name)
            try:
                try:
                    expires = install.refresh_profile(ctx, session, sh, entry)
                except install.InstallError as why:
                    log("refresh: %s needs signing again: %s" % (entry.name, why))
                    if not os.path.isfile(entry.ipa):
                        raise Failure("%s: its IPA is gone; install it again from the Install tab" % entry.name)
                    prepared = install.sign(ctx, sh, entry.ipa, catalog.from_key(entry.build), record)
                    install.install(session, prepared, lambda stage, pct: self.progress("%s %d%%" % (stage, pct), pct))
                    entry.cert_serial = prepared.cert_serial
                    expires = prepared.expires
                entry.expires = expires
                done.append(entry.name)
                install.remember(entry)
            except Cancelled:
                raise
            except Exception as e:
                failed.append("%s: %s" % (entry.name, e))
        # Read again, so the list shows the new days.
        try:
            self.load_apps()
        except Exception:
            with self.lock:
                self.i["apps"] = None
        if not failed:
            return "Refreshed %s." % (", ".join(done) if done else "nothing")
        raise Failure("Refreshed %d of %d. %s" % (len(done), len(done) + len(failed), " ".join(failed)))

    def delete_app(self, bundle_id):
        s = self.device_for_tool()
        self.status("Deleting the app")
        services.uninstall(s, bundle_id)
        install.save([e for e in install.installed() if e.bundle_id != bundle_id])
        with self.lock:
            self.i["apps"] = None
        return "Deleted."

    def load_certs(self):
        """Tools › Certificates."""
        apple = self.apple()
        team = self.team(apple)
        self.status("Reading the certificates")
        listed = [c.json() for c in self.portal(apple).certificate_list(team.id)]
        with self.lock:
            self.i["certs"] = listed
        return ""

    def use_certificate(self, data, password):
        """Tools › Certificates › Use SideStore's certificate: SideStore's
        answer (the .p12 it keeps) checked against the team's certificates,
        then signed with from now on once the user says yes, so on a free
        Apple ID siboot and SideStore stop revoking each other's."""
        key, refused = None, None
        try:
            key = p12.open_p12_trying(data, list(dict.fromkeys([password, ""])))[1]
        except p12.WrongPassword as e:
            refused = e
        apple = self.apple()
        team = self.team(apple)
        if key is None:
            key = self.sidestore_key(data, {password, ""}, apple, team, refused)
        self.status("Checking the certificate")
        cert = self.portal(apple).certificate_with_key(team.id, key)
        if cert is None:
            raise Failure("That certificate isn't on this Apple ID. It may be revoked, or SideStore may use another "
                          "Apple ID.")
        if portal_mod.signs_with(key):
            return "siboot already uses “%s”." % cert.name
        if not self.confirm("Use SideStore's certificate?", "siboot will sign with “%s” (…%s). Nothing is revoked."
                            % (cert.name, cert.serial[-6:]), "Use it"):
            raise Failure("Nothing changed.")
        portal_mod.use_key(key)
        log("certs: signing with %s (%s) from now on" % (cert.name, cert.serial))
        try:
            self.load_certs()
        except Exception:
            pass
        return "siboot now signs with “%s”." % cert.name

    def sidestore_key(self, data, tried, apple, team, refused):
        """The key in SideStore's .p12 when neither the password SideStore
        sent nor the empty one opens it: SideStore 0.6.4 sends a certificate
        kept from 0.5.x with its machine identifier, while AltSign wrote it
        with the empty password, and other builds used the certificate's
        machine identifier or serial number. So each of the team's
        certificates' is tried, as SideStore does with its own archive
        (SideInstaller #130). The passwords never reach the log."""
        self.status("Opening SideStore's certificate")
        more = []
        for c in self.portal(apple).certificates(team.id):
            for k in ("machineId", "serialNumber", "serialNum"):
                v = c.get(k)
                if isinstance(v, str) and v and v not in tried:
                    tried.add(v)
                    more.append(v)
        try:
            _, key, _ = p12.open_p12_trying(data, more)
        except p12.WrongPassword:
            log("certs: SideStore's .p12 opened with none of %d passwords (%s)" % (len(tried), refused))
            raise Failure("SideStore's certificate didn't open: neither the password SideStore sent, nor the "
                          "empty one, nor any of this Apple ID's certificate IDs is its password.")
        log("certs: SideStore's .p12 opened with one of the team's certificate IDs")
        return key

    def revoke(self, serial):
        apple = self.apple()
        team = self.team(apple)
        self.status("Revoking")
        self.portal(apple).revoke(team.id, serial)
        self.load_certs()
        return "Revoked."

    def export_certificate(self, password):
        """The certificate siboot signs with, as a .p12 for another signer."""
        apple = self.apple()
        team = self.team(apple)
        cert = self.portal(apple).own_certificate(team.id)
        if cert is None:
            raise Failure("siboot has no certificate on this Apple ID yet: install an app first, which makes it.")
        data = p12.pkcs12(cert.der, cert.key, password, "siboot")
        return {"name": "siboot %s.p12" % team.id, "data": base64.b64encode(data).decode(),
                "type": "application/x-pkcs12"}

    def load_targets(self):
        """Tools › Pairing: the installed apps that read a pairing file."""
        s = self.device_for_tool()
        self.status("Scanning the apps")
        listed = [{"target": t.name, "bundle_id": bid, "name": shown}
                  for t, bid, shown in handoff.match_targets(services.installed_apps(s))]
        with self.lock:
            self.i["targets"] = listed
        return ""

    def write_pairing(self, only=None):
        s = self.device_for_tool()
        record = flow.load_record()
        if record is None:
            raise Failure(NO_DEVICE)
        written = []
        for target, bid, shown in handoff.match_targets(services.installed_apps(s)):
            if only is not None and bid != only:
                continue
            self.status("Writing the pairing into %s" % shown)
            try:
                handoff.write_into(s, target, bid, record)
            except Exception as e:
                raise Failure("%s: %s" % (shown, words(e)))
            written.append(shown)
        if not written:
            raise Failure("None of your apps uses a pairing file.")
        return "Written to %s. Reopen it to use it." % ", ".join(written)

    def export_pairing(self):
        record = flow.load_record()
        if record is None:
            raise Failure(NO_DEVICE)
        return {"name": "rp_pairing_file.plist", "type": "application/x-plist",
                "data": base64.b64encode(record.remote_only_xml()).decode()}

    def pair_again(self):
        self.pairing_network()
        self.check_route()
        record = self.pair_now()
        return "Paired with %s." % record.peer.name

    def load_app_ids(self):
        """Tools › Entitlements: the team's App IDs."""
        apple = self.apple()
        team = self.team(apple)
        self.status("Reading the App IDs")
        listed = [{"id": a.id, "identifier": a.identifier, "name": a.name, "expires": a.expires}
                  for a in self.portal(apple).app_ids(team.id)]
        with self.lock:
            self.i["app_ids"] = listed
        return ""

    def add_capabilities(self, app_id, capabilities):
        apple = self.apple()
        team = self.team(apple)
        p = self.portal(apple)
        app = next((a for a in p.app_ids(team.id) if a.id == app_id), None)
        if app is None:
            raise Failure("That App ID is gone.")
        ok, refused = [], []
        for cap in capabilities:
            self.status("Asking Apple for %s" % cap)
            try:
                p.add_capability(team.id, app, cap)
                ok.append(cap)
            except portal_mod.PortalError as e:
                refused.append(str(e))
        msg = "" if not ok else ("%s on for %s. The app gets it once it's signed and installed again (My apps › "
                                 "Refresh, or install it again)." % (", ".join(ok), app.identifier))
        if refused:
            msg = (msg + " " + " ".join(refused)).strip()
        if not ok:
            raise Failure(msg)
        return msg

    def load_jit_apps(self):
        """Tools › JIT: the apps that can be debugged (get-task-allow)."""
        s = self.device_for_tool()
        self.status("Reading the apps")
        listed = sorted(({"bundle_id": _text(a, "CFBundleIdentifier"), "name": display_name(a)}
                         for a in services.installed_apps(s)
                         if isinstance(a.get("Entitlements"), dict) and a["Entitlements"].get("get-task-allow") is True),
                        key=lambda a: a["name"])
        with self.lock:
            self.i["jit_apps"] = listed
        return ""

    def enable_jit(self, bundle_id, name):
        s = self.device_for_tool()
        if not jit.ddi_installed(s):
            if not os.path.isfile(os.path.join(state.path("ddi"), "BuildManifest.plist")):
                try:
                    size = jit.ddi_download_size(sources.client())
                except Exception:
                    size = 0
                mb = " (%d MB)" % (size // 1000000) if size > 0 else ""
                if not self.confirm("Download the Developer Disk Image?", "JIT needs it on this iPhone. siboot "
                                    "downloads it once%s." % mb, "Download"):
                    raise Cancelled("JIT cancelled.")
            # Downloaded or not, Apple signs it for this iPhone.
            self.mobile.require_internet("disk image")
        if jit.ensure_ddi(s, sources.client(), self.status):
            # debugserver appears with the image: RSD is asked again.
            s = self.services_again(s)
        return jit.enable(s, bundle_id, name, self.status)

    def services_again(self, s):
        """The device's services once the disk image is on. In Mobile Data
        Mode RSD is asked through the tunnel open, since a new tunnel needs
        Airplane Mode again; otherwise, or when that doesn't list
        debugserver, a new session is opened."""
        if self.mobile.on:
            try:
                s.discover()
                if jit.DEBUG_PROXY in s.services:
                    log("jit: RSD asked again through the open tunnel")
                    return s
                log("jit: RSD asked again lists no debugserver; opening a new tunnel")
            except session_mod.OpenError as e:
                log("jit: RSD asked again through the open tunnel: %s; opening a new tunnel" % e)
        self.drop_session()
        return self.device_for_tool()

    def refresh_catalog(self):
        with self.lock:
            if self.i["refreshing"]:
                return
            self.i["refreshing"] = True

        def fetch():
            try:
                listed, kept = sources.refresh()
            except Exception as e:
                log("sources: the refresh failed: %s" % e)
                listed, kept = self.i["catalog"], sources.sources()
            with self.lock:
                self.i["catalog"], self.i["sources"], self.i["refreshing"] = listed, kept, False

        threading.Thread(target=fetch, daemon=True, name="sources").start()

    def add_source(self, url):
        url = url.strip().rstrip("/")
        if not url.startswith(("https://", "http://")):
            raise Failure("Paste the source's full https:// link.")
        listed = sources.sources()
        if any(s["url"] == url for s in listed):
            raise Failure("You already have that source.")
        listed.append({"url": url, "name": catalog.host_of(url), "error": ""})
        sources.save_sources(listed)
        with self.lock:
            self.i["sources"] = sources.sources()
        self.refresh_catalog()

    def remove_source(self, url):
        sources.save_sources([s for s in sources.sources() if s["url"] != url])
        with self.lock:
            self.i["sources"] = sources.sources()
        self.refresh_catalog()

    def source_download(self, key, index):
        """Downloads a source's version, then sets it up as Custom for the
        Install tab, as SideInstaller installs a source's app."""
        with self.lock:
            app = next((a for a in self.i["catalog"] if a["key"] == key), None)
            if app is None:
                raise Failure("That app is no longer listed.")
            if not 0 <= index < len(app["versions"]):
                raise Failure("That version is no longer listed.")
            v = dict(app["versions"][index])
        self._downloaded_custom(v["url"], v.get("sha256") or "")
        return "%s %s is ready to install." % (app["name"], v["version"])

    # ------------------------------------------------------------ Settings

    def sign_out(self):
        self.apple_pair = None
        for f in ("account.plist", "team", "anisette-server"):
            try:
                os.remove(state.path(f))
            except OSError:
                pass
        with self.lock:
            self.i["account"] = {"email": "", "team": "", "team_name": "", "free": None}
            self.i["certs"] = self.i["app_ids"] = None

    def forget_team(self):
        try:
            os.remove(state.path("team"))
        except OSError:
            pass
        with self.lock:
            self.i["account"].update(team="", team_name="", free=None)

    def forget_pairing(self):
        self.drop_session()
        for f in (flow.record_path(), state.path("device-port")):
            try:
                os.remove(f)
            except OSError:
                pass
        with self.lock:
            self.i["device"] = {"paired": False, "name": "", "udid": "", "model": "", "ios": "", "devmode": None,
                                "vpn": None, "via": None, "mobile": None}
            self.i["targets"] = self.i["apps"] = self.i["jit_apps"] = None

    def developer_mode(self, turn_on):
        s = self.device_for_tool()
        if services.developer_mode(s) is True:
            return "Developer Mode is already on."
        try:
            services.developer_mode_request(s, services.TURN_ON_DEVELOPER_MODE if turn_on
                                            else services.SHOW_DEVELOPER_MODE)
        except services.ServiceError as e:
            if turn_on:
                raise Failure("iOS only allows this without a passcode (%s). Show it in Settings instead." % e)
            raise
        if turn_on:
            return "The iPhone is restarting. Unlock it and tap Turn On."
        return "Developer Mode is now in Settings › Privacy & Security."

    def update_siboot(self):
        """About › Check for updates: the published build in place of this
        one, then siboot starts again into it at the same address (the page
        reloads by itself)."""
        from . import update
        version = update.run(self.status)
        if version is None:
            return "siboot %s is the newest." % VERSION

        def restart():
            time.sleep(1.5)     # time for the page to see the task's end
            log("update: %s is in place; starting it" % version)
            if self.on_updated:
                self.on_updated()

        threading.Thread(target=restart, daemon=True).start()
        return "Updated to %s. siboot starts again; this page reloads by itself." % version

    def open_app(self, url):
        """Hands an app's URL to iOS (a-Shell's `openurl`): whether it opened."""
        opened = ashell.open_url(url, lambda: self.hidden_at)
        log("open: %s %s" % (url.split("?")[0], "opened" if opened else "not opened"))
        return opened
