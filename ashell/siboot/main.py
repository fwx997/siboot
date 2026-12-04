"""The `siboot` command in a-Shell.

    siboot             open siboot
    siboot update      update siboot
    siboot log         print the log
    siboot --version

siboot runs in the a-Shell window it was started in and shows its page in
that window's own browser (`internalbrowser`): a-Shell keeps running only
while it's in front, or while a Picture in Picture it plays is shown
(pairing), and Safari would leave it in the background with nothing playing.
Typed in that window while it runs: `quit` quits, `log` prints the log; an
empty line does nothing. `siboot` typed in another window finds the running
one and shows its page there. As BariStore does, siboot makes its page's
listener again when iOS took it (web.py), and starts again into a new build
after an update, at the same address (the page reloads by itself)."""

import os
import queue
import socket
import sys
import textwrap
import threading

from . import VERSION, ashell, held, i18n, state
from .log import line as log

UPDATED = 75        # main()'s answer when siboot is to start again into a new build

USAGE = """siboot          open siboot
siboot update   update siboot
siboot log      print the log
siboot --version"""

BOLD, DIM, GREEN, RED, CYAN = "1", "2", "32", "31", "36"
# Terminal lines are 34 columns at most: the smallest iPhone upright.
COLUMNS = 34


def say(text=""):
    """A line for the terminal; never fails (a closed window)."""
    try:
        print(i18n.text(text), flush=True)
    except (OSError, ValueError):
        pass


def style(code, text):
    return "\x1b[%sm%s\x1b[0m" % (code, text)


def lines(text, how=None):
    for line in textwrap.wrap(i18n.text(text), COLUMNS) or [""]:
        say(style(how, line) if how else line)


# What to set once, before the first start: lines of 34 columns at most. The
# README says the same in more words.
def checklist(app=None):
    app = app or ashell.app_name()
    if os.environ.get("SIBOOT_TRIPLE") == "1":
        return ["开始前请确认：", "", "1. 已开启开发者模式",
                "   设置 › 隐私与安全性", "   首次配对时才可能出现此选项",
                "2. 已连接 LocalDevVPN", "   首次配对：Wi-Fi 或另一台手机的热点",
                "   配对之后：Wi-Fi 或蜂窝网络", "3. 已允许本地网络权限",
                "   在 %s 请求时点允许" % app, "4. 操作期间保持 %s 打开" % app,
                "   配对时保留验证码画中画，", "   以便切换到系统设置后继续运行。"]
    keep = textwrap.wrap("Keep %s open while siboot works. While you pair, a Picture in Picture keeps "
                         "it running and shows the code." % app, COLUMNS - 3)
    return ["Before you start:",
            "",
            "1. Developer Mode: On",
            "   Settings › Privacy & Security",
            "   (not there? it shows once",
            "   siboot starts pairing)",
            "2. LocalDevVPN: Connect",
            "   First pairing: Wi-Fi/hotspot",
            "   Then: Wi-Fi or cellular",
            "3. Local Network: Allow",
            "   (when %s asks)" % app] + ["4. " + keep[0]] + ["   " + l for l in keep[1:]]


def read_line():
    """A line typed in the window, None at the input's end."""
    try:
        line = sys.stdin.readline()
    except (OSError, ValueError, KeyboardInterrupt):
        return None
    return line if line else None


def first_start():
    """The checklist, the first time siboot starts, until Return."""
    seen = state.path("welcomed")
    if os.path.exists(seen):
        return
    for i, line in enumerate(checklist()):
        say(style(BOLD + ";" + CYAN, line) if i == 0 else line)
    say()
    from . import triple
    if not triple.active():
        say(style(BOLD, "Press Return to open siboot."))
        read_line()
    try:
        state.write_private(seen, b"")
    except OSError:
        pass
    say()


def local_network_first():
    """Before the first pairing: pairing announces siboot on the local
    network, which iOS lets a-Shell do only once the user allowed it, and
    asks that only while a-Shell is in front. So, unpaired and on Wi-Fi, one
    mDNS question to this iPhone's own Wi-Fi address makes iOS ask now;
    refused, the window says where to allow it and waits for Return
    (BariStore's way)."""
    from .pairing import flow, netinfo
    from .device import session
    if session.override_endpoint():
        return
    if flow.load_record() is not None:
        return
    wifi = (netinfo.discover().get("wifi") or {}).get("addr")
    if not wifi:
        return
    if _ask_local_network(wifi):
        return
    say(style(BOLD + ";" + CYAN, "Local Network"))
    lines("Pairing needs it: tap Allow, or turn it on in Settings › Privacy & Security › Local Network.")
    say()
    say(style(BOLD, "Then press Return."))
    read_line()
    if _ask_local_network(wifi):
        log("pair: Local Network allowed")
    else:
        say(style(RED, "! Still off: pairing can't work."))
    say()


def _ask_local_network(addr):
    from .pairing import mdns
    question = mdns.header(0, flags=0, questions=1) + mdns.name("_remotepairing._tcp.local") + b"\x00\x0c\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(question, (addr, mdns.PORT))
        return True
    except OSError as e:
        log("pair: no Local Network access yet (%s)" % e)
        return False
    finally:
        s.close()


class Running:
    """Where siboot answers: "<port> <key>" in ~/Documents/.siboot/running,
    kept from one run to the next (while the port is free), so a page left
    open, or restored by a-Shell after iOS ended it, finds the next run."""

    def __init__(self, port, key):
        self.port, self.key = port, key

    @classmethod
    def load(cls):
        parts = state.read_text("running").split()
        try:
            return cls(int(parts[0]), parts[1]) if len(parts) == 2 and len(parts[1]) == 32 else None
        except ValueError:
            return None

    def save(self):
        try:
            state.write_private(state.path("running"), "%d %s" % (self.port, self.key))
        except OSError:
            pass

    def url(self):
        return "http://127.0.0.1:%d/%s/" % (self.port, self.key)

    def answers(self):
        """Whether a siboot answers here (one running in another window)."""
        from . import http
        try:
            r = http.Client(timeout=4, fresh=True).get(self.url() + "api/ping")
            return r.ok and (r.json() or {}).get("siboot") is True
        except Exception:
            return False


def free_port(saved):
    """A port nothing on the iPhone listens on: the last one while it's free,
    so a page left open finds siboot again."""
    def taken(p):
        # Bound as the page's server binds (SO_REUSEADDR): the last run's
        # closed connections on that port don't make it taken.
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", p))
            return False
        except OSError:
            return True
        finally:
            s.close()

    if saved and not taken(saved):
        return saved
    while True:
        p = 49200 + int.from_bytes(os.urandom(2), "big") % 12000
        if p != 62078 and not taken(p):
            return p


def show_page(url):
    if not ashell.show_page(url):
        say("Open this address in a browser:")
        say(url)


def leave_group_folder():
    """A command a Shortcut runs starts in a-Shell's shared App Group folder:
    the window then stays there after siboot. Documents instead, where the
    terminal starts."""
    try:
        if "/Shared/AppGroup/" in os.getcwd():
            os.chdir(os.path.dirname(state.home()))
    except OSError:
        pass


def main(argv, restarted=False, kept=None):
    os.makedirs(state.home(), exist_ok=True)
    leave_group_folder()
    command = argv[0] if argv else None
    if command in ("--version", "-V"):
        say("siboot %s" % VERSION)
        return 0
    if command in ("-h", "--help", "help") or (command not in (None, "update", "log")) or len(argv) > 1:
        say(USAGE)
        return 0 if command in ("-h", "--help", "help") else 2
    if command == "log":
        text = state.read_text("siboot.log").rstrip()
        say(text or "siboot hasn't run yet.")
        return 0
    running = Running.load()
    there = running if running and running.answers() else None
    if command == "update":
        if there:
            say(style(BOLD, "siboot is running: update it"))
            say(style(BOLD, "from About › Check for updates."))
            show_page(there.url())
            return 0
        return update()
    if there and not restarted:
        say(style(BOLD, "siboot is running already."))
        show_page(there.url())
        return 0
    return serve(running, restarted, {} if kept is None else kept)


def update():
    from . import update as updater
    try:
        version = updater.run(lambda step: say(step))
    except RuntimeError as e:
        say(style(RED, "! %s" % e))
        return 1
    if version is None:
        say("siboot %s is the newest." % VERSION)
    else:
        say(style(GREEN, "✓") + " " + style(BOLD, "Updated to %s." % version))
        say("Type siboot to open it.")
    return 0


def read_lines(typed):
    """The window's lines into `typed`, then None at the input's end."""
    while True:
        line = read_line()
        typed.put(line)
        if line is None:
            return


def serve(saved, restarted, kept):
    """siboot: serves its page until it's quit (Settings › Quit siboot, quit
    or Ctrl-C in its window) or updated (then main() answers UPDATED). The
    window's lines come from one reader kept across builds (launcher.py): a
    reader of the build before would take a Return meant for this one."""
    from . import app as app_mod
    from . import web
    if not restarted:
        say(style(BOLD, "siboot %s" % VERSION))
        say(style(DIM, "an app by Frizzle"))
        say()
        first_start()
        local_network_first()
    port = free_port(saved.port if saved else None)
    running = Running(port, saved.key if saved else os.urandom(16).hex())
    held.start()
    app = app_mod.App()
    events = queue.Queue()
    app.on_updated = lambda: events.put("updated")
    server = web.Web(app, port, running.key, lambda: events.put("quit"))
    try:
        server.start()
    except OSError as e:
        say("siboot can't serve its page on port %d: %s" % (port, e))
        return 1
    running.save()
    threading.Thread(target=server.watch, daemon=True, name="watch").start()
    log("siboot %s %s on port %d" % (VERSION, "started again" if restarted else "starting", port))
    if not restarted:
        show_page(running.url())
        say(style(GREEN, "▶") + " " + style(BOLD, "siboot runs in this window."))
        say(style(DIM, "Type quit to close it, log for"))
        say(style(DIM, "its log."))
    from . import triple
    if not triple.active():
        app.refresh_catalog()

    typed = kept.get("lines")
    if typed is None:
        typed = kept["lines"] = queue.Queue()
        threading.Thread(target=read_lines, args=(typed,), daemon=True, name="stdin").start()
    try:
        while True:
            try:
                event = events.get(timeout=0.3)
                break
            except queue.Empty:
                pass
            try:
                line = typed.get_nowait()
            except queue.Empty:
                continue
            # "quit" quits, "log" prints the log, other words get a hint; an
            # empty line and the input's end do nothing (a Shortcut's Execute
            # Command can send one: BariStore 1.2.4-alpha.1).
            if line is None or not line.strip():
                continue
            word = line.strip()
            if word in ("q", "quit", "exit"):
                event = "quit"
                break
            if word in ("log", "siboot log"):
                say(state.read_text("siboot.log").rstrip())
            else:
                lines("siboot runs here: quit closes it, log prints its log.")
    except KeyboardInterrupt:
        event = "quit"
    server.stop()
    app.drop_session()
    held.stop()
    if event == "updated":
        say(style(GREEN, "✓") + " siboot updated; starting it.")
        return UPDATED
    log("quit")
    say("siboot closed. Type siboot to open it again.")
    return 0
