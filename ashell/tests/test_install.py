"""The install line end to end, as a-Shell runs it: install.sh piped into
dash against a local server (the build checked, a bad copy passed over for
the next host), the `siboot` command it leaves, `siboot update` onto a newer
build, and siboot itself started from the command: its first-start list, its
page, a second `siboot` finding it, and `quit`.

    python3 -I tests/test_install.py"""

import http.server
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402

ASHELL = helpers.ROOT
sys.path.insert(0, ASHELL)
import build  # noqa: E402


def make_build(version=None):
    """A zip of the package (with another VERSION when given) and its SHA-256."""
    d = tempfile.mkdtemp(prefix="siboot-build-")
    pkg = os.path.join(d, "siboot")
    shutil.copytree(build.PACKAGE, pkg, ignore=shutil.ignore_patterns("__pycache__"))
    if version:
        init = os.path.join(pkg, "__init__.py")
        with open(init, encoding="utf-8") as f:
            text = f.read()
        with open(init, "w", encoding="utf-8") as f:
            f.write(re.sub(r'^VERSION = "[^"]+"', 'VERSION = "%s"' % version, text, flags=re.M))
    saved = build.PACKAGE, build.OUT
    build.PACKAGE, build.OUT = pkg, os.path.join(d, "out", "siboot.zip")
    try:
        sha, _ = build.build()
        with open(build.OUT, "rb") as f:
            return f.read(), sha
    finally:
        build.PACKAGE, build.OUT = saved


def install_sh(sha):
    with open(build.INSTALL, encoding="utf-8") as f:
        return re.sub(r"^SHA256=\w+$", "SHA256=" + sha, f.read(), flags=re.M).encode()


class Site:
    """`ashell/install.sh` and `ashell/bin/siboot.zip` under each of `bases`
    (path prefixes), from a local server."""

    def __init__(self):
        self.files = {}
        files = self.files

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                data = files.get(self.path)
                self.send_response(200 if data is not None else 404)
                self.send_header("Content-Length", str(len(data or b"")))
                self.end_headers()
                self.wfile.write(data or b"")

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def publish(self, prefix, zip_bytes, sha):
        self.files[prefix + "/ashell/install.sh"] = install_sh(sha)
        self.files[prefix + "/ashell/bin/siboot.zip"] = zip_bytes

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class InstallLine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.zip, cls.sha = make_build()
        cls.site = Site()
        cls.site.publish("", cls.zip, cls.sha)
        cls.site.publish("/bad", cls.zip[:-200] + b"\0" * 200, cls.sha)
        # `python3` in the script and the command is this Python (a-Shell's has the cryptography it needs).
        cls.bin = tempfile.mkdtemp(prefix="siboot-bin-")
        shim = os.path.join(cls.bin, "python3")
        with open(shim, "w") as f:
            f.write('#!/bin/sh\nexec "%s" "$@"\n' % sys.executable)
        os.chmod(shim, 0o755)
        with open(os.path.join(cls.bin, "sitecustomize.py"), "w") as f:
            f.write("import faulthandler\nfaulthandler.dump_traceback_later(12, repeat=False)\n")

    @classmethod
    def tearDownClass(cls):
        cls.site.close()
        shutil.rmtree(cls.bin)

    def env(self, home, base):
        e = {k: v for k, v in os.environ.items() if not k.startswith("SIBOOT_")}
        # a-Shell and a-Shell mini name themselves so; install.sh installs only there.
        e.update(HOME=home, SIBOOT_BASE=base, PATH=self.bin + os.pathsep + os.environ["PATH"], TERM_PROGRAM="a-Shell")
        e["PYTHONPATH"] = self.bin
        return e

    def stop(self, process):
        # The shell and the Python it launched share this test's process group.
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        process.wait(timeout=10)

    def script(self):
        with open(build.INSTALL, "rb") as f:
            return re.sub(rb"^SHA256=\w+$", b"SHA256=" + self.sha.encode(), f.read(), flags=re.M)

    def install(self, home, base):
        env = dict(self.env(home, base), SIBOOT_NO_START="1")
        return subprocess.run(["/bin/dash"], input=self.script(), capture_output=True, env=env, timeout=120)

    def test_the_install_line_opens_siboot(self):
        """curl … | sh installs siboot and starts it at once: its input is the
        pipe's end, and its page answers; Quit there ends it, and the line."""
        home = tempfile.mkdtemp(prefix="siboot-home-")
        os.makedirs(os.path.join(home, "Documents"))
        env = dict(self.env(home, self.site.url), SIBOOT_DEVICE="127.0.0.1:9")
        p = subprocess.Popen(["/bin/dash"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             env=env, text=True, start_new_session=True)
        p.stdin.write(self.script().decode())
        p.stdin.close()
        lines = []
        threading.Thread(target=lambda: [lines.append(l.rstrip("\n")) for l in p.stdout], daemon=True).start()
        try:
            for _ in range(200):
                if any("siboot runs in this window." in l for l in lines):
                    break
                time.sleep(0.1)
            else:
                self.fail("siboot didn't start: %s" % lines)
            self.assertIn("Next time, just type siboot.", lines)
            url = next(l for l in lines if l.startswith("http://127.0.0.1:"))
            self.assertIn(b"<title>siboot</title>", urllib.request.urlopen(url, timeout=10).read())
            port = url.split(":")[2].split("/")[0]
            req = urllib.request.Request(url + "api/action", data=b'{"action":"quit"}', method="POST", headers={
                "Content-Type": "application/json", "Origin": "http://127.0.0.1:" + port})
            self.assertEqual(json.loads(urllib.request.urlopen(req, timeout=10).read()), {"ok": True})
            self.assertEqual(p.wait(20), 0)
        finally:
            self.stop(p)

    def test_outside_a_shell_it_says_where_siboot_runs(self):
        home = tempfile.mkdtemp(prefix="siboot-home-")
        os.makedirs(os.path.join(home, "Documents"))
        env = dict(self.env(home, self.site.url), TERM_PROGRAM="Apple_Terminal")
        r = subprocess.run(["/bin/dash"], input=self.script(), capture_output=True, env=env, timeout=60)
        out = r.stdout.decode()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("siboot runs in a-Shell or a-Shell mini", out)
        self.assertIn("curl -fsSL https://raw.githubusercontent.com/fwx997/siboot/codex/triple-ashell-20261204/ashell/install.sh | sh", out)
        self.assertEqual(os.listdir(os.path.join(home, "Documents")), [], "nothing is written")

    def test_only_what_a_shell_runs(self):
        """No heredoc (cat, an a-Shell command, read the terminal instead and
        the line hung on an iPhone), no command substitution, no exit or cd."""
        with open(build.INSTALL, encoding="utf-8") as f:
            code = [l for l in f.read().splitlines() if not l.lstrip().startswith("#")]
        for line in code:
            for bad in ("<<", "$(", "`"):
                self.assertNotIn(bad, line)
            self.assertNotRegex(line, r"^\s*(exit|cd)\b")

    def test_installs_checks_and_falls_over_to_the_next_copy(self):
        home = tempfile.mkdtemp(prefix="siboot-home-")
        os.makedirs(os.path.join(home, "Documents"))
        r = self.install(home, self.site.url + "/bad " + self.site.url)
        out = r.stdout.decode()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("The copy from %s is not the build this install line carries." % self.site.url[7:], out)
        self.assertIn("siboot %s is installed." % build.version(), out)
        self.assertIn("Next time, just type siboot.", out)
        docs = os.path.join(home, "Documents")
        self.assertFalse(os.path.exists(os.path.join(docs, ".siboot", "install")))
        app = os.path.join(docs, ".siboot", "app")
        with open(os.path.join(app, "current")) as f:
            self.assertEqual(f.read(), "siboot-%s.zip" % self.sha[:16])
        command = os.path.join(docs, "bin", "siboot")
        self.assertTrue(os.access(command, os.X_OK))
        r = subprocess.run([sys.executable, command, "--version"], capture_output=True, text=True,
                           env=self.env(home, self.site.url))
        self.assertEqual(r.stdout.strip(), "siboot %s" % build.version())

        # Nothing that matches: nothing installed, and said so.
        empty = tempfile.mkdtemp(prefix="siboot-home-")
        os.makedirs(os.path.join(empty, "Documents"))
        r = self.install(empty, self.site.url + "/bad " + self.site.url + "/none")
        self.assertIn("No answer from %s; trying the next." % self.site.url[7:], r.stdout.decode())
        self.assertIn("Couldn't download siboot.", r.stdout.decode())
        self.assertFalse(os.path.exists(os.path.join(empty, "Documents", "bin", "siboot")))

        # `siboot update`: the newest, then a newer build in its place.
        r = subprocess.run([sys.executable, command, "update"], capture_output=True, text=True,
                           env=self.env(home, self.site.url))
        self.assertIn("siboot %s is the newest." % build.version(), r.stdout)
        newer, newer_sha = make_build("9.9.9")
        site = Site()
        try:
            site.publish("", newer, newer_sha)
            r = subprocess.run([sys.executable, command, "update"], capture_output=True, text=True,
                               env=self.env(home, site.url))
            self.assertIn("Updated to 9.9.9.", r.stdout, r.stderr)
        finally:
            site.close()
        self.assertEqual(sorted(os.listdir(app)), ["current", "siboot-%s.zip" % newer_sha[:16]])
        r = subprocess.run([sys.executable, command, "--version"], capture_output=True, text=True,
                           env=self.env(home, self.site.url))
        self.assertEqual(r.stdout.strip(), "siboot 9.9.9")

    def test_siboot_runs_from_the_command(self):
        home = tempfile.mkdtemp(prefix="siboot-home-")
        os.makedirs(os.path.join(home, "Documents"))
        self.assertEqual(self.install(home, self.site.url).returncode, 0)
        command = os.path.join(home, "Documents", "bin", "siboot")
        env = self.env(home, self.site.url)
        env["SIBOOT_DEVICE"] = "127.0.0.1:9"        # no iPhone: nothing is dialled
        p = subprocess.Popen([sys.executable, "-u", command], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, env=env, text=True, start_new_session=True)
        lines = []

        def read():
            for line in p.stdout:
                lines.append(line.rstrip("\n"))

        threading.Thread(target=read, daemon=True).start()

        def wait_for(text, seconds=20):
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                if any(text in l for l in lines):
                    return
                time.sleep(0.1)
            self.fail("no %r in %s" % (text, lines))

        try:
            wait_for("Press Return to open siboot.")
            self.assertTrue(all(len(re.sub(r"\x1b\[[0-9;]*m", "", l)) <= 34 for l in lines), lines)
            p.stdin.write("\n")
            p.stdin.flush()
            wait_for("siboot runs in this window.")
            url = next(l for l in lines if l.startswith("http://127.0.0.1:"))
            page = urllib.request.urlopen(url, timeout=10).read()
            self.assertIn(b"<title>siboot</title>", page)
            state = json.loads(urllib.request.urlopen(url + "api/state", timeout=10).read())
            self.assertEqual(state["version"], build.version())
            # A second `siboot` (another window) finds it.
            r = subprocess.run([sys.executable, command], capture_output=True, text=True, env=env, timeout=30)
            self.assertIn("siboot is running already.", r.stdout)
            self.assertIn(url, r.stdout)
            p.stdin.write("\n\nlog\n")
            p.stdin.flush()
            wait_for("siboot " + build.version() + " starting on port")
            p.stdin.write("quit\n")
            p.stdin.flush()
            self.assertEqual(p.wait(20), 0)
            wait_for("siboot closed. Type siboot to open it again.")
        finally:
            self.stop(p)


if __name__ == "__main__":
    unittest.main()
