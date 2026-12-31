#!/usr/bin/env python3
"""Tests that nothing private is sent out or read from outside the project. Run: python test_privacy.py

No network: every registry request and every npm / pip-audit run is recorded instead of made.
"""
import base64
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import project_files  # noqa: E402
import scan_deps  # noqa: E402
import scan_live  # noqa: E402

FAKE = "hunter2leak"          # no known key format on purpose
KEY = "sk-ant-api03-" + "Leak9xQ2" * 6


def write(root, rel, data):
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(data if isinstance(data, str) else json.dumps(data))


def server(*args, command="npx", **more):
    return {"mcpServers": {"tool": {"command": command, "args": list(args), **more}}}


def run_deps(files, *options):
    """Run scan_deps. Returns (names asked about, everything npm/pip-audit could see, printed text)."""
    asked, seen, out = [], [], io.StringIO()

    def tool(cmd, cwd=None, env=None):
        if cmd[0] == "pip-audit":
            assert env == {"PIP_ONLY_BINARY": ":all:"}
        seen.append(" ".join(cmd))
        for n in os.listdir(cwd):
            with open(os.path.join(cwd, n), encoding="utf-8") as f:
                seen.append(n + ": " + f.read())
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"metadata": {"vulnerabilities": {"high": 0}}}), "")

    with tempfile.TemporaryDirectory() as root:
        for rel, data in files.items():
            write(root, rel, data)
        project_files.SKIPPED_LINKS.clear()
        with mock.patch.object(scan_deps, "get_json", lambda u: asked.append(u) or (200, {"time": {}, "releases": {}})), \
                mock.patch.object(scan_deps, "run_tool", tool), mock.patch.object(sys, "argv", ["x", root, *(options or ["--online"])]), \
                mock.patch.object(scan_deps, "utf8_output", lambda: None), contextlib.redirect_stdout(out):
            scan_deps.main()
    return "\n".join(asked), "\n".join(seen), out.getvalue()


class Sending(unittest.TestCase):
    def test_mcp_secrets_are_never_sent_or_printed(self):
        cases = {
            "value of an unknown option": server("--api-key", FAKE, "some-mcp"),
            "short option": server("-k", FAKE, "some-mcp"),
            "after the package": server("-y", "good-mcp", "--token", FAKE),
            "only a key": server("-y", KEY),
            "address with a password": server("-y", f"git+https://u:{FAKE}@example.com/x.git"),
            "registry": server("--registry", f"https://u:{FAKE}@example.com", "good-mcp"),
            "env before args": {"mcpServers": {"t": {"command": "npx", "env": {"K": FAKE, "L": [FAKE]}, "args": ["-y", "good-mcp"]}}},
            "no args, next server's list": {"mcpServers": {"a": {"command": "npx"}, "b": {"command": "node", "args": [FAKE]}}},
            "windows wrapper": server("/c", "npx", "--secret", FAKE, "some-mcp", command="cmd"),
            "shell line": server("-c", f"KEY={FAKE} npx some-mcp", command="sh"),
            "uvx": server("--from", f"git+https://{FAKE}@example.com/x", "tool", command="uvx"),
            "version": server("-y", f"good-mcp@{FAKE}"),
            "broken file": '{"mcpServers": {"a": {"command": "npx", "args": ["%s"' % FAKE,
        }
        for name, data in cases.items():
            for rel in (".mcp.json", ".vscode/mcp.json"):
                with self.subTest(name + " " + rel):
                    asked, seen, out = run_deps({rel: data})
                    for text in (asked, seen, out):
                        self.assertNotIn(FAKE, text)
                        self.assertNotIn("Leak9", text)
                    if "good-mcp" not in json.dumps(data):
                        self.assertEqual(asked, "")

    def test_mcp_packages_are_still_checked(self):
        for data, name in [(server("-y", "good-mcp@1.2.3", "--key", "x"), "good-mcp"), (server("-y", "@scope/good-mcp"), "@scope%2Fgood-mcp"),
                           (server("--package=good-mcp", "run"), "good-mcp"), (server("-p", "good-mcp", "run"), "good-mcp"),
                           (server("/c", "npx", "-y", "good-mcp", command="cmd"), "good-mcp"), (server("good-mcp", command="C:\\n\\npx.cmd"), "good-mcp"),
                           (server("mcp-server-git==1.0", command="uvx"), "mcp-server-git"), (server(command="npx -y good-mcp"), "good-mcp"),
                           ('{ // note\n "servers": {"a": {"command": "npx", "args": ["-y", "good-mcp",]}}}', "good-mcp")]:
            with self.subTest(str(data)):
                self.assertIn("/" + name, run_deps({".mcp.json": data})[0])

    def test_npm_sees_only_names_and_versions(self):
        pkg = {"config": {"k": FAKE}, "scripts": {"x": FAKE}, "dependencies": {"react": "^18.0.0", "private": f"git+https://{FAKE}@example.com/p.git", "b": f"https://e.com/b.tgz?token={FAKE}"}}
        lock = {"lockfileVersion": 3, "packages": {"": {"dependencies": pkg["dependencies"]}, "node_modules/react": {"version": "18.0.0", "resolved": f"https://u:{FAKE}@registry.npmjs.org/react.tgz"},
                                                   "node_modules/private": {"version": "1.0.0", "resolved": f"git+https://{FAKE}@example.com/p.git#abc"}}}
        for files in ({"package.json": pkg}, {"package.json": pkg, "package-lock.json": lock}):
            files[".npmrc"] = f"registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken={FAKE}"
            asked, seen, out = run_deps(files)
            for text in (asked, seen, out):
                self.assertNotIn(FAKE, text)
                self.assertNotIn(".npmrc", text)
            self.assertIn("react", asked)
            self.assertIn("react", seen)
            self.assertIn("NOT CHECKED", out)

    def test_python_requirements(self):
        text = (f"flask==2.0  # note\nrequests[socks]>=2 ; python_version > '3'\ndjango\n--extra-index-url https://download.pytorch.org/whl/cpu\nx @ https://{FAKE}@example.com/x.zip\n"
                f"git+https://{FAKE}@example.com/y.git\n{KEY}\n-r ../../other.txt\n")
        asked, seen, out = run_deps({"requirements.txt": text})
        for t in (asked, seen, out):
            self.assertNotIn(FAKE, t)
            self.assertNotIn("Leak9", t)
        self.assertNotIn("other.txt", seen)
        for name in ("flask", "requests", "django"):
            self.assertIn(f"/pypi/{name}/", asked)
            self.assertIn(name, seen)
        self.assertIn("5 line(s)", out)


    def test_nothing_is_sent_without_the_users_ok(self):
        asked, seen, out = run_deps({"package.json": {"dependencies": {"react": "1.0.0"}}, "requirements.txt": "flask==2.0"}, "--skip", "x")
        self.assertEqual(asked + seen, "")
        self.assertIn("flask, react", out)

    def test_private_names_are_not_sent(self):
        deps = {"@acme/core": "1.0.0", "@corp/ui": "1.0.0", "inhouse": "1.0.0", "askedto": "1.0.0", "react": "18.0.0"}
        lock = {"lockfileVersion": 3, "packages": {"": {"dependencies": deps}, "node_modules/react": {"version": "18.0.0", "resolved": "https://registry.npmjs.org/react.tgz", "dependencies": {"inhouse": "1"}},
                                                   "node_modules/inhouse": {"version": "1.0.0", "resolved": "https://npm.corp.example/inhouse.tgz"}, "node_modules/@acme/core": {"version": "1.0.0"}}}
        asked, seen, out = run_deps({"package.json": {"name": "@acme/app", "dependencies": deps}, "package-lock.json": lock, ".npmrc": "@corp:registry=https://npm.corp.example",
                                     ".mcp.json": server("-y", "@acme/mcp")}, "--online", "--skip", "askedto")
        for name in ("acme", "corp", "inhouse", "askedto"):
            self.assertNotIn(name, asked + seen)
        self.assertIn("react", asked)
        self.assertIn("4 private", out)
        for files in ({"package.json": {"dependencies": deps}, ".npmrc": "registry=https://npm.corp.example/"}, {"requirements.txt": f"-i https://u:{FAKE}@corp.example/simple\nsecretlib==1"}):
            asked, seen, out = run_deps(files)
            self.assertEqual(asked, "")
            self.assertNotIn("secretlib", seen + out)
            self.assertNotIn("inhouse", seen)
            self.assertNotIn(FAKE, out)


class Live(unittest.TestCase):
    """Uses two small web servers on this computer only."""

    @classmethod
    def setUpClass(cls):
        cls.log = []

        class Site(BaseHTTPRequestHandler):
            def do_GET(self):
                cls.log.append((self.headers["Host"], self.path, self.headers.get("apikey")))
                if self.path.startswith("/away"):
                    self.send_response(307)
                    self.send_header("Location", f"http://localhost:{cls.port}/landed")
                else:
                    self.send_response(200)
                self.end_headers()
                self.wfile.write(b"<html>hello</html>")
            do_POST = do_GET

            def log_message(self, *a):
                pass

        cls.httpd = HTTPServer(("127.0.0.1", 0), Site)
        cls.port = cls.httpd.server_port
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.site = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def run_live(self, *args):
        self.log.clear()
        env = {**os.environ, "no_proxy": "*", "NO_PROXY": "*"}
        r = subprocess.run([sys.executable, os.path.join(HERE, "scan_live.py"), *args], capture_output=True, env=env)
        return (r.stdout + r.stderr).decode("utf-8", "replace")

    def test_needs_approval(self):
        self.assertIn("NOT RUN", self.run_live(self.site))
        self.assertIn("NOT RUN", self.run_live(self.site, "--site-is-mine", "--burst", "/login"))
        self.assertEqual(self.log, [])

    def test_approved_scan_works(self):
        out = self.run_live(self.site, "--site-is-mine", "--burst", "/login", "--burst-approved")
        self.assertIn("(HTTP 200)", out)
        self.assertEqual(len([x for x in self.log if x[1] == "/login"]), 30)

    def test_does_not_leave_the_site(self):
        self.assertIn("different site", self.run_live(self.site + "/away", "--site-is-mine"))
        self.run_live(self.site, "--site-is-mine", "--burst", "/away", "--burst-approved")
        self.assertNotIn("/landed", [x[1] for x in self.log])
        self.assertIn("NOT RUN", self.run_live(self.site, "--site-is-mine", "--burst", f"http://localhost:{self.port}/x", "--burst-approved"))
        self.assertNotIn("/x", [x[1] for x in self.log])

    def test_keys(self):
        def jwt(role):
            return "eyJhbGciOiJIUzI1NiJ9." + base64.urlsafe_b64encode(json.dumps({"role": role}).encode()).decode().rstrip("=") + ".x"
        ref, me = "abcdefghijklmnopqrst", "https://me.example"
        supa = f"https://{ref}.supabase.co/auth/v1/token"
        check = scan_live.burst_problem
        self.assertIsNone(check(supa, me, {ref}, jwt("anon")))
        self.assertIsNone(check("https://www.me.example/api", me, set(), "sb_publishable_abc"))
        for url, key in [(supa, jwt("service_role")), (supa, "sb_secret_abc"), (supa, "sk_live_abc"), ("http://me.example/a", "sb_publishable_abc"), ("https://evil.example/a", None),
                         (f"https://{ref}.supabase.co@evil.example/", None), ("https://bcdefghijklmnopqrsta.supabase.co/", None), (supa.replace("https", "http"), None), ("file:///etc/passwd", None)]:
            with self.subTest(url + str(key)):
                self.assertTrue(check(url, me, {ref}, key))


class Outside(unittest.TestCase):
    def link(self, target, path, folder=False):
        try:
            os.symlink(target, path, target_is_directory=folder)
        except OSError:
            if os.name == "nt" and folder:    # a junction needs no special permission on Windows
                subprocess.run(["cmd", "/c", "mklink", "/J", path, target], capture_output=True, check=True)
            else:
                self.skipTest("links are not allowed on this computer")

    def scan(self, script, root):
        r = subprocess.run([sys.executable, os.path.join(HERE, script), root], capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
        return r.stdout.decode("utf-8")

    def check(self, folder):
        with tempfile.TemporaryDirectory() as top:
            root, out = os.path.join(top, "site"), os.path.join(top, "site-other")   # similar name on purpose
            os.makedirs(root)
            write(out, "server/private.js", f"const k = '{KEY}'; eval(k)")
            write(root, "server/own.js", "eval(x)")
            if folder:
                self.link(os.path.join(out, "server"), os.path.join(root, "linked"), True)
            else:
                self.link(os.path.join(out, "server", "private.js"), os.path.join(root, "linked.js"))
            for script in ("scan_code.py", "scan_secrets.py"):
                text = self.scan(script, root)
                self.assertNotIn("sk-ant", text)
                self.assertNotIn("private.js:", text)
                self.assertNotIn("linked.js:", text)
                self.assertIn("SKIPPED 1 link", text)
            self.assertIn("server/own.js:1", self.scan("scan_code.py", root))

    def test_linked_file(self):
        self.check(False)

    def test_linked_folder(self):
        self.check(True)

    def test_linked_settings_file(self):
        with tempfile.TemporaryDirectory() as top:
            root = os.path.join(top, "site")
            os.makedirs(root)
            write(top, "outside.json", server("-y", "outside-mcp"))
            self.link(os.path.join(top, "outside.json"), os.path.join(root, ".mcp.json"))
            self.assertIsNone(project_files.read_file(root, ".mcp.json"))
            self.assertIsNone(project_files.read_file(root, os.path.join("..", "outside.json")))

    def test_links_inside_the_project_still_work(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a/real.js", "eval(x)")
            self.link(os.path.join(root, "a", "real.js"), os.path.join(root, "same.js"))
            self.assertIn("same.js:1", self.scan("scan_code.py", root))


if __name__ == "__main__":
    unittest.main()
