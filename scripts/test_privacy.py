#!/usr/bin/env python3
"""Tests that nothing private is sent out or read from outside the project. Run: python test_privacy.py

No network: every registry request and every npm / pip-audit run is recorded instead of made.
"""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import project_files  # noqa: E402
import scan_deps  # noqa: E402

FAKE = "hunter2leak"          # no known key format on purpose
KEY = "sk-ant-api03-" + "Leak9xQ2" * 6


def write(root, rel, data):
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(data if isinstance(data, str) else json.dumps(data))


def server(*args, command="npx", **more):
    return {"mcpServers": {"tool": {"command": command, "args": list(args), **more}}}


def run_deps(files, audit_dir=None):
    """Run scan_deps. Returns (names asked about, everything npm/pip-audit could see, printed text)."""
    asked, seen, out = [], [], io.StringIO()

    def tool(cmd, cwd=None):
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
                mock.patch.object(scan_deps, "run_tool", tool), mock.patch.object(sys, "argv", ["x", root]), \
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
        lock = {"lockfileVersion": 3, "packages": {"": {"dependencies": pkg["dependencies"]}, "node_modules/react": {"version": "18.0.0", "resolved": f"https://u:{FAKE}@example.com/react.tgz"},
                                                   "node_modules/private": {"version": "1.0.0", "resolved": f"git+https://{FAKE}@example.com/p.git#abc"}}}
        for files in ({"package.json": pkg}, {"package.json": pkg, "package-lock.json": lock}):
            files[".npmrc"] = f"registry=https://example.com\n//example.com/:_authToken={FAKE}"
            asked, seen, out = run_deps(files)
            for text in (asked, seen, out):
                self.assertNotIn(FAKE, text)
                self.assertNotIn(".npmrc", text)
            self.assertIn("react", asked)
            self.assertIn("react", seen)
            self.assertIn("NOT CHECKED", out)

    def test_python_requirements(self):
        text = (f"flask==2.0  # note\nrequests[socks]>=2 ; python_version > '3'\ndjango\n--index-url https://u:{FAKE}@example.com\nx @ https://{FAKE}@example.com/x.zip\n"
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
