#!/usr/bin/env python3
"""Check a project's dependencies for:
  C23 packages that don't exist on the registry, are brand new, or barely used
      (possible AI-hallucinated / slopsquatted names)
  C22 known vulnerabilities (npm audit / pip-audit when available)

What leaves the computer: package names and versions only, to the npm / PyPI registries.
Packages that look private (own scope, private registry) are left out.
npm and pip-audit run in a temporary folder on a cleaned copy, never in the project itself,
so the project's settings files, private links and MCP settings are not used or sent.

Usage: python scan_deps.py <project-folder>            lists what would be sent, sends nothing
       python scan_deps.py <project-folder> --online   after the user agreed: runs the check
       --skip NAME,@scope                              private packages that must not be sent
"""
import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from project_files import mcp_packages, package_name, read_file, report_links  # noqa: E402
from secret_patterns import redact, utf8_output  # noqa: E402

UA = {"User-Agent": "app-security-audit/1.0"}
# Names publicly documented as AI-hallucinated packages that were later registered.
KNOWN_HALLUCINATED = {"react-codeshift", "huggingface-cli", "arangodb", "starlette-reverse-proxy"}
DL_FAILED = []


def get_json(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=15) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception:
        return None, None


def npm_info(name):
    st, data = get_json("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@"))
    if st == 404:
        return "MISSING", None, None
    if not data:
        return "UNKNOWN", None, None
    created = data.get("time", {}).get("created")
    st2, dl = get_json("https://api.npmjs.org/downloads/point/last-week/" + urllib.parse.quote(name, safe="@"))
    if st2 != 200:
        DL_FAILED.append(name)
    return "OK", created, (dl or {}).get("downloads")


def pypi_info(name):
    st, data = get_json(f"https://pypi.org/pypi/{name}/json")
    if st == 404:
        return "MISSING", None, None
    if not data:
        return "UNKNOWN", None, None
    times = [f[0]["upload_time"] for f in data.get("releases", {}).values() if f]
    return "OK", min(times) if times else None, None


def age_days(iso):
    try:
        t = dt.datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return (dt.datetime.now(dt.timezone.utc) - t.replace(tzinfo=t.tzinfo or dt.timezone.utc)).days
    except Exception:
        return None


def read_json(root, rel):
    """The parsed file, or None if it is missing, unreadable or leads outside the project."""
    text = read_file(root, rel)
    if text is None:
        return None
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else None
    except ValueError:
        print(f"NOT CHECKED: {rel} is not valid JSON.")
        return None


# A normal version range. Links, git addresses and folders can hold passwords, so they are left out.
VERSION = re.compile(r"[\w.*+^~<>=| -]*")


def npm_deps(d, sec):
    """{name: version} from one section of package.json, without private links."""
    rows = d.get(sec)
    return {n: v for n, v in rows.items() if isinstance(v, str) and VERSION.fullmatch(v) and package_name("npm", n)} if isinstance(rows, dict) else {}


PUBLIC_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "pypi.python.org", "files.pythonhosted.org", "download.pytorch.org"}


def host_of(url):
    try:
        return urllib.parse.urlparse(url.strip().strip("\"'")).hostname
    except ValueError:
        return None


class Private:
    """Packages whose names shouldn't be sent to a public registry."""

    def __init__(self, root, pj, lock, skip):
        self.names = {s for s in skip if s}
        self.scopes = {s for s in self.names if s.startswith("@") and "/" not in s}
        self.everything = False
        own = (pj or {}).get("name")
        if isinstance(own, str) and own.startswith("@") and "/" in own:
            self.scopes.add(own.split("/")[0])
        for scope, url in re.findall(r"^\s*(?:(@[^:\s]+):)?registry\s*=\s*(\S+)", read_file(root, ".npmrc") or "", re.M):
            if host_of(url) not in PUBLIC_HOSTS:
                if scope:
                    self.scopes.add(scope)
                else:
                    self.everything = True
        self._lock(lock or {})

    def _lock(self, node):
        for group in ("packages", "dependencies"):
            rows = node.get(group)
            for path, row in rows.items() if isinstance(rows, dict) else ():
                if isinstance(row, dict):
                    came_from = row.get("resolved")
                    if isinstance(came_from, str) and re.match(r"https?:", came_from) and host_of(came_from) not in PUBLIC_HOSTS:
                        self.names.add(path.split("node_modules/")[-1])
                    self._lock(row)

    def npm(self, name):
        return self.everything or name in self.names or name.split("/")[0] in self.scopes


def clean_lock(node, private):
    """Lock file with names, versions and structure only."""
    keep = {"version", "lockfileVersion", "dev", "optional", "devOptional", "peer", "link", "requires", "packages", "inBundle"}
    lists = {"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}
    out = {}
    for k, v in node.items():
        if k == "packages" and isinstance(v, dict):
            out[k] = {p: clean_lock(x, private) for p, x in v.items() if isinstance(x, dict) and not x.get("link") and (not p or package_name("npm", p.split("node_modules/")[-1]) and not private.npm(p.split("node_modules/")[-1]))}
        elif k in lists and isinstance(v, dict):
            out[k] = {n: clean_lock(x, private) if isinstance(x, dict) else x if VERSION.fullmatch(str(x)) else "*" for n, x in v.items() if package_name("npm", n) and not private.npm(n)}
        elif k in keep and (not isinstance(v, str) or VERSION.fullmatch(v)):
            out[k] = v if not isinstance(v, dict) else {n: x if VERSION.fullmatch(str(x)) else "*" for n, x in v.items() if package_name("npm", n) and not private.npm(n)}
    return out


def requirements(text):
    """(clean lines, number of lines left out) - only plain "name==1.2" lines are kept."""
    good, left_out = [], 0
    for line in text.splitlines():
        line = re.split(r"\s#|^#|\s--hash", line.strip())[0].rstrip(" \\").strip()
        if not line or line.startswith("--hash"):
            continue
        m = re.fullmatch(r"([A-Za-z0-9][\w.-]*)\s*(\[[\w,. -]*\])?\s*([\w.*+!<>=~, ()]*)(;[^/@]*)?", line)
        if m and package_name("pypi", m.group(1)) and (not m.group(3) or m.group(3)[0] in "<>=!~("):
            good.append((m.group(1), line))
        else:
            left_out += 1
    return good, left_out


def run_tool(cmd, cwd=None, env=None):
    """Run a command-line tool. None if it isn't installed.
    On Windows npm is npm.cmd, which subprocess only finds through its full path."""
    exe = shutil.which(cmd[0])
    if not exe:
        return None
    return subprocess.run([exe] + cmd[1:], cwd=cwd, env={**os.environ, **(env or {})}, capture_output=True, text=True, encoding="utf-8", errors="replace")


def write_json(folder, name, data):
    with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
        json.dump(data, f)


def npm_audit(folder, title):
    r = run_tool(["npm", "audit", "--json", "--omit=dev"], cwd=folder)
    if r is None:
        print("[C22] NOT CHECKED: npm was not found on this computer. Mark C22 orange, not green.")
        return
    try:
        out = json.loads(r.stdout)
        counts = out["metadata"]["vulnerabilities"]
    except (ValueError, KeyError, TypeError):
        print("[C22] NOT CHECKED: npm audit failed:", redact(r.stderr or r.stdout)[:300])
        return
    print(f"{title}:", ", ".join(f"{k}={v}" for k, v in counts.items()))
    serious = [(n, v) for n, v in out.get("vulnerabilities", {}).items() if v.get("severity") in ("high", "critical")]
    for name, v in serious[:25]:
        print(f"  [{v['severity'].upper()}] {name} {v.get('range', '')}  fix available: {bool(v.get('fixAvailable'))}")


def main():
    utf8_output()
    p = argparse.ArgumentParser()
    p.add_argument("folder", nargs="?", default=".")
    p.add_argument("--online", action="store_true", help="the user agreed to send package names and versions to npm / PyPI")
    p.add_argument("--skip", default="", help="private packages or @scopes to leave out, separated by commas")
    opts = p.parse_args()
    root, skip = opts.folder, [s.strip() for s in opts.skip.split(",")]
    deps, pj = [], read_json(root, "package.json")
    lock = read_json(root, "package-lock.json")
    private, hidden = Private(root, pj, lock, skip), set()
    for sec in ("dependencies", "devDependencies"):
        rows = (pj or {}).get(sec)
        names = npm_deps(pj or {}, sec)
        hidden |= {n for n in names if private.npm(n)}
        deps += [("npm", n, "") for n in names if not private.npm(n)]
        if isinstance(rows, dict) and len(rows) > len(names):
            print(f"NOT CHECKED: {len(rows) - len(names)} package(s) in {sec} come from a private link or folder. Look at them yourself.")
    reqs = {}
    for req in ("requirements.txt", "requirements-dev.txt"):
        text = read_file(root, req)
        if text is not None:
            reqs[req], left_out = requirements(text)
            index = re.findall(r"^\s*(?:--(?:extra-)?index-url|-i)[ =]+(\S+)", text, re.M)
            if any(host_of(u) not in PUBLIC_HOSTS for u in index):
                print(f"NOT CHECKED: {req} uses a private package index, so its names were not sent. Look at them yourself.")
                reqs[req] = []
            reqs[req] = [(n, line) for n, line in reqs[req] if n not in private.names]
            deps += [("pypi", n, "") for n, _ in reqs[req]]
            if left_out:
                print(f"NOT CHECKED: {left_out} line(s) in {req} are links or options. Look at them yourself.")
    # MCP servers launched via npx/uvx are dependencies too (C28)
    for mcp in (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", "mcp.json"):
        packages, unclear = mcp_packages(read_file(root, mcp) or "{}")
        deps += [(eco, n, f"MCP server in {mcp} (C28)") for eco, n, _ in packages if not (eco == "npm" and private.npm(n) or n in private.names)]
        for server in unclear:
            print(f"[C28] NOT CHECKED: MCP server '{server}' in {mcp}: could not tell which package it runs. Nothing was sent; read it yourself.")
    if hidden:
        print(f"NOT CHECKED: {len(hidden)} private package(s), names not sent: {', '.join(sorted(hidden)[:15])}")
    if not opts.online:
        print(f"== Nothing was sent. This check would send {len(deps)} package names and versions to npm / PyPI, plus the packages they depend on:")
        print("  " + (", ".join(sorted({n for _, n, _ in deps})) or "(none)"))
        print("If the user agrees, run again with --online. If not, mark C22 and C23 orange, not green.")
        report_links()
        return
    print(f"== Dependency check: {len(deps)} packages")
    flagged, not_found = 0, set()
    for eco, n, origin in deps:
        status, created, dls = npm_info(n) if eco == "npm" else pypi_info(n)
        age = age_days(created) if created else None
        notes = []
        if status == "MISSING":
            not_found.add(n)
            notes.append("DOES NOT EXIST on the registry — likely hallucinated; installing it later could pull an attacker's package")
        if age is not None and age < 90:
            notes.append(f"published only {age} days ago")
        if dls is not None and dls < 200:
            notes.append(f"only {dls} downloads last week")
        if n in KNOWN_HALLUCINATED:
            notes.append("publicly documented AI-hallucinated package name (slopsquatting target) — confirm it's really the package you want")
        if status == "UNKNOWN":
            notes.append("could not reach registry")
        if notes:
            flagged += 1
            print(f"[{'C28' if origin else 'C23'}] {eco}:{n}{' — ' + origin if origin else ''} — " + "; ".join(notes))
    if not flagged:
        print("[C23] All packages exist and look established.")
    if DL_FAILED:
        print(f"[C23] WARNING: download counts could not be fetched for {len(DL_FAILED)} package(s) — the 'barely used' check did not run; look at them manually: {', '.join(DL_FAILED[:15])}")

    print("\n== Known vulnerabilities (C22)")
    # A temporary folder, so npm never uses the project's .npmrc (it can send tokens to any address)
    tmp = tempfile.mkdtemp(prefix="audit-deps-")
    try:
        if pj:
            missing = {n for e, n, o in deps if e == "npm" and not o and n in not_found}
            clean = {"name": "audit", "version": "1.0.0"}
            for sec in ("dependencies", "devDependencies"):
                clean[sec] = {n: v for n, v in npm_deps(pj, sec).items() if n not in missing and not private.npm(n)}
            write_json(tmp, "package.json", clean)
        if lock:
            write_json(tmp, "package-lock.json", {"name": "audit", "version": "1.0.0", **clean_lock(lock, private)})
            npm_audit(tmp, "npm audit")
        elif pj:
            r = run_tool(["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=tmp)
            if r is None:
                print("[C22] NOT CHECKED: npm was not found on this computer. Mark C22 orange, not green.")
            elif r.returncode == 0:
                npm_audit(tmp, "npm audit (lockfile generated in a temp folder; project untouched)")
            else:
                print("[C22] NOT CHECKED: could not resolve dependencies for audit:", redact(r.stderr)[-300:])
        for req, rows in reqs.items():
            if not rows:
                continue
            with open(os.path.join(tmp, req), "w", encoding="utf-8") as f:
                f.write("\n".join(line for _, line in rows) + "\n")
            r = run_tool(["pip-audit", "-r", os.path.join(tmp, req), "-f", "json"], cwd=tmp, env={"PIP_ONLY_BINARY": ":all:"})  # never run a package's build code
            if r is None:
                print(f"[C22] NOT CHECKED: {req} (pip-audit is not installed; pip install pip-audit). Mark C22 orange, not green.")
            else:
                print(f"pip-audit ({req}):", redact(r.stdout)[:800] or redact(r.stderr)[:300])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    report_links()


if __name__ == "__main__":
    main()
