"""Safe reading of the scanned project. Used by the other scripts.

- Never reads a file whose real location is outside the project folder (symlinks, junctions).
- Works out which package an MCP server runs, without mistaking a key or password for a package name.
- Runs git without letting the scanned project's own git settings start programs.
"""
import json
import os
import re
import shutil
import subprocess

from secret_patterns import find

SKIPPED_LINKS = []


def inside(root, path):
    """True if path, after following links, is still in the project folder."""
    base = os.path.normcase(os.path.realpath(root))
    real = os.path.normcase(os.path.realpath(path))
    return real == base or real.startswith(base.rstrip(os.sep) + os.sep)


def read_file(root, rel, limit=None):
    """Text of a file in the project. None if it is missing, too big, not a regular file, or leads outside."""
    path = os.path.join(root, rel)
    if not os.path.lexists(path):
        return None
    if not inside(root, path):
        SKIPPED_LINKS.append(rel.replace(os.sep, "/"))
        return None
    try:
        if not os.path.isfile(path) or limit and os.path.getsize(path) > limit:
            return None
        with open(path, encoding="utf-8-sig", errors="ignore") as f:
            return f.read()
    except OSError:
        return None


def walk(root, skip_dirs, limit):
    """Yield (path with forward slashes, text) for every file that really is in the project."""
    for folder, dirs, files in os.walk(root):
        keep = []
        for d in dirs:
            if d in skip_dirs:
                continue
            p = os.path.join(folder, d)
            if inside(root, p):
                keep.append(d)
            else:
                SKIPPED_LINKS.append(os.path.relpath(p, root).replace(os.sep, "/"))
        dirs[:] = keep
        for name in files:
            rel = os.path.relpath(os.path.join(folder, name), root)
            text = read_file(root, rel, limit)
            if text is not None:
                yield rel.replace(os.sep, "/"), text


def report_links():
    if SKIPPED_LINKS:
        names = sorted(set(SKIPPED_LINKS))
        print(f"\nSKIPPED {len(names)} link(s) that lead outside the project folder (not read): {', '.join(names[:15])}")


def git(root, *args):
    """Output of a read-only git command, or "" if there is no git history inside the project."""
    folder = os.path.join(root, ".git")
    if not os.path.isdir(folder) or not shutil.which("git"):
        return ""
    if not inside(root, folder):
        SKIPPED_LINKS.append(".git")
        return ""
    cmd = ["git", "-c", "core.fsmonitor=false", "-c", "log.showSignature=false", "-C", root, *args]
    if args[0] == "log":
        cmd[cmd.index("log") + 1:cmd.index("log") + 1] = ["--no-ext-diff", "--no-textconv"]
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="ignore").stdout or ""


# ---- package names
NPM_NAME = re.compile(r"(?:@[A-Za-z0-9~-][\w.~-]*/)?[A-Za-z0-9~-][\w.~-]*")
PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?")


def looks_secret(text):
    if any(sev != "public" for _, _, sev, _ in find(text)):
        return True
    for part in re.split(r"[/@._-]", text):
        kinds = sum(bool(re.search(k, part)) for k in ("[a-z]", "[A-Z]", "[0-9]"))
        if len(part) >= 32 or len(part) >= 16 and kinds >= 2 and len(re.findall(r"\d", part)) >= 3:
            return True
    return False


def package_name(eco, text):
    """The bare name if text is certainly shaped like a package name, else None."""
    ok = (NPM_NAME if eco == "npm" else PYPI_NAME).fullmatch(text)
    return text if ok and len(text) <= 214 and not looks_secret(text) else None


ALONE = {"-y", "--yes", "-q", "--quiet", "--no", "--no-install", "--bun", "--verbose", "--silent", "-s", "--isolated", "--no-cache", "--offline", "--prefer-offline", "--prefer-online", "--ignore-existing"}
WITH_VALUE = {"--registry", "--python", "--with", "--index-url", "--index", "--extra-index-url", "--cache", "--userconfig", "--loglevel"}
RUNNERS = {"npx": "npm", "bunx": "npm", "uvx": "pypi"}


def _runner(word):
    base = re.split(r"[\\/]", str(word))[-1].lower()
    return RUNNERS.get(re.sub(r"\.(?:cmd|exe|ps1)$", "", base))


def _wanted(eco, args):
    """The argument that names the package, or None if it can't be told apart from an option's value."""
    i = 0
    while i < len(args):
        a = args[i]
        if a in (("-p", "--package") if eco == "npm" else ("--from",)):
            return args[i + 1] if i + 1 < len(args) else None
        named = re.match(r"--(?:package|from)=(.+)", a)
        if named:
            return named.group(1)
        if a in ALONE or a.startswith("--") and "=" in a or a == "--":
            i += 1
        elif a in WITH_VALUE:
            i += 2
        elif a.startswith("-"):
            return None          # unknown option: the next word may be its value, for example a key
        else:
            return a
    return None


def _json(text):
    try:
        return json.loads(text)
    except ValueError:
        # VS Code allows comments and trailing commas
        text = re.sub(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', lambda m: m.group(1) or "", text, flags=re.S)
        text = re.sub(r'("(?:\\.|[^"\\])*")|,(?=\s*[}\]])', lambda m: m.group(1) or "", text)
        return json.loads(text)


def mcp_packages(text):
    """(packages, unclear): packages = [(eco, name, pinned)], unclear = names of servers whose package can't be told.

    Values from the file are never returned unless they are certainly package names.
    """
    try:
        data = _json(text)
    except ValueError:
        return [], ["(the file is not valid JSON)"]
    packages, unclear = [], []

    def visit(node, label):
        if isinstance(node, list):
            for x in node:
                visit(x, label)
        if not isinstance(node, dict):
            return
        command, args = node.get("command"), node.get("args", [])
        if isinstance(command, (str, list)):
            words = command if isinstance(command, list) else [command]
            words = [str(w) for w in words] + [str(a) for a in args if isinstance(args, list)]
            if not _runner(words[0] if words else "") and words and _runner(words[0].split(" ")[0]):
                words = words[0].split() + words[1:]
            at = next((i for i, w in enumerate(words) if _runner(w)), None)
            if at is not None:
                eco = _runner(words[at])
                want = _wanted(eco, words[at + 1:]) or ""
                parts = re.fullmatch(r"(@?[^@=<>~!\[]+)(?:\[[^\]]*\])?(?:(?:@|==)(.+)|[<>~!].*)?", want)
                name = parts and package_name(eco, parts.group(1))
                if name:
                    packages.append((eco, name, bool(parts.group(2)) and parts.group(2) != "latest"))
                else:
                    unclear.append(label)
            elif any(re.search(r"\b(?:npx|bunx|uvx)\b", w) for w in words):
                unclear.append(label)
        for key, value in node.items():
            if key not in ("args", "env", "headers", "command"):
                visit(value, key if not looks_secret(key) else "(server)")

    visit(data, "(server)")
    return packages, unclear
