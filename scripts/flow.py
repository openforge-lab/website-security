"""Follows values that come from the visitor (request body, URL params, form data) through one file.

Used by scan_code.py. It is a light reader, not a compiler: it follows variables by any name,
destructuring, simple conversions, loops and calls to functions in the same file. It does not
follow values into other files, and it covers JavaScript/TypeScript and Python only.
"""
import re
from bisect import bisect_right

JS_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro")
IDENT = re.compile(r"[A-Za-z_$][\w$]*")
OPEN, CLOSE = "([{", ")]}"
VERBS = r"(?:GET|POST|PUT|PATCH|DELETE)"


class Str:
    __slots__ = ("start", "end", "inner", "inner_end", "prefix", "quote", "exprs", "tagged")

    def __init__(self, start, inner, prefix, quote, tagged=False):
        self.start, self.inner, self.prefix, self.quote, self.tagged = start, inner, prefix, quote, tagged
        self.end = self.inner_end = inner
        self.exprs = []


class Span:
    """Looks like a regex match, for snippet()."""
    def __init__(self, a, b):
        self.a, self.b = a, b

    def start(self):
        return self.a

    def end(self):
        return self.b


def _blank(s):
    return re.sub(r"[^\n]", " ", s)


JS_TOKEN = re.compile(r"//[^\n]*|/\*.*?(?:\*/|\Z)|'(?:\\.|[^'\\\n])*'?|\"(?:\\.|[^\"\\\n])*\"?|`|/|[{}]", re.S)
JS_REGEX = re.compile(r"/(?![*/\s])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+/[a-z]*")
JS_TPL = re.compile(r"\\.|\$\{|`", re.S)


def lex_js(text):
    """Return (code, strings): code is text with comments and string contents blanked, same length."""
    out, strings, stack, i = list(text), [], [], 0

    def wipe(a, b):
        out[a:b] = _blank(text[a:b])

    def template(pos):
        """Read template text from pos. Returns where code continues."""
        s = stack[-1][0]
        while True:
            m = JS_TPL.search(text, pos)
            if not m:
                wipe(pos, len(text))
                s.inner_end = s.end = len(text)
                stack.pop()
                return len(text)
            wipe(pos, m.start())
            if m.group(0) == "`":
                s.inner_end, s.end = m.start(), m.end()
                stack.pop()
                return m.end()
            wipe(m.start(), m.end())
            pos = m.end()
            if m.group(0) == "${":
                stack[-1][1], stack[-1][2] = 0, pos
                return pos

    while True:
        m = JS_TOKEN.search(text, i)
        if not m:
            break
        a, b, t = m.start(), m.end(), m.group(0)
        if t in "{}":
            i = b
            if stack:
                if t == "{":
                    stack[-1][1] += 1
                elif stack[-1][1]:
                    stack[-1][1] -= 1
                else:
                    stack[-1][0].exprs.append((stack[-1][2], a))
                    wipe(a, b)
                    i = template(b)
        elif t == "`":
            before = text[max(0, a - 60):a].rstrip()
            word = re.search(r"([\w$)\]>.]+)$", before)
            tagged = bool(word) and word.group(1) not in ("return", "await", "case", "typeof", "in", "of") and not before.endswith("=>")
            s = Str(a, b, "", "`", tagged)
            strings.append(s)
            stack.append([s, 0, b])
            i = template(b)
        elif t.startswith("//"):
            if a and text[a - 1] == ":":
                i = a + 2
            else:
                wipe(a, b)
                i = b
        elif t.startswith("/*"):
            wipe(a, b)
            i = b
        elif t == "/":
            prev = text[max(0, a - 40):a].rstrip()
            r = JS_REGEX.match(text, a)
            if r and (not prev or prev[-1] in "(,=:[!&|?{};+-*%~^" or re.search(r"\breturn$", prev)):
                wipe(a + 1, r.end())
                i = r.end()
            else:
                i = b
        else:
            s = Str(a, a + 1, "", t[0])
            closed = len(t) > 1 and t[-1] == t[0]
            s.end, s.inner_end = b, b - 1 if closed else b
            wipe(s.inner, s.inner_end)
            strings.append(s)
            i = b
    return "".join(out), strings


PY_TOKEN = re.compile(r"#[^\n]*|(?<![\w])([A-Za-z]{0,2})(\"\"\"|'''|\"|')")


def lex_py(text):
    out, strings, i = list(text), [], 0
    while True:
        m = PY_TOKEN.search(text, i)
        if not m:
            break
        if m.group(0)[0] == "#":
            out[m.start():m.end()] = _blank(m.group(0))
            i = m.end()
            continue
        q = m.group(2)
        body = re.compile(r"(?:\\.|(?!%s)[%s])*" % (re.escape(q), r"\s\S" if len(q) == 3 else r"^\n"), re.S)
        e = body.match(text, m.end()).end()
        s = Str(m.start(), m.end(), m.group(1).lower(), q)
        s.inner_end, s.end = e, min(len(text), e + len(q)) if text.startswith(q, e) else e
        out[m.end():e] = _blank(text[m.end():e])
        if "f" in s.prefix:
            p = m.end()
            while p < e:
                if text[p] == "{" and text[p:p + 2] == "{{":
                    p += 2
                elif text[p] == "{":
                    d, j = 1, p + 1
                    while j < e and d:
                        d += (text[j] == "{") - (text[j] == "}")
                        j += 1
                    s.exprs.append((p + 1, j - 1))
                    out[p + 1:j - 1] = re.sub(r"(['\"])(.*?)\1", lambda x: x.group(1) + " " * len(x.group(2)) + x.group(1), text[p + 1:j - 1])
                    p = j
                else:
                    p += 1
        strings.append(s)
        i = max(s.end, m.end())
    return "".join(out), strings


# What the visitor controls. {R} is replaced with the names this file uses for the request.
JS_SOURCE = (r"(?<![\w$.])(?:(?:ctx|context|c|event)\s*\.\s*)?(?:{R})\s*\??\.\s*(?:json|formData|text|parseBody|valid|param|blob|arrayBuffer)\s*\("
             r"|(?<![\w$.])(?:(?:ctx|context|c|event)\s*\.\s*)?(?:{R})\s*\??\.\s*(?:body|query|params|files?|rawBody)\b"
             r"|(?<![\w$.])event\s*\.\s*(?:body|queryStringParameters|pathParameters)\b"
             r"|\.\s*searchParams\b|(?<![\w$.])(?:useParams|useSearchParams|readBody|getQuery|getRouterParams?)\s*\(")
PY_SOURCE = (r"(?<![\w.])(?:self\s*\.\s*)?(?:{R})\s*\.\s*(?:json|get_json|args|form|data|values|files|query_params|path_params|view_args|GET|POST|FILES|body|query|match_info|post)\b")
JS_BY_NAME = {"params", "searchParams"}      # Next.js passes these to every page and route
JS_BY_FIELD = re.compile(r"\s*\??\.\s*\w")    # an undeclared "body" counts only as body.something
REQUEST_KEYS = {"body", "query", "params", "files", "file"}

# Calls that hand their input on. Any other call through an object (db.x.find(...)) returns its own data.
PASS = {"String", "Number", "parseInt", "parseFloat", "round", "floor", "ceil", "abs", "max", "min", "trunc", "toFixed", "BigInt",
        "parse", "safeParse", "parseAsync", "safeParseAsync", "validate", "stringify", "assign", "fromEntries", "entries", "values", "keys", "URL", "Request",
        "encodeURIComponent", "decodeURIComponent", "encodeURI", "decodeURI", "from", "join", "resolve", "concat", "normalize", "all",
        "str", "int", "float", "dict", "list", "Decimal", "bytes", "format", "loads", "dumps", "quote", "unquote", "urljoin", "strip", "Path"}
NUMERIC = re.compile(r"^\s*(?:await\s+)?(?:Number|parseInt|parseFloat|Math\.\w+|BigInt|int|float)\s*\(")
OWN_DATA = re.compile(r"^(?:fetch|get|find|load|query|create|insert|save|delete|remove|update|select|lookup|count|send|check|verify|is[A-Z]|has[A-Z]|can[A-Z]|if|for|while|switch|catch|function|return|await|and|or|not|in|len|print|require|import|axios|got)")
RANK = {None: 0, "num": 1, "valid": 2, "raw": 3}


class Flow:
    def __init__(self, rel, text):
        self.text, self.py = text, rel.endswith(".py")
        self.js = rel.endswith(JS_EXT)
        self.code, self.strings = (lex_py if self.py else lex_js)(text)
        self._pairs()
        self.server_file = bool(re.match(r"\s*(?:(?://[^\n]*|/\*.*?\*/)\s*)*['\"]use server['\"]", text, re.S))
        self.requests = self._request_names()
        self.source = re.compile((PY_SOURCE if self.py else JS_SOURCE).replace("{R}", "|".join(sorted(map(re.escape, self.requests)))))
        self.functions = self._functions()
        self.targets = []                    # destructuring on the left of "=": not values
        self.given = {}                      # function parameters that receive visitor input
        for f in self.functions:
            for i, (name, a, b) in enumerate(f["params"]):
                if f["entry"] == "action":
                    self.given[(f["start"], i)] = "raw"
                elif f["entry"] == "pyroute" and not re.search(r"Depends|Request\b|Session\b|BackgroundTasks|Response\b", self.code[a:b]) and name != "self":
                    self.given[(f["start"], i)] = "num" if re.search(r":\s*(?:int|float|UUID)\b", self.code[a:b]) else "raw"
        for _ in range(3):
            self._declare()
            if not self._pass_arguments():
                break

    # ---- structure
    def _pairs(self):
        self.match, stack, blocks = {}, [], []
        for m in re.finditer(r"[()\[\]{}]", self.code):
            c, i = m.group(0), m.start()
            if c in OPEN:
                stack.append(i)
            elif stack:
                want = OPEN[CLOSE.index(c)]
                if self.code[stack[-1]] != want and want in (self.code[j] for j in stack[-4:]):
                    while self.code[stack[-1]] != want:
                        stack.pop()
                if self.code[stack[-1]] == want:
                    j = stack.pop()
                    self.match[j] = i
                    if want == "{":
                        blocks.append((j, i))
        self.blocks = sorted(blocks)
        self.block_starts = [b[0] for b in self.blocks]
        self.line_starts = [0] + [m.end() for m in re.finditer("\n", self.code)]

    def close(self, i):
        return self.match.get(i, len(self.code))

    def indent(self, pos):
        a = self.line_starts[bisect_right(self.line_starts, pos) - 1]
        return len(self.code[a:]) and len(re.match(r"[ \t]*", self.code[a:a + 200]).group(0))

    def split(self, a, b):
        """Split on commas that are not inside brackets."""
        parts, i, s = [], a, a
        while i < b:
            c = self.code[i]
            if c in OPEN:
                i = min(self.close(i), b)
            elif c == ",":
                parts.append((s, i))
                s = i + 1
            i += 1
        parts.append((s, b))
        return [(x, y) for x, y in parts if self.text[x:y].strip()]

    def value_end(self, i):
        """End of the expression that starts at i."""
        code, n = self.code, len(self.code)
        while i < n:
            c = code[i]
            if c in OPEN:
                i = self.close(i)
            elif c in CLOSE or c in ";,":
                return i
            elif c == "\n":
                if self.py:
                    if not code[:i].endswith("\\"):
                        return i
                else:
                    before, after = code[max(0, i - 80):i].rstrip(), code[i:i + 200].lstrip()
                    if before and before[-1] not in "=+-*/?:&|<(,." and not re.match(r"[.?:+*&|]", after):
                        return i
            i += 1
        return n

    def _request_names(self):
        names = {"req", "request", "_req", "_request"}
        if self.py:
            return names | set(re.findall(r"(\w+)\s*:\s*(?:\w+\.)?Request\b", self.code))
        names |= set(re.findall(r"([\w$]+)\s*:\s*(?:Next|Vercel|NextApi|Express\.|express\.)?Request\b", self.code))
        names |= set(re.findall(r"\bexport\s+(?:async\s+)?function\s+%s\s*\(\s*([\w$]+)" % VERBS, self.code))
        names |= set(re.findall(r"\bexport\s+const\s+%s\s*=\s*(?:async\s*)?\(\s*([\w$]+)" % VERBS, self.code))
        names |= set(re.findall(r"\b(?:Deno\.serve|serve)\s*\(\s*(?:async\s*)?\(?\s*([\w$]+)", self.code))
        names |= set(re.findall(r"\(\s*([\w$]+)\s*(?::[^,()]*)?,\s*_?(?:res|response|reply)\b[^()]*\)\s*(?::[^={]*)?=>", self.code))
        return names

    def _functions(self):
        found, code = [], self.code

        def add(start, name, pa, pb, ba, bb, entry=None):
            params = []
            for x, y in self.split(pa, pb):
                m = IDENT.search(code, x, y)
                bare = code[x:y].lstrip()[:1] not in ("{", "[")
                params.append((m.group(0) if m and bare else "", x, y))
            found.append({"start": start, "name": name, "params": params, "body": (ba, bb), "entry": entry, "head": (start, pb)})

        if self.py:
            for m in re.finditer(r"^([ \t]*)(?:async\s+)?def\s+(\w+)\s*\(", code, re.M):
                pb = self.close(m.end() - 1)
                ba = code.find(":", pb)
                ba = len(code) if ba == -1 else ba + 1
                end = re.compile(r"^(?![ \t]*$)[ \t]{0,%d}\S" % len(m.group(1).expandtabs(1)), re.M).search(code, code.find("\n", ba) + 1 or len(code))
                head, ls = m.start(), bisect_right(self.line_starts, m.start()) - 1
                while ls > 0 and re.match(r"[ \t]*(?:@|\)|[\w\"'].*[,(]$)", code[self.line_starts[ls - 1]:self.line_starts[ls]].rstrip("\n")):
                    ls -= 1
                    head = self.line_starts[ls]
                deco = self.text[head:m.start()]
                route = re.search(r"@\w[\w.]*\.(?:route|get|post|put|patch|delete|api_route)\s*\(", deco)
                add(m.start(), m.group(2), m.end(), pb, ba, end.start() if end else len(code), "pyroute" if route else None)
                found[-1]["head"] = (head, pb)
            return found

        pats = (r"\bfunction\s*\*?\s*([\w$]*)\s*(?:<[^()]*>)?\(", r"(?:\b([\w$]+)\s*(?::[^=;\n]*)?=\s*)?(?:\basync\s*)?(?:(?<![\w$.])|(?<=\basync))\(",
                r"(?:\b([\w$]+)\s*=\s*)?(?:\basync\s+)?(?<![\w$.])([\w$]+)\s*=>")
        for k, pat in enumerate(pats):
            for m in re.finditer(pat, code):
                if k == 2:
                    pa, pb, after = m.start(2), m.end(2), m.end()
                else:
                    pa, pb = m.end(), self.close(m.end() - 1)
                    tail = code[pb + 1:pb + 300]
                    t = re.match(r"\s*(?::\s*[\w$<>\[\]|.,\s{}:;?]*?)?" + (r"\s*(?=\{)" if k == 0 else r"=>"), tail)
                    if not t:
                        continue
                    after = pb + 1 + t.end()
                b = after + len(code[after:after + 200]) - len(code[after:after + 200].lstrip())
                ba, bb = (b + 1, self.close(b)) if code[b:b + 1] == "{" else (b, self.value_end(b))
                export = re.search(r"\bexport\s+(?:default\s+)?(?:const\s+)?(?:async\s+)?$", code[max(0, m.start() - 40):m.start()])
                inline = re.match(r"\s*['\"]use server['\"]", self.text[ba:ba + 40])
                action = inline or (self.server_file and export)
                verb = export and re.fullmatch(VERBS, m.group(1) or "")
                add(m.start(), m.group(1) or "", pa, pb, ba, bb, "action" if action else "route" if verb else None)
        return sorted(found, key=lambda f: f["start"])

    def function_at(self, pos):
        """The innermost function that contains pos, or None."""
        best = None
        for f in self.functions:
            if f["body"][0] <= pos <= f["body"][1] and (best is None or f["body"][0] >= best["body"][0]):
                best = f
        return best

    def outer_function(self, pos):
        best = None
        for f in self.functions:
            if f["body"][0] <= pos <= f["body"][1] and (best is None or f["body"][0] < best["body"][0]):
                best = f
        return best

    def scope_end(self, pos):
        if self.py:
            f = self.function_at(pos)
            return f["body"][1] if f else len(self.code)
        # "- 1": a pattern like { id } is itself a pair of braces, and we want the block around it
        for k in range(bisect_right(self.block_starts, pos - 1) - 1, -1, -1):
            if self.blocks[k][1] > pos:
                return self.blocks[k][1]
        return len(self.code)

    # ---- which names hold visitor input
    def _names(self, a, b):
        """Names created by a destructuring pattern or a plain target: [(name, key, is_rest)]."""
        a += len(self.code[a:b]) - len(self.code[a:b].lstrip())
        if self.code[a:a + 1] in ("{", "["):
            out = []
            for x, y in self.split(a + 1, min(self.close(a), b)):
                part = self.code[x:y]
                m = re.match(r"\s*(?:\.\.\.\s*)?([\w$]+)\s*(:)?", part)
                if not m:
                    m = re.match(r"\s*['\"]\s*['\"]\s*(:)", part)
                    if m:
                        out += self._names(x + m.end(), y)
                elif m.group(2) and self.code[a] == "{":
                    out += [(n, m.group(1), r) for n, _, r in self._names(x + m.end(), y)]
                else:
                    out.append((m.group(1), m.group(1), "..." in part[:m.end()]))
            return out
        m = IDENT.match(self.code, a, b)
        return [(m.group(0), "", False)] if m else []

    def lookup(self, name, pos):
        for start, end, kind in reversed(self.decls.get(name, ())):
            if start <= pos < end:
                return kind
        return "raw" if self.js and name in JS_BY_NAME else None

    def _add(self, name, start, end, kind):
        rows = self.decls.setdefault(name, [])
        rows.append((start, end, kind))
        rows.sort(key=lambda r: r[0])

    def _declare(self):
        self.decls, self.targets, code, events = {}, [], self.code, []
        for f in self.functions:
            for i, (name, a, b) in enumerate(f["params"]):
                kind = self.given.get((f["start"], i))
                names = [(name, "", False)] if name else self._names(a, b)
                for n, key, _ in names:
                    k = kind
                    # ({ body, params }, res) and ({ params }) hand over parts of the request
                    if not name and k is None and ((i == 0 and key in REQUEST_KEYS and re.search(r"\bres\b|\breply\b", code[b:b + 40])) or key in JS_BY_NAME):
                        k = "raw"
                    if n in JS_BY_NAME and self.js and k is None:
                        k = "raw"
                    self._add(n, f["body"][0], f["body"][1] + 1, k)
        if self.py:
            for m in re.finditer(r"^[ \t]*((?:\w+\s*,\s*)*\w+)\s*(?::[^=\n]+)?=(?!=)|\b(\w+)\s*:=|\bfor\s+((?:\w+\s*,\s*)*\w+)\s+in\b|\bwith\b[^\n]*?\bas\s+(\w+)", code, re.M):
                g = next(k for k in (1, 2, 3, 4) if m.group(k))
                events.append((m.start(g), m.start(g), m.end(g), m.end(), {1: "set", 2: "set", 3: "for", 4: "skip"}[g]))
        else:
            for m in re.finditer(r"\b(?:const|let|var)\s+(?=[\w$\[{])", code):
                a = m.end()
                e = self.close(a) + 1 if code[a] in "{[" else IDENT.match(code, a).end() if IDENT.match(code, a) else a
                of = re.match(r"\s*\bof\b", code[e:e + 20])
                eq = re.compile(r"[^=;\n]*?=(?![=>])|[^=;]{0,400}?=(?![=>])").match(code, e)
                if of:
                    events.append((a, a, e, e + of.end(), "for"))
                elif eq:
                    events.append((a, a, e, eq.end(), "const"))
                if code[a] in "{[":
                    self.targets.append((a, eq.end() if eq else e))
            for m in re.finditer(r"(?:^|[;{}]|\)\s)\s*([\w$]+)\s*=(?![=>])", code, re.M):
                events.append((m.start(1), m.start(1), m.end(1), m.end(), "set"))
            # items.map(item => ...), req.json().then(({ url }) => ...)
            for m in re.finditer(r"\.\s*(?:then|map|forEach|filter|flatMap|some|every|find)\s*\(\s*(?:async\s*)?", code):
                a = m.end()
                if code[a:a + 1] == "(":
                    first = self.split(a + 1, self.close(a))[:1]
                    if first:
                        events.append((first[0][0], first[0][0], first[0][1], m.start(), "each"))
                elif re.match(r"[\w$]+\s*=>", code[a:a + 80]):
                    events.append((a, a, IDENT.match(code, a).end(), m.start(), "each"))
        for _, a, b, v, how in sorted(set(events)):
            if how == "skip":
                continue
            if how == "each":
                s = self._chain_start(v)
                kind = self.taint(s, v)
                body = next((f["body"] for f in self.functions if f["params"] and f["params"][0][1] == a), None)
                if not body:
                    continue
                start, end = body[0], body[1] + 1
            else:
                e = self.close(self._paren_before(a)) if how == "for" and self.js else self.value_end(v)
                if self.py and how == "for":
                    e = min(e, code.find(":", v) if ":" in code[v:e] else e)
                rhs = code[v:e]
                start, end = e, self.scope_end(a)
                if re.match(r"\s*(?:async\b\s*)?(?:function\b|\([^()]*(?:\([^()]*\)[^()]*)*\)\s*(?::[^=]*)?=>|[\w$]+\s*=>)", rhs):
                    kind = None
                elif rhs.strip() in self.requests and code[a] == "{":
                    for n, key, _ in self._names(a, b):
                        self._add(n, start, end, "raw" if key in REQUEST_KEYS else None)
                    continue
                else:
                    kind = self.taint(v, e)
            for n, key, _ in self._names(a, b) if not self.py else [(x.strip(), "", 0) for x in code[a:b].split(",")]:
                if key in JS_BY_NAME and not kind:      # const { searchParams } = new URL(req.url)
                    self._add(n, start, end, "raw")
                    continue
                old = [r for r in self.decls.get(n, ()) if r[0] <= a < r[1]]
                if how == "set" and old:
                    # a value replaced only in some cases may still be the visitor's
                    if kind is None and old[-1][2] and (self.js or self.indent(a) > self.indent(old[-1][0])):
                        continue
                    end = max(end, old[-1][1])
                self._add(n, start, end, kind)

    def _paren_before(self, pos):
        i = self.code.rfind("(", 0, pos)
        return i if i != -1 else 0

    def _chain_start(self, i):
        """Start of the expression that ends just before i: (await req.json()).items"""
        code, i = self.code, i - 1
        back = {v: k for k, v in self.match.items()} if not hasattr(self, "_back") else self._back
        self._back = back
        while i >= 0:
            c = code[i]
            if c in CLOSE and i in back:
                i = back[i] - 1
            elif re.match(r"[\w$.?]", c) or (c in " \n" and re.match(r"\s*[.?]", code[i:i + 80])):
                i -= 1
            else:
                break
        return i + 1

    def _pass_arguments(self):
        """If a function in this file is called with visitor input, its parameter holds visitor input."""
        new = False
        for f in self.functions:
            if not f["name"] or not f["params"]:
                continue
            for m in re.finditer(r"(?<![\w$])%s\s*\(" % re.escape(f["name"]), self.code):
                if f["start"] <= m.start() <= f["head"][1] or re.search(r"(?:function|def)\s+$", self.code[max(0, m.start() - 12):m.start()]):
                    continue
                for i, (a, b) in enumerate(self.split(m.end(), self.close(m.end() - 1))[:len(f["params"])]):
                    kind = self.taint(a, b)
                    if RANK[kind] > RANK[self.given.get((f["start"], i))]:
                        self.given[(f["start"], i)] = kind
                        new = True
        return new

    def taint(self, a, b):
        """None, or how the visitor's input arrives in code[a:b]: raw / valid (checked by a schema) / num."""
        code = list(self.code[a:b])
        i = a
        while i < b:                       # hide arguments of calls that return their own data, and lookup keys
            c = self.code[i]
            if c in "([" and i in self.match:
                m = re.search(r"((?:[\w$]+\s*\??\.\s*)*)([\w$]+)\s*(?:\?\.)?$", self.code[max(a, i - 120):i])
                end = min(self.match[i], b)
                if c == "[" and m:
                    code[i + 1 - a:end - a] = _blank(self.code[i + 1:end])
                elif c == "(" and (m or re.search(r"[)\]]\s*\??\.\s*[\w$]+$", self.code[max(a, i - 80):i])):
                    name = m.group(2) if m else ""
                    dotted = not m or bool(m.group(1)) or re.search(r"\.\s*$", self.code[max(a, i - 120):i - len(m.group(0))])
                    if name not in PASS and (dotted or OWN_DATA.match(name)):
                        code[i + 1 - a:end - a] = _blank(self.code[i + 1:end])
            i += 1
        s = "".join(code)
        kind = "raw" if self.source.search(s) else None
        for m in IDENT.finditer(s):
            before = s[:m.start()].rstrip()
            if before.endswith(".") and not before.endswith("..."):
                continue
            if re.match(r"\s*:(?!:)", s[m.end():]) and (not before or before[-1] in "{,") and self.js:
                continue
            if self.py and re.match(r"\s*=(?!=)", s[m.end():]):
                continue
            k = self.lookup(m.group(0), a + m.start())
            if m.group(0) == "body" and self.js and "body" not in self.decls and JS_BY_FIELD.match(s, m.end()):
                k = "raw"
            if RANK[k] > RANK[kind]:
                kind = k
        if kind and NUMERIC.match(s):
            return "num"
        if kind == "raw" and re.search(r"(?<!JSON)\s*\.\s*(?:parse|safeParse|parseAsync|safeParseAsync|validate)\s*\(", s):
            return "valid"
        return kind

    # ---- helpers for the checks
    def calls(self, pattern):
        """Yield (match, args) for each call; the pattern must end just before the bracket."""
        for m in re.finditer(r"(?<![\w$])(?:%s)\s*(?:<[^()<>]*>)?\(" % pattern, self.code):
            yield m, self.split(m.end(), self.close(m.end() - 1))

    def keyed(self, names, a=0, b=None):
        """Yield (key, start, value_start, value_end) for key: value, "key": value, key=value (Python call) and { key }."""
        b = len(self.code) if b is None else b
        for m in re.compile(r"(?<![\w$.])(['\"]?)(%s)\1\s*(:(?!:)|=(?!=))?" % names).finditer(self.text, a, b):
            at = m.start(2)
            if m.group(1):
                if self.code[m.start()] != m.group(1) or self.code[at] != " ":
                    continue
            elif self.code[at] != self.text[at]:
                continue
            if any(x <= at < y for x, y in self.targets):
                continue
            if m.group(3) == "=" and not (self.py and re.search(r"[(,]\s*$", self.code[max(0, at - 80):at])):
                continue
            if m.group(3):
                yield m.group(2), at, m.end(), self.value_end(m.end())
            elif self.js and not m.group(1) and re.search(r"[{,]\s*$", self.code[max(0, at - 80):at]) and re.match(r"\s*[,}]", self.code[m.end():m.end() + 40]):
                yield m.group(2), at, at, m.end(2)

    def groups(self):
        """Neighbouring string literals ("SELECT ..." "WHERE ...") count as one string."""
        out = []
        for s in sorted(self.strings, key=lambda s: s.start):
            if out and self.py and not self.code[out[-1][-1].end:s.start].strip() and s.start > out[-1][-1].end - 1:
                gap = self.code[out[-1][-1].end:s.start]
                if "\n" not in gap or self._inside_paren(s.start):
                    out[-1].append(s)
                    continue
            out.append([s])
        return out

    def _inside_paren(self, pos):
        i = self.code.rfind("(", max(0, pos - 3000), pos)
        return i != -1 and self.close(i) > pos
