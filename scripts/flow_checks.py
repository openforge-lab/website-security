"""Checks that need to know where a value came from. Each yields (check id, label, start, end).

Used by scan_code.py, next to its simple text rules.
"""
import re

from flow import IDENT, Flow

HTTP_CALLS = (r"fetch|axios(?:\s*\.\s*(?:get|post|put|patch|delete|head|request))?|got(?:\s*\.\s*\w+)?|ky(?:\s*\.\s*\w+)?|needle|undici\s*\.\s*\w+|https?\s*\.\s*(?:get|request)"
              r"|\w+\s*\.\s*goto|requests\s*\.\s*(?:get|post|put|patch|delete|head|request)|httpx\s*\.\s*(?:get|post|put|patch|delete|head|stream)"
              r"|(?:urllib\s*\.\s*request\s*\.\s*)?urlopen|urllib\s*\.\s*request\s*\.\s*Request|(?:session|client|http)\s*\.\s*(?:get|post)")
SQL_START = re.compile(r"\s*(?:(?:SELECT|WITH)\s.+?\sFROM\s|INSERT\s+(?:OR\s+\w+\s+)?INTO\s|UPDATE\s+\S+\s+SET\s|DELETE\s+FROM\s|REPLACE\s+INTO\s|(?:DROP|ALTER|TRUNCATE|CREATE)\s+TABLE\s)", re.S)
SQL_SHAPE = re.compile(r"\*|\bwhere\b|\bvalues\b|\bset\b|\blimit\b|\border\s+by\b|\bjoin\b", re.I)
SQL_MORE = re.compile(r"\s*(?:WHERE|AND|OR|ORDER BY|LIMIT|SET)\s")
OWNER = re.compile(r"(?:user|owner|author|creator|account|customer|org|organi[sz]ation|team|tenant|workspace|member|profile)_?id\b|created_?by|\bowner\b|auth\.uid|\buser\s*\??\.\s*id\b|current_?user|\breq(?:uest)?\s*\.\s*user\b|\brequireAdmin|\bis_?admin\b", re.I)
AUTH = re.compile(r"\b(?!author(?!i[sz]))\w*(?:auth(?!or(?!i[sz]))|login|logged_?in|session|guard|protect|jwt|verif|ensure|permission|current_?user|get_?user|api_?key|signature|constructEvent)\w*|\brequire(?:[A-Z]\w*|_\w+)|\b(?:req|request|ctx|c)\s*\.\s*user\b|\bDepends\s*\(|\bSecurity\s*\(", re.I)
AUTH_CASE = re.compile(r"\brequire[a-z]\w*")
DATA = re.compile(r"\.\s*(?:find\w*|select|insert\w*|update\w*|upsert|delete\w*|create\w*|remove|destroy|save|aggregate|count|query|execute|raw|all|rpc|from|table)\s*\(|\b(?:sql|query|execute)\s*[(`]", re.I)
PUBLIC_PATH = re.compile(r"log-?in|sign-?(?:in|up|out)|log-?out|register|health|ping|status|webhook|callback|forgot|reset|/auth(?:/|$)|public|csrf|\*", re.I)
SIGN_IN = re.compile(r"\b(?:signIn\w*|signUp|signOut|exchangeCodeForSession|resetPasswordForEmail)\s*\(")
PRIV = r"is_?[aA]dmin|role|roles|plan|credits|subscription|tier|balance|permissions"
STORAGE_WORDS = {"role", "roles", "admin", "isadmin", "superuser", "staff", "moderator", "owner", "pro", "ispro", "premium", "paid", "vip", "plan", "tier",
                 "subscription", "subscribed", "permission", "permissions", "auth", "authenticated", "authorized", "logged", "loggedin", "token", "jwt", "session", "credits"}
RESPONSES = (r"(?:Next)?Response\s*\.\s*json|new\s+(?:Next)?Response|(?:res|response|reply)(?:\s*\.\s*(?:status|code|type)\s*\([^()]*\))?\s*\.\s*(?:json|send|end|write)"
             r"|(?:c|ctx)\s*\.\s*(?:json|text|html)|jsonify|JSONResponse|HTMLResponse|PlainTextResponse|HttpResponse|JsonResponse|make_response|HTTPException|abort|json")


def is_server(rel, flow):
    """Code that runs on the server even when its folder name doesn't say so."""
    return bool(flow.server_file or flow.py or any(f["entry"] for f in flow.functions) or re.search(
        r"\bDeno\.serve\b|\bNext(?:Api)?Request\b|\b(?:req|request)\s*\.\s*(?:json|formData)\s*\(|\b(?:express|fastify|Hono)\s*\(|\(\s*_?req\b[^()]*,\s*_?res\b", flow.code))


def _host_expr(fl, a, b):
    """The part of a URL expression that decides which server is called, as (start, end) spans."""
    a += len(fl.code[a:b]) - len(fl.code[a:b].lstrip())
    inner = re.match(r"(?:await\s+)?new\s+(?:URL|Request)\s*\(|(?:str|String)\s*\(", fl.code[a:b])
    if inner:
        parts = fl.split(a + inner.end(), min(fl.close(a + inner.end() - 1), b))
        return [s for p in parts[:2] for s in _host_expr(fl, *p)]
    for s in fl.strings:
        if s.start != a:
            continue
        rest = re.match(r"https?://", fl.text[s.inner:s.inner_end])
        i, spans = s.inner + (rest.end() if rest else 0), []
        while i < s.inner_end:
            e = next(((x, y) for x, y in s.exprs if x - 2 <= i <= y), None)
            if e:
                spans.append(e)
                i = e[1] + 1
            elif fl.text[i] in "/?#":
                return spans
            else:
                i += 1
        plus = re.match(r"\s*\+\s*", fl.code[s.end:b])
        return spans + (_host_expr(fl, s.end + plus.end(), b) if plus else [])
    i = a
    while i < b and fl.code[i] != "+":
        i = fl.close(i) + 1 if fl.code[i] in "([{" else i + 1
    return [(a, min(i, b))]


def ssrf(fl):
    for m, args in fl.calls(HTTP_CALLS):
        if not args:
            continue
        spans = []
        for a, b in args[:2]:
            if fl.code[a:b].lstrip()[:1] == "{" or re.match(r"\s*url\s*=", fl.code[a:b]):
                spans += [s for _, _, x, y in fl.keyed("url|baseURL|uri|hostname|host", a, b) for s in _host_expr(fl, x, y)]
        a, b = args[0]
        if re.match(r"\s*['\"]\s{3,7}['\"]\s*$", fl.code[a:b]) and len(args) > 1:     # requests.request("GET", url)
            a, b = args[1]
        if fl.code[a:b].lstrip()[:1] != "{" and not re.match(r"\s*\w+\s*=", fl.code[a:b]):
            spans += _host_expr(fl, a, b)
        if any(fl.taint(x, y) in ("raw", "valid") for x, y in spans):
            yield "C19", "Server fetches a URL that comes from the user", m.start(), args[-1][1] if len(args) < 2 else args[0][1]


def _is_sql(text, called):
    return bool(SQL_START.match(text)) or bool(re.match(SQL_START.pattern, text, re.S | re.I) and (called or SQL_SHAPE.search(text)))


def sql(fl):
    for g in fl.groups():
        first, last = g[0], g[-1]
        if first.tagged:                      # sql`...${x}` and prisma.$queryRaw`...` send values separately
            continue
        text = "".join(fl.text[s.inner:s.inner_end] for s in g)
        before, after = fl.code[max(0, first.start - 60):first.start], fl.code[last.end:last.end + 200]
        called = re.search(r"\b(?:query|execute|executemany|raw|text|prepare|\w*Unsafe)\s*\(\s*$", before)
        sqlish = _is_sql(text + " ", called)
        if not sqlish and not (SQL_MORE.match(text) and re.search(r"\+=\s*$", before)):
            continue
        how, end = "", last.end
        exprs = [(x, y) for s in g for x, y in s.exprs if not re.search(r"placeholder|\?|%s", fl.text[x:y], re.I)
                 and not re.fullmatch(r"\s*[A-Z][A-Z0-9_]*\s*", fl.text[x:y]) and fl.text[max(0, x - 3):x - 2] != "$"]
        if exprs:
            how = "a value is written into the query text"
        elif fl.py and re.match(r"\s*%\s*[\w({]", after):
            how, end = "built with %", last.end + re.match(r"\s*%\s*[\w({]", after).end()
        elif fl.py and re.match(r"\s*\.\s*format\s*\(", after):
            how, end = "built with .format()", last.end + re.match(r"\s*\.\s*format\s*\(", after).end()
        elif re.match(r"\s*\+\s*(?![\s'\"`])", after) and not re.match(r"\s*\+\s*[A-Z][A-Z0-9_]*\b(?!\s*[.(\[])", after):
            how, end = "joined with +", last.end + re.match(r"\s*\+\s*[\w$.]*", after).end()
        if how:
            yield "C21", f"SQL built from strings, {how} (injection risk)", first.start, end


ID_KEY = r"_?id|pk|uuid|\w+_id|\w+Id"


def idor(fl):
    found = []
    for m, args in fl.calls(r"\w+"):
        name = m.group(0).rstrip("( \n\t")
        dotted = re.search(r"\.\s*$", fl.code[max(0, m.start() - 20):m.start()])
        if not args or not (dotted or name in ("get_object_or_404", "get_object")):
            continue
        a, b = args[0]
        if name == "eq" and len(args) == 2 and re.fullmatch(r"\s*['\"](?:%s)['\"]\s*" % ID_KEY, fl.text[a:b]):
            found.append((m, args[-1][1], [args[1]]))
        elif re.fullmatch(r"findById\w*|findByPk", name):
            found.append((m, b, [(a, b)]))
        elif re.match(r"find(?:Unique|First|One|Many)?|update(?:One|Many)?|delete(?:One|Many)?|match|destroy", name) and fl.code[a:b].lstrip()[:1] == "{":
            w = next(((x, y) for _, _, x, y in fl.keyed("where", a, b)), None)
            if w or name in ("match", "findOne", "updateOne", "deleteOne"):
                found.append((m, b, [(x, y) for _, _, x, y in fl.keyed(ID_KEY, *(w or (a, b)))]))
        elif fl.py and name in ("get", "filter", "filter_by", "get_object_or_404", "get_or_404"):
            vals = [(x, y) for _, _, x, y in fl.keyed(ID_KEY + r"|\w+__id", a, args[-1][1])]
            vals += [(p + e.end(), q) for p, q in args for e in [re.search(r"\.\s*id\s*==", fl.code[p:q])] if e]
            if name in ("get", "get_or_404") and re.search(r"\bquery\s*\.\s*$", fl.code[max(0, m.start() - 20):m.start()]):
                vals.append((a, b))
            if name == "get" and len(args) == 2 and re.search(r"\b(?:session|db)\s*\.\s*$", fl.code[max(0, m.start() - 20):m.start()]):
                vals.append(args[1])
            found.append((m, args[-1][1], vals))
    for m, end, values in found:
        bad = [v for v in values if fl.taint(*v)]
        if not bad:
            continue
        f = fl.outer_function(m.start())
        a, b = f["body"] if f else (max(0, m.start() - 300), min(len(fl.text), end + 300))
        around = _no_comments(fl, a, b)
        for x, y in bad:                      # an owner id that the visitor sent is not an owner check
            v = re.escape(fl.text[x:y].strip())
            around = re.sub(r"['\"]?\w*['\"]?\s*[:,=]+\s*" + v + r"(?![\w$.])", " ", around)
            around = re.sub(r"(?<![\w$.])" + v + r"(?![\w$])", " ", around)
        for d, e in fl.targets:
            if a <= d < b:
                around = around.replace(fl.text[d:e], " ")
        if not OWNER.search(around):
            yield "C06", "Loads a record by an ID the visitor sent, with no owner check nearby", m.start(), end


def _no_comments(fl, a, b):
    """Source text with comments blanked but strings kept."""
    t = list(fl.code[a:b])
    for s in fl.strings:
        if a <= s.start and s.end <= b:
            t[s.start - a:s.end - a] = fl.text[s.start:s.end]
    return "".join(t)


def price(fl):
    for key, at, a, b in fl.keyed("unit_amount|unitAmount|unit_amount_decimal|amount|price|unit_price|total|total_amount|amount_cents"):
        shorthand = a == at
        if shorthand and key in ("price", "total") or re.search(r"price_?id\b", fl.text[a:b], re.I):
            continue
        if fl.taint(a, b):
            yield "C16", "Price/amount taken from the request", at, b


def own_role(fl):
    for m, args in fl.calls(r"\w+"):
        name = m.group(0).rstrip("( \n\t")
        before = fl.code[max(0, m.start() - 200):m.start()]
        if name not in ("update", "upsert", "insert", "set", "values", "create", "updateOne", "updateMany", "findByIdAndUpdate", "findOneAndUpdate", "assign") or not re.search(r"\.\s*$", before) or not args:
            continue
        line = before.rsplit(";", 1)[-1]
        if re.search(r"hmac|hash|cipher|digest|sign|verif", line, re.I):
            continue
        if name == "set" and not re.search(r"\.\s*update\s*\(", before) or name == "assign" and not re.search(r"Object\s*\.\s*$", before):
            continue
        if fl.py and name == "update" and not re.search(r"\btable\s*\(|\bfrom_\s*\(|\bobjects\b|\bquery\b", line):
            continue
        for k, (a, b) in enumerate(args):
            if name in ("findByIdAndUpdate", "findOneAndUpdate", "updateOne", "updateMany", "assign") and k == 0 and len(args) > 1:
                continue
            whole = []
            body = fl.code[a:b].strip()
            if re.fullmatch(r"(?:await\s+)?[\w$.]+(?:\(\s*\))?(?:\s+as\s+[^,]+)?|\*\*\s*[\w.()\[\]]+", body):
                x = a + fl.code[a:b].find("**") + 2 if body.startswith("**") else a
                whole.append((x, b))
            elif body.startswith("{"):
                whole += [(a + s.end(), fl.value_end(a + s.end())) for s in re.finditer(r"\.\.\.", fl.code[a:b])]
                whole += [(x, y) for _, _, x, y in fl.keyed("data", a, b) if re.fullmatch(r"\s*[\w$.]+\s*", fl.code[x:y])]
                for key, at, x, y in fl.keyed(PRIV, a, b):
                    if fl.taint(x, y):
                        yield "C09", "Role/plan/credits written from what the visitor sent", m.start(), y
            if any(fl.taint(x, y) == "raw" for x, y in whole):
                yield "C09", "Everything the visitor sent is written to the database (they can add role/plan fields)", m.start(), b


def errors(fl):
    names = {"err", "error", "e", "ex", "exc", "exception"}
    names |= set(re.findall(r"\bcatch\s*\(\s*([\w$]+)", fl.code)) | set(re.findall(r"\.\s*catch\s*\(\s*(?:async\s*)?\(?\s*([\w$]+)", fl.code))
    names |= set(re.findall(r"\bexcept\b[^:\n]*\bas\s+(\w+)", fl.code))
    n = "(?:" + "|".join(map(re.escape, sorted(names))) + ")"
    leak = re.compile(r"(?<![\w$.])(?:\(\s*%s\s+as\s+\w+\s*\)|%s)\s*[?!]?\.\s*(?:message|stack|toString|detail|args)\b|\b(?:String|str|repr|JSON\s*\.\s*stringify)\s*\(\s*%s\s*[,)]|\btraceback\s*\.\s*format_exc" % (n, n, n))

    def leaks(a, b):
        if leak.search(fl.code, a, b):
            return True
        return any(re.fullmatch(r"\s*%s\s*(?:![rs])?\s*" % n, fl.text[x:y]) for s in fl.strings if a <= s.start < b for x, y in s.exprs)

    for m, args in fl.calls(RESPONSES):
        if args and leaks(args[0][0], args[-1][1]):
            yield "C03", "Error details sent to the user", m.start(), args[-1][1]
    if fl.py:
        web = re.search(r"\b(?:flask|fastapi|django|starlette|aiohttp|bottle|sanic)\b", fl.code)
        for m in re.finditer(r"^[ \t]*return\b", fl.code, re.M):
            end = fl.code.find("\n", m.end())
            end = len(fl.code) if end == -1 else end
            if (web or fl.code[m.end():end].lstrip()[:1] == "{") and leaks(m.end(), end):
                yield "C03", "Error details sent to the user", m.start() + len(m.group(0)) - 6, end


def browser_role(fl):
    consts = {m.group(1): m.group(3) for m in re.finditer(r"\bconst\s+([\w$]+)\s*(?::[^=\n]+)?=\s*(['\"])([\w.:\-]+)\2", fl.text)}
    for m in re.finditer(r"\b(?:localStorage|sessionStorage)\s*(?:\??\.\s*(?:getItem|setItem)\s*\(\s*(?:(['\"`])([^'\"`\n]+)\1|([\w$]+))|\[\s*(['\"`])([^'\"`\n]+)\4|\.\s*(?!getItem|setItem|removeItem|clear|length|key\b)([\w$]+))|\bCookies\s*\.\s*get\s*\(\s*(['\"`])([^'\"`\n]+)\7", fl.text):
        if fl.code[m.start()] == " ":
            continue
        key = m.group(2) or consts.get(m.group(3) or "") or m.group(5) or m.group(6) or m.group(8) or ""
        words = {w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", key)}
        if words & STORAGE_WORDS or key.lower() in STORAGE_WORDS | {"user", "currentuser", "current_user"}:
            yield "C12", "Login/role decided in the browser", m.start(), m.end()


def uploads(fl):
    for m, args in fl.calls(r"(?:fs\s*\.\s*(?:promises\s*\.\s*)?|fsp\s*\.\s*)?(?:writeFile|writeFileSync|appendFile|createWriteStream)|Bun\s*\.\s*write|Deno\s*\.\s*(?:writeFile|writeTextFile|create)|open|put|\w+\s*\.\s*(?:putObject|save|upload_fileobj|upload_file)|new\s+PutObjectCommand"):
        if not args:
            continue
        name = re.sub(r"[\s(]+$", "", m.group(0))
        if name == "open" and not (fl.py and len(args) > 1 and re.search(r"['\"][wax]", fl.text[args[1][0]:args[1][1]])):
            continue
        if name == "put" and "@vercel/blob" not in fl.text or name.endswith(".save") and not (fl.py and re.search(r"\bfiles\b|\bFILES\b|UploadFile", fl.code)):
            continue
        if fl.taint(*args[0]) in ("raw", "valid"):
            yield "C18", "File saved under a name the visitor chose (check type, size and path)", m.start(), args[0][1]
        elif len(args) > 1 and fl.taint(*args[1]) == "raw" and re.search(r"formData|\.\s*files?\b|arrayBuffer|\bfiles\b", fl.code):
            yield "C18", "Visitor's file saved on the server (check type and size)", m.start(), args[1][1]


def _has_auth(code):
    return any(not AUTH_CASE.fullmatch(m.group(0)) for m in AUTH.finditer(code))


def open_routes(fl):
    for f in fl.functions:
        a, b = f["body"]
        body = fl.code[a:b]
        if f["entry"] == "action":
            if DATA.search(body) and not _has_auth(body) and not SIGN_IN.search(body):
                yield "C08", "Server Action with no login check: anyone can call it", f["start"], f["head"][1]
        elif f["entry"] in ("route", "pyroute"):
            head = fl.text[f["head"][0]:f["start"]]
            path = re.search(r"['\"]([^'\"]*)['\"]", head) if f["entry"] == "pyroute" else None
            if path and PUBLIC_PATH.search(path.group(1)):
                continue
            around = fl.code[f["head"][0]:f["head"][1]] + body
            if DATA.search(body) and not _has_auth(around) and not SIGN_IN.search(body):
                yield "C08", "API route with no login check", f["start"], f["head"][1]
    if not fl.js:
        return
    everywhere = [m.start() for m, args in fl.calls(r"\w+\s*\.\s*use") if args and _has_auth(" ".join(fl.code[a:b] for a, b in args))
                  and not re.match(r"\s*['\"]", fl.code[args[0][0]:args[0][1]])]
    for m, args in fl.calls(r"\w+\s*\.\s*(?:get|post|put|patch|delete|all)"):
        if len(args) < 2:
            continue
        path = re.fullmatch(r"\s*(['\"`])(/[^'\"`]*)\1\s*", fl.text[args[0][0]:args[0][1]])
        if not path or PUBLIC_PATH.search(path.group(2)) or any(p < m.start() for p in everywhere):
            continue
        a, b = args[1][0], args[-1][1]
        handler = fl.code[args[-1][0]:args[-1][1]]
        inline = re.match(r"\s*(?:async\s*)?(?:function\b[^(]*)?\(?\s*(?:\{|_?\w+\b)[^=]*(?:=>|\{)", handler)
        named = re.fullmatch(r"\s*[\w$.]+\s*", handler) and re.search(r"\bexpress\b|\bfastify\b|\bHono\b|\bRouter\s*\(|koa", fl.text)
        if not (inline or named):
            continue
        code = fl.code[a:b]
        if named:
            code += "".join(fl.code[f["body"][0]:f["body"][1]] for f in fl.functions if f["name"] == handler.strip())
        if _has_auth(code) or SIGN_IN.search(code):
            continue
        if DATA.search(code) or named or re.search(r"/(?:admin|internal)", path.group(2)):
            yield "C08", "API route with no login check", m.start(), args[0][1]


SERVER_ONLY = (ssrf, price, own_role, errors, uploads, open_routes)
ANYWHERE = (sql, idor, browser_role)


def run(rel, text, client):
    """All findings for one file, in order."""
    fl = Flow(rel, text)
    checks = ANYWHERE + (SERVER_ONLY if not client or is_server(rel, fl) else ())
    seen, out = set(), []
    for check in checks:
        if fl.py and check is browser_role:
            continue
        for cid, label, a, b in check(fl):
            if (cid, label, a) not in seen:
                seen.add((cid, label, a))
                out.append((cid, label, a, max(a + 1, b)))
    return sorted(out, key=lambda x: x[2])
