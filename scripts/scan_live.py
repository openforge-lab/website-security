#!/usr/bin/env python3
"""Check of a live site the user owns: what the browser can see.

Nothing is sent without --site-is-mine: add it only after the user confirmed the site is theirs.

Rate-limit test (C17), only after the user agreed to it:
  --burst PATH|URL --burst-approved [--post] [--apikey KEY]   send up to 30 quick requests to one address.
     For Supabase auth: --burst https://<ref>.supabase.co/auth/v1/token?grant_type=password --post --apikey <anon key>
     The address must be on the site itself or on the Supabase project its code uses.
     --apikey takes only a public key (anon / publishable). Redirects are never followed in this test.

Downloads the page and its same-origin JS, looks for secret keys, source maps,
Supabase/Firebase config, admin-looking routes, and probes a few sensitive paths.
Sends ordinary GET requests only: pages, JS files, a fixed list of sensitive paths,
one malformed query and one cross-origin header. No attack strings. Prints masked values only.

Redirects to a different site are not followed.

Usage: python scan_live.py https://myapp.com --site-is-mine
"""
import argparse
import os
import re
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from secret_patterns import find, jwt_role, utf8_output  # noqa: E402

UA = {"User-Agent": "app-security-audit/1.0 (owner self-check)"}
PROBE_PATHS = ["/.env", "/.env.local", "/.env.production", "/.git/config", "/config.json",
               "/backup.sql", "/database.sql", "/admin", "/api/admin", "/dashboard/admin", "/.DS_Store"]
ADMIN_RE = re.compile(r"""["'`](/(?:api/)?(?:admin|internal|backoffice|manage)[A-Za-z0-9_\-/]*)["'`]""")
SUPA_URL_RE = re.compile(r"https://([a-z0-9]{20})\.supabase\.co")
FIREBASE_RE = re.compile(r"([a-z0-9\-]+)\.firebaseio\.com|projectId[\"']?\s*:\s*[\"']([a-z0-9\-]+)")
WEBHOOK_RE = re.compile(r"""["'`](/api/[A-Za-z0-9_\-/]*(?:webhook|stripe)[A-Za-z0-9_\-/]*)["'`]""", re.I)


def same_site(a, b):
    """Same host, where www. makes no difference."""
    a, b = (re.sub(r"^www\.", "", (urllib.parse.urlparse(u).hostname or "").lower()) for u in (a, b))
    return bool(a) and a == b


class SameSite(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, newurl) if same_site(req.full_url, newurl) else None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


OPEN = urllib.request.build_opener(SameSite).open
OPEN_ONCE = urllib.request.build_opener(NoRedirect).open


def landed(url, e):
    """Where an answer points when its redirect wasn't followed."""
    return urllib.parse.urljoin(url, e.headers.get("location") or "") if 300 <= e.code < 400 else url


def get(url, limit=8_000_000):
    req = urllib.request.Request(url, headers=UA)
    try:
        with OPEN(req, timeout=20) as r:
            return r.status, r.headers.get("content-type", ""), r.read(limit).decode("utf-8", "ignore"), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("content-type", ""), "", landed(url, e)
    except Exception as e:
        return None, "", str(e), url


SEC_HEADERS = {
    "strict-transport-security": "HSTS (forces HTTPS)",
    "content-security-policy": "CSP (limits XSS damage)",
    "x-content-type-options": "nosniff",
    "referrer-policy": "Referrer-Policy",
}
WAF_SIGNS = [
    ("cf-ray", "Cloudflare"), ("x-sucuri-id", "Sucuri"), ("x-akamai", "Akamai"), ("x-amz-cf-id", "AWS CloudFront"),
    ("x-vercel-id", "Vercel edge"), ("x-nf-request-id", "Netlify edge"), ("x-iinfo", "Imperva"), ("x-cdn", "CDN"),
    ("x-fastly", "Fastly"), ("server: imunify", "Imunify360"), ("x-litespeed", "LiteSpeed"), ("bunny", "BunnyCDN"),
]


def head(url, extra=None):
    h = dict(UA)
    h.update(extra or {})
    req = urllib.request.Request(url, headers=h)
    try:
        with OPEN(req, timeout=20) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(3000).decode("utf-8", "ignore"), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read(3000).decode("utf-8", "ignore"), landed(url, e)
    except Exception as e:
        return None, {}, str(e), url


def infra_checks(origin, base):
    print("\n== Infrastructure (C30-C33)")
    st, h, body, _ = head(base)
    # C30 HTTPS + headers
    if origin.startswith("https://"):
        st2, _, _, fin = head("http://" + origin[len("https://"):])
        hsts = "strict-transport-security" in h
        if st2 is None:
            print(f"[C30] HTTP->HTTPS redirect: could not test plain http from here{'; HSTS is set, so browsers always use HTTPS (good)' if hsts else ''}")
        else:
            print(f"[C30] HTTP->HTTPS redirect: {'yes' if fin.startswith('https://') else 'NO (plain http still served)'}")
    else:
        print("[C30] Site is served over plain HTTP — no encryption")
    missing = [v for k, v in SEC_HEADERS.items() if k not in h]
    framing = "x-frame-options" in h or "frame-ancestors" in h.get("content-security-policy", "")
    if not framing:
        missing.append("clickjacking protection (X-Frame-Options / frame-ancestors)")
    print(f"[C30] Security headers missing: {', '.join(missing) if missing else 'none'}")
    # C33 software disclosure
    disc = [f"{k}: {h[k]}" for k in ("server", "x-powered-by", "x-aspnet-version", "x-generator") if k in h and re.search(r"\d", h[k])]
    print(f"[C33] Server software versions shown to visitors: {', '.join(disc) if disc else 'none (good)'}")
    # C31 WAF / CDN presence
    blob = " ".join(f"{k}: {v}" for k, v in h.items()).lower()
    seen = sorted({name for sign, name in WAF_SIGNS if sign in blob})
    print(f"[C31] Edge protection / WAF signs: {', '.join(seen) if seen else 'none detected from headers (a WAF may still exist; confirm with the host)'}")
    # C17 rate-limit headers
    rl = [k for k in h if "ratelimit" in k or k == "retry-after"]
    print(f"[C17] Rate-limit headers on the homepage: {', '.join(rl) if rl else 'none seen'}")
    # CORS
    st3, h3, _, _ = head(origin + "/api/", {"Origin": "https://other-site.example"})
    acao = h3.get("access-control-allow-origin")
    if acao in ("*", "https://other-site.example"):
        cred = h3.get("access-control-allow-credentials")
        print(f"[C29] CORS lets any website call /api/ (Allow-Origin: {acao}{', with credentials!' if cred == 'true' else ''})")
    else:
        print("[C29] CORS on /api/: not open to foreign origins")
    # C03 error leak
    st4, _, b4, _ = head(origin + "/api/__audit_nonexistent__?x=%7B")
    leak = re.search(r"(Traceback|at [\w$.<>]+ \(/|node_modules/|Exception in|SQLSTATE|stack\s*[\"']?:|Warning: .* on line \d+|/var/www/|/home/\w+/)", b4)
    print(f"[C03] Error page for a bad API request (HTTP {st4}): {'LEAKS internal details: ' + leak.group(0) if leak else 'no internal details seen'}")


def burst_problem(url, origin, supabase, apikey):
    """Why this rate-limit test must not run, or None."""
    u = urllib.parse.urlparse(url)
    own = same_site(url, origin)
    project = u.scheme == "https" and u.hostname in {f"{ref}.supabase.co" for ref in supabase}
    if u.scheme not in ("http", "https") or u.username or u.password or not (own or project):
        return "the address is not on this site or on a Supabase project found in its code"
    if apikey:
        if not (re.fullmatch(r"sb_publishable_[\w-]+", apikey) or jwt_role(apikey) == "anon"):
            return "--apikey accepts only a public key (anon / publishable), never a secret one"
        if u.scheme != "https":
            return "a key is sent only over https"
    return None


def burst_test(origin, path, post, supabase=(), apikey=None):
    """C17: 30 quick requests to one endpoint; does the site ever slow us down?"""
    import json as _json
    url = path if path.startswith("http") else origin + (path if path.startswith("/") else "/" + path)
    problem = burst_problem(url, origin, supabase, apikey)
    if problem:
        print(f"[C17] NOT RUN, nothing was sent: {problem}.")
        return
    _, _, home_body, _ = head(origin + "/")
    codes, bodies = [], []
    for i in range(30):
        data = _json.dumps({"email": "ratelimit-audit@example.com", "password": "audit-test-wrong"}).encode() if post else None
        hdrs = dict(UA, **({"Content-Type": "application/json"} if post else {}))
        if apikey:
            hdrs.update({"apikey": apikey, "Authorization": "Bearer " + apikey})
        req = urllib.request.Request(url, data=data, headers=hdrs, method="POST" if post else "GET")
        try:
            with OPEN_ONCE(req, timeout=15) as r:
                codes.append(r.status)
                bodies.append(r.read(3000).decode("utf-8", "ignore"))
        except urllib.error.HTTPError as e:
            codes.append(e.code)
        except Exception:
            codes.append(None)
        if codes[-1] == 429 or (len(codes) > 1 and codes[-1] in (403, 406, 503) and codes[0] not in (403, 406, 503)):
            break
    first = codes[0] if codes else None
    limited = [c for c in codes if c in (429, 503) or (c in (403, 406) and first not in (403, 406))]
    summary = ", ".join(f"{c}x{codes.count(c)}" for c in sorted(set(codes), key=str))
    if bodies and home_body and all(b[:500] == home_body[:500] for b in bodies[:3]):
        print(f"[C17] Burst test on {path}: this path just returns the site's main page (single-page app) — it isn't the real login/API endpoint. For Supabase apps test https://<project>.supabase.co/auth/v1/token?grant_type=password with --post --apikey <anon key>")
        return
    if codes and all(c and 300 <= c < 400 for c in codes):
        print(f"[C17] Burst test on {path}: the address only redirects ({summary}) — run again with the final address")
        return
    if codes and all(c in (404, 405, 501, None) for c in codes):
        print(f"[C17] Burst test on {path}: endpoint not found / method not allowed ({summary}) — pick the real login or API path and run again")
    elif limited:
        print(f"[C17] Burst test on {path}: rate limiting kicked in after {codes.index(limited[0]) + 1} requests (HTTP {limited[0]}) — protected")
    else:
        print(f"[C17] Burst test on {path}: {len(codes)} quick {'POST' if post else 'GET'} requests, none slowed down or blocked ({summary}) — no rate limiting within 30 quick requests on this endpoint")


def main():
    utf8_output()
    p = argparse.ArgumentParser()
    p.add_argument("url")
    p.add_argument("--site-is-mine", action="store_true", help="the user confirmed the site is theirs")
    p.add_argument("--burst", metavar="PATH|URL")
    p.add_argument("--burst-approved", action="store_true", help="the user agreed to up to 30 quick requests")
    p.add_argument("--post", action="store_true")
    p.add_argument("--apikey")
    opts = p.parse_args()
    if not opts.site_is_mine:
        sys.exit("NOT RUN, nothing was sent. Ask the user if the site is theirs, then add --site-is-mine.")
    if opts.burst and not opts.burst_approved:
        sys.exit("NOT RUN, nothing was sent. Ask the user to agree to up to 30 quick requests, then add --burst-approved.")
    base = opts.url.rstrip("/")
    if not base.startswith("http"):
        base = "https://" + base
    status, _, html, final = get(base)
    print(f"== Live scan: {base} (HTTP {status})")
    if not same_site(base, final):
        print(f"The page redirects to a different site ({urllib.parse.urlparse(final).hostname}), which was not opened. If it is also the user's, scan it by its own address.")
        return
    origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlparse(final))
    if not html or status is None:
        print("Could not load the page:", html[:200])
        return
    scripts = set(re.findall(r"""<script[^>]+src=["']([^"']+)["']""", html))
    scripts |= set(re.findall(r"""["'](/(?:_next|assets|static)/[^"']+\.js)["']""", html))
    urls = []
    for s in scripts:
        u = urllib.parse.urljoin(final, s)
        if urllib.parse.urlparse(u).netloc == urllib.parse.urlparse(origin).netloc:
            urls.append(u)
    urls = sorted(set(urls))[:60]
    texts = {"(page HTML)": html}
    maps = []
    for u in urls:
        st, _, body, _ = get(u)
        if st == 200:
            texts[u] = body
            # follow chunk references one level for SPA bundles
            if "sourceMappingURL=" in body[-500:]:
                maps.append(u)
    # extra lazily-loaded chunks referenced inside main bundles (one level, capped)
    extra = set()
    for body in list(texts.values()):
        for m in re.findall(r"""["'](/?(?:_next/static|assets|static)/[^"'\s]+\.js)["']""", body):
            u = urllib.parse.urljoin(origin + "/", m)
            if u not in texts and same_site(u, origin):
                extra.add(u)
    for u in sorted(extra)[:80]:
        st, _, body, _ = get(u)
        if st == 200:
            texts[u] = body

    print(f"Downloaded {len(texts) - 1} JavaScript files.")
    findings = []
    admin_routes, webhooks, supa, fb = set(), set(), set(), set()
    for u, t in texts.items():
        for name, val, sev, _ in find(t):
            findings.append((sev, name, val, u))
        admin_routes |= set(ADMIN_RE.findall(t))
        webhooks |= set(WEBHOOK_RE.findall(t))
        supa |= set(SUPA_URL_RE.findall(t))
        for a, b in FIREBASE_RE.findall(t):
            fb.add(a or b)

    print("\n== Keys visible to any visitor")
    order = {"secret": 0, "check": 1, "public": 2}
    for sev, name, val, u in sorted(set(findings), key=lambda f: order.get(f[0], 9)):
        print(f"[{sev.upper():6}] {name}: {val}  in {u}")
    if not findings:
        print("None found.")

    if maps:
        print("\n== Source maps referenced (may expose full source code):")
        for u in maps:
            st, _, _, _ = get(u + ".map", limit=1000)
            print(f"  {u}.map -> HTTP {st}")
    if supa:
        print("\n== Supabase project(s):", ", ".join(sorted(supa)), "-> check RLS (door 3)")
    if fb:
        print("== Firebase project(s):", ", ".join(sorted(fb)), "-> check security rules (door 3)")
    if admin_routes:
        print("\n== Admin-looking routes in the code:", ", ".join(sorted(admin_routes)[:30]))
    if webhooks:
        print("== Webhook/payment routes in the code:", ", ".join(sorted(webhooks)[:20]))

    print("\n== Sensitive path probes (logged out)")
    for p in PROBE_PATHS + sorted(r for r in admin_routes if r not in PROBE_PATHS)[:10]:
        st, ctype, body, fin = get(origin + p, limit=4000)
        note = ""
        if st == 200:
            if p.startswith("/.env") and "=" in body and "<html" not in body.lower():
                note = "  <-- EXPOSED env file!"
            elif p == "/.git/config" and "[core]" in body:
                note = "  <-- EXPOSED git repo!"
            elif "admin" in p:
                note = "  (loads logged out — check whether it shows data or calls APIs that answer without login)"
            elif "<html" in body.lower()[:500]:
                note = "  (SPA fallback page, probably fine)"
        if fin != origin + p:
            note += f"  redirected to {fin}"
        print(f"  {p:22} HTTP {st}{note}")
    infra_checks(origin, base)
    if opts.burst:
        burst_test(origin, opts.burst, opts.post, supa, opts.apikey)
    print("\nThis is an outside view only. Doors 3-7 still need the code, database settings or test accounts to confirm.")


if __name__ == "__main__":
    main()
