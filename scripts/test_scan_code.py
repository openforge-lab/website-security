#!/usr/bin/env python3
"""Tests for scan_code.py. Run: python test_scan_code.py

Every example is scanned alone, in its own temporary project.
"""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROUTE, PAGE, PY = "app/api/x/route.ts", "app/invoices/[id]/page.tsx", "server/app.py"


def post(body):
    return "export async function POST(req) {\n  %s\n}\n" % body


# (name, check that must report it, file, code)
FOUND = [
    # the 19 reported patterns
    ("01 ssrf body field", "C19", ROUTE, "const b = await req.json(); return fetch(b.url)"),
    ("02 ssrf destructured", "C19", ROUTE, "const { link } = await req.json(); await fetch(link)"),
    ("03 ssrf python", "C19", PY, "requests.get(request.json['url'])"),
    ("04 sql quote inside f-string", "C21", PY, "db.execute(f\"SELECT * FROM u WHERE password='x' AND id={i}\")"),
    ("05 sql triple quotes", "C21", PY, 'db.execute(f"""\nSELECT * FROM u WHERE id={i}""")'),
    ("06 sql percent", "C21", PY, 'db.execute("SELECT * FROM u WHERE id=%s" % uid)'),
    ("07 sql format", "C21", PY, 'db.execute("SELECT * FROM u WHERE id={}".format(uid))'),
    ("08 sql built before the query", "C21", ROUTE, "const q = `SELECT * FROM u WHERE id = ${id}`; await db.query(q)"),
    ("09 idor supabase", "C06", PAGE, "const { id } = await params; supabase.from('invoices').select('*').eq('id', id)"),
    ("10 idor prisma", "C06", PAGE, "const { id } = await params; prisma.invoice.findUnique({ where: { id } })"),
    ("11 price destructured", "C16", ROUTE, "const { price } = await req.json(); create({ unit_amount: price })"),
    ("12 price in Math.round", "C16", ROUTE, "create({ unit_amount: Math.round(body.price * 100) })"),
    ("13 update with whole body", "C09", ROUTE, "const updates = await req.json(); supabase.from('profiles').update(updates).eq('id', user.id)"),
    ("14 error message", "C03", ROUTE, "return Response.json({ error: err.message })"),
    ("15 error String()", "C03", ROUTE, "return Response.json({ error: String(err) })"),
    ("16 role in localStorage", "C12", "components/A.tsx", "localStorage.getItem('userRole')"),
    ("17 upload path", "C18", ROUTE, "const f = (await req.formData()).get('file'); await writeFile('./public/' + f.name, buf)"),
    ("18 server action", "C08", "app/actions.ts", "'use server'\nexport async function removeUser(id) {\n  await db.user.delete({ where: { id } })\n}\n"),
    ("19 express", "C08", "server/index.js", "app.get('/api/users', async (req, res) => res.json(await db.users.findMany()))"),

    # the same holes written differently
    ("ssrf renamed", "C19", ROUTE, post("const { link: target } = await req.json()\n  const clean = target.trim()\n  return fetch(clean)")),
    ("ssrf other request name", "C19", ROUTE, "export async function POST(incoming: Request) {\n  const data = await incoming.json()\n  return fetch(data.site)\n}"),
    ("ssrf search params", "C19", ROUTE, "export async function GET(req) {\n  const { searchParams } = new URL(req.url)\n  const u = searchParams.get('u')\n  return fetch(u)\n}"),
    ("ssrf host in template", "C19", ROUTE, post("const { host } = await req.json()\n  return fetch(`https://${host}/feed.xml`)")),
    ("ssrf axios config", "C19", ROUTE, post("const b = await req.json()\n  return axios({ method: 'get', url: b.target })")),
    ("ssrf through a function", "C19", ROUTE, "async function load(address) {\n  return fetch(address)\n}\n" + post("const b = await req.json()\n  return load(b.where)")),
    ("ssrf express body", "C19", "server/index.js", "app.post('/preview', requireLogin, async (req, res) => {\n  const { body } = req\n  const page = await fetch(body.link)\n})"),
    ("ssrf .then", "C19", ROUTE, "Deno.serve((r) => r.json().then(({ site }) => fetch(site)))"),
    ("ssrf flask variable", "C19", PY, "def go():\n    data = request.get_json()\n    target = data.get('link')\n    return requests.get(target, timeout=5).text\n"),
    ("ssrf fastapi argument", "C19", PY, "@app.get('/fetch')\nasync def go(link: str):\n    return httpx.get(link).text\n"),
    ("sql f-string variable", "C21", PY, "q = f'select * from users where name = \"{name}\"'\ncur.execute(q)\n"),
    ("sql neighbouring strings", "C21", PY, 'db.execute(\n    "SELECT * FROM u "\n    "WHERE id=%s" % uid\n)\n'),
    ("sql plus", "C21", "server/db.js", "const sql = \"DELETE FROM u WHERE id = \" + id\ndb.query(sql)"),
    ("sql multi-line template", "C21", "server/db.js", "const q = `\n  SELECT *\n  FROM u\n  WHERE id = ${req.query.id}`"),
    ("sql added piece", "C21", PY, "q = 'SELECT * FROM u'\nq += f\" WHERE name = '{name}'\"\n"),
    ("idor renamed", "C06", ROUTE, post("const { invoiceId } = await req.json()\n  return db.invoice.findFirst({ where: { id: invoiceId } })")),
    ("idor visitor sends the owner id", "C06", ROUTE, post("const { userId } = await req.json()\n  return db.invoice.findMany({ where: { userId } })")),
    ("idor delete", "C06", ROUTE, "export async function DELETE(req, { params }) {\n  await prisma.note.delete({ where: { id: Number(params.id) } })\n}"),
    ("idor django", "C06", PY, "def view(request):\n    pk = request.GET['id']\n    return render(get_object_or_404(Invoice, pk=pk))\n"),
    ("price items", "C16", ROUTE, post("const { items } = await req.json()\n  const lines = items.map((i) => ({ unit_amount: i.cost * 100 }))")),
    ("price python", "C16", PY, "data = request.json\nstripe.PaymentIntent.create(amount=int(data['sum']) * 100, currency='ils')\n"),
    ("price quoted key", "C16", PY, "data = request.json\norder = {\"amount\": data['sum']}\n"),
    ("own role spread", "C09", ROUTE, post("const input = await req.json()\n  await prisma.user.update({ where: { id: me }, data: { ...input } })")),
    ("own role data", "C09", ROUTE, post("const input = await req.json()\n  await prisma.user.update({ where: { id: me }, data: input })")),
    ("own role rest", "C09", ROUTE, post("const { id, ...rest } = await req.json()\n  await supabase.from('profiles').update(rest).eq('user_id', user.id)")),
    ("own role field", "C09", ROUTE, post("const { role } = await req.json()\n  await db.update(users).set({ role })\n  await supabase.from('p').update({ role })")),
    ("error other name", "C03", ROUTE, post("try { go() } catch (problem) { return NextResponse.json({ details: problem.message }, { status: 500 }) }")),
    ("error template", "C03", "server/index.js", "app.use((err, req, res, next) => { res.status(500).send(`Failed: ${err}`) })"),
    ("error python", "C03", PY, "def go():\n    try:\n        run()\n    except Exception as exc:\n        return {'error': str(exc)}, 500\n"),
    ("role constant key", "C12", "components/A.tsx", "const KEY = 'user_role'\nconst r = sessionStorage.getItem(KEY)"),
    ("role property", "C12", "components/A.tsx", "if (localStorage.isPremium) unlock()"),
    ("upload renamed", "C18", ROUTE, post("const form = await req.formData()\n  const doc = form.get('doc')\n  const where = path.join('uploads', doc.name)\n  await fs.promises.writeFile(where, bytes)")),
    ("upload python", "C18", PY, "def up():\n    f = request.files['f']\n    f.save('static/' + f.filename)\n"),
    ("action inline", "C08", "app/page.tsx", "export default function P() {\n  async function wipe(form) {\n    'use server'\n    await db.note.deleteMany({})\n  }\n}"),
    ("action const", "C08", "lib/things.ts", "'use server'\nexport const wipe = async (id: string) => {\n  await supabase.from('users').delete().eq('id', id)\n}"),
    ("express named handler", "C08", "server/index.js", "const express = require('express')\nrouter.delete('/api/users/:id', removeUser)"),
    ("next route", "C08", ROUTE, "export async function GET() {\n  return Response.json(await prisma.user.findMany())\n}"),
    ("flask route", "C08", PY, "@app.route('/api/users')\ndef users():\n    return jsonify(db.execute('SELECT * FROM users').all())\n"),
]

# (name, checks that must stay silent, file, code)
CLEAN = [
    ("sql parameters python", "C21", PY, 'uid = request.args["id"]\ndb.execute("SELECT * FROM u WHERE id=%s", (uid,))'),
    ("sql parameters js", "C21", "server/db.js", "db.query('SELECT * FROM u WHERE id = $1', [req.query.id])"),
    ("sql tagged template", "C21", "server/db.js", "const rows = await sql`SELECT * FROM u WHERE id = ${id}`\nawait prisma.$queryRaw`SELECT * FROM u WHERE id = ${id}`"),
    ("sql placeholders", "C21", "server/db.js", "const q = `SELECT * FROM u WHERE id IN (${ids.map(() => '?').join(',')})`\ndb.query(q, ids)"),
    ("sql fixed text", "C21", PY, 'db.execute("""\nSELECT * FROM u\nWHERE active = true""")\nlabel = "select one item from {}".format(place)\n'),
    ("fetch fixed address", "C19", ROUTE, post("const b = await req.json()\n  return fetch('https://api.example.com/v1', { method: 'POST', body: JSON.stringify(b) })")),
    ("fetch fixed host", "C19", ROUTE, post("const { id } = await req.json()\n  return fetch(`https://api.example.com/items/${id}`)")),
    ("fetch env host", "C19", ROUTE, post("const { id } = await req.json()\n  return fetch(`${process.env.API}/items/${id}`)")),
    ("fetch allow list", "C19", ROUTE, post("const { shop } = await req.json()\n  return fetch(SHOPS[shop])")),
    ("fetch address from our database", "C19", ROUTE, post("const { id } = await req.json()\n  const hook = await db.hook.findUnique({ where: { id, userId: user.id } })\n  return fetch(hook.url)")),
    ("fetch python fixed", "C19", PY, "city = request.args['city']\nrequests.get('https://api.example.com/w', params={'q': city})\n"),
    ("same name in another function", "C19", ROUTE, "async function a(req) { const { link } = await req.json(); save(link) }\nasync function b() { const link = 'https://example.com'; return fetch(link) }"),
    ("record with user_id", "C06", PAGE, "const { id } = await params; supabase.from('invoices').select('*').eq('id', id).eq('user_id', user.id)"),
    ("record with userId", "C06", PAGE, "const { id } = await params; prisma.invoice.findFirst({ where: { id, userId: session.user.id } })"),
    ("record checked after", "C06", ROUTE, "export async function GET(req, { params }) {\n  const { id } = await params\n  const inv = await prisma.invoice.findUnique({ where: { id } })\n  if (inv.ownerId !== me.id) return new Response('', { status: 404 })\n  return Response.json(inv)\n}"),
    ("record of the logged-in user", "C06", PY, "def view(request):\n    return Address.objects.get(pk=request.POST['a'], user=request.user)\n"),
    ("own record", "C06", PAGE, "supabase.from('profiles').select('*').eq('id', user.id)"),
    ("price from our list", "C16", ROUTE, post("const { plan } = await req.json()\n  create({ unit_amount: PRICES[plan] })\n  const p = await db.product.findUnique({ where: { slug: plan } })\n  create({ unit_amount: p.price })")),
    ("update chosen fields", "C09", ROUTE, post("const { name, bio } = await req.json()\n  await supabase.from('profiles').update({ name, bio }).eq('id', user.id)")),
    ("update through a schema", "C09", ROUTE, post("const input = Profile.parse(await req.json())\n  await prisma.user.update({ where: { id: me }, data: input })")),
    ("webhook signature", "C09", ROUTE, post("const raw = await req.text()\n  const digest = createHmac('sha256', KEY).update(raw).digest('hex')")),
    ("general error", "C03", ROUTE, post("try { go() } catch (err) { console.error(err.message); return Response.json({ error: 'Something went wrong' }, { status: 500 }) }")),
    ("theme in localStorage", "C12", "components/A.tsx", "localStorage.getItem('theme')"),
    ("not a file", "C18", PY, "sid = request.args['s']\nSessions.save(sid)\n"),
    ("our own file", "C18", "server/build.js", "await writeFile('./public/sitemap.xml', xml)"),
    ("action with login", "C08", "app/actions.ts", "'use server'\nexport async function removeNote(id) {\n  const user = await requireUser()\n  await db.note.delete({ where: { id, userId: user.id } })\n}\n"),
    ("express with login", "C08", "server/index.js", "app.get('/api/users', requireAdmin, async (req, res) => res.json(await db.users.findMany()))"),
    ("express login for all", "C08", "server/index.js", "app.use(authenticate)\napp.get('/api/users', async (req, res) => res.json(await db.users.findMany()))"),
    ("browser api client", "C08", "src/lib/users.ts", "export const list = () => api.get('/api/users', { params: { page: 1 } })"),
    ("commented code", "C19 C21 C16", ROUTE, "// const b = await req.json(); fetch(b.url)\n/* const q = `SELECT * FROM u WHERE id = ${id}` */\n"),
]

SECRETS = post("const { password = 'LeakAAA1' } = await req.json()\n  const { link } = await req.json(); await fetch(link + '?token=LeakBBB2x')\n"
               "  const q = `SELECT * FROM u WHERE password = 'LeakCCC3' AND id = ${id}`\n"
               "  await supabase.from('p').update({ role, api_key: 'LeakDDD4' })\n"
               "  return Response.json({ error: err.message, token: 'LeakEEE5' })")


def scan(files):
    with tempfile.TemporaryDirectory() as root:
        for rel, code in files.items():
            p = os.path.join(root, *rel.split("/"))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(code)
        r = subprocess.run([sys.executable, os.path.join(HERE, "scan_code.py"), root], capture_output=True)
    out = r.stdout.decode("utf-8")
    if r.returncode or "NOT FULLY CHECKED" in out:
        raise AssertionError(r.stderr.decode("utf-8", "replace") + out[-400:])
    return out


def leads(out, check):
    return int(re.search(r"^\[%s\].* (\d+) lead" % check, out, re.M).group(1))


def section(out, check):
    return re.search(r"^\[%s\].*?(?=^\[C|\Z)" % check, out, re.M | re.S).group(0)


class ScanCode(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with ThreadPoolExecutor(max_workers=4) as pool:
            cls.found = list(pool.map(lambda c: scan({c[2]: c[3]}), FOUND))
            cls.clean = list(pool.map(lambda c: scan({c[2]: c[3]}), CLEAN))

    def test_holes_are_reported(self):
        for (name, check, rel, _), out in zip(FOUND, self.found):
            with self.subTest(name):
                self.assertGreaterEqual(leads(out, check), 1, name)
                self.assertIn(rel, out)

    def test_safe_code_is_quiet(self):
        for (name, checks, _, _), out in zip(CLEAN, self.clean):
            for check in checks.split():
                with self.subTest(name + " " + check):
                    self.assertNotIn(" @ ", section(out, check), name)

    def test_secrets_stay_hidden(self):
        out = scan({ROUTE: SECRETS})
        for check in ("C19", "C21", "C03"):
            self.assertGreaterEqual(leads(out, check), 1)
        self.assertNotIn("Leak", out)

    def test_odd_files_do_not_stop_the_scan(self):
        out = scan({"a.js": "const a = `${`${b}`", "b.py": "x = '''\n(((", "c.ts": "}}})))", "d.js": "", "e.vue": "<p>Don't</p><script>const x = /[`'\"]/</script>",
                    "server/z.py": "db.execute(f\"SELECT * FROM u WHERE id={i}\")"})
        self.assertEqual(leads(out, "C21"), 1)

    def test_zero_leads_is_not_green(self):
        self.assertIn("0 leads does NOT mean green", scan({"a.js": "1"}))


if __name__ == "__main__":
    unittest.main()
