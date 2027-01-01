// Cloudflare Pages Function: /api/meals
// Each person's sync code is hashed and used as the owner key, so data stays separate.
const H = { 'Cache-Control': 'no-store' };
const json = (o, s = 200) => Response.json(o, { status: s, headers: H });

async function sha(s) {
  const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
}

async function handle(request, env) {
  const code = request.headers.get('X-Code') || '';
  if (!/^[a-f0-9]{32}$/.test(code)) return json({ error: 'Invalid sync code' }, 401);
  const owner = await sha(code);
  const db = env.DB;

  if (request.method === 'GET') {
    const { results } = await db.prepare('SELECT data FROM meals WHERE owner = ?').bind(owner).all();
    return json({ meals: results.map(r => JSON.parse(r.data)) });
  }

  if (request.method === 'PUT') {
    let body;
    try { body = await request.json(); } catch { return json({ error: 'Bad JSON' }, 400); }
    const list = body && body.meals;
    if (!Array.isArray(list) || list.length > 200) return json({ error: 'Bad meals' }, 400);
    const stmts = [];
    for (const m of list) {
      if (!m || typeof m.id !== 'string' || m.id.length > 40) return json({ error: 'Bad meal' }, 400);
      const data = JSON.stringify(m);
      if (data.length > 4000) return json({ error: 'Meal too large' }, 400);
      stmts.push(db.prepare(
        'INSERT INTO meals (owner, id, data) VALUES (?, ?, ?) ON CONFLICT(owner, id) DO UPDATE SET data = excluded.data'
      ).bind(owner, m.id, data));
    }
    if (stmts.length) await db.batch(stmts);
    return json({ ok: true });
  }

  if (request.method === 'DELETE') {
    const id = new URL(request.url).searchParams.get('id');
    if (!id) return json({ error: 'Missing id' }, 400);
    await db.prepare('DELETE FROM meals WHERE owner = ? AND id = ?').bind(owner, id).run();
    return json({ ok: true });
  }

  return json({ error: 'Method not allowed' }, 405);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/api/meals') return handle(request, env);
    return env.ASSETS ? env.ASSETS.fetch(request) : new Response('Not found', { status: 404 });
  }
};
