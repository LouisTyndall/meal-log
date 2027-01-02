// Dinner Log worker: accounts (username + password), sessions, and per-user meals in D1.
const enc = s => new TextEncoder().encode(s);
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const rand = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha = async s => hex(await crypto.subtle.digest('SHA-256', enc(s)));
const json = (o, s = 200, extra = {}) => new Response(JSON.stringify(o), {
  status: s, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...extra }
});
const cookie = (t, age) => `session=${t}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${age}`;
const DAY = 864e5, SESSION_DAYS = 180;

async function pbkdf2(pw, saltHex) {
  const key = await crypto.subtle.importKey('raw', enc(pw), 'PBKDF2', false, ['deriveBits']);
  const salt = new Uint8Array(saltHex.match(/../g).map(h => parseInt(h, 16)));
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 }, key, 256));
}
function same(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
function getCookie(req) {
  const m = (req.headers.get('Cookie') || '').match(/(?:^|; )session=([a-f0-9]+)/);
  return m ? m[1] : '';
}
async function currentUser(req, env) {
  const t = getCookie(req);
  if (!/^[a-f0-9]{64}$/.test(t)) return null;
  const r = await env.DB.prepare('SELECT username, expires FROM sessions WHERE token = ?').bind(await sha(t)).first();
  return r && r.expires > Date.now() ? r.username : null;
}
async function startSession(env, username) {
  const t = rand(32);
  await env.DB.prepare('DELETE FROM sessions WHERE expires < ?').bind(Date.now()).run();
  await env.DB.prepare('INSERT INTO sessions (token, username, expires) VALUES (?, ?, ?)')
    .bind(await sha(t), username, Date.now() + SESSION_DAYS * DAY).run();
  return cookie(t, SESSION_DAYS * 86400);
}
async function readBody(request) {
  try { return await request.json(); } catch { return null; }
}

async function handle(request, env, url) {
  const p = url.pathname, db = env.DB;
  if (request.method !== 'GET') {
    const o = request.headers.get('Origin');
    if (o && new URL(o).host !== url.host) return json({ error: 'Bad origin' }, 403);
  }

  if (p === '/api/me') {
    return json({ user: await currentUser(request, env), invite: !!env.INVITE_CODE });
  }

  if (p === '/api/register' || p === '/api/login') {
    if (request.method !== 'POST') return json({ error: 'Method not allowed' }, 405);
    const b = await readBody(request);
    const u = b && typeof b.username === 'string' ? b.username.trim().toLowerCase() : '';
    const pw = b && typeof b.password === 'string' ? b.password : '';
    if (!/^[a-z0-9_-]{3,20}$/.test(u) || pw.length < 8 || pw.length > 200) {
      return json({ error: 'Check your username and password (8+ characters).' }, 400);
    }
    const row = await db.prepare('SELECT username, salt, hash FROM users WHERE username = ?').bind(u).first();
    if (p === '/api/register') {
      if (env.INVITE_CODE && !same(String(b.invite || ''), String(env.INVITE_CODE))) {
        return json({ error: 'Wrong invite code.' }, 403);
      }
      if (row) return json({ error: 'That username is taken.' }, 409);
      const salt = rand(16);
      await db.prepare('INSERT INTO users (username, salt, hash) VALUES (?, ?, ?)').bind(u, salt, await pbkdf2(pw, salt)).run();
      return json({ ok: true }, 200, { 'Set-Cookie': await startSession(env, u) });
    }
    const salt = row ? row.salt : rand(16);
    const h = await pbkdf2(pw, salt);
    if (!row || !same(h, row.hash)) return json({ error: 'Wrong username or password.' }, 401);
    return json({ ok: true }, 200, { 'Set-Cookie': await startSession(env, u) });
  }

  if (p === '/api/logout') {
    const t = getCookie(request);
    if (/^[a-f0-9]{64}$/.test(t)) await db.prepare('DELETE FROM sessions WHERE token = ?').bind(await sha(t)).run();
    return json({ ok: true }, 200, { 'Set-Cookie': cookie('', 0) });
  }

  if (p === '/api/friends' || p === '/api/friends/accept' || p === '/api/friend-meals') {
    const me = await currentUser(request, env);
    if (!me) return json({ error: 'Not signed in' }, 401);
    const valid = u => typeof u === 'string' && /^[a-z0-9_-]{3,20}$/.test(u);
    const pair = '(requester = ? AND recipient = ?) OR (requester = ? AND recipient = ?)';

    if (p === '/api/friend-meals') {
      const u = (url.searchParams.get('username') || '').toLowerCase();
      if (!valid(u)) return json({ error: 'Bad username' }, 400);
      const ok = await db.prepare(`SELECT 1 AS x FROM friends WHERE status = 'accepted' AND (${pair})`).bind(me, u, u, me).first();
      if (!ok) return json({ error: 'You are not friends with this user' }, 403);
      const { results } = await db.prepare('SELECT data FROM meals WHERE owner = ?').bind(u).all();
      return json({ meals: results.map(r => { const { notes, cost, ...pub } = JSON.parse(r.data); return pub; }) });
    }

    if (p === '/api/friends/accept') {
      if (request.method !== 'POST') return json({ error: 'Method not allowed' }, 405);
      const b = await readBody(request), u = b && typeof b.username === 'string' ? b.username.toLowerCase() : '';
      if (!valid(u)) return json({ error: 'Bad username' }, 400);
      await db.prepare("UPDATE friends SET status = 'accepted' WHERE requester = ? AND recipient = ? AND status = 'pending'").bind(u, me).run();
      return json({ ok: true });
    }

    if (request.method === 'GET') {
      const { results } = await db.prepare('SELECT requester, recipient, status FROM friends WHERE requester = ? OR recipient = ?').bind(me, me).all();
      const out = { friends: [], incoming: [], outgoing: [] };
      for (const r of results) {
        const other = r.requester === me ? r.recipient : r.requester;
        if (r.status === 'accepted') out.friends.push(other);
        else (r.requester === me ? out.outgoing : out.incoming).push(other);
      }
      for (const k in out) out[k].sort();
      return json(out);
    }
    if (request.method === 'POST') {
      const b = await readBody(request), u = b && typeof b.username === 'string' ? b.username.trim().toLowerCase() : '';
      if (!valid(u)) return json({ error: 'Enter a valid username.' }, 400);
      if (u === me) return json({ error: 'That’s you!' }, 400);
      if (!await db.prepare('SELECT username FROM users WHERE username = ?').bind(u).first()) return json({ error: 'No user found with that username.' }, 404);
      const rel = await db.prepare(`SELECT requester, status FROM friends WHERE ${pair}`).bind(me, u, u, me).first();
      if (rel) {
        if (rel.status === 'accepted') return json({ error: 'You’re already friends.' }, 409);
        if (rel.requester === me) return json({ error: 'Request already sent.' }, 409);
        await db.prepare("UPDATE friends SET status = 'accepted' WHERE requester = ? AND recipient = ?").bind(u, me).run();
        return json({ ok: true, message: 'You’re now friends with ' + u + '.' });
      }
      await db.prepare("INSERT INTO friends (requester, recipient, status) VALUES (?, ?, 'pending')").bind(me, u).run();
      return json({ ok: true, message: 'Request sent to ' + u + '.' });
    }
    if (request.method === 'DELETE') {
      const u = (url.searchParams.get('username') || '').toLowerCase();
      if (!valid(u)) return json({ error: 'Bad username' }, 400);
      await db.prepare(`DELETE FROM friends WHERE ${pair}`).bind(me, u, u, me).run();
      return json({ ok: true });
    }
    return json({ error: 'Method not allowed' }, 405);
  }

  if (p === '/api/meals') {
    const owner = await currentUser(request, env);
    if (!owner) return json({ error: 'Not signed in' }, 401);

    if (request.method === 'GET') {
      const { results } = await db.prepare('SELECT data FROM meals WHERE owner = ?').bind(owner).all();
      return json({ meals: results.map(r => JSON.parse(r.data)) });
    }
    if (request.method === 'PUT') {
      const body = await readBody(request);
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
      const id = url.searchParams.get('id');
      if (!id) return json({ error: 'Missing id' }, 400);
      await db.prepare('DELETE FROM meals WHERE owner = ? AND id = ?').bind(owner, id).run();
      return json({ ok: true });
    }
    return json({ error: 'Method not allowed' }, 405);
  }
  return json({ error: 'Not found' }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      try { return await handle(request, env, url); }
      catch (e) { return json({ error: 'Server error: ' + ((e && e.message) || e) }, 500); }
    }
    return env.ASSETS ? env.ASSETS.fetch(request) : new Response('Not found', { status: 404 });
  }
};
