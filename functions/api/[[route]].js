// Érase una Torre · API de cuentas y guardado en la nube (Cloudflare Pages Functions + D1)
// Rutas: POST /api/register  POST /api/login  GET /api/save  PUT /api/save  POST /api/logout
const json = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } });
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const rand = n => hex(crypto.getRandomValues(new Uint8Array(n)));
async function hashPass(pass, salt) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: new TextEncoder().encode(salt), iterations: 100000, hash: 'SHA-256' }, key, 256);
  return hex(bits);
}
async function setup(db) {
  await db.prepare(`CREATE TABLE IF NOT EXISTS players (name TEXT PRIMARY KEY, salt TEXT NOT NULL, hash TEXT NOT NULL, token TEXT, data TEXT, saved_at INTEGER DEFAULT 0, fails INTEGER DEFAULT 0, locked_until INTEGER DEFAULT 0, created_at INTEGER)`).run();
  await db.prepare(`CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, name TEXT NOT NULL, created_at INTEGER)`).run();
}
const cleanName = n => String(n || '').trim().toLowerCase();
const validName = n => /^[a-z0-9_ñáéíóúü.-]{3,20}$/.test(n);
async function auth(request, db) {
  const h = request.headers.get('authorization') || '';
  const tok = h.startsWith('Bearer ') ? h.slice(7) : '';
  if (!/^[0-9a-f]{64}$/.test(tok)) return null;
  return await db.prepare('SELECT p.name, p.data, p.saved_at FROM sessions s JOIN players p ON p.name = s.name WHERE s.token = ?').bind(tok).first();
}
export async function onRequest({ request, env, params }) {
  const db = env.DB;
  if (!db) return json({ error: 'El servidor no tiene base de datos configurada.' }, 503);
  await setup(db);
  const route = (params.route || []).join('/');
  const now = Date.now();
  let body = {};
  if (request.method !== 'GET') { try { body = await request.json(); } catch (e) {} }

  if (route === 'register' && request.method === 'POST') {
    const name = cleanName(body.name), pass = String(body.pass || '');
    if (!validName(name)) return json({ error: 'El nombre debe tener entre 3 y 20 letras o números.' }, 400);
    if (pass.length < 4 || pass.length > 64) return json({ error: 'La contraseña debe tener al menos 4 caracteres.' }, 400);
    const exists = await db.prepare('SELECT 1 FROM players WHERE name = ?').bind(name).first();
    if (exists) return json({ error: 'Ese nombre ya está cogido.' }, 409);
    const salt = rand(16), hash = await hashPass(pass, salt), token = rand(32);
    const data = typeof body.data === 'string' && body.data.length < 400000 ? body.data : null;
    await db.prepare('INSERT INTO players (name, salt, hash, data, saved_at, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(name, salt, hash, data, data ? now : 0, now).run();
    await db.prepare('INSERT INTO sessions (token, name, created_at) VALUES (?, ?, ?)').bind(token, name, now).run();
    return json({ ok: true, name, token, data, saved_at: data ? now : 0 });
  }
  if (route === 'login' && request.method === 'POST') {
    const name = cleanName(body.name), pass = String(body.pass || '');
    const row = await db.prepare('SELECT * FROM players WHERE name = ?').bind(name).first();
    if (!row) return json({ error: 'Nombre o contraseña incorrectos.' }, 401);
    if (row.locked_until > now) return json({ error: 'Demasiados intentos. Prueba dentro de unos minutos.' }, 429);
    const hash = await hashPass(pass, row.salt);
    if (hash !== row.hash) {
      const fails = row.fails + 1;
      await db.prepare('UPDATE players SET fails = ?, locked_until = ? WHERE name = ?').bind(fails % 10, fails >= 10 ? now + 10 * 60000 : 0, name).run();
      return json({ error: 'Nombre o contraseña incorrectos.' }, 401);
    }
    const token = rand(32);
    await db.prepare('UPDATE players SET fails = 0, locked_until = 0 WHERE name = ?').bind(name).run();
    await db.prepare('INSERT INTO sessions (token, name, created_at) VALUES (?, ?, ?)').bind(token, name, now).run();
    return json({ ok: true, name, token, data: row.data, saved_at: row.saved_at });
  }
  if (route === 'save') {
    const me = await auth(request, db);
    if (!me) return json({ error: 'Sesión caducada. Vuelve a entrar.' }, 401);
    if (request.method === 'GET') return json({ ok: true, name: me.name, data: me.data, saved_at: me.saved_at });
    if (request.method === 'PUT') {
      const data = body.data;
      if (typeof data !== 'string' || data.length > 400000) return json({ error: 'Guardado no válido.' }, 400);
      const at = Math.min(Number(body.saved_at) || now, now);
      await db.prepare('UPDATE players SET data = ?, saved_at = ? WHERE name = ?').bind(data, at, me.name).run();
      return json({ ok: true, saved_at: at });
    }
  }
  if (route === 'logout' && request.method === 'POST') {
    const tok = (request.headers.get('authorization') || '').slice(7);
    await db.prepare('DELETE FROM sessions WHERE token = ?').bind(tok).run();
    return json({ ok: true });
  }
  return json({ error: 'No encontrado' }, 404);
}
