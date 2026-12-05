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
  await db.prepare(`CREATE TABLE IF NOT EXISTS arena (name TEXT PRIMARY KEY, team TEXT, power INTEGER DEFAULT 0, rating INTEGER DEFAULT 1000, wins INTEGER DEFAULT 0, losses INTEGER DEFAULT 0, defw INTEGER DEFAULT 0, defl INTEGER DEFAULT 0, day TEXT, day_rewards INTEGER DEFAULT 0, updated_at INTEGER)`).run();
  await db.prepare(`CREATE TABLE IF NOT EXISTS arena_fights (name TEXT, opp TEXT, win INTEGER, at INTEGER)`).run();
  await db.prepare(`CREATE TABLE IF NOT EXISTS daily (day TEXT, name TEXT, score INTEGER, floor INTEGER, party TEXT, at INTEGER, PRIMARY KEY (day, name))`).run();
}
// equipo de arena: hasta 4 héroes con su equipo y habilidades (solo texto corto)
function cleanTeam(t) {
  if (!Array.isArray(t) || !t.length || t.length > 4) return null;
  const str = (v, n) => typeof v === 'string' && v.length <= n && /^[a-z0-9_]+$/.test(v);
  const out = [];
  for (const h of t) {
    if (!h || !str(h.id, 20)) return null;
    const eq = {}; for (const k of ['weapon', 'off', 'armor', 'acc']) { const v = h.equip && h.equip[k]; if (v != null) { if (!str(v, 30)) return null; eq[k] = v; } }
    const arr = a => Array.isArray(a) && a.length <= 12 && a.every(x => str(x, 30)) ? a : null;
    const skills = arr(h.skills || []), passives = arr(h.passives || []);
    if (!skills || !passives) return null;
    out.push({ id: h.id, equip: eq, skills, passives });
  }
  if (new Set(out.map(h => h.id)).size !== out.length) return null;
  return out;
}
async function arenaRow(db, name) {
  let r = await db.prepare('SELECT * FROM arena WHERE name = ?').bind(name).first();
  if (!r) { await db.prepare('INSERT INTO arena (name, rating, updated_at) VALUES (?, 1000, ?)').bind(name, Date.now()).run(); r = await db.prepare('SELECT * FROM arena WHERE name = ?').bind(name).first(); }
  return r;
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
  if (route === 'stats' && request.method === 'GET') {   // solo recuentos, sin datos de nadie
    const p = await db.prepare('SELECT COUNT(*) AS n FROM players').first();
    const a = await db.prepare('SELECT COUNT(*) AS n FROM arena WHERE team IS NOT NULL').first();
    const d = await db.prepare('SELECT COUNT(*) AS n FROM players WHERE saved_at > ?').bind(now - 86400000).first();
    return json({ ok: true, cuentas: p.n, en_arena: a.n, activas_24h: d.n });
  }
  // reto diario: mismo mapa para todos; se guarda la mejor puntuación de cada uno
  if (route === 'daily/top' && request.method === 'GET') {
    const day = new URL(request.url).searchParams.get('day') || new Date(now).toISOString().slice(0, 10);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return json({ error: 'Día no válido' }, 400);
    const rows = (await db.prepare('SELECT name, score, floor, party FROM daily WHERE day = ? ORDER BY score DESC, at ASC LIMIT 20').bind(day).all()).results || [];
    const n = await db.prepare('SELECT COUNT(*) AS n FROM daily WHERE day = ?').bind(day).first();
    return json({ ok: true, day, top: rows.map(r => ({ name: r.name, score: r.score, floor: r.floor, party: r.party ? JSON.parse(r.party) : [] })), players: n.n });
  }
  if (route === 'daily/score' && request.method === 'POST') {
    const me = await auth(request, db);
    if (!me) return json({ error: 'Necesitas una cuenta para la clasificación.' }, 401);
    const day = String(body.day || ''), today = new Date(now).toISOString().slice(0, 10), yday = new Date(now - 86400000).toISOString().slice(0, 10);
    if (day !== today && day !== yday) return json({ error: 'Ese reto ya ha terminado.' }, 400);
    const score = Math.max(0, Math.min(5000, Math.round(Number(body.score) || 0))), floor = Math.max(0, Math.min(11, Math.round(Number(body.floor) || 0)));
    const party = Array.isArray(body.party) ? body.party.filter(x => typeof x === 'string' && /^[a-z]{2,12}$/.test(x)).slice(0, 4) : [];
    const old = await db.prepare('SELECT score FROM daily WHERE day = ? AND name = ?').bind(day, me.name).first();
    if (!old) await db.prepare('INSERT INTO daily (day, name, score, floor, party, at) VALUES (?, ?, ?, ?, ?, ?)').bind(day, me.name, score, floor, JSON.stringify(party), now).run();
    else if (score > old.score) await db.prepare('UPDATE daily SET score = ?, floor = ?, party = ?, at = ? WHERE day = ? AND name = ?').bind(score, floor, JSON.stringify(party), now, day, me.name).run();
    const rank = await db.prepare('SELECT COUNT(*) AS n FROM daily WHERE day = ? AND score > ?').bind(day, Math.max(score, old ? old.score : 0)).first();
    return json({ ok: true, best: Math.max(score, old ? old.score : 0), position: rank.n + 1 });
  }
  if (route.startsWith('arena/')) {
    const me = await auth(request, db);
    if (!me) return json({ error: 'Necesitas una cuenta para la arena.' }, 401);
    const mine = await arenaRow(db, me.name);
    const pub = r => ({ name: r.name, rating: r.rating, wins: r.wins, losses: r.losses, team: r.team ? JSON.parse(r.team) : null, power: r.power });
    if (route === 'arena/me' && request.method === 'GET') return json({ ok: true, me: pub(mine), defw: mine.defw, defl: mine.defl });
    if (route === 'arena/team' && request.method === 'PUT') {
      const team = cleanTeam(body.team); if (!team) return json({ error: 'Equipo no válido.' }, 400);
      const power = Math.max(0, Math.min(99999, Math.round(Number(body.power) || 0)));
      await db.prepare('UPDATE arena SET team = ?, power = ?, updated_at = ? WHERE name = ?').bind(JSON.stringify(team), power, now, me.name).run();
      return json({ ok: true });
    }
    if (route === 'arena/rivals' && request.method === 'GET') {
      const rows = (await db.prepare('SELECT * FROM arena WHERE name != ? AND team IS NOT NULL ORDER BY ABS(rating - ?) LIMIT 8').bind(me.name, mine.rating).all()).results || [];
      for (let i = rows.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [rows[i], rows[j]] = [rows[j], rows[i]]; }
      return json({ ok: true, rivals: rows.slice(0, 3).map(pub) });
    }
    if (route === 'arena/player' && request.method === 'GET') {
      const who = cleanName(new URL(request.url).searchParams.get('name'));
      const r = await db.prepare('SELECT * FROM arena WHERE name = ? AND team IS NOT NULL').bind(who).first();
      if (!r) return json({ error: 'Ese jugador aún no tiene equipo en la arena.' }, 404);
      return json({ ok: true, player: pub(r) });
    }
    if (route === 'arena/ranking' && request.method === 'GET') {
      const rows = (await db.prepare('SELECT * FROM arena WHERE team IS NOT NULL ORDER BY rating DESC LIMIT 20').all()).results || [];
      return json({ ok: true, ranking: rows.map(r => ({ name: r.name, rating: r.rating, wins: r.wins, losses: r.losses })) });
    }
    if (route === 'arena/result' && request.method === 'POST') {
      const opp = cleanName(body.opp), win = !!body.win;
      const o = await db.prepare('SELECT * FROM arena WHERE name = ?').bind(opp).first();
      if (!o || opp === me.name) return json({ error: 'Rival no encontrado.' }, 404);
      const recent = await db.prepare('SELECT COUNT(*) AS n FROM arena_fights WHERE name = ? AND opp = ? AND at > ?').bind(me.name, opp, now - 86400000).first();
      const counts = (recent ? recent.n : 0) < 3;   // contra el mismo rival, solo 3 combates al día cuentan
      const exp = 1 / (1 + Math.pow(10, (o.rating - mine.rating) / 400));
      const d = counts ? Math.round(32 * ((win ? 1 : 0) - exp)) : 0;
      const dOpp = counts ? -Math.round(d * 0.5) : 0;
      const today = new Date(now).toISOString().slice(0, 10);
      let rewards = mine.day === today ? mine.day_rewards : 0; let ecos = 0;
      if (win && counts && rewards < 5) { ecos = 25; rewards++; }
      await db.prepare('UPDATE arena SET rating = MAX(0, rating + ?), wins = wins + ?, losses = losses + ?, day = ?, day_rewards = ? WHERE name = ?').bind(d, win ? 1 : 0, win ? 0 : 1, today, rewards, me.name).run();
      await db.prepare('UPDATE arena SET rating = MAX(0, rating + ?), defw = defw + ?, defl = defl + ? WHERE name = ?').bind(dOpp, win ? 0 : 1, win ? 1 : 0, opp).run();
      await db.prepare('INSERT INTO arena_fights (name, opp, win, at) VALUES (?, ?, ?, ?)').bind(me.name, opp, win ? 1 : 0, now).run();
      return json({ ok: true, delta: d, rating: Math.max(0, mine.rating + d), ecos, counted: counts, rewardsLeft: 5 - rewards });
    }
    return json({ error: 'No encontrado' }, 404);
  }
  if (route === 'logout' && request.method === 'POST') {
    const tok = (request.headers.get('authorization') || '').slice(7);
    await db.prepare('DELETE FROM sessions WHERE token = ?').bind(tok).run();
    return json({ ok: true });
  }
  return json({ error: 'No encontrado' }, 404);
}
