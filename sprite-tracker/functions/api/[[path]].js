// The website's server. Needs a D1 database bound as DB and a secret called SQUAD_CODE.
const SIG_LENGTH = 24 * 24 * 3;
const enc = new TextEncoder();
const reply = (data, status = 200) => new Response(JSON.stringify(data),
  {status, headers: {"Content-Type": "application/json", "Cache-Control": "no-store"}});
const fail = (message, status = 400) => reply({error: message}, status);
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
const random = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha = async text => hex(await crypto.subtle.digest("SHA-256", enc.encode(text)));

async function hashPassword(password, salt){
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits(
    {name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations: 20000}, key, 256));
}

// Creates the tables the first time, so there is no SQL to run by hand
const setup = db => db.batch([
  "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT UNIQUE COLLATE NOCASE, salt TEXT, hash TEXT, fails INTEGER DEFAULT 0, locked INTEGER DEFAULT 0)",
  "CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user INTEGER)",
  "CREATE TABLE IF NOT EXISTS owned (user INTEGER, sprite TEXT, PRIMARY KEY (user, sprite))",
  "CREATE TABLE IF NOT EXISTS refs (id INTEGER PRIMARY KEY, sprite TEXT, sig TEXT)",
].map(q => db.prepare(q)));

async function spriteList(env, request){
  const res = await env.ASSETS.fetch(new URL("/sprites.txt", request.url));
  return [...new Set((await res.text()).split("\n").map(l => l.trim()).filter(l => l && !l.startsWith("#")))];
}

async function login(env, data){
  const db = env.DB;
  const name = String(data.name ?? "").trim(), password = String(data.password ?? "");
  if (String(data.code ?? "") !== env.SQUAD_CODE) return fail("Wrong squad code.", 403);
  if (name.length < 2 || name.length > 24) return fail("Name must be 2 to 24 characters.");
  if (password.length < 8 || password.length > 100) return fail("Password must be at least 8 characters.");
  let user = await db.prepare("SELECT * FROM users WHERE name = ?").bind(name).first();
  if (!user){
    if (!data.create) return fail("No account with that name. Tap Create account.", 404);
    const salt = random(16);
    await db.prepare("INSERT INTO users (name, salt, hash) VALUES (?, ?, ?)")
      .bind(name, salt, await hashPassword(password, salt)).run();
    user = await db.prepare("SELECT * FROM users WHERE name = ?").bind(name).first();
  } else {
    if (data.create) return fail("That name is taken. Tap Log in if it's yours.", 409);
    if (user.locked > Date.now()) return fail("Too many wrong tries. Wait 15 minutes.", 429);
    if (await hashPassword(password, user.salt) !== user.hash){
      const fails = user.fails + 1;
      await db.prepare("UPDATE users SET fails = ?, locked = ? WHERE id = ?")
        .bind(fails % 5, fails >= 5 ? Date.now() + 15 * 60000 : 0, user.id).run();
      return fail("Wrong password.", 403);
    }
    await db.prepare("UPDATE users SET fails = 0 WHERE id = ?").bind(user.id).run();
  }
  const token = random(24);
  await db.prepare("INSERT INTO sessions VALUES (?, ?)").bind(await sha(token), user.id).run();
  return reply({token});
}

export async function onRequest({request, env}){
  if (!env.DB) return fail("Setup: add a D1 database binding called DB, then redeploy.", 500);
  if (!env.SQUAD_CODE) return fail("Setup: add a secret called SQUAD_CODE, then redeploy.", 500);
  await setup(env.DB);
  const db = env.DB, route = request.method + " " + new URL(request.url).pathname;
  let data = {};
  if (request.method === "POST"){
    const text = await request.text();
    if (text.length > 600000) return fail("Too much data.", 413);
    try { data = JSON.parse(text) || {} } catch { return fail("Bad request.") }
  }
  if (route === "POST /api/login") return login(env, data);

  const token = (request.headers.get("Authorization") || "").replace("Bearer ", "");
  const hashed = await sha(token);
  const me = await db.prepare("SELECT user FROM sessions WHERE token = ?").bind(hashed).first();
  if (!me) return fail("Please log in.", 401);

  if (route === "POST /api/logout"){
    await db.prepare("DELETE FROM sessions WHERE token = ?").bind(hashed).run();
    return reply({ok: true});
  }
  const sprites = await spriteList(env, request), valid = new Set(sprites);

  if (route === "GET /api/state"){
    const users = (await db.prepare("SELECT id, name FROM users").all()).results;
    const owned = (await db.prepare("SELECT user, sprite FROM owned").all()).results;
    const refs = (await db.prepare("SELECT sprite, sig FROM refs").all()).results;
    const players = users.map(u => {
      const have = new Set(owned.filter(o => o.user === u.id).map(o => o.sprite));
      return {name: u.name, me: u.id === me.user, owned: sprites.filter(s => have.has(s))};
    }).sort((a, b) => b.owned.length - a.owned.length || a.name.localeCompare(b.name));
    return reply({sprites, players, refs: refs.map(r => ({sprite: r.sprite, sig: JSON.parse(r.sig)}))});
  }
  if (route === "POST /api/owned"){
    const pick = list => (Array.isArray(list) ? list : []).filter(s => valid.has(s)).slice(0, 200);
    const queries = [
      ...pick(data.add).map(s => db.prepare("INSERT OR IGNORE INTO owned VALUES (?, ?)").bind(me.user, s)),
      ...pick(data.remove).map(s => db.prepare("DELETE FROM owned WHERE user = ? AND sprite = ?").bind(me.user, s)),
    ];
    if (queries.length) await db.batch(queries);
    return reply({ok: true});
  }
  if (route === "POST /api/refs"){
    // Small batches keep within the free plan's per-request database limit
    for (const item of (Array.isArray(data.items) ? data.items : []).slice(0, 10)){
      const {sprite, sig} = item || {};
      if (!valid.has(sprite) || !Array.isArray(sig) || sig.length !== SIG_LENGTH) continue;
      if (!sig.every(v => Number.isInteger(v) && v >= 0 && v <= 255)) continue;
      const json = JSON.stringify(sig);
      await db.batch([
        db.prepare("DELETE FROM refs WHERE sig = ?").bind(json),
        db.prepare("INSERT INTO refs (sprite, sig) VALUES (?, ?)").bind(sprite, json),
        db.prepare("DELETE FROM refs WHERE sprite = ?1 AND id NOT IN (SELECT id FROM refs WHERE sprite = ?1 ORDER BY id DESC LIMIT 4)").bind(sprite),
      ]);
    }
    return reply({ok: true});
  }
  return fail("Not found.", 404);
}
