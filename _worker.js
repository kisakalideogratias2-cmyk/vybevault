/* VYBEVAULT server (Cloudflare Pages + D1)
   Bindings zinazohitajika: DB (D1 database), ADMIN_PASSWORD (secret) */

const enc = new TextEncoder();
const json = (o, s = 200) => new Response(JSON.stringify(o), {
  status: s, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }
});

async function hmac(key, msg) {
  const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", k, enc.encode(msg));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, "0")).join("");
}
function safeEq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
async function makeToken(env) {
  const exp = Date.now() + 7 * 864e5;
  return exp + "." + await hmac(env.ADMIN_PASSWORD, "vv:" + exp);
}
async function isAdmin(req, env) {
  const h = req.headers.get("Authorization") || "";
  const t = h.startsWith("Bearer ") ? h.slice(7) : "";
  const [exp, sig] = t.split(".");
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  return safeEq(sig, await hmac(env.ADMIN_PASSWORD, "vv:" + exp));
}
const bool = v => (v ? 1 : 0);
const str = (v, max) => String(v ?? "").slice(0, max);

export default {
  async fetch(req, env) {
    const url = new URL(req.url), p = url.pathname, m = req.method;
    if (!p.startsWith("/api/")) return env.ASSETS.fetch(req);   // kurasa za kawaida

    try {
      if (!env.DB || !env.ADMIN_PASSWORD) return json({ error: "config" }, 500);

      /* ---------- UMMA ---------- */
      if (p === "/api/items" && m === "GET") {
        const { results } = await env.DB.prepare(
          "SELECT id,title,description,price,thumb_url,quality,duration,trending,latest,collection FROM videos WHERE published=1 ORDER BY id DESC"
        ).all();
        return json(results);
      }

      if (p === "/api/claim" && m === "POST") {
        const b = await req.json().catch(() => ({}));
        const txn = String(b.txn || ""), video = Number(b.video);
        if (!/^\d{16}$/.test(txn) || !Number.isInteger(video)) return json({ ok: false, reason: "notfound" });
        const v = await env.DB.prepare("SELECT id,price,link FROM videos WHERE id=? AND published=1").bind(video).first();
        if (!v) return json({ ok: false, reason: "novideo" });
        const pay = await env.DB.prepare(
          "SELECT id,amount,claimed_at,(created_at < datetime('now','-24 hours')) AS expired FROM payments WHERE txn_id=?"
        ).bind(txn).first();
        if (!pay) return json({ ok: false, reason: "notfound" });
        if (pay.claimed_at) return json({ ok: false, reason: "used" });
        if (pay.expired) return json({ ok: false, reason: "expired" });
        if (pay.amount < v.price) return json({ ok: false, reason: "amount" });
        const r = await env.DB.prepare(
          "UPDATE payments SET claimed_at=datetime('now'), video_id=? WHERE id=? AND claimed_at IS NULL"
        ).bind(v.id, pay.id).run();
        if (!r.meta.changes) return json({ ok: false, reason: "used" });
        return json({ ok: true, link: v.link });
      }

      /* ---------- ADMIN LOGIN ---------- */
      if (p === "/api/admin/login" && m === "POST") {
        const b = await req.json().catch(() => ({}));
        const a = await hmac("pw", String(b.password || ""));
        const c = await hmac("pw", env.ADMIN_PASSWORD);
        if (!safeEq(a, c)) { await new Promise(r => setTimeout(r, 700)); return json({ error: "bad" }, 401); }
        return json({ token: await makeToken(env) });
      }

      /* ---------- ADMIN (inahitaji token) ---------- */
      if (p.startsWith("/api/admin/")) {
        if (!(await isAdmin(req, env))) return json({ error: "auth" }, 401);

        if (p === "/api/admin/items" && m === "GET") {
          const { results } = await env.DB.prepare("SELECT * FROM videos ORDER BY id DESC").all();
          return json(results);
        }
        if (p === "/api/admin/items" && m === "POST") {
          const b = await req.json().catch(() => ({}));
          const title = str(b.title, 200).trim(), link = str(b.link, 2000).trim(), price = parseInt(b.price, 10);
          if (!title || !link || !Number.isInteger(price) || price < 0) return json({ error: "invalid" }, 400);
          const vals = [title, str(b.description, 2000), price, str(b.thumb_url, 700000), link,
            str(b.quality, 20) || "HD", str(b.duration, 60), bool(b.trending), bool(b.latest), bool(b.collection), bool(b.published)];
          if (b.id) {
            await env.DB.prepare(
              "UPDATE videos SET title=?,description=?,price=?,thumb_url=?,link=?,quality=?,duration=?,trending=?,latest=?,collection=?,published=? WHERE id=?"
            ).bind(...vals, Number(b.id)).run();
          } else {
            await env.DB.prepare(
              "INSERT INTO videos (title,description,price,thumb_url,link,quality,duration,trending,latest,collection,published) VALUES (?,?,?,?,?,?,?,?,?,?,?)"
            ).bind(...vals).run();
          }
          return json({ ok: true });
        }
        const del = p.match(/^\/api\/admin\/items\/(\d+)$/);
        if (del && m === "DELETE") {
          await env.DB.prepare("DELETE FROM videos WHERE id=?").bind(Number(del[1])).run();
          return json({ ok: true });
        }

        if (p === "/api/admin/pays" && m === "GET") {
          const { results } = await env.DB.prepare(
            "SELECT txn_id,amount,created_at,claimed_at FROM payments ORDER BY id DESC LIMIT 200"
          ).all();
          return json(results);
        }
        if (p === "/api/admin/pays" && m === "POST") {
          const b = await req.json().catch(() => ({}));
          const txn = String(b.txn || ""), amount = parseInt(b.amount, 10);
          if (!/^\d{16}$/.test(txn) || !Number.isInteger(amount) || amount < 1) return json({ error: "invalid" }, 400);
          try {
            await env.DB.prepare("INSERT INTO payments (txn_id,amount) VALUES (?,?)").bind(txn, amount).run();
          } catch (e) {
            if (String(e).includes("UNIQUE")) return json({ error: "dup" }, 409);
            throw e;
          }
          return json({ ok: true });
        }
      }
      return json({ error: "notfound" }, 404);
    } catch (e) {
      return json({ error: "server" }, 500);
    }
  }
};
