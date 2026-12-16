// Demandes de devis du site, avec protection anti-robot en plusieurs couches :
// 1. preuve de calcul invisible (le navigateur résout un petit calcul avant l'envoi, signé par le serveur)
// 2. délai minimum entre l'ouverture du formulaire et l'envoi, et jeton valable 20 minutes
// 3. jeton utilisable une seule fois
// 4. champ piège invisible et contrôle de l'origine
// 5. filtres de contenu (liens, texte suspect)
// 6. au plus 5 envois par adresse IP toutes les 10 minutes (et une règle de pare-feu Vercel peut s'y ajouter)
// E-mail via Resend si RESEND_API_KEY et DEVIS_TO sont définies sur Vercel, sinon journaux Vercel.
const crypto = require("crypto");
const clean = (v, n) => (typeof v === "string" ? v.trim().slice(0, n) : "");
const BESOINS = { plaques: "Plaques NFC", site: "Site internet", pack: "Pack plaques + site", autre: "Autre" };
const SECRET = () => process.env.DEVIS_SECRET || process.env.RESEND_API_KEY || "";
const MAXN = 150000, MIN_MS = 3000, MAX_MS = 20 * 60 * 1000;
const sha = s => crypto.createHash("sha256").update(s).digest("hex");
const sign = s => crypto.createHmac("sha256", SECRET()).update(s).digest("hex");
const same = (a, b) => typeof a === "string" && typeof b === "string" && a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const used = new Map(); // jetons déjà utilisés (par instance du serveur)
const hits = new Map(); // envois récents par adresse IP (par instance du serveur)
const tooMany = ip => { const now = Date.now(), t = (hits.get(ip) || []).filter(x => now - x < 10 * 60 * 1000); t.push(now); hits.set(ip, t); if (hits.size > 5000) hits.clear(); return t.length > 5; };
const BOT = { error: "La vérification anti-robot a échoué. Rechargez la page et réessayez." };

function checkPow(p) {
  if (!p || typeof p.salt !== "string" || typeof p.signature !== "string" || !Number.isInteger(p.number)) return false;
  if (p.number < 0 || p.number > MAXN || p.salt.length > 80) return false;
  const issued = Number(p.salt.split(".")[0]), age = Date.now() - issued;
  if (!(age >= MIN_MS && age <= MAX_MS)) return false;
  if (!same(sign(sha(p.salt + p.number) + p.salt), p.signature)) return false;
  if (used.has(p.signature)) return false;
  used.set(p.signature, Date.now());
  for (const [k, t] of used) if (Date.now() - t > MAX_MS) used.delete(k);
  return true;
}

module.exports = async (req, res) => {
  res.setHeader("cache-control", "no-store");
  const origin = req.headers.origin;
  if (origin && origin.split("//")[1] !== req.headers.host) return res.status(403).json({ error: "Origine refusée." });
  if (!SECRET()) return res.status(503).json({ error: "Service indisponible." });

  // Le formulaire demande un défi à résoudre
  if (req.method === "GET") {
    const salt = Date.now() + "." + crypto.randomBytes(12).toString("hex");
    const number = crypto.randomInt(0, MAXN + 1);
    const challenge = sha(salt + number);
    return res.status(200).json({ algorithm: "SHA-256", salt, challenge, maxnumber: MAXN, signature: sign(challenge + salt) });
  }
  if (req.method !== "POST") return res.status(405).json({ error: "method" });

  const ip = String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "").split(",")[0].trim();
  if (tooMany(ip)) return res.status(429).json({ error: "Trop de demandes envoyées. Réessayez dans quelques minutes." });
  const b = req.body || {};
  if (b.site_web) return res.status(200).json({ ref: "DV-OK" }); // champ piège rempli : robot, on ne fait rien
  if (!checkPow(b.pow)) return res.status(400).json(BOT);
  const d = {
    besoin: BESOINS[b.besoin] || "Autre",
    nom: clean(b.nom, 80), commerce: clean(b.commerce, 100), adresse: clean(b.adresse, 200),
    email: clean(b.email, 120), tel: clean(b.tel, 30), message: clean(b.message, 1500)
  };
  if (!d.nom || !d.commerce || d.adresse.length < 6) return res.status(400).json({ error: "Nom, commerce et adresse sont obligatoires." });
  if (!d.email && !d.tel) return res.status(400).json({ error: "Laissez un e-mail ou un téléphone." });
  if (d.email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(d.email)) return res.status(400).json({ error: "Adresse e-mail invalide." });
  if (d.tel && d.tel.replace(/\D/g, "").length < 9) return res.status(400).json({ error: "Numéro de téléphone incomplet." });
  if (!b.accord) return res.status(400).json({ error: "Accord de contact manquant." });
  // Filtres de contenu : les robots de spam glissent des liens et du code
  const links = (d.message.match(/https?:\/\/|www\./gi) || []).length;
  if (links > 1 || /https?:\/\/|www\.|<[a-z/!]/i.test(d.nom + d.commerce + d.adresse + d.tel) || /<\s*(a|script|iframe)\b|\[url=/i.test(d.message))
    return res.status(400).json({ error: "Votre message contient des liens ou du code. Retirez-les et réessayez." });

  const ref = "DV-" + Date.now().toString(36).slice(-4).toUpperCase() + crypto.randomBytes(1).toString("hex").toUpperCase();
  const maps = "https://www.google.com/maps/search/?api=1&query=" + encodeURIComponent(d.adresse);
  const text = [
    `Nouvelle demande de devis ${ref}`, "",
    `Besoin : ${d.besoin}`, `Nom : ${d.nom}`, `Commerce : ${d.commerce}`, `Adresse : ${d.adresse}`, `Carte : ${maps}`,
    `E-mail : ${d.email || "-"}`, `Téléphone : ${d.tel || "-"}`, "", "Projet :", d.message || "-"
  ].join("\n");

  const key = process.env.RESEND_API_KEY, to = process.env.DEVIS_TO;
  if (!key || !to) { console.log(text); return res.status(200).json({ ref }); }
  try {
    const r = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer " + key },
      body: JSON.stringify({
        from: process.env.DEVIS_FROM || "VYNKONFC <onboarding@resend.dev>",
        to: [to], subject: `Devis ${ref} · ${d.commerce} (${d.besoin})`, text,
        reply_to: d.email || undefined
      })
    });
    if (!r.ok) { console.error("Resend", r.status, await r.text()); console.log(text); return res.status(502).json({ error: "L’envoi n’a pas abouti. Réessayez dans un instant." }); }
    return res.status(200).json({ ref });
  } catch (e) {
    console.log(text);
    return res.status(502).json({ error: "L’envoi n’a pas abouti. Réessayez dans un instant." });
  }
};
