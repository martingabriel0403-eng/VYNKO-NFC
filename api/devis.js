// Demandes de devis du site.
// Si RESEND_API_KEY et DEVIS_TO sont définies sur Vercel, chaque demande est envoyée par e-mail.
// Sinon, elle est seulement écrite dans les journaux Vercel (onglet Logs du projet).
const clean = (v, n) => (typeof v === "string" ? v.trim().slice(0, n) : "");
const BESOINS = { plaques: "Plaques NFC", site: "Site internet", pack: "Pack plaques + site", autre: "Autre" };

module.exports = async (req, res) => {
  if (req.method !== "POST") return res.status(405).json({ error: "method" });
  const origin = req.headers.origin;
  if (origin && origin.split("//")[1] !== req.headers.host) return res.status(403).json({ error: "Origine refusée." });
  const b = req.body || {};
  if (b.site_web) return res.status(200).json({ ref: "DV-OK" }); // robot : on ne fait rien
  const d = {
    besoin: BESOINS[b.besoin] || "Autre",
    nom: clean(b.nom, 80), commerce: clean(b.commerce, 100), adresse: clean(b.adresse, 200),
    email: clean(b.email, 120), tel: clean(b.tel, 30), message: clean(b.message, 1500)
  };
  if (!d.nom || !d.commerce || d.adresse.length < 6) return res.status(400).json({ error: "Nom, commerce et adresse sont obligatoires." });
  if (!d.email && !d.tel) return res.status(400).json({ error: "Laissez un e-mail ou un téléphone." });
  if (d.email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(d.email)) return res.status(400).json({ error: "Adresse e-mail invalide." });
  if (!b.accord) return res.status(400).json({ error: "Accord de contact manquant." });

  const ref = "DV-" + Date.now().toString(36).slice(-4).toUpperCase() + Math.random().toString(36).slice(2, 4).toUpperCase();
  const maps = "https://www.google.com/maps/search/?api=1&query=" + encodeURIComponent(d.adresse);
  const text = [
    `Nouvelle demande de devis ${ref}`, "",
    `Besoin : ${d.besoin}`, `Nom : ${d.nom}`, `Commerce : ${d.commerce}`, `Adresse : ${d.adresse}`, `Carte : ${maps}`,
    `E-mail : ${d.email || "-"}`, `Téléphone : ${d.tel || "-"}`, "", "Projet :", d.message || "-"
  ].join("\n");

  const key = process.env.RESEND_API_KEY, to = process.env.DEVIS_TO;
  if (!key || !to) {
    console.log(text); // en attendant la configuration de l'e-mail
    return res.status(200).json({ ref });
  }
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
