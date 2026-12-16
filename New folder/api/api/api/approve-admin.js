import crypto from "crypto";

const requestsStore = globalThis.__aviAdminRequests || (globalThis.__aviAdminRequests = new Map());

function signPayload(payloadB64, secret) {
  return crypto.createHmac("sha256", secret).update(payloadB64).digest("base64url");
}

function renderHtml(title, message, accentColor) {
  return `<!DOCTYPE html>
<html lang="cs">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${title}</title>
  <style>
    body { margin:0; font-family: system-ui, -apple-system, sans-serif; background:#060a12; color:#f8fafc; display:flex; align-items:center; justify-content:center; min-height:100vh; padding:20px; }
    .card { max-width:420px; width:100%; background:#0f172a; border:1px solid #1e293b; border-radius:16px; padding:28px; text-align:center; }
    .badge { display:inline-block; padding:6px 12px; border-radius:999px; font-size:12px; font-weight:700; background:${accentColor}22; color:${accentColor}; border:1px solid ${accentColor}55; margin-bottom:14px; }
    h1 { margin:0 0 10px; font-size:22px; }
    p { margin:0; color:#94a3b8; font-size:14px; line-height:1.5; }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">AVI SECURITY</div>
    <h1>${title}</h1>
    <p>${message}</p>
  </div>
</body>
</html>`;
}

export default function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).send("Method not allowed");
  }

  const approvalSecret = process.env.ADMIN_APPROVAL_SECRET;
  const { id, decision, exp, sig } = req.query || {};

  if (!approvalSecret || !id || !decision || !exp || !sig) {
    return res.status(400).send(renderHtml("Neplatný požadavek", "Chybí některý z parametrů schválení.", "#f87171"));
  }

  if (decision !== "approved" && decision !== "denied") {
    return res.status(400).send(renderHtml("Neplatná volba", "Akce může být pouze schválení nebo zamítnutí.", "#f87171"));
  }

  const expNum = Number(exp);
  if (!Number.isFinite(expNum) || Date.now() > expNum) {
    return res.status(410).send(renderHtml("Platnost vypršela", "Tento schvalovací odkaz už není platný.", "#fbbf24"));
  }

  const payloadB64 = Buffer.from(JSON.stringify({ requestId: id, decision, exp: expNum })).toString("base64url");
  const expectedSig = signPayload(payloadB64, approvalSecret);

  const sigBuf = Buffer.from(String(sig));
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return res.status(403).send(renderHtml("Neplatný podpis", "Ověření podpisu odkazu selhalo.", "#f87171"));
  }

  const entry = requestsStore.get(String(id));
  if (!entry) {
    return res.status(404).send(renderHtml("Žádost nenalezena", "Požadavek neexistuje nebo už vypršel.", "#fbbf24"));
  }

  entry.status = decision;
  entry.decidedAt = Date.now();
  requestsStore.set(String(id), entry);

  if (decision === "approved") {
    return res.status(200).send(
      renderHtml("Přihlášení povoleno", "Schválil jsi přístup pro admin účet. Můžeš se vrátit do aplikace AVI.", "#34d399")
    );
  }

  return res.status(200).send(
    renderHtml("Přihlášení zamítnuto", "Požadavek na admin přístup byl zamítnut.", "#f87171")
  );
}