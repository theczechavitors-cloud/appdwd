import crypto from "crypto";

const requestsStore = globalThis.__aviAdminRequests || (globalThis.__aviAdminRequests = new Map());

function signPayload(payloadB64, secret) {
  return crypto.createHmac("sha256", secret).update(payloadB64).digest("base64url");
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false, error: "Method not allowed" });
  }

  try {
    const { code, account = "admin 324" } = req.body || {};
    const adminCode = process.env.ADMIN_CODE;
    const approvalEmail = process.env.ADMIN_APPROVAL_EMAIL;
    const approvalSecret = process.env.ADMIN_APPROVAL_SECRET;

    if (!adminCode || !approvalEmail || !approvalSecret) {
      return res.status(500).json({ ok: false, error: "Server auth env variables missing" });
    }

    if (typeof code !== "string" || code.trim() !== adminCode) {
      return res.status(401).json({ ok: false, error: "Invalid code" });
    }

    const requestId = crypto.randomUUID();
    const expiresAt = Date.now() + 5 * 60 * 1000; // platnost 5 minut

    requestsStore.set(requestId, {
      requestId,
      account,
      status: "pending",
      createdAt: Date.now(),
      expiresAt,
      ip: req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "unknown",
      userAgent: req.headers["user-agent"] || "unknown"
    });

    const host = req.headers["x-forwarded-host"] || req.headers.host;
    const proto = req.headers["x-forwarded-proto"] || "https";
    const baseUrl = `${proto}://${host}`;

    const approveToken = signPayload(
      Buffer.from(JSON.stringify({ requestId, decision: "approved", exp: expiresAt })).toString("base64url"),
      approvalSecret
    );
    const denyToken = signPayload(
      Buffer.from(JSON.stringify({ requestId, decision: "denied", exp: expiresAt })).toString("base64url"),
      approvalSecret
    );

    const approveUrl = `${baseUrl}/api/approve-admin?id=${encodeURIComponent(requestId)}&decision=approved&exp=${expiresAt}&sig=${approveToken}`;
    const denyUrl = `${baseUrl}/api/approve-admin?id=${encodeURIComponent(requestId)}&decision=denied&exp=${expiresAt}&sig=${denyToken}`;

    // Volitelné odeslání e-mailu přes EmailJS REST API (pokud jsou klíče v Environment Variables)
    const emailjsServiceId = process.env.EMAILJS_SERVICE_ID;
    const emailjsTemplateId = process.env.EMAILJS_TEMPLATE_ID;
    const emailjsPublicKey = process.env.EMAILJS_PUBLIC_KEY;
    const emailjsPrivateKey = process.env.EMAILJS_PRIVATE_KEY;

    let emailSent = false;
    if (emailjsServiceId && emailjsTemplateId && emailjsPublicKey) {
      const payload = {
        service_id: emailjsServiceId,
        template_id: emailjsTemplateId,
        user_id: emailjsPublicKey,
        ...(emailjsPrivateKey ? { accessToken: emailjsPrivateKey } : {}),
        template_params: {
          to_email: approvalEmail,
          to_name: account,
          approve_url: approveUrl,
          deny_url: denyUrl,
          request_id: requestId
        }
      };

      const mailRes = await fetch("https://api.emailjs.com/api/v1.0/email/send", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      emailSent = mailRes.ok;
    }

    return res.status(200).json({
      ok: true,
      requestId,
      expiresAt,
      emailSent
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: "Server error" });
  }
}