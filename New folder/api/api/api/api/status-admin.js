const requestsStore = globalThis.__aviAdminRequests || (globalThis.__aviAdminRequests = new Map());

export default function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).json({ ok: false, error: "Method not allowed" });
  }

  const { id } = req.query || {};
  if (!id || typeof id !== "string") {
    return res.status(400).json({ ok: false, error: "Missing request id" });
  }

  const entry = requestsStore.get(id);
  if (!entry) {
    return res.status(404).json({ ok: false, status: "not_found" });
  }

  if (Date.now() > entry.expiresAt && entry.status === "pending") {
    entry.status = "expired";
    requestsStore.set(id, entry);
  }

  return res.status(200).json({
    ok: true,
    status: entry.status,
    expiresAt: entry.expiresAt
  });
}