// Invites a paying customer into the PPC Pro Pay Now calculator (Netlify Identity).
// Called by Make after a Stripe purchase.
// Security: the caller must send the shared secret in the "x-invite-secret" header.
// The secret lives only in the Netlify environment variable INVITE_SECRET.

const crypto = require("crypto");

function json(statusCode, body) {
  return {
    statusCode,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  };
}

function secretMatches(given, expected) {
  const a = Buffer.from(String(given || ""));
  const b = Buffer.from(String(expected || ""));
  if (a.length !== b.length || b.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}

exports.handler = async (event, context) => {
  if (event.httpMethod !== "POST") {
    return json(405, { status: "error", message: "Use POST" });
  }

  const expected = process.env.INVITE_SECRET;
  if (!expected) {
    return json(500, { status: "error", message: "INVITE_SECRET is not set on this site" });
  }

  const given = event.headers["x-invite-secret"] || event.headers["X-Invite-Secret"];
  if (!secretMatches(given, expected)) {
    return json(401, { status: "error", message: "Not authorized" });
  }

  let email = "";
  try {
    email = String(JSON.parse(event.body || "{}").email || "").trim().toLowerCase();
  } catch (e) {
    return json(400, { status: "error", message: "Body must be JSON like {\"email\":\"name@example.com\"}" });
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return json(400, { status: "error", message: "Missing or invalid email", email });
  }

  const identity = context.clientContext && context.clientContext.identity;
  if (!identity || !identity.url || !identity.token) {
    return json(500, { status: "error", message: "Netlify Identity is not available to this function" });
  }

  const res = await fetch(`${identity.url}/invite`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${identity.token}`,
    },
    body: JSON.stringify({ email }),
  });

  const text = await res.text();

  if (res.ok) {
    return json(200, { status: "invited", email });
  }

  // Repeat buyer: they already have an account, so nothing to do.
  if (res.status >= 400 && res.status < 500 && /already/i.test(text)) {
    return json(200, { status: "already_member", email });
  }

  return json(502, { status: "error", message: "Netlify Identity refused the invite", email, identityStatus: res.status, detail: text.slice(0, 300) });
};
