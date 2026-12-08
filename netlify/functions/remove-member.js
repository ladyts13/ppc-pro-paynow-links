// Removes (or checks) a PPC Pro Pay Now calculator member in Netlify Identity.
// Used by Tee/Claude when someone should not have access (for example, they never paid).
// Security: the caller must send the shared secret in the "x-invite-secret" header
// (same secret as invite-member, stored only in the Netlify variable INVITE_SECRET).
//
// POST body examples:
//   {"email":"name@example.com","action":"check"}   -> tells you if the person exists. Changes nothing.
//   {"email":"name@example.com","action":"remove"}  -> deletes that one account.
//   {"action":"audit","paid":"a@x.com,b@y.com","ignore":"owner@x.com"}
//        -> reads every member and returns who has app access but is NOT in the paid list.
//        Changes nothing. Used by the weekly check in Make.
// If "action" is left out, it defaults to "check" so nothing is deleted by accident.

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

async function findUser(identity, email) {
  const perPage = 100;
  for (let page = 1; page <= 50; page++) {
    const res = await fetch(`${identity.url}/admin/users?page=${page}&per_page=${perPage}`, {
      headers: { Authorization: `Bearer ${identity.token}` },
    });
    if (!res.ok) {
      const detail = (await res.text()).slice(0, 300);
      const err = new Error("Could not read the member list");
      err.identityStatus = res.status;
      err.detail = detail;
      throw err;
    }
    const data = await res.json();
    const users = Array.isArray(data) ? data : data.users || [];
    const hit = users.find((u) => String(u.email || "").toLowerCase() === email);
    if (hit) return hit;
    if (users.length < perPage) return null;
  }
  return null;
}

async function listAllUsers(identity) {
  const perPage = 100;
  const all = [];
  for (let page = 1; page <= 50; page++) {
    const res = await fetch(`${identity.url}/admin/users?page=${page}&per_page=${perPage}`, {
      headers: { Authorization: `Bearer ${identity.token}` },
    });
    if (!res.ok) {
      const err = new Error("Could not read the member list");
      err.identityStatus = res.status;
      err.detail = (await res.text()).slice(0, 300);
      throw err;
    }
    const data = await res.json();
    const users = Array.isArray(data) ? data : data.users || [];
    all.push(...users);
    if (users.length < perPage) break;
  }
  return all;
}

function splitList(v) {
  return String(v || "")
    .split(/[,;\s]+/)
    .map((x) => x.trim().toLowerCase())
    .filter(Boolean);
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
  let action = "check";
  let body = {};
  try {
    body = JSON.parse(event.body || "{}");
    email = String(body.email || "").trim().toLowerCase();
    action = String(body.action || "check").trim().toLowerCase();
  } catch (e) {
    return json(400, { status: "error", message: "Body must be JSON like {\"email\":\"name@example.com\",\"action\":\"check\"}" });
  }
  if (action !== "check" && action !== "remove" && action !== "audit") {
    return json(400, { status: "error", message: "action must be \"check\", \"remove\" or \"audit\"" });
  }
  if (action !== "audit" && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return json(400, { status: "error", message: "Missing or invalid email", email });
  }

  const identity = context.clientContext && context.clientContext.identity;
  if (!identity || !identity.url || !identity.token) {
    return json(500, { status: "error", message: "Netlify Identity is not available to this function" });
  }

  if (action === "audit") {
    const paid = new Set(splitList(body.paid));
    const ignore = new Set(splitList(body.ignore));
    if (paid.size === 0) {
      // Safety: an empty paid list would flag everyone, so refuse instead of crying wolf.
      return json(400, { status: "error", message: "The paid list was empty, so the check was not run" });
    }
    let users;
    try {
      users = await listAllUsers(identity);
    } catch (e) {
      return json(502, { status: "error", message: e.message, identityStatus: e.identityStatus, detail: e.detail });
    }
    const members = users.filter((u) => u.email && !ignore.has(String(u.email).toLowerCase()));
    const flagged = members
      .filter((u) => !paid.has(String(u.email).toLowerCase()))
      .map((u) => ({
        email: String(u.email).toLowerCase(),
        created_at: u.created_at || null,
        accepted_invite: Boolean(u.confirmed_at),
      }));
    const esc = (t) => String(t).replace(/&/g, "&amp;").replace(/</g, "&lt;");
    const fmt = (d) => (d ? new Date(d).toISOString().slice(0, 10) : "unknown");
    const rows = flagged
      .map((f) => `<li>${esc(f.email)} (added ${fmt(f.created_at)}, ${f.accepted_invite ? "has logged in" : "invite not accepted yet"})</li>`)
      .join("");
    const report = flagged.length
      ? `<p><strong>${flagged.length} of ${members.length} people in the app are not on an active Stripe subscription.</strong> Review each one. Free trials and one time buyers will show up here too.</p><ul>${rows}</ul>`
      : `<p><strong>All clear.</strong> All ${members.length} people in the app match an active Stripe subscription.</p>`;
    return json(200, { status: "audited", total_members: members.length, flagged_count: flagged.length, flagged, report });
  }

  let user;
  try {
    user = await findUser(identity, email);
  } catch (e) {
    return json(502, { status: "error", message: e.message, email, identityStatus: e.identityStatus, detail: e.detail });
  }

  if (!user) {
    return json(200, { status: "not_found", email });
  }

  const info = {
    email,
    created_at: user.created_at || null,
    confirmed: Boolean(user.confirmed_at),
    invited: Boolean(user.invited_at),
  };

  if (action === "check") {
    return json(200, { status: "found", ...info });
  }

  const del = await fetch(`${identity.url}/admin/users/${user.id}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${identity.token}` },
  });
  if (del.ok) {
    return json(200, { status: "removed", ...info });
  }
  const detail = (await del.text()).slice(0, 300);
  return json(502, { status: "error", message: "Netlify Identity refused the removal", email, identityStatus: del.status, detail });
};
