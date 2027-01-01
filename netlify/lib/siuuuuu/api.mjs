import { createHash, timingSafeEqual } from "node:crypto";

// One encrypted calendar with two passwords: "edit" can change it, "view" can
// only read it. The browser derives an access token and a wrapping key from the
// password; the server sees only tokens, wrapped keys and ciphertext.
const MAX_BODY = 1_000_000;
const TOKEN = /^[A-Za-z0-9+/]{43}=$/;
const SALT = /^[A-Za-z0-9+/]{22}==$/;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;

const json = (status, body) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
const hash = (token) => createHash("sha256").update(token).digest("hex");
const isToken = (v) => typeof v === "string" && TOKEN.test(v);
const isBase64 = (v, max) => typeof v === "string" && v.length <= max && BASE64.test(v);

function roleOf(vault, token) {
  if (!vault || !isToken(token)) return null;
  const given = Buffer.from(hash(token));
  for (const role of ["edit", "view"]) {
    if (vault[role] && timingSafeEqual(given, Buffer.from(vault[role].tokenHash))) return role;
  }
  return null;
}

export async function handle(req, store) {
  const vault = await store.get();
  const token = (req.headers.get("authorization") || "").replace(/^Bearer /, "");
  const role = roleOf(vault, token);

  if (req.method === "GET") {
    if (!vault) return json(200, { exists: false });
    if (!token) return json(200, { exists: true, salt: vault.salt });
    if (!role) return json(401, { error: "password" });
    return json(200, {
      exists: true,
      salt: vault.salt,
      role,
      wrapped: vault[role].wrapped,
      version: vault.version,
      blob: vault.blob,
      ...(role === "edit" && { hasViewer: !!vault.view }),
    });
  }

  if (req.method !== "PUT") return json(405, { error: "method" });
  if (vault && !role) return json(401, { error: "password" });
  if (vault && role !== "edit") return json(403, { error: "read-only" });

  const text = await req.text();
  if (text.length > MAX_BODY) return json(413, { error: "size" });
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    return json(400, { error: "json" });
  }
  if (!body || typeof body !== "object") return json(400, { error: "json" });
  if (body.version !== (vault?.version ?? 0)) return json(409, { error: "version" });

  let next;
  if (!vault) {
    if (!isToken(token) || !SALT.test(body.salt) || !isBase64(body.wrapped, 200) || !isBase64(body.blob, MAX_BODY))
      return json(400, { error: "create" });
    next = { salt: body.salt, blob: body.blob, edit: { tokenHash: hash(token), wrapped: body.wrapped }, view: null };
  } else if ("view" in body) {
    // Set, replace or (null) switch off the view-only password.
    if (body.view === null) next = { ...vault, view: null };
    else if (isToken(body.view?.token) && body.view.token !== token && isBase64(body.view.wrapped, 200))
      next = { ...vault, view: { tokenHash: hash(body.view.token), wrapped: body.view.wrapped } };
    else return json(400, { error: "view" });
  } else {
    if (!isBase64(body.blob, MAX_BODY)) return json(400, { error: "blob" });
    next = { ...vault, blob: body.blob };
  }
  next.version = body.version + 1;
  await store.set(next);
  return json(200, { version: next.version });
}
