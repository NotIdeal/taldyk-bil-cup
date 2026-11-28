import { createHash, createHmac, timingSafeEqual } from "node:crypto";

const b64url = (buf) => Buffer.from(buf).toString("base64url");

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
}

// Checks data from the Telegram Login Widget.
// https://core.telegram.org/widgets/login#checking-authorization
export function verifyTelegramAuth(data, botToken, maxAgeSec = 86400) {
  if (!data || typeof data !== "object" || Array.isArray(data)) return null;
  const { hash, ...fields } = data;
  if (typeof hash !== "string" || !fields.id || !fields.auth_date) return null;

  const checkString = Object.keys(fields)
    .filter((k) => fields[k] !== undefined && fields[k] !== null)
    .sort()
    .map((k) => `${k}=${fields[k]}`)
    .join("\n");
  const secret = createHash("sha256").update(botToken).digest();
  const expected = createHmac("sha256", secret).update(checkString).digest("hex");
  if (!safeEqual(expected, hash)) return null;

  const age = Math.floor(Date.now() / 1000) - Number(fields.auth_date);
  if (!Number.isFinite(age) || age > maxAgeSec) return null;

  return {
    id: Number(fields.id),
    username: fields.username ? String(fields.username) : null,
    firstName: fields.first_name ? String(fields.first_name) : "",
    lastName: fields.last_name ? String(fields.last_name) : "",
  };
}

export function signSession(user, secret, ttlSec = 30 * 86400) {
  const payload = b64url(JSON.stringify({ ...user, exp: Math.floor(Date.now() / 1000) + ttlSec }));
  const sig = b64url(createHmac("sha256", secret).update(payload).digest());
  return `${payload}.${sig}`;
}

export function readSession(token, secret) {
  if (!token || typeof token !== "string") return null;
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;
  const expected = b64url(createHmac("sha256", secret).update(payload).digest());
  if (!safeEqual(expected, sig)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!data.exp || data.exp < Date.now() / 1000) return null;
    const { exp, ...user } = data;
    return user;
  } catch {
    return null;
  }
}

export function checkBearer(req, token) {
  if (!token) return false;
  const header = req.headers.get("authorization") || "";
  const given = header.startsWith("Bearer ") ? header.slice(7) : "";
  return given.length > 0 && safeEqual(given, token);
}
