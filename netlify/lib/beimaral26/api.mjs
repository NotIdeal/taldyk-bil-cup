import { randomBytes } from "node:crypto";
import { verifyTelegramAuth, signSession, readSession, checkBearer } from "./auth.mjs";
import { openStore } from "./store.mjs";

const PREFIX = "/api/beimaral26";
const COOKIE = "b26_session";
const SESSION_TTL = 30 * 86400;
const MAX_MEMBERS = 3;
// Friday, December 18, 12:00 noon, Almaty time (UTC+5). The contest moved from Dec 6 to Dec 20.
const DEFAULT_CLOSES_AT = "2026-12-18T12:00:00+05:00";

const json = (status, body, headers = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
  });

const fail = (status, error) => json(status, { error });

function getCookie(req, name) {
  const raw = req.headers.get("cookie") || "";
  for (const part of raw.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return decodeURIComponent(v.join("="));
  }
  return null;
}

const sessionCookie = (value, maxAge) =>
  `${COOKIE}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;

// Trims, collapses whitespace and drops control characters.
function clean(value, max) {
  if (typeof value !== "string") return "";
  return value.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, max);
}

function validateTeam(body) {
  const errors = {};
  const name = clean(body?.name, 40);
  const organization = clean(body?.organization, 80);
  if (name.length < 2) errors.name = "Enter a team name (2–40 characters).";
  if (organization.length < 2) errors.organization = "Enter your school, university, or company.";

  const rawMembers = Array.isArray(body?.members) ? body.members.slice(0, MAX_MEMBERS) : [];
  const members = rawMembers.map((m) => ({ fullName: clean(m?.fullName, 60) })).filter((m) => m.fullName);
  if (members.length === 0) errors.members = "Add at least one team member.";
  if (members.some((m) => m.fullName.length < 2)) errors.members = "Enter each member's full name.";

  if (typeof body?.onsite !== "boolean") errors.onsite = "Choose onsite or online.";

  return {
    errors,
    team: { name, organization, members, onsite: body?.onsite === true, women: body?.women === true },
  };
}

const publicTeam = (t) => ({
  id: t.id,
  name: t.name,
  organization: t.organization,
  members: t.members.map((m) => m.fullName),
  onsite: t.onsite,
  women: t.women,
  createdAt: t.createdAt,
});

async function allTeams(store) {
  const keys = await store.list("teams/");
  const teams = (await Promise.all(keys.map((k) => store.get(k)))).filter(Boolean);
  return teams.sort((a, b) => a.createdAt.localeCompare(b.createdAt));
}

const escapeHtml = (s) => String(s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]);

export async function sendTelegram(botToken, chatId, html) {
  const res = await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ chat_id: chatId, text: html, parse_mode: "HTML", disable_web_page_preview: true }),
    signal: AbortSignal.timeout(5000),
  });
  const data = await res.json().catch(() => ({}));
  if (!data.ok) throw new Error(data.description || `Telegram HTTP ${res.status}`);
}

// Telegram downloads the picture from photoUrl itself, so it must be a public https address.
export async function sendTelegramPhoto(botToken, chatId, photoUrl, captionHtml) {
  const res = await fetch(`https://api.telegram.org/bot${botToken}/sendPhoto`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ chat_id: chatId, photo: photoUrl, ...(captionHtml ? { caption: captionHtml, parse_mode: "HTML" } : {}) }),
    signal: AbortSignal.timeout(15000),
  });
  const data = await res.json().catch(() => ({}));
  if (!data.ok) throw new Error(data.description || `Telegram HTTP ${res.status}`);
}

// Two to ten pictures arrive as one album; the caption sits on the first one.
export async function sendTelegramAlbum(botToken, chatId, photoUrls, captionHtml) {
  const media = photoUrls.map((url, i) => ({
    type: "photo",
    media: url,
    ...(i === 0 && captionHtml ? { caption: captionHtml, parse_mode: "HTML" } : {}),
  }));
  const res = await fetch(`https://api.telegram.org/bot${botToken}/sendMediaGroup`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ chat_id: chatId, media }),
    signal: AbortSignal.timeout(20000),
  });
  const data = await res.json().catch(() => ({}));
  if (!data.ok) throw new Error(data.description || `Telegram HTTP ${res.status}`);
}

export async function handle(req, env) {
  const url = new URL(req.url);
  const route = url.pathname.slice(PREFIX.length).replace(/\/+$/, "") || "/";
  const configured = Boolean(env.TELEGRAM_BOT_TOKEN && env.SESSION_SECRET && env.TELEGRAM_BOT_NAME);
  // Closes automatically at the deadline. REGISTRATION_OPEN=false closes it early,
  // REGISTRATION_OPEN=true keeps it open past the deadline.
  const closesAt = env.REGISTRATION_CLOSES_AT || DEFAULT_CLOSES_AT;
  const registrationOpen =
    env.REGISTRATION_OPEN === "true" || (env.REGISTRATION_OPEN !== "false" && Date.now() < Date.parse(closesAt));

  try {
    const store = await openStore(env);
    const user = configured ? readSession(getCookie(req, COOKIE), env.SESSION_SECRET) : null;
    const teamKey = user ? `teams/${user.id}` : null;

    switch (`${req.method} ${route}`) {
      case "GET /me": {
        const team = teamKey ? await store.get(teamKey) : null;
        return json(200, {
          configured,
          registrationOpen,
          closesAt,
          botName: configured ? env.TELEGRAM_BOT_NAME : null,
          // The numeric bot id is public; Telegram's login page needs it.
          botId: configured ? env.TELEGRAM_BOT_TOKEN.split(":")[0] : null,
          user,
          team: team ? publicTeam(team) : null,
        });
      }

      case "POST /auth": {
        if (!configured) return fail(503, "Registration isn't set up yet.");
        const body = await req.json().catch(() => null);
        const tgUser = verifyTelegramAuth(body, env.TELEGRAM_BOT_TOKEN);
        if (!tgUser) {
          const age = body?.auth_date ? Math.floor(Date.now() / 1000) - Number(body.auth_date) : null;
          console.warn("telegram auth rejected", { hasHash: Boolean(body?.hash), id: body?.id ?? null, ageSec: age });
          return fail(401, "Telegram sign-in failed. Try again.");
        }
        return json(200, { user: tgUser }, { "set-cookie": sessionCookie(signSession(tgUser, env.SESSION_SECRET, SESSION_TTL), SESSION_TTL) });
      }

      case "POST /logout":
        return json(200, { ok: true }, { "set-cookie": sessionCookie("", 0) });

      case "PUT /team": {
        if (!user) return fail(401, "Sign in with Telegram first.");
        if (!registrationOpen) return fail(403, "Registration is closed.");
        const { errors, team } = validateTeam(await req.json().catch(() => null));
        if (Object.keys(errors).length) return json(400, { error: "Check the highlighted fields.", fields: errors });

        const existing = await store.get(teamKey);
        const lower = team.name.toLowerCase();
        const taken = (await allTeams(store)).some((t) => t.ownerId !== user.id && t.name.toLowerCase() === lower);
        if (taken) return json(409, { error: "That team name is taken. Try another.", fields: { name: "That team name is taken." } });

        const now = new Date().toISOString();
        const saved = {
          id: existing?.id || randomBytes(4).toString("hex"),
          ownerId: user.id,
          owner: user,
          ...team,
          createdAt: existing?.createdAt || now,
          updatedAt: now,
        };
        await store.set(teamKey, saved);

        if (!existing && env.B26_DISABLE_BOT !== "1") {
          const text =
            `<b>Beimaral Cup 2026</b>\n\nYour team <b>${escapeHtml(saved.name)}</b> is registered.\n` +
            `We'll send your contest login here before the contest starts.`;
          await sendTelegram(env.TELEGRAM_BOT_TOKEN, user.id, text).catch((e) => console.warn("bot message failed:", e.message));
        }
        return json(existing ? 200 : 201, { team: publicTeam(saved) });
      }

      case "DELETE /team": {
        if (!user) return fail(401, "Sign in with Telegram first.");
        if (!registrationOpen) return fail(403, "Registration is closed. Message the organizers to withdraw.");
        await store.del(teamKey);
        return json(200, { ok: true });
      }

      case "GET /teams": {
        const teams = (await allTeams(store)).map(publicTeam);
        return json(200, { teams }, { "netlify-cdn-cache-control": "public, s-maxage=20, stale-while-revalidate=60" });
      }

      case "GET /admin/teams": {
        if (!checkBearer(req, env.ADMIN_TOKEN)) return fail(401, "Wrong admin token.");
        return json(200, { teams: await allTeams(store) });
      }

      // Sends one message to one team's captain. The organizer panel calls this once per team,
      // so a large mailing never runs into the function time limit.
      case "POST /admin/message": {
        if (!checkBearer(req, env.ADMIN_TOKEN)) return fail(401, "Wrong admin token.");
        if (!configured) return fail(503, "The bot isn't set up.");
        const body = await req.json().catch(() => null);
        const text = typeof body?.text === "string" ? body.text.trim() : "";
        if (!text) return fail(400, "Write a message first.");
        if (text.length > 3500) return fail(400, "The message is too long (3,500 characters max).");
        const rawPhotos = Array.isArray(body?.photoUrls) ? body.photoUrls : [body?.photoUrl];
        const photos = rawPhotos.filter((u) => typeof u === "string").map((u) => u.trim()).filter(Boolean);
        if (photos.length > 10) return fail(400, "Telegram allows up to 10 images in one message.");
        if (photos.some((u) => !/^https:\/\/\S+$/.test(u))) return fail(400, "Each image link must start with https://.");
        const team = (await allTeams(store)).find((t) => t.id === body?.teamId);
        if (!team) return fail(404, "Team not found.");
        const personal = escapeHtml(text).replaceAll("{team}", `<b>${escapeHtml(team.name)}</b>`);
        // A photo caption holds at most 1,024 characters; a longer text goes as a second message.
        const visibleLength = text.replaceAll("{team}", team.name).length;
        try {
          const fits = visibleLength <= 1024;
          const caption = fits ? personal : "";
          if (photos.length === 1) await sendTelegramPhoto(env.TELEGRAM_BOT_TOKEN, team.ownerId, photos[0], caption);
          else if (photos.length > 1) await sendTelegramAlbum(env.TELEGRAM_BOT_TOKEN, team.ownerId, photos, caption);
          if (!photos.length || !fits) await sendTelegram(env.TELEGRAM_BOT_TOKEN, team.ownerId, personal);
        } catch (e) {
          return fail(502, e.message.includes("blocked") || e.message.includes("can't initiate")
            ? "The captain hasn't allowed the bot to message them."
            : `Telegram: ${e.message}`);
        }
        return json(200, { ok: true });
      }

      default:
        return fail(404, "Not found.");
    }
  } catch (e) {
    console.error(e);
    return fail(500, "Something went wrong. Try again.");
  }
}
