import { randomBytes, createHmac, timingSafeEqual } from "node:crypto";
import { verifyTelegramAuth, signSession, readSession, checkBearer } from "./auth.mjs";
import { openStore } from "./store.mjs";
import { livePayload, liveCheck, readLiveConfig, saveLiveConfig, parseHandles } from "./live.mjs";

const PREFIX = "/api/beimaral26";
const COOKIE = "b26_session";
const SESSION_TTL = 30 * 86400;
const MAX_MEMBERS = 3;
// Sign-in links the bot sends live 15 minutes. They are signed with a key derived from
// SESSION_SECRET, so a link can never be used as a session cookie and the other way round.
const LINK_TTL = 15 * 60;
const linkSecret = (env) => `${env.SESSION_SECRET}:login-link`;
const webhookSecret = (env) => createHmac("sha256", env.SESSION_SECRET).update("telegram-webhook").digest("hex");
const siteUrl = (env) => (env.SITE_URL || "https://mezuncup.kz").replace(/\/+$/, "");
const sameSecret = (a, b) => {
  const x = Buffer.from(String(a ?? "")), y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
};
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

// "Is your team coming?" buttons. The answer is saved on the team and shown in the admin panel;
// the chosen button gets a check mark, and the captain can change it by tapping the other one.
const rsvpKeyboard = (teamId, answer) => ({
  inline_keyboard: [[
    { text: `✅ We're coming${answer === "yes" ? " ✓" : ""}`, callback_data: `rsvp:yes:${teamId}` },
    { text: `❌ Can't come${answer === "no" ? " ✓" : ""}`, callback_data: `rsvp:no:${teamId}` },
  ]],
});
async function telegramCall(botToken, method, body) {
  const res = await fetch(`https://api.telegram.org/bot${botToken}/${method}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(5000),
  });
  const data = await res.json().catch(() => ({}));
  if (!data.ok) throw new Error(data.description || `Telegram HTTP ${res.status}`);
  return data.result;
}

export async function sendTelegram(botToken, chatId, html, extra = {}) {
  const res = await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ chat_id: chatId, text: html, parse_mode: "HTML", disable_web_page_preview: true, ...extra }),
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

// Telegram fetches the file from fileUrl itself (a public https link; PDF and ZIP work, up to 20 MB).
export async function sendTelegramDocument(botToken, chatId, fileUrl, captionHtml) {
  const res = await fetch(`https://api.telegram.org/bot${botToken}/sendDocument`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ chat_id: chatId, document: fileUrl, ...(captionHtml ? { caption: captionHtml, parse_mode: "HTML" } : {}) }),
    signal: AbortSignal.timeout(20000),
  });
  const data = await res.json().catch(() => ({}));
  if (!data.ok) throw new Error(data.description || `Telegram HTTP ${res.status}`);
}

// Points the bot's webhook at this site, once per warm function instance. It runs only on the
// real site host, so a deploy preview or a local test never steals the bot.
let webhookReady = false;
async function ensureWebhook(env, req) {
  if (webhookReady) return;
  const site = siteUrl(env);
  if (new URL(req.url).host !== new URL(site).host) return;
  const res = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/setWebhook`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url: `${site}/api/beimaral26/telegram-webhook`, secret_token: webhookSecret(env), allowed_updates: ["message", "callback_query"] }),
    signal: AbortSignal.timeout(4000),
  });
  const data = await res.json().catch(() => ({}));
  if (data.ok) webhookReady = true;
  else console.warn("setWebhook failed:", data.description || res.status);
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
        if (configured) await ensureWebhook(env, req).catch((e) => console.warn("setWebhook error:", e.message));
        const team = teamKey ? await store.get(teamKey) : null;
        return json(200, {
          configured,
          registrationOpen,
          closesAt,
          botName: configured ? env.TELEGRAM_BOT_NAME : null,
          botLinked: webhookReady,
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

      // Sign-in through the bot: anyone who writes to the bot gets a one-time button that opens
      // the site already signed in. This works on phones, where Telegram's own login page sends
      // people into the Telegram app and never brings them back.
      case "POST /telegram-webhook": {
        if (!configured || !sameSecret(req.headers.get("x-telegram-bot-api-secret-token"), webhookSecret(env))) {
          return fail(401, "Unauthorized.");
        }
        const update = await req.json().catch(() => null);
        const cb = update?.callback_query;
        const m = typeof cb?.data === "string" ? cb.data.match(/^rsvp:(yes|no):([\w-]{1,40})$/) : null;
        if (m) {
          const [, answer, teamId] = m;
          let reply = "This team wasn't found.";
          for (const key of await store.list("teams/")) {
            const team = await store.get(key);
            if (team?.id !== teamId) continue;
            if (String(team.ownerId) !== String(cb.from?.id)) { reply = "Only the team captain can answer."; break; }
            await store.set(key, { ...team, rsvp: { answer, at: new Date().toISOString() } });
            reply = answer === "yes" ? "Thanks! See you at SDU." : "Thanks for letting us know.";
            if (cb.message) {
              await telegramCall(env.TELEGRAM_BOT_TOKEN, "editMessageReplyMarkup", {
                chat_id: cb.message.chat.id, message_id: cb.message.message_id, reply_markup: rsvpKeyboard(teamId, answer),
              }).catch((e) => console.warn("rsvp keyboard not updated:", e.message));
            }
            break;
          }
          await telegramCall(env.TELEGRAM_BOT_TOKEN, "answerCallbackQuery", { callback_query_id: cb.id, text: reply })
            .catch((e) => console.warn("callback not answered:", e.message));
          return json(200, { ok: true });
        }
        const from = update?.message?.from;
        if (from && !from.is_bot && update.message.chat?.type === "private") {
          const tgUser = { id: Number(from.id), username: from.username || null, firstName: from.first_name || "", lastName: from.last_name || "" };
          const link = `${siteUrl(env)}/beimaral26/register/?login=${encodeURIComponent(signSession(tgUser, linkSecret(env), LINK_TTL))}`;
          const text =
            `<b>Beimaral Cup 2026</b>\n\nTap the button below to sign in and register your team.\n` +
            `The button works for 15 minutes. Need a new one? Send any message here.`;
          await sendTelegram(env.TELEGRAM_BOT_TOKEN, tgUser.id, text, {
            reply_markup: { inline_keyboard: [[{ text: "Sign in to Beimaral Cup", url: link }]] },
          }).catch((e) => console.warn("login link not sent:", e.message));
        }
        // Always 200, so Telegram doesn't retry the same update.
        return json(200, { ok: true });
      }

      case "POST /auth-link": {
        if (!configured) return fail(503, "Registration isn't set up yet.");
        const body = await req.json().catch(() => null);
        const u = readSession(body?.token, linkSecret(env));
        if (!u?.id) return fail(401, `This sign-in link has expired. Send any message to @${env.TELEGRAM_BOT_NAME} to get a new one.`);
        const tgUser = { id: Number(u.id), username: u.username ?? null, firstName: u.firstName || "", lastName: u.lastName || "" };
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

      // Organizers can move a team between onsite and online after registration closes.
      case "PATCH /admin/team": {
        if (!checkBearer(req, env.ADMIN_TOKEN)) return fail(401, "Wrong admin token.");
        const body = await req.json().catch(() => null);
        if (typeof body?.onsite !== "boolean") return fail(400, "Choose onsite or online.");
        const keys = await store.list("teams/");
        for (const key of keys) {
          const team = await store.get(key);
          if (team?.id !== body.teamId) continue;
          const saved = { ...team, onsite: body.onsite, updatedAt: new Date().toISOString() };
          await store.set(key, saved);
          return json(200, { team: saved });
        }
        return fail(404, "Team not found.");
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
        const file = typeof body?.fileUrl === "string" ? body.fileUrl.trim() : "";
        if (file && !/^https:\/\/\S+$/.test(file)) return fail(400, "The file link must start with https://.");
        const team = (await allTeams(store)).find((t) => t.id === body?.teamId);
        if (!team) return fail(404, "Team not found.");
        // Contest logins: the sender states which captain and team it expects, so a row from the
        // spreadsheet can never reach someone else even if the team id in it is wrong.
        if (body?.expectChatId != null && String(body.expectChatId) !== String(team.ownerId)) {
          return fail(409, "Stopped: the captain's Telegram id in your file doesn't match this team on the site.");
        }
        if (typeof body?.expectName === "string" && body.expectName !== team.name) {
          return fail(409, "Stopped: the team name in your file doesn't match the site.");
        }
        const vars = {};
        for (const k of ["login", "password", "url"]) {
          const v = body?.vars?.[k];
          if (v === undefined) continue;
          if (typeof v !== "string" || !v.trim() || v.length > 300) return fail(400, `The ${k} is empty or too long.`);
          vars[k] = v.trim();
        }
        if (vars.url && !/^https:\/\/\S+$/.test(vars.url)) return fail(400, "The contest link must start with https://.");
        let personal = escapeHtml(text).replaceAll("{team}", `<b>${escapeHtml(team.name)}</b>`);
        let visibleText = text.replaceAll("{team}", team.name);
        for (const [k, v] of Object.entries(vars)) {
          // Login and password in <code> so the captain can copy them with one tap.
          personal = personal.replaceAll(`{${k}}`, k === "url" ? escapeHtml(v) : `<code>${escapeHtml(v)}</code>`);
          visibleText = visibleText.replaceAll(`{${k}}`, v);
        }
        // A photo caption holds at most 1,024 characters; a longer text goes as a second message.
        const visibleLength = visibleText.length;
        const rsvp = body?.rsvp === true;
        try {
          // With answer buttons the text always goes as its own message, so the buttons sit under it.
          const fits = visibleLength <= 1024 && !rsvp;
          const caption = fits ? personal : "";
          if (photos.length === 1) await sendTelegramPhoto(env.TELEGRAM_BOT_TOKEN, team.ownerId, photos[0], caption);
          else if (photos.length > 1) await sendTelegramAlbum(env.TELEGRAM_BOT_TOKEN, team.ownerId, photos, caption);
          // With no pictures, a short text rides on the file as its caption.
          const textOnFile = file && !photos.length && fits;
          if ((!photos.length || !fits) && !textOnFile) {
            await sendTelegram(env.TELEGRAM_BOT_TOKEN, team.ownerId, personal, rsvp ? { reply_markup: rsvpKeyboard(team.id, team.rsvp?.answer) } : {});
          }
          if (file) await sendTelegramDocument(env.TELEGRAM_BOT_TOKEN, team.ownerId, file, textOnFile ? personal : "");
        } catch (e) {
          return fail(502, e.message.includes("blocked") || e.message.includes("can't initiate")
            ? "The captain hasn't allowed the bot to message them."
            : `Telegram: ${e.message}`);
        }
        return json(200, { ok: true });
      }

      // Public live feed. Every viewer gets the same answer, cached a few seconds at the CDN.
      case "GET /live": {
        const payload = await livePayload(env, store, allTeams);
        return json(200, payload, { "netlify-cdn-cache-control": "public, s-maxage=5, stale-while-revalidate=10" });
      }

      case "GET /admin/live": {
        if (!checkBearer(req, env.ADMIN_TOKEN)) return fail(401, "Wrong admin token.");
        return json(200, await liveCheck(env, store, allTeams));
      }

      case "PUT /admin/live": {
        if (!checkBearer(req, env.ADMIN_TOKEN)) return fail(401, "Wrong admin token.");
        const body = await req.json().catch(() => null);
        const config = await readLiveConfig(store);
        if (typeof body?.contestId === "string") {
          const id = body.contestId.trim();
          if (id && !/^\d{1,7}$/.test(id)) return fail(400, "The contest id is the number in the Codeforces link, like 105432.");
          config.contestId = id;
        }
        if (typeof body?.reveal === "boolean") config.reveal = body.reveal;
        let errors = [];
        if (typeof body?.handlesText === "string") {
          const teams = await allTeams(store);
          const parsed = parseHandles(body.handlesText, teams);
          config.handles = parsed.handles;
          // Keep only "login, team" so passwords pasted with the CSV are never stored.
          const names = new Map(teams.map((t) => [t.id, t.name]));
          config.handlesText = Object.entries(parsed.handles).map(([h, id]) => `${h}, ${names.get(id)}`).join("\n");
          errors = parsed.errors;
        }
        await saveLiveConfig(store, config);
        return json(200, { ok: true, mapped: Object.keys(config.handles || {}).length, errors });
      }

      default:
        return fail(404, "Not found.");
    }
  } catch (e) {
    console.error(e);
    return fail(500, "Something went wrong. Try again.");
  }
}
