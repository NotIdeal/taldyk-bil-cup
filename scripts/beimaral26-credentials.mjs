// Contest-day helper for Beimaral Cup.
//
//   1. Export registered teams to a CSV:
//        ADMIN_TOKEN=... node scripts/beimaral26-credentials.mjs export teams.csv
//   2. Fill in the "login" and "password" columns (Excel, Numbers, Google Sheets).
//   3. Preview the messages (sends nothing):
//        TELEGRAM_BOT_TOKEN=... node scripts/beimaral26-credentials.mjs send teams.csv
//   4. Send them to each team captain's Telegram:
//        TELEGRAM_BOT_TOKEN=... CONTEST_URL=https://... node scripts/beimaral26-credentials.mjs send teams.csv --confirm
//
// SITE_URL defaults to https://mezuncup.kz.
import { readFile, writeFile } from "node:fs/promises";
import { sendTelegram } from "../netlify/lib/beimaral26/api.mjs";

const [, , command, file, flag] = process.argv;
const SITE_URL = (process.env.SITE_URL || "https://mezuncup.kz").replace(/\/+$/, "");
const COLUMNS = ["team_id", "team", "organization", "onsite", "women", "members", "captain_telegram", "captain_chat_id", "login", "password"];

function die(msg) {
  console.error(msg);
  process.exit(1);
}

const csvCell = (v) => {
  const s = String(v ?? "");
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

function parseCsv(text) {
  const rows = [];
  let row = [], cell = "", quoted = false;
  text = text.replace(/^﻿/, "");
  // Excel in some locales saves with ";" instead of ","; detect it from the header row.
  const header = text.split(/\r?\n/, 1)[0];
  const sep = header.includes(",") ? "," : ";";
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; }
      else if (c === '"') quoted = false;
      else cell += c;
    } else if (c === '"') quoted = true;
    else if (c === sep) { row.push(cell); cell = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(cell); rows.push(row); row = []; cell = "";
    } else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  const [head, ...body] = rows.filter((r) => r.some((x) => x.trim()));
  return body.map((r) => Object.fromEntries(head.map((h, i) => [h.trim(), (r[i] ?? "").trim()])));
}

const escapeHtml = (s) => String(s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]);

async function exportTeams() {
  if (!file) die("Usage: export <out.csv>");
  if (!process.env.ADMIN_TOKEN) die("Set ADMIN_TOKEN (the same value as in Netlify).");
  const res = await fetch(`${SITE_URL}/api/beimaral26/admin/teams`, { headers: { authorization: `Bearer ${process.env.ADMIN_TOKEN}` } });
  if (!res.ok) die(`Export failed: HTTP ${res.status} ${await res.text()}`);
  const { teams } = await res.json();
  const lines = [COLUMNS.join(",")];
  for (const t of teams) {
    lines.push([
      t.id, t.name, t.organization, t.onsite ? "onsite" : "online", t.women ? "yes" : "", t.members.map((m) => m.fullName).join("; "),
      t.owner?.username ? "@" + t.owner.username : "", t.ownerId, "", "",
    ].map(csvCell).join(","));
  }
  await writeFile(file, "﻿" + lines.join("\n") + "\n");
  console.log(`Saved ${teams.length} teams to ${file}. Fill in "login" and "password", then run send.`);
}

async function sendCredentials() {
  if (!file) die("Usage: send <teams.csv> [--confirm]");
  const token = process.env.TELEGRAM_BOT_TOKEN;
  if (!token) die("Set TELEGRAM_BOT_TOKEN.");
  const confirm = flag === "--confirm";
  const rows = parseCsv(await readFile(file, "utf8"));
  const contestUrl = process.env.CONTEST_URL;

  let sent = 0, failed = 0, skipped = 0;
  for (const r of rows) {
    if (!r.login || !r.password || !r.captain_chat_id) {
      console.log(`skip   ${r.team || "(no name)"}: missing login, password, or chat id`);
      skipped++;
      continue;
    }
    const text =
      `<b>Beimaral Cup 2026</b>\n\nTeam: <b>${escapeHtml(r.team)}</b>\n` +
      `Login: <code>${escapeHtml(r.login)}</code>\nPassword: <code>${escapeHtml(r.password)}</code>` +
      (contestUrl ? `\n\nContest: ${escapeHtml(contestUrl)}` : "") +
      `\n\nDon't share these with other teams. Good luck!`;
    if (!confirm) {
      console.log(`would send to ${r.captain_telegram || r.captain_chat_id} (${r.team})`);
      continue;
    }
    try {
      await sendTelegram(token, r.captain_chat_id, text);
      console.log(`sent   ${r.team}`);
      sent++;
    } catch (e) {
      console.log(`FAILED ${r.team}: ${e.message}`);
      failed++;
    }
    await new Promise((ok) => setTimeout(ok, 60));
  }
  if (!confirm) console.log(`\nPreview only. Add --confirm to send. (${skipped} rows would be skipped.)`);
  else console.log(`\nSent ${sent}, failed ${failed}, skipped ${skipped}.`);
}

if (command === "export") await exportTeams();
else if (command === "send") await sendCredentials();
else die("Usage: node scripts/beimaral26-credentials.mjs export <out.csv> | send <teams.csv> [--confirm]");
