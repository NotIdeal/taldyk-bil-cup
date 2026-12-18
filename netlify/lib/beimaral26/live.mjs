// Live submissions feed for the contest on Codeforces.
//
// The server polls Codeforces and hands every viewer the same short JSON, so the API key never
// reaches the browser and Codeforces sees a few calls a minute however many people watch.
//
// Env: CF_API_KEY and CF_API_SECRET (created at codeforces.com/settings/api by a contest manager;
// without them only public contests work), optional CF_CONTEST_ID and CF_API_BASE (tests).
// The organizer panel stores the contest id, the login → team mapping and the "reveal" switch
// in the blob store under live/config, so none of it needs a redeploy.
import { createHash, randomBytes } from "node:crypto";

const CONFIG_KEY = "live/config";
const STATUS_TTL = 6000; // ms between contest.status calls per warm instance
const CONTEST_TTL = 60000; // contest name, length and problems change rarely
const TEAMS_TTL = 60000;
// Used until Codeforces reports the real values: Sunday, December 20, 12:00 Almaty, 4 hours,
// standings frozen for the last hour.
const DEFAULT_START = "2026-12-20T12:00:00+05:00";
const DEFAULT_DURATION = 4 * 3600;
const DEFAULT_FREEZE = 3600;
const COUNTED = new Set(["CONTESTANT", "OUT_OF_COMPETITION"]);

export async function readLiveConfig(store) {
  return (await store.get(CONFIG_KEY)) || { contestId: "", reveal: false, handles: {}, handlesText: "" };
}

export async function saveLiveConfig(store, config) {
  await store.set(CONFIG_KEY, config);
  cache.status = cache.contest = null;
}

// Codeforces signs a request as rand + sha512("rand/method?sorted params#secret").
async function cf(env, method, params) {
  const base = (env.CF_API_BASE || "https://codeforces.com/api").replace(/\/+$/, "");
  const all = { ...params };
  if (env.CF_API_KEY && env.CF_API_SECRET) {
    all.apiKey = env.CF_API_KEY;
    all.time = String(Math.floor(Date.now() / 1000));
  }
  const query = Object.entries(all)
    .map(([k, v]) => [k, String(v)])
    .sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0] < b[0] ? -1 : 1))
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");
  let signed = query;
  if (all.apiKey) {
    const rand = randomBytes(3).toString("hex");
    const hash = createHash("sha512").update(`${rand}/${method}?${query}#${env.CF_API_SECRET}`).digest("hex");
    signed += `&apiSig=${rand}${hash}`;
  }
  const res = await fetch(`${base}/${method}?${signed}`, { signal: AbortSignal.timeout(8000) });
  const data = await res.json().catch(() => null);
  if (data?.status !== "OK") throw new Error(data?.comment || `Codeforces HTTP ${res.status}`);
  return data.result;
}

const cache = { status: null, contest: null, teams: null };

async function teamsById(store, loadTeams) {
  if (cache.teams && Date.now() - cache.teams.at < TEAMS_TTL) return cache.teams.map;
  const map = new Map((await loadTeams(store)).map((t) => [t.id, t]));
  cache.teams = { at: Date.now(), map };
  return map;
}

// Reads "handle, team" lines or the organizer CSV (with login and team_id columns) into
// { handle (lowercase): teamId }. Teams are matched by id or by name, ignoring case.
export function parseHandles(text, teams) {
  const byId = new Map(teams.map((t) => [t.id, t]));
  const byName = new Map(teams.map((t) => [t.name.toLowerCase(), t]));
  const lines = String(text || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const handles = {};
  const errors = [];
  if (!lines.length) return { handles, errors };

  const sep = [",", ";", "\t"].sort((a, b) => lines[0].split(b).length - lines[0].split(a).length)[0];
  const split = (line) => {
    // Enough CSV for this file: quoted fields may hold the separator.
    const out = [];
    let cur = "", quoted = false;
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (quoted) {
        if (c === '"' && line[i + 1] === '"') { cur += '"'; i++; }
        else if (c === '"') quoted = false;
        else cur += c;
      } else if (c === '"') quoted = true;
      else if (c === sep) { out.push(cur.trim()); cur = ""; }
      else cur += c;
    }
    out.push(cur.trim());
    return out;
  };

  const head = split(lines[0]).map((h) => h.toLowerCase());
  const loginCol = head.findIndex((h) => h === "login" || h === "handle" || h === "codeforces");
  const idCol = head.indexOf("team_id");
  const nameCol = head.indexOf("team");
  const hasHeader = loginCol >= 0 && (idCol >= 0 || nameCol >= 0);

  for (const [i, line] of (hasHeader ? lines.slice(1) : lines).entries()) {
    const cells = split(line);
    let handle, ref;
    if (hasHeader) {
      handle = cells[loginCol];
      ref = (idCol >= 0 && cells[idCol]) || (nameCol >= 0 && cells[nameCol]) || "";
    } else {
      handle = cells[0];
      ref = cells.slice(1).join(sep === "\t" ? " " : sep).trim();
    }
    if (!handle) continue; // a team without a login yet
    const team = byId.get(ref) || byName.get(ref.toLowerCase());
    if (!team) errors.push(`Line ${i + 1 + (hasHeader ? 1 : 0)}: no team "${ref}" for login ${handle}`);
    else handles[handle.toLowerCase()] = team.id;
  }
  return { handles, errors };
}

async function contestInfo(env, contestId) {
  if (cache.contest?.id === contestId && Date.now() - cache.contest.at < CONTEST_TTL) return cache.contest.data;
  let data;
  try {
    const r = await cf(env, "contest.standings", { contestId, from: 1, count: 1 });
    data = {
      name: r.contest.name,
      start: (r.contest.startTimeSeconds ?? Date.parse(DEFAULT_START) / 1000) * 1000,
      duration: r.contest.durationSeconds || DEFAULT_DURATION,
      freeze: r.contest.freezeDurationSeconds || DEFAULT_FREEZE,
      problems: r.problems.map((p) => ({ index: p.index, name: p.name })),
    };
  } catch (e) {
    // Anonymous calls can't read gym standings; the feed still works from submissions alone.
    console.warn("contest.standings:", e.message);
    data = { name: "Beimaral Cup 2026", start: Date.parse(DEFAULT_START), duration: DEFAULT_DURATION, freeze: DEFAULT_FREEZE, problems: null };
  }
  cache.contest = { id: contestId, at: Date.now(), data };
  return data;
}

async function submissions(env, contestId) {
  if (cache.status?.id === contestId && Date.now() - cache.status.at < STATUS_TTL) return cache.status;
  try {
    const params = { contestId };
    if (env.CF_API_KEY && env.CF_API_SECRET) params.asManager = "true";
    const list = await cf(env, "contest.status", params);
    cache.status = { id: contestId, at: Date.now(), list, error: null };
  } catch (e) {
    // Keep showing the last good list (Codeforces rate limits or hiccups) and say how old it is.
    console.warn("contest.status:", e.message);
    cache.status = { id: contestId, at: Date.now(), list: cache.status?.id === contestId ? cache.status.list : [], error: e.message, okAt: cache.status?.okAt };
    return cache.status;
  }
  cache.status.okAt = cache.status.at;
  return cache.status;
}

export async function livePayload(env, store, loadTeams) {
  const config = await readLiveConfig(store);
  const contestId = String(config.contestId || env.CF_CONTEST_ID || "").trim();
  if (!contestId) return { state: "waiting" };

  const [info, status, teams] = await Promise.all([contestInfo(env, contestId), submissions(env, contestId), teamsById(store, loadTeams)]);
  const byTeamName = new Map([...teams.values()].map((t) => [t.name.toLowerCase(), t]));
  const freezeAt = info.duration - info.freeze;
  const hide = !config.reveal;

  const problems = info.problems ? [...info.problems] : [];
  const seen = new Set(problems.map((p) => p.index));
  const subs = [];
  for (const s of status.list) {
    if (!COUNTED.has(s.author?.participantType)) continue;
    const t = s.relativeTimeSeconds;
    if (!(t >= 0 && t <= info.duration)) continue;
    if (!seen.has(s.problem.index)) { seen.add(s.problem.index); problems.push({ index: s.problem.index, name: s.problem.name }); }

    const members = (s.author.members || []).map((m) => m.handle);
    const team =
      members.map((h) => teams.get(config.handles?.[h.toLowerCase()])).find(Boolean) ||
      (s.author.teamName && byTeamName.get(s.author.teamName.toLowerCase())) ||
      null;
    const frozen = hide && t >= freezeAt;
    const testing = !s.verdict || s.verdict === "TESTING";
    subs.push({
      id: s.id,
      t,
      team: team?.name || s.author.teamName || members.join(", "),
      kind: team ? (team.onsite ? "onsite" : "online") : null,
      p: s.problem.index,
      v: frozen ? null : testing ? "TESTING" : s.verdict,
      n: frozen || testing ? undefined : s.passedTestCount,
    });
  }
  problems.sort((a, b) => a.index.localeCompare(b.index, "en", { numeric: true }));
  subs.sort((a, b) => b.t - a.t || b.id - a.id);

  // Every team with a contest login is on the standings, even before its first submission.
  const listed = [...new Set(Object.values(config.handles || {}))]
    .map((id) => teams.get(id))
    .filter(Boolean)
    .map((t) => ({ team: t.name, kind: t.onsite ? "onsite" : "online" }));

  return {
    state: "ok",
    contest: { name: info.name, start: info.start, duration: info.duration, freezeAt, revealed: !hide },
    problems,
    teams: listed,
    subs,
    updatedAt: status.okAt || null,
    stale: status.error ? true : undefined,
  };
}

// For the organizer panel: is Codeforces reachable, and which logins aren't tied to a team yet.
export async function liveCheck(env, store, loadTeams) {
  const config = await readLiveConfig(store);
  const contestId = String(config.contestId || env.CF_CONTEST_ID || "").trim();
  const out = { contestId, keySet: Boolean(env.CF_API_KEY && env.CF_API_SECRET), reveal: Boolean(config.reveal), handlesText: config.handlesText || "", mapped: Object.keys(config.handles || {}).length };
  if (!contestId) return { ...out, ok: false, error: "Set the Codeforces contest id." };
  cache.status = cache.contest = null;
  try {
    const status = await submissions(env, contestId);
    if (status.error) throw new Error(status.error);
    const info = await contestInfo(env, contestId);
    const payload = await livePayload(env, store, loadTeams);
    const unmapped = [...new Set(payload.subs.filter((s) => !s.kind).map((s) => s.team))];
    return { ...out, ok: true, name: info.name, problems: info.problems?.length ?? null, submissions: payload.subs.length, unmapped };
  } catch (e) {
    return { ...out, ok: false, error: e.message };
  }
}
