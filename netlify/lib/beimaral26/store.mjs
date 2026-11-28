import { mkdir, readFile, writeFile, rm, readdir } from "node:fs/promises";
import { join } from "node:path";

// Netlify Blobs in production. A folder of JSON files when B26_LOCAL_STORE_DIR
// is set (local testing only).
export async function openStore(env) {
  if (env.B26_LOCAL_STORE_DIR) return fileStore(env.B26_LOCAL_STORE_DIR);

  const { getStore } = await import("@netlify/blobs");
  const store = getStore({ name: "beimaral26", consistency: "strong" });
  return {
    get: (key) => store.get(key, { type: "json" }),
    set: (key, value) => store.setJSON(key, value),
    del: (key) => store.delete(key),
    list: async (prefix) => (await store.list({ prefix })).blobs.map((b) => b.key),
  };
}

function fileStore(dir) {
  const file = (key) => join(dir, encodeURIComponent(key) + ".json");
  return {
    async get(key) {
      try {
        return JSON.parse(await readFile(file(key), "utf8"));
      } catch (e) {
        if (e.code === "ENOENT") return null;
        throw e;
      }
    },
    async set(key, value) {
      await mkdir(dir, { recursive: true });
      await writeFile(file(key), JSON.stringify(value, null, 2));
    },
    async del(key) {
      await rm(file(key), { force: true });
    },
    async list(prefix) {
      let names = [];
      try {
        names = await readdir(dir);
      } catch (e) {
        if (e.code !== "ENOENT") throw e;
      }
      return names
        .filter((n) => n.endsWith(".json"))
        .map((n) => decodeURIComponent(n.slice(0, -5)))
        .filter((k) => k.startsWith(prefix));
    },
  };
}
