// Local test server: serves the static site and runs the Beimaral Cup API
// against a folder of JSON files. Not used in production.
//   node scripts/beimaral26-dev.mjs   ->   http://localhost:3334/beimaral26/
import { createServer } from "node:http";
import { readFile, stat } from "node:fs/promises";
import { join, extname, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { handle } from "../netlify/lib/beimaral26/api.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const port = Number(process.env.PORT || 3334);
const env = {
  TELEGRAM_BOT_TOKEN: "123456:dev-token",
  TELEGRAM_BOT_NAME: "beimaral_dev_bot",
  SESSION_SECRET: "dev-session-secret",
  ADMIN_TOKEN: "dev-admin-token",
  B26_LOCAL_STORE_DIR: join(root, ".b26-data"),
  B26_DISABLE_BOT: "1",
  ...process.env,
};

const types = { ".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "text/javascript", ".json": "application/json", ".svg": "image/svg+xml", ".png": "image/png" };

createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${port}`);
  try {
    if (url.pathname.startsWith("/api/beimaral26/")) {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = chunks.length ? Buffer.concat(chunks) : undefined;
      const response = await handle(new Request(url, { method: req.method, headers: req.headers, body }), env);
      res.writeHead(response.status, Object.fromEntries(response.headers));
      res.end(Buffer.from(await response.arrayBuffer()));
      return;
    }

    let path = normalize(decodeURIComponent(url.pathname)).replace(/^(\.\.[/\\])+/, "");
    let file = join(root, path);
    const info = await stat(file).catch(() => null);
    if (info?.isDirectory()) {
      if (!url.pathname.endsWith("/")) {
        res.writeHead(301, { location: url.pathname + "/" + url.search });
        return res.end();
      }
      file = join(file, "index.html");
    }
    const data = await readFile(file);
    res.writeHead(200, { "content-type": types[extname(file)] || "application/octet-stream" });
    res.end(data);
  } catch {
    res.writeHead(404, { "content-type": "text/plain" });
    res.end("Not found");
  }
}).listen(port, () => console.log(`Beimaral Cup dev server: http://localhost:${port}/beimaral26/`));
