import { getStore } from "@netlify/blobs";
import { handle } from "../lib/siuuuuu/api.mjs";

export default (req) => {
  const blobs = getStore({ name: "siuuuuu", consistency: "strong" });
  return handle(req, {
    get: () => blobs.get("vault", { type: "json" }),
    set: (value) => blobs.setJSON("vault", value),
  });
};

export const config = {
  path: "/api/siuuuuu",
  rateLimit: { windowLimit: 100, windowSize: 60, aggregateBy: ["ip", "domain"] },
};
