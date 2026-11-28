import { handle } from "../lib/beimaral26/api.mjs";

export default (req) => handle(req, process.env);

export const config = { path: "/api/beimaral26/*" };
