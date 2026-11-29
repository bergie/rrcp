#!/usr/bin/env node
// Thin executable wrapper around src/cli/rrcpd.js. ESM + node: built-ins
// only, so it runs the same under Node.js, Bun, and Deno
// (deno run --allow-read --allow-write --allow-net --allow-env bin/rrcpd.js).

import process from "node:process";
import { main } from "../src/cli/rrcpd.js";

main().then((code) => process.exit(code));
