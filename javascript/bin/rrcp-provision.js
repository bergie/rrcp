#!/usr/bin/env node
// Thin executable wrapper around src/cli/rrcp-provision.js. ESM + node: built-ins
// only, so it runs the same under Node.js, Bun, and Deno
// (deno run --allow-read --allow-write --allow-net --allow-env bin/rrcp-provision.js).

import process from "node:process";
import { main } from "../src/cli/rrcp-provision.js";

main().then((code) => process.exit(code));
