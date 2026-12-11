#!/usr/bin/env node
/** Generate a real Aegis Capture selective-proof fixture for the Python SDK. */
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const core = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const extension = resolve(core, "..", "aegis-extension");
for (const lib of ["canon", "hash", "chain", "coverage", "proof"]) {
  new Function(await readFile(join(extension, "src", "lib", `${lib}.js`), "utf8"))();
}
const A = globalThis.AEGIS;
const records = [];
let previous = A.chain.GENESIS;
for (let index = 0; index < 5; index++) {
  const record = await A.chain.seal(previous, {
    ts: 1_800_000_000_000 + index,
    host: "claude.ai",
    url: "https://claude.ai/c/sdk-fixture",
    session: "sdk-fixture",
    role: index % 2 ? "assistant" : "user",
    text: `Mensaje selectivo ${index} — café`,
    adapter: "claude",
    confidence: "alta",
    late: false,
    gapSeq: null
  });
  records.push(record);
  previous = record.chainHash;
}
const events = [];
previous = A.coverage.COV_GENESIS;
for (let index = 0; index < 3; index++) {
  const event = await A.coverage.seal(previous, {
    ts: 1_800_000_000_000 + index,
    kind: index === 1 ? "pause" : "tick",
    profile: "sdk-fixture-profile",
    host: "claude.ai",
    url: "https://claude.ai/c/sdk-fixture",
    session: "sdk-fixture",
    adapter: "claude",
    domCount: 5,
    tailHash: records.at(-1).chainHash
  });
  events.push(event);
  previous = event.chainHash;
}
const ledger = {
  format: "aegis-capture/v2",
  profile: "sdk-fixture-profile",
  generatedAt: "2026-12-11T00:00:00.000Z",
  count: records.length,
  head: records.at(-1).chainHash,
  merkleRoot: await A.chain.merkleRoot(records.map((record) => record.chainHash)),
  coverage: {
    count: events.length,
    head: events.at(-1).chainHash,
    merkleRoot: await A.chain.merkleRoot(events.map((event) => event.chainHash)),
    events
  },
  records,
  receipts: []
};
const selective = await A.proof.createSelectiveProof(ledger, [1, 3], [1]);
const target = join(core, "sdk", "python", "tests", "fixtures", "capture-selective.json");
await mkdir(dirname(target), { recursive: true });
await writeFile(target, JSON.stringify(selective, null, 2) + "\n");
console.log(`${target} ${selective.records.length} records ${selective.coverage.length} coverage`);
