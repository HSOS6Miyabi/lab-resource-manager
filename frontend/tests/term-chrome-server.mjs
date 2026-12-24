import { chromium } from "playwright";
import { existsSync, readFileSync, writeFileSync, renameSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";
import assert from "node:assert/strict";

assert.notEqual(process.getuid(), 0);
assert.deepEqual(readFileSync("/proc/net/dev","utf8").trim().split("\n").slice(2).map(s=>s.split(":")[0].trim()), ["lo"]);
const path = name => process.env.HOME + "/" + name;
async function wait(name, seconds) {
  for(let i=0;i<seconds*10;i++) {
    if (existsSync(path(name))) return;
    await sleep(100);
  }
  throw Error("Timed out waiting for " + name);
}
await wait("ready",120);
const browser = await chromium.launchServer({
  headless:true, chromiumSandbox:true, executablePath:process.env.CHROME,
  host:"127.0.0.1"
});
try {
  writeFileSync(path("endpoint"),browser.wsEndpoint(),{mode:0o600});
  renameSync(path("endpoint"),path("ws"));
  await wait("finished",180);
} finally {
  await browser.close();
}
