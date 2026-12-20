import { readFileSync } from "node:fs";

const guard = readFileSync(new URL("./timescale_required.sql", import.meta.url), "utf8");

export async function requireTimescaleRuntime(db) {
  const check = await db.query(guard);
  if (check.rows[0]?.supported !== true) {
    throw new Error("Provider database requires preloaded TimescaleDB 2.18+ (2.x)");
  }
}
