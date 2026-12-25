/**
 * Apify Actor entrypoint for `apify-mcp-changelog-radar`.
 *
 * Supports:
 * 1. Apify Cloud runtime (`Actor.init()` -> `Actor.getInput()` -> `Actor.pushData()` -> `Actor.charge()` -> `Actor.exit()`).
 *    Note: never manually charge synthetic `apify-actor-start`; only charge custom events
 *    (`package-delta-analyzed` per successfully analyzed package).
 * 2. Local offline/CLI mode (`node src/main.mjs --local`) without requiring `apify` installed.
 */

import { analyzePackageDelta } from "./registries.mjs";

export const CHARGE_EVENT_ANALYZED = "package-delta-analyzed";
export const CHARGE_EVENT_ACTOR_START = "actor-start";

export const DEFAULT_LOCAL_INPUT = Object.freeze({
  ecosystem: "npm",
  packages: [{ name: "express", fromVersion: "4.18.2", toVersion: "4.21.2" }],
  maxReleasesPerPackage: 25,
  includeMarkdownSummary: true,
  fetchGitHubNotes: false,
});

/**
 * Core execution pipeline with injectable storage/billing hooks for deterministic testing.
 */
export async function runChangelogRadar(rawInput, deps = {}) {
  const input = {
    ecosystem: rawInput?.ecosystem || "npm",
    packages: Array.isArray(rawInput?.packages) ? rawInput.packages : [],
    maxReleasesPerPackage: rawInput?.maxReleasesPerPackage ?? 25,
    includeMarkdownSummary: rawInput?.includeMarkdownSummary !== false,
    fetchGitHubNotes: Boolean(rawInput?.fetchGitHubNotes),
  };

  if (input.packages.length === 0) {
    throw new Error("Input 'packages' must be a non-empty array of { name, fromVersion?, toVersion? }");
  }

  const pushData = deps.pushData || (async () => {});
  const charge = deps.charge || (async () => ({ eventChargeLimitReached: false }));
  const log = deps.log || console;
  const analyze = deps.analyzePackageDelta || analyzePackageDelta;
  const chargeActorStart = Boolean(deps.chargeActorStart);

  if (chargeActorStart) {
    try {
      const startCharge = await charge({ eventName: CHARGE_EVENT_ACTOR_START, count: 1 });
      if (startCharge?.eventChargeLimitReached) {
        return { results: [], errors: [], chargedCount: 0, limitReached: true };
      }
    } catch {
      // Custom actor-start may be disabled when using Apify synthetic apify-actor-start.
    }
  }

  const results = [];
  const errors = [];
  let chargedCount = 0;
  let limitReached = false;

  for (const pkgSpec of input.packages) {
    try {
      const digest = await analyze(input.ecosystem, pkgSpec, {
        maxReleasesPerPackage: input.maxReleasesPerPackage,
        includeMarkdownSummary: input.includeMarkdownSummary,
        fetchGitHubNotes: input.fetchGitHubNotes,
        fetchImpl: deps.fetchImpl,
        timeoutMs: deps.timeoutMs,
        githubToken: deps.githubToken,
      });

      await pushData(digest);
      results.push(digest);

      // Honest PPE billing: charge ONLY after a successful digest is produced & pushed.
      const chargeRes = await charge({ eventName: CHARGE_EVENT_ANALYZED, count: 1 });
      chargedCount += 1;
      if (chargeRes?.eventChargeLimitReached) {
        limitReached = true;
        log.info?.(`[changelog-radar] Charge limit reached after ${chargedCount} package(s); stopping cleanly.`);
        break;
      }
    } catch (err) {
      const errorRecord = {
        ecosystem: input.ecosystem,
        packageName: pkgSpec?.name || "(missing)",
        errorCode: err?.code || "ERROR",
        errorMessage: err?.message || String(err),
      };
      errors.push(errorRecord);
      log.warn?.(
        `[changelog-radar] Skipped ${input.ecosystem}:${errorRecord.packageName} (${errorRecord.errorCode}): ${errorRecord.errorMessage}`,
      );
    }
  }

  return { results, errors, chargedCount, limitReached };
}

async function main() {
  const isLocal = process.argv.includes("--local");
  if (isLocal) {
    const rawArg = process.argv.find((a) => a.startsWith("--input="));
    const input = rawArg ? JSON.parse(rawArg.slice("--input=".length)) : DEFAULT_LOCAL_INPUT;
    const summary = await runChangelogRadar(input, {
      pushData: async (item) => {
        console.log(JSON.stringify(item, null, 2));
      },
      charge: async ({ eventName, count }) => {
        console.error(`[local-ppe-sim] would charge ${eventName} x${count}`);
        return { eventChargeLimitReached: false };
      },
    });
    console.error(
      `[local] analyzed=${summary.results.length} errors=${summary.errors.length} charged=${summary.chargedCount}`,
    );
    if (summary.results.length === 0 && summary.errors.length > 0) {
      process.exitCode = 1;
    }
    return;
  }

  const { Actor } = await import("apify");
  await Actor.init();
  try {
    const input = (await Actor.getInput()) || DEFAULT_LOCAL_INPUT;
    const summary = await runChangelogRadar(input, {
      pushData: (item) => Actor.pushData(item),
      charge: ({ eventName, count }) => Actor.charge({ eventName, count }),
      chargeActorStart: process.env.PPE_CHARGE_ACTOR_START === "1",
      log: {
        info: (m) => console.log(m),
        warn: (m) => console.warn(m),
      },
    });
    console.log(
      `[done] analyzed=${summary.results.length} errors=${summary.errors.length} charged=${summary.chargedCount} limitReached=${summary.limitReached}`,
    );
  } finally {
    await Actor.exit();
  }
}

const invokedDirectly =
  typeof process !== "undefined" &&
  process.argv[1] &&
  import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/").split("/").pop());

if (invokedDirectly) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
