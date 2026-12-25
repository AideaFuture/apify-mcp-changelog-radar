import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  MAX_DIGEST_BYTES,
  buildCompactDigest,
  classifyReleases,
  compareSemver,
  isVersionInRange,
  parseSemver,
} from "../src/parser.mjs";
import {
  RegistryError,
  analyzePackageDelta,
  extractGitHubRepo,
  fetchCratesPackage,
  fetchGitHubReleases,
  fetchNpmPackage,
  fetchPypiPackage,
} from "../src/registries.mjs";
import { CHARGE_EVENT_ANALYZED, runChangelogRadar } from "../src/main.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

function mockJsonResponse(body, status = 200, headers = {}) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get: (k) => headers[String(k).toLowerCase()] ?? null,
    },
    json: async () => body,
  };
}

test("1. SemVer parsing, prerelease precedence, and (fromVersion, toVersion] range filtering", () => {
  assert.deepEqual(parseSemver("v2.3.4-beta.1+build.9"), {
    raw: "v2.3.4-beta.1+build.9",
    major: 2,
    minor: 3,
    patch: 4,
    prerelease: ["beta", "1"],
  });
  assert.ok(compareSemver("1.0.0-alpha.1", "1.0.0-alpha.2") < 0);
  assert.ok(compareSemver("1.0.0-rc.1", "1.0.0") < 0);
  assert.ok(compareSemver("4.21.2", "4.18.2") > 0);
  assert.equal(isVersionInRange("4.18.2", "4.18.2", "4.21.2"), false); // exclusive lower
  assert.equal(isVersionInRange("4.21.2", "4.18.2", "4.21.2"), true); // inclusive upper
  assert.equal(isVersionInRange("4.20.0-beta.1", "4.18.2", "4.21.2"), false); // skip prerelease
  assert.equal(isVersionInRange("4.22.0", "4.18.2", "4.21.2"), false);
});

test("2. Breaking-change, CVE/security, deprecation, feature, and migration classification", () => {
  const classified = classifyReleases(
    [
      {
        version: "5.0.0",
        body: [
          "## Breaking Changes",
          "- feat!: dropped support for Node 16; minimum Node 18 required",
          "## Security",
          "- Fixed CVE-2025-12345 RCE vulnerability in parser (#412)",
          "## Deprecations",
          "- `legacyParse()` is deprecated and will be removed in v6",
          "## Migration Guide",
          "- Replace `legacyParse(x)` with `parseStrict(x)`",
          "## Features",
          "- feat(core): added streaming JSON decoder",
        ].join("\n"),
      },
    ],
    "4.21.2",
  );

  assert.equal(classified.majorBump, true);
  assert.equal(classified.hasCriticalSecurity, true);
  assert.ok(classified.breakingChanges.some((x) => /Node 16/i.test(x)));
  assert.ok(classified.securityFixes.some((x) => /CVE-2025-12345/.test(x)));
  assert.ok(classified.deprecations.some((x) => /legacyParse/.test(x)));
  assert.ok(classified.migrationNotes.some((x) => /parseStrict/.test(x)));
  assert.ok(classified.newFeatures.some((x) => /streaming JSON/.test(x)));
});

test("3. Risk level computation across low, medium, high, and critical", () => {
  const makeDigest = (releases, fromVer) =>
    buildCompactDigest({
      ecosystem: "npm",
      packageName: "demo",
      fromVersion: fromVer,
      toVersion: releases[releases.length - 1].version,
      latestVersion: "5.0.0",
      releasesBetweenCount: releases.length,
      classified: classifyReleases(releases, fromVer),
    });

  assert.equal(makeDigest([{ version: "1.0.1", body: "- fix: typo" }], "1.0.0").riskLevel, "low");
  assert.equal(
    makeDigest([{ version: "1.1.0", body: "- Fixed GHSA-abcd-efgh-ijkl XSS issue" }], "1.0.0").riskLevel,
    "medium",
  );
  assert.equal(
    makeDigest([{ version: "2.0.0", body: "- BREAKING CHANGE: dropped foo" }], "1.0.0").riskLevel,
    "high",
  );
  assert.equal(
    makeDigest([{ version: "2.0.0", body: "- Fixed CVE-2026-0001 RCE vulnerability" }], "1.0.0").riskLevel,
    "critical",
  );
});

test("4. Strict <2.5 KB payload budget holds even on huge 40-release noisy changelogs", () => {
  const noisy = Array.from({ length: 40 }, (_, i) => ({
    version: `2.${i}.0`,
    body: [
      `- BREAKING CHANGE: option_${i} renamed to newOption_${i} with detailed migration notes `.repeat(2),
      `- Fixed CVE-2026-10${String(i).padStart(2, "0")} prototype pollution vulnerability`,
      `- Deprecated helper_${i}, will be removed in v3`,
      `- feat: added capability_${i} for streaming agents`,
      `- Replace oldFn_${i}() with newFn_${i}()`,
    ].join("\n"),
  }));

  const digest = buildCompactDigest({
    ecosystem: "github",
    packageName: "org/huge-lib",
    fromVersion: "1.9.0",
    toVersion: "2.39.0",
    latestVersion: "2.39.0",
    releasesBetweenCount: 40,
    classified: classifyReleases(noisy, "1.9.0"),
    includeMarkdownSummary: true,
  });

  const bytes = Buffer.byteLength(JSON.stringify(digest), "utf8");
  assert.ok(bytes <= MAX_DIGEST_BYTES, `Digest exceeded budget: ${bytes} > ${MAX_DIGEST_BYTES}`);
  assert.equal(digest.riskLevel, "critical"); // >=2 securityFixes && >=3 breakingChanges
  assert.ok(digest.breakingChanges.length >= 1);
  assert.ok(digest.securityFixes.length >= 1);
});

test("5. npm registry adapter handles scoped packages, engines, and deprecations", async () => {
  let calledUrl = "";
  const fetchImpl = async (url) => {
    calledUrl = url;
    return mockJsonResponse({
      "dist-tags": { latest: "4.21.2" },
      repository: { url: "git+https://github.com/expressjs/express.git" },
      time: { "4.18.2": "2022-10-08T00:00:00Z", "4.21.0": "2024-09-10T00:00:00Z", "4.21.2": "2024-12-01T00:00:00Z" },
      versions: {
        "4.18.2": {},
        "4.21.0": { engines: { node: ">= 0.10.0" }, deprecated: "Upgrade to 4.21.2" },
        "4.21.2": { engines: { node: ">= 0.10.0" } },
      },
    });
  };

  const npmData = await fetchNpmPackage("@scope/pkg", { fetchImpl });
  assert.equal(calledUrl, "https://registry.npmjs.org/@scope%2Fpkg");
  assert.equal(npmData.githubRepo, "expressjs/express");
  assert.equal(npmData.latestVersion, "4.21.2");
  assert.equal(extractGitHubRepo("git+ssh://git@github.com/foo/bar.git"), "foo/bar");

  const delta = await analyzePackageDelta(
    "npm",
    { name: "express", fromVersion: "4.18.2", toVersion: "4.21.2" },
    { fetchImpl },
  );
  assert.equal(delta.releasesBetweenCount, 2);
  assert.ok(delta.deprecations.some((d) => d.includes("4.21.2")));
});

test("6. PyPI adapter excludes all-yanked versions and respects requires_python", async () => {
  const fetchImpl = async () =>
    mockJsonResponse({
      info: {
        version: "2.32.3",
        project_urls: { Source: "https://github.com/psf/requests" },
      },
      releases: {
        "2.31.0": [{ upload_time_iso_8601: "2023-05-22T00:00:00Z", requires_python: ">=3.7" }],
        "2.32.0": [{ yanked: true, yanked_reason: "broken cert verification" }],
        "2.32.3": [{ upload_time_iso_8601: "2024-05-29T00:00:00Z", requires_python: ">=3.8" }],
      },
    });

  const data = await fetchPypiPackage("requests", { fetchImpl });
  assert.equal(data.githubRepo, "psf/requests");
  assert.equal(data.releases.length, 2); // 2.32.0 yanked skipped
  const delta = await analyzePackageDelta(
    "pypi",
    { name: "requests", fromVersion: "2.31.0", toVersion: "2.32.3" },
    { fetchImpl },
  );
  assert.equal(delta.releasesBetweenCount, 1);
  assert.equal(delta.latestVersion, "2.32.3");
});

test("7. Crates.io adapter sends compliant User-Agent and filters yanked releases", async () => {
  let seenUA = "";
  const fetchImpl = async (_url, opts) => {
    seenUA = opts.headers["User-Agent"];
    return mockJsonResponse({
      crate: { max_stable_version: "1.0.215", repository: "https://github.com/serde-rs/serde" },
      versions: [
        { num: "1.0.214", yanked: true, created_at: "2024-11-01T00:00:00Z" },
        { num: "1.0.215", yanked: false, created_at: "2024-11-15T00:00:00Z", rust_version: "1.31" },
      ],
    });
  };

  const data = await fetchCratesPackage("serde", { fetchImpl });
  assert.match(seenUA, /apify-mcp-changelog-radar/i);
  assert.equal(data.releases.length, 1);
  assert.equal(data.releases[0].version, "1.0.215");
});

test("8. GitHub Releases adapter skips drafts, forwards Bearer token, and maps 429 rate limits", async () => {
  let seenAuth = "";
  const fetchImpl = async (_url, opts) => {
    seenAuth = opts.headers.Authorization;
    return mockJsonResponse([
      { tag_name: "v3.0.0-draft", draft: true, body: "should be ignored" },
      { tag_name: "v2.0.0", draft: false, body: "BREAKING CHANGE: removed foo\nFixed CVE-2026-9999 XSS" },
      { tag_name: "v1.5.0", draft: false, body: "feat: added bar" },
    ]);
  };

  const gh = await fetchGitHubReleases("acme/widget", { fetchImpl, githubToken: "ghp_test" });
  assert.equal(seenAuth, "Bearer ghp_test");
  assert.equal(gh.releases.length, 2);
  assert.equal(gh.latestVersion, "v2.0.0");

  const delta = await analyzePackageDelta(
    "github",
    { name: "acme/widget", fromVersion: "1.0.0", toVersion: "2.0.0" },
    { fetchImpl, githubToken: "ghp_test" },
  );
  assert.equal(delta.riskLevel, "high");
  assert.equal(delta.releasesBetweenCount, 2);

  await assert.rejects(
    () =>
      fetchGitHubReleases("acme/widget", {
        fetchImpl: async () => mockJsonResponse({}, 429, { "retry-after": "60" }),
      }),
    (err) => err instanceof RegistryError && err.code === "RATE_LIMITED" && err.retryAfter === "60",
  );
});

test("9. Optional GitHub enrichment augments npm release delta when enabled", async () => {
  const fetchImpl = async (url) => {
    if (url.includes("registry.npmjs.org")) {
      return mockJsonResponse({
        "dist-tags": { latest: "2.0.0" },
        repository: { url: "https://github.com/acme/lib" },
        versions: { "1.0.0": {}, "2.0.0": {} },
      });
    }
    return mockJsonResponse([
      { tag_name: "v2.0.0", draft: false, body: "Fixed CVE-2026-4242 SSRF vulnerability" },
    ]);
  };

  const delta = await analyzePackageDelta(
    "npm",
    { name: "acme-lib", fromVersion: "1.0.0", toVersion: "2.0.0" },
    { fetchImpl, fetchGitHubNotes: true },
  );
  assert.equal(delta.riskLevel, "high"); // major bump + security
  assert.ok(delta.securityFixes.some((s) => s.includes("CVE-2026-4242")));
});

test("10. PPE charge accounting charges only succeeded packages and honors limitReached", async () => {
  const pushed = [];
  const charges = [];
  const fetchImpl = async (url) => {
    if (url.includes("missing-pkg")) return mockJsonResponse({}, 404);
    return mockJsonResponse({
      "dist-tags": { latest: "1.2.0" },
      versions: { "1.0.0": {}, "1.1.0": {}, "1.2.0": {} },
    });
  };

  const summary = await runChangelogRadar(
    {
      ecosystem: "npm",
      packages: [
        { name: "good-a", fromVersion: "1.0.0", toVersion: "1.1.0" },
        { name: "missing-pkg", fromVersion: "1.0.0", toVersion: "1.2.0" },
        { name: "good-b", fromVersion: "1.0.0", toVersion: "1.2.0" },
        { name: "good-c", fromVersion: "1.0.0", toVersion: "1.2.0" },
      ],
    },
    {
      fetchImpl,
      pushData: async (item) => pushed.push(item),
      charge: async (ev) => {
        charges.push(ev);
        // Hit budget cap right after charging 2nd successful package
        return { eventChargeLimitReached: charges.length >= 2 };
      },
      log: { info: () => {}, warn: () => {} },
    },
  );

  assert.equal(pushed.length, 2);
  assert.equal(summary.results.length, 2);
  assert.equal(summary.errors.length, 1);
  assert.equal(summary.errors[0].errorCode, "NOT_FOUND");
  assert.equal(summary.chargedCount, 2);
  assert.equal(summary.limitReached, true);
  assert.deepEqual(charges, [
    { eventName: CHARGE_EVENT_ANALYZED, count: 1 },
    { eventName: CHARGE_EVENT_ANALYZED, count: 1 },
  ]);
});

test("11. Timeout handling produces structured RegistryError(TIMEOUT)", async () => {
  const fetchImpl = (_url, opts) =>
    new Promise((_resolve, reject) => {
      opts.signal.addEventListener("abort", () => {
        const e = new Error("Aborted");
        e.name = "AbortError";
        reject(e);
      });
    });

  await assert.rejects(
    () => fetchNpmPackage("slow-pkg", { fetchImpl, timeoutMs: 25 }),
    (err) => err instanceof RegistryError && err.code === "TIMEOUT",
  );
});

test("12. Official .actor/*.json schemas & PPE pricing configuration are valid", () => {
  const actor = JSON.parse(fs.readFileSync(path.join(ROOT, ".actor/actor.json"), "utf8"));
  const input = JSON.parse(fs.readFileSync(path.join(ROOT, ".actor/input_schema.json"), "utf8"));
  const dataset = JSON.parse(fs.readFileSync(path.join(ROOT, ".actor/dataset_schema.json"), "utf8"));
  const ppe = JSON.parse(fs.readFileSync(path.join(ROOT, ".actor/pay_per_event.json"), "utf8"));

  assert.equal(actor.actorSpecification, 1);
  assert.equal(actor.input, "./input_schema.json");
  assert.equal(actor.storages.dataset, "./dataset_schema.json");
  assert.equal(actor.dockerfile, "../Dockerfile");

  assert.equal(input.schemaVersion, 1);
  assert.deepEqual(input.properties.ecosystem.enum, ["npm", "pypi", "crates", "github"]);
  assert.ok(Array.isArray(input.properties.packages.prefill) && input.properties.packages.prefill.length >= 1);

  assert.equal(dataset.actorSpecification, 1);
  assert.ok(dataset.views.overview.transformation.fields.includes("riskLevel"));
  assert.ok(dataset.views.overview.transformation.fields.includes("tokenOptimizedMarkdown"));

  const deltaEvent = ppe.find((obj) => "package-delta-analyzed" in obj)?.["package-delta-analyzed"];
  assert.ok(deltaEvent);
  assert.equal(deltaEvent.eventPriceUsd, 0.01);
  assert.equal(deltaEvent.isPrimaryEvent, true);
});
