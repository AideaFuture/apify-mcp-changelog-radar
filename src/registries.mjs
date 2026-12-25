/**
 * Pure zero-dependency HTTP registry adapters for npm, PyPI, Crates.io, and GitHub Releases.
 * Uses injectable `fetchImpl` so tests run 100% offline with zero external dependencies.
 */

import {
  SUPPORTED_ECOSYSTEMS,
  buildCompactDigest,
  classifyReleases,
  compareSemver,
  isVersionInRange,
  normalizeVersionString,
  parseSemver,
} from "./parser.mjs";

export const DEFAULT_TIMEOUT_MS = 10_000;
export const DEFAULT_USER_AGENT = "apify-mcp-changelog-radar/1.0 (+https://github.com/AideaFuture)";

export class RegistryError extends Error {
  constructor(code, message, status = undefined, extra = {}) {
    super(message);
    this.name = "RegistryError";
    this.code = code;
    this.status = status;
    this.retryAfter = extra.retryAfter;
  }
}

export function extractGitHubRepo(urlOrHint) {
  if (typeof urlOrHint !== "string") return null;
  const m = urlOrHint.match(/github\.com[/:]([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git|\/|$)/i);
  if (!m) return null;
  return `${m[1]}/${m[2]}`;
}

export async function fetchJsonWithTimeout(url, options = {}, fetchImpl = globalThis.fetch, timeoutMs = DEFAULT_TIMEOUT_MS) {
  if (typeof fetchImpl !== "function") {
    throw new RegistryError("NO_FETCH", "globalThis.fetch is unavailable");
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      ...options,
      signal: controller.signal,
      headers: {
        Accept: "application/json",
        "User-Agent": DEFAULT_USER_AGENT,
        ...(options.headers || {}),
      },
    });
    if (res.status === 404) {
      throw new RegistryError("NOT_FOUND", `Resource not found at ${url}`, 404);
    }
    if (res.status === 403 || res.status === 429) {
      const retryAfter = res.headers?.get?.("retry-after") || undefined;
      throw new RegistryError("RATE_LIMITED", `Rate limited (HTTP ${res.status}) at ${url}`, res.status, {
        retryAfter,
      });
    }
    if (!res.ok) {
      throw new RegistryError("HTTP_ERROR", `HTTP ${res.status} fetching ${url}`, res.status);
    }
    return await res.json();
  } catch (err) {
    if (err instanceof RegistryError) throw err;
    if (err?.name === "AbortError") {
      throw new RegistryError("TIMEOUT", `Timed out after ${timeoutMs}ms fetching ${url}`);
    }
    throw new RegistryError("NETWORK_ERROR", `Network error fetching ${url}: ${err?.message || err}`);
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchNpmPackage(packageName, { fetchImpl = globalThis.fetch, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const encoded = packageName.startsWith("@")
    ? `@${encodeURIComponent(packageName.slice(1))}`
    : encodeURIComponent(packageName);
  const data = await fetchJsonWithTimeout(
    `https://registry.npmjs.org/${encoded}`,
    {},
    fetchImpl,
    timeoutMs,
  );
  const latestVersion = data?.["dist-tags"]?.latest || "";
  const timeMap = data?.time || {};
  const versionsObj = data?.versions || {};
  const releases = Object.keys(versionsObj).map((ver) => {
    const vMeta = versionsObj[ver] || {};
    const notes = [];
    if (vMeta.deprecated) notes.push(`Deprecated: ${vMeta.deprecated}`);
    if (vMeta.engines?.node) notes.push(`Requires Node ${vMeta.engines.node}`);
    return {
      version: ver,
      publishedAt: timeMap[ver] || null,
      body: notes.join("\n"),
    };
  });
  const githubRepo = extractGitHubRepo(data?.repository?.url || data?.homepage || "");
  return { ecosystem: "npm", packageName, latestVersion, releases, githubRepo };
}

export async function fetchPypiPackage(packageName, { fetchImpl = globalThis.fetch, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const data = await fetchJsonWithTimeout(
    `https://pypi.org/pypi/${encodeURIComponent(packageName)}/json`,
    {},
    fetchImpl,
    timeoutMs,
  );
  const latestVersion = data?.info?.version || "";
  const releasesObj = data?.releases || {};
  const releases = [];
  for (const [ver, files] of Object.entries(releasesObj)) {
    if (!Array.isArray(files) || files.length === 0) continue;
    const allYanked = files.every((f) => Boolean(f?.yanked));
    if (allYanked) continue;
    const publishedAt = files[0]?.upload_time_iso_8601 || files[0]?.upload_time || null;
    const yankedReason = files.find((f) => f?.yanked_reason)?.yanked_reason;
    const notes = [];
    if (yankedReason) notes.push(`Deprecated: ${yankedReason}`);
    if (files[0]?.requires_python) notes.push(`Requires Python ${files[0].requires_python}`);
    releases.push({ version: ver, publishedAt, body: notes.join("\n") });
  }
  const projectUrls = Object.values(data?.info?.project_urls || {}).join(" ");
  const githubRepo = extractGitHubRepo(projectUrls || data?.info?.home_page || "");
  return { ecosystem: "pypi", packageName, latestVersion, releases, githubRepo };
}

export async function fetchCratesPackage(packageName, { fetchImpl = globalThis.fetch, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const data = await fetchJsonWithTimeout(
    `https://crates.io/api/v1/crates/${encodeURIComponent(packageName)}`,
    {},
    fetchImpl,
    timeoutMs,
  );
  const crate = data?.crate || {};
  const latestVersion = crate.max_stable_version || crate.max_version || "";
  const releases = (Array.isArray(data?.versions) ? data.versions : [])
    .filter((v) => v && !v.yanked && typeof v.num === "string")
    .map((v) => {
      const notes = [];
      if (v.rust_version) notes.push(`Requires Rust ${v.rust_version}`);
      return {
        version: v.num,
        publishedAt: v.created_at || null,
        body: notes.join("\n"),
      };
    });
  const githubRepo = extractGitHubRepo(crate.repository || crate.homepage || "");
  return { ecosystem: "crates", packageName, latestVersion, releases, githubRepo };
}

export async function fetchGitHubReleases(
  ownerRepo,
  {
    fetchImpl = globalThis.fetch,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    githubToken = process.env.GITHUB_TOKEN || "",
    perPage = 50,
  } = {},
) {
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(ownerRepo)) {
    throw new RegistryError("INVALID_INPUT", `GitHub package name must be 'owner/repo', got '${ownerRepo}'`);
  }
  const headers = githubToken ? { Authorization: `Bearer ${githubToken}` } : {};
  const data = await fetchJsonWithTimeout(
    `https://api.github.com/repos/${ownerRepo}/releases?per_page=${Math.min(100, Math.max(1, perPage))}`,
    { headers },
    fetchImpl,
    timeoutMs,
  );
  const rawList = Array.isArray(data) ? data : [];
  const releases = rawList
    .filter((r) => r && !r.draft && typeof r.tag_name === "string")
    .map((r) => ({
      version: r.tag_name,
      publishedAt: r.published_at || null,
      body: typeof r.body === "string" ? r.body : "",
    }));
  const stable = releases.filter((r) => {
    const p = parseSemver(r.version);
    return p && p.prerelease.length === 0;
  });
  const candidates = stable.length > 0 ? stable : releases;
  candidates.sort((a, b) => compareSemver(b.version, a.version));
  const latestVersion = candidates[0]?.version || "";
  return { ecosystem: "github", packageName: ownerRepo, latestVersion, releases, githubRepo: ownerRepo };
}

export function selectRangeReleases(releases, fromVersion, toVersion, maxReleases = 25) {
  const filtered = releases.filter((r) => isVersionInRange(r.version, fromVersion, toVersion));
  filtered.sort((a, b) => compareSemver(a.version, b.version));
  if (filtered.length > maxReleases) {
    // Keep the most recent releases within the range for agent relevance
    return {
      totalCount: filtered.length,
      selected: filtered.slice(filtered.length - maxReleases),
    };
  }
  return { totalCount: filtered.length, selected: filtered };
}

export async function analyzePackageDelta(ecosystem, pkgSpec, options = {}) {
  if (!SUPPORTED_ECOSYSTEMS.includes(ecosystem)) {
    throw new RegistryError(
      "INVALID_ECOSYSTEM",
      `Unsupported ecosystem '${ecosystem}'. Expected one of: ${SUPPORTED_ECOSYSTEMS.join(", ")}`,
    );
  }
  if (!pkgSpec || typeof pkgSpec.name !== "string" || !pkgSpec.name.trim()) {
    throw new RegistryError("INVALID_INPUT", "Each package entry requires a non-empty 'name'");
  }
  const name = pkgSpec.name.trim();
  const maxReleases = Math.min(100, Math.max(1, Number(options.maxReleasesPerPackage || 25)));

  let registryData;
  if (ecosystem === "npm") registryData = await fetchNpmPackage(name, options);
  else if (ecosystem === "pypi") registryData = await fetchPypiPackage(name, options);
  else if (ecosystem === "crates") registryData = await fetchCratesPackage(name, options);
  else registryData = await fetchGitHubReleases(name, { ...options, perPage: Math.max(30, maxReleases) });

  // Optional enrichment from GitHub Releases for npm/pypi/crates packages
  if (
    ecosystem !== "github" &&
    options.fetchGitHubNotes &&
    registryData.githubRepo
  ) {
    try {
      const gh = await fetchGitHubReleases(registryData.githubRepo, {
        ...options,
        perPage: Math.max(30, maxReleases),
      });
      const bodyByNormVer = new Map(
        gh.releases.map((r) => [normalizeVersionString(r.version), r.body]),
      );
      registryData.releases = registryData.releases.map((r) => {
        const ghBody = bodyByNormVer.get(normalizeVersionString(r.version));
        if (!ghBody) return r;
        return {
          ...r,
          body: r.body ? `${r.body}\n${ghBody}` : ghBody,
        };
      });
    } catch {
      // Enrichment is best-effort; never fail registry analysis due to GitHub rate limit.
    }
  }

  const fromVersion = pkgSpec.fromVersion ? normalizeVersionString(pkgSpec.fromVersion) : null;
  const toVersion = normalizeVersionString(
    pkgSpec.toVersion || registryData.latestVersion || "",
  );
  if (!toVersion) {
    throw new RegistryError("NO_VERSIONS", `No published versions found for ${ecosystem}:${name}`);
  }

  const { totalCount, selected } = selectRangeReleases(
    registryData.releases,
    fromVersion,
    toVersion,
    maxReleases,
  );
  const classified = classifyReleases(selected, fromVersion);

  return buildCompactDigest({
    ecosystem,
    packageName: name,
    fromVersion,
    toVersion,
    latestVersion: registryData.latestVersion || toVersion,
    releasesBetweenCount: totalCount,
    classified,
    includeMarkdownSummary: options.includeMarkdownSummary !== false,
  });
}
