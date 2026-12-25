/**
 * Pure zero-dependency SemVer parser, changelog classifier, and token-budgeted
 * (<2.5 KB) migration digest builder for AI coding agents & MCP servers.
 */

export const MAX_DIGEST_BYTES = 2500; // Strict <2.5 KB UTF-8 JSON ceiling
export const SUPPORTED_ECOSYSTEMS = Object.freeze(["npm", "pypi", "crates", "github"]);

const SEMVER_RE = /^v?(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;
const CVE_RE = /\b(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b/gi;
const CRITICAL_SEC_RE = /\b(?:rce|remote code execution|auth(?:entication)? bypass|arbitrary code|critical|cvss\s*(?:9|10)\.)\b/i;

const BREAKING_LINE_RE =
  /(?:\bbreaking(?:\s+changes?)?\b|\b(?:feat|fix|refactor|perf|build|chore|docs|style|test)(?:\([^)]+\))?!:|\bremoved?\s+(?:support|the|api|option|method|flag|endpoint|export)|\bdropped?\s+(?:support|node|python|rust)|\bminimum\s+(?:node|python|rust|version)|\bincompatible\b|\bno\s+longer\s+support)/i;
const SECURITY_LINE_RE =
  /(?:\bCVE-\d{4}-\d{4,}\b|\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b|\bsecurity\b|\bvulnerabilit(?:y|ies)\b|\bxss\b|\bssrf\b|\bcsrf\b|\brce\b|\bprototype\s+pollution\b|\binjection\b|\bredos\b|\bdos\b|\bdenial[- ]of[- ]service\b|\bauth(?:entication)?\s+bypass\b|\bopen\s+redirect\b|\bpath\s+traversal\b|\bsanitize\b)/i;
const DEPRECATION_LINE_RE =
  /(?:\bdeprecat(?:ed|ion|es|ing)\b|\bwill\s+be\s+removed\b|\blegacy\s+(?:api|mode|option|method)\b|\bscheduled\s+for\s+removal\b)/i;
const MIGRATION_LINE_RE =
  /(?:\bmigrat(?:e|ion|ing)\b|\bupgrade\s+(?:guide|steps?|to)\b|\bhow\s+to\s+upgrade\b|\binstead\s+of\b|\breplace(?:d)?\s+.+\s+with\b|\brenamed?\s+.+\s+to\b|\brequires?\s+(?:node|python|rust)\s*[><=])/i;
const FEATURE_LINE_RE =
  /(?:^\s*feat(?:\([^)]+\))?!?:|\bnew\s+feature\b|\badded\b|\bintroduc(?:e|es|ed|ing)\b|\bsupport\s+for\b|\bnow\s+supports?\b)/i;

const SECTION_HEADERS = [
  { bucket: "breakingChanges", re: /^#{1,6}\s+.*(?:breaking|incompatible|major\s+changes)/i },
  { bucket: "securityFixes", re: /^#{1,6}\s+.*(?:security|vulnerabilit|cve|advisories)/i },
  { bucket: "deprecations", re: /^#{1,6}\s+.*deprecat/i },
  { bucket: "migrationNotes", re: /^#{1,6}\s+.*(?:migration|upgrade)/i },
  { bucket: "newFeatures", re: /^#{1,6}\s+.*(?:features?|what'?s\s+new|added)/i },
];

export function parseSemver(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  const m = SEMVER_RE.exec(trimmed);
  if (!m) return null;
  return {
    raw: trimmed,
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: m[3] !== undefined ? Number(m[3]) : 0,
    prerelease: m[4] ? m[4].split(".") : [],
  };
}

export function normalizeVersionString(raw) {
  if (typeof raw !== "string") return "";
  return raw.trim().replace(/^v(?=\d)/i, "");
}

function compareIdentifiers(a, b) {
  const aNum = /^\d+$/.test(a);
  const bNum = /^\d+$/.test(b);
  if (aNum && bNum) return Number(a) - Number(b);
  if (aNum) return -1;
  if (bNum) return 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * RFC SemVer 2.0.0 comparison: returns <0, 0, or >0.
 */
export function compareSemver(a, b) {
  const pa = typeof a === "string" ? parseSemver(a) : a;
  const pb = typeof b === "string" ? parseSemver(b) : b;
  if (!pa && !pb) return String(a ?? "").localeCompare(String(b ?? ""));
  if (!pa) return -1;
  if (!pb) return 1;
  if (pa.major !== pb.major) return pa.major - pb.major;
  if (pa.minor !== pb.minor) return pa.minor - pb.minor;
  if (pa.patch !== pb.patch) return pa.patch - pb.patch;

  const aPre = pa.prerelease;
  const bPre = pb.prerelease;
  if (aPre.length === 0 && bPre.length === 0) return 0;
  if (aPre.length === 0) return 1; // Stable > prerelease
  if (bPre.length === 0) return -1;
  const len = Math.max(aPre.length, bPre.length);
  for (let i = 0; i < len; i++) {
    if (i >= aPre.length) return -1;
    if (i >= bPre.length) return 1;
    const diff = compareIdentifiers(aPre[i], bPre[i]);
    if (diff !== 0) return diff;
  }
  return 0;
}

/**
 * True when version lies inside (fromVersion, toVersion].
 * Skips prereleases unless explicitly requested or matching bounds.
 */
export function isVersionInRange(version, fromVersion, toVersion, includePrerelease = false) {
  const pv = parseSemver(version);
  if (!pv) return false;
  if (!includePrerelease && pv.prerelease.length > 0) {
    const f = fromVersion ? parseSemver(fromVersion) : null;
    const t = toVersion ? parseSemver(toVersion) : null;
    const matchesBound =
      (f && f.prerelease.length > 0) || (t && t.prerelease.length > 0);
    if (!matchesBound) return false;
  }
  if (fromVersion && parseSemver(fromVersion) && compareSemver(pv, fromVersion) <= 0) {
    return false;
  }
  if (toVersion && parseSemver(toVersion) && compareSemver(pv, toVersion) > 0) {
    return false;
  }
  return true;
}

export function cleanReleaseLine(line) {
  return String(line ?? "")
    .replace(/^\s*(?:[-*+]|\d+\.)\s+/, "")
    .replace(/!\[[^\]]*\]\([^)]*\)/g, "")
    .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/\*\*([^*]+)\*\*/g, "$1")
    .replace(/__([^_]+)__/g, "$1")
    .replace(/\s*\(#[0-9]+\)\s*/g, " ")
    .replace(/\s+by\s+@[\w-]+\s+in\s+https?:\/\/\S+/gi, "")
    .replace(/https?:\/\/\S+/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

function truncateLine(text, maxLen = 140) {
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen - 3).trimEnd()}...`;
}

function pushUnique(target, rawText, versionTag, maxItems = 12) {
  if (target.length >= maxItems) return;
  const cleaned = truncateLine(cleanReleaseLine(rawText), 140);
  if (cleaned.length < 6) return;
  const entry = versionTag ? `[${normalizeVersionString(versionTag)}] ${cleaned}` : cleaned;
  const norm = entry.toLowerCase();
  if (!target.some((item) => item.toLowerCase() === norm)) {
    target.push(entry);
  }
}

/**
 * Deterministically classify release notes across multiple releases into agent-friendly buckets.
 */
export function classifyReleases(releases = [], fromVersion = null) {
  const result = {
    breakingChanges: [],
    securityFixes: [],
    deprecations: [],
    newFeatures: [],
    migrationNotes: [],
    majorBump: false,
    hasCriticalSecurity: false,
  };

  const sorted = [...releases].sort((a, b) => compareSemver(a.version, b.version));
  let prevParsed = fromVersion ? parseSemver(fromVersion) : null;

  for (const rel of sorted) {
    const curParsed = parseSemver(rel.version);
    if (prevParsed && curParsed && curParsed.major > prevParsed.major) {
      result.majorBump = true;
      pushUnique(
        result.breakingChanges,
        `Major SemVer bump ${normalizeVersionString(prevParsed.raw)} -> ${normalizeVersionString(curParsed.raw)} (review API compatibility)`,
        rel.version,
      );
    }
    if (curParsed) prevParsed = curParsed;

    const body = typeof rel.body === "string" ? rel.body : "";
    if (!body.trim()) continue;

    // Extract explicit CVE / GHSA identifiers anywhere in the body
    const advisories = body.match(CVE_RE) || [];
    if (advisories.length > 0 && CRITICAL_SEC_RE.test(body)) {
      result.hasCriticalSecurity = true;
    }

    let currentSection = null;
    for (const rawLine of body.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;

      if (line.startsWith("#")) {
        const hit = SECTION_HEADERS.find((h) => h.re.test(line));
        currentSection = hit ? hit.bucket : null;
        continue;
      }

      if (/^(?:\*\*Full Changelog\*\*|Full Changelog:|<!--)/i.test(line)) continue;

      // Priority order: security -> breaking -> migration -> deprecation -> feature
      if (SECURITY_LINE_RE.test(line) || currentSection === "securityFixes") {
        if (CRITICAL_SEC_RE.test(line)) result.hasCriticalSecurity = true;
        pushUnique(result.securityFixes, line, rel.version);
      }
      if (BREAKING_LINE_RE.test(line) || currentSection === "breakingChanges") {
        pushUnique(result.breakingChanges, line, rel.version);
      }
      if (MIGRATION_LINE_RE.test(line) || currentSection === "migrationNotes") {
        pushUnique(result.migrationNotes, line, rel.version);
      }
      if (DEPRECATION_LINE_RE.test(line) || currentSection === "deprecations") {
        pushUnique(result.deprecations, line, rel.version);
      }
      if (
        (FEATURE_LINE_RE.test(line) || currentSection === "newFeatures") &&
        !BREAKING_LINE_RE.test(line)
      ) {
        pushUnique(result.newFeatures, line, rel.version);
      }
    }
  }

  return result;
}

export function computeRiskLevel(classified) {
  const { majorBump, breakingChanges, securityFixes, deprecations, hasCriticalSecurity } = classified;
  if (
    (hasCriticalSecurity && (majorBump || breakingChanges.length > 0)) ||
    (securityFixes.length >= 2 && breakingChanges.length >= 3)
  ) {
    return "critical";
  }
  if (majorBump || breakingChanges.length > 0) {
    return "high";
  }
  if (securityFixes.length > 0 || deprecations.length > 0) {
    return "medium";
  }
  return "low";
}

function renderMarkdownSummary(digest) {
  const lines = [
    `### ${digest.ecosystem}:${digest.packageName} (${digest.fromVersion || "initial"} -> ${digest.toVersion})`,
    `Risk: **${digest.riskLevel.toUpperCase()}** | Releases: ${digest.releasesBetweenCount} | Latest: ${digest.latestVersion}`,
  ];
  const sections = [
    ["Breaking", digest.breakingChanges],
    ["Security", digest.securityFixes],
    ["Migration", digest.migrationNotes],
    ["Deprecated", digest.deprecations],
    ["Features", digest.newFeatures],
  ];
  for (const [label, items] of sections) {
    if (!items || items.length === 0) continue;
    lines.push(`**${label}:**`);
    for (const item of items.slice(0, 4)) {
      lines.push(`- ${item}`);
    }
  }
  return lines.join("\n");
}

function byteLength(obj) {
  return Buffer.byteLength(JSON.stringify(obj), "utf8");
}

/**
 * Guarantees serialized JSON digest strictly stays within MAX_DIGEST_BYTES (<2.5 KB).
 */
export function buildCompactDigest({
  ecosystem,
  packageName,
  fromVersion,
  toVersion,
  latestVersion,
  releasesBetweenCount,
  classified,
  includeMarkdownSummary = true,
  maxBytes = MAX_DIGEST_BYTES,
}) {
  const digest = {
    ecosystem,
    packageName,
    fromVersion: fromVersion ? normalizeVersionString(fromVersion) : null,
    toVersion: normalizeVersionString(toVersion),
    latestVersion: normalizeVersionString(latestVersion),
    releasesBetweenCount,
    riskLevel: computeRiskLevel(classified),
    breakingChanges: [...classified.breakingChanges],
    securityFixes: [...classified.securityFixes],
    deprecations: [...classified.deprecations],
    newFeatures: [...classified.newFeatures],
    migrationNotes: [...classified.migrationNotes],
  };

  if (includeMarkdownSummary) {
    digest.tokenOptimizedMarkdown = renderMarkdownSummary(digest);
  }

  // Deterministic budget trimming: preserve breaking & security longest, trim features first.
  const trimOrder = [
    "newFeatures",
    "deprecations",
    "migrationNotes",
    "securityFixes",
    "breakingChanges",
  ];
  let guard = 0;
  while (byteLength(digest) > maxBytes && guard < 200) {
    guard += 1;
    let trimmedAny = false;
    for (const field of trimOrder) {
      if (digest[field].length > 1) {
        digest[field].pop();
        trimmedAny = true;
        break;
      }
    }
    if (includeMarkdownSummary) {
      digest.tokenOptimizedMarkdown = renderMarkdownSummary(digest);
    }
    if (!trimmedAny) break;
  }

  if (includeMarkdownSummary && byteLength(digest) > maxBytes) {
    const excess = byteLength(digest) - maxBytes + 24;
    const targetLen = Math.max(40, digest.tokenOptimizedMarkdown.length - excess);
    digest.tokenOptimizedMarkdown = `${digest.tokenOptimizedMarkdown.slice(0, targetLen)}...`;
  }

  // Final safeguard: drop optional non-critical strings if still oversized.
  while (byteLength(digest) > maxBytes) {
    const longest = trimOrder
      .map((k) => [k, digest[k].length])
      .sort((a, b) => b[1] - a[1])[0];
    if (!longest || longest[1] === 0) {
      if (digest.tokenOptimizedMarkdown && digest.tokenOptimizedMarkdown.length > 0) {
        digest.tokenOptimizedMarkdown = "";
      } else {
        break;
      }
    } else {
      digest[longest[0]].pop();
    }
  }

  return digest;
}
