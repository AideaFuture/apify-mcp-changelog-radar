# MCP Package Changelog & Breaking-Change Radar

> **Stop AI coding agents from breaking builds on blind library upgrades.**
> Ultra-fast (**`<1s`**), zero-browser Apify Actor & MCP tool that queries official package registries (`npm`, `PyPI`, `Crates.io`, `GitHub Releases`) and returns a **compact `<2.5 KB` JSON migration digest** with exact SemVer deltas, breaking changes, CVE security fixes, deprecations, and upgrade notes.

![Runtime](https://img.shields.io/badge/runtime-zero--browser%20Node.js%2022-emerald)
![Latency](https://img.shields.io/badge/latency-%3C1s%20per%20package-blue)
![Payload](https://img.shields.io/badge/output-%3C2.5%20KB%20MCP--ready-purple)
![License](https://img.shields.io/badge/license-MIT-yellow)

---

## Why AI Agents & MCP Hosts Use This Actor

When Cursor, Claude Code, Devin, or custom CI agents upgrade dependencies, scraping full HTML docs or raw GitHub changelogs bloats context windows and burns thousands of LLM tokens.

**MCP Package Changelog & Breaking-Change Radar** runs with **pure Node.js `fetch` (no headless Chromium, near-zero compute overhead)** and delivers deterministic, token-budgeted upgrade intelligence:

- **4 Official Ecosystems**: `npm` (`registry.npmjs.org`), `PyPI` (`pypi.org`), `Crates.io` (`crates.io/api/v1`), and `GitHub Releases` (`api.github.com`).
- **Deterministic Classification**: Extracts `breakingChanges`, `securityFixes` (`CVE`/`GHSA`/XSS/RCE/SSRF/prototype pollution), `deprecations`, `newFeatures`, `migrationNotes`, and computes `riskLevel` (`low` | `medium` | `high` | `critical`).
- **Strict `<2.5 KB` Output Budget**: Automatically trims low-signal features first while preserving critical breaking changes and CVEs so every item fits effortlessly inside MCP tool responses.
- **Optional GitHub Release Enrichment**: Set `fetchGitHubNotes: true` to cross-enrich `npm`/`PyPI`/`Crates.io` packages with full GitHub release notes (gracefully degrades on rate limits).
- **Honest Pay-Per-Event Pricing**: Failed lookups (e.g., `404 Not Found`) are **never charged**.

---

## Pay-Per-Event Pricing

| Event Name | Description | Price (USD) |
| :--- | :--- | ---: |
| `actor-start` | Lightweight zero-browser Actor initialization | `$0.001` |
| **`package-delta-analyzed`** *(primary)* | Per successfully analyzed package delta (`<2.5 KB` JSON + Markdown digest) | **`$0.01`** |

---

## Input Example

```json
{
  "ecosystem": "npm",
  "packages": [
    {
      "name": "express",
      "fromVersion": "4.18.2",
      "toVersion": "4.21.2"
    }
  ],
  "maxReleasesPerPackage": 25,
  "includeMarkdownSummary": true,
  "fetchGitHubNotes": false
}
```

For `ecosystem: "github"`, pass `"owner/repo"` as `name` (e.g., `"expressjs/express"`).

---

## Output Example (`<2.5 KB` JSON)

```json
{
  "ecosystem": "github",
  "packageName": "acme/widget",
  "fromVersion": "1.5.0",
  "toVersion": "2.0.0",
  "latestVersion": "2.0.0",
  "releasesBetweenCount": 1,
  "riskLevel": "critical",
  "breakingChanges": [
    "[2.0.0] Major SemVer bump 1.5.0 -> 2.0.0 (review API compatibility)",
    "[2.0.0] feat!: dropped support for Node 16; minimum Node 18 required"
  ],
  "securityFixes": [
    "[2.0.0] Fixed CVE-2026-12345 RCE vulnerability in parser"
  ],
  "deprecations": [
    "[2.0.0] legacyParse() is deprecated and will be removed in v3"
  ],
  "newFeatures": [
    "[2.0.0] feat(core): added streaming JSON decoder"
  ],
  "migrationNotes": [
    "[2.0.0] Replace legacyParse(x) with parseStrict(x)"
  ],
  "tokenOptimizedMarkdown": "### github:acme/widget (1.5.0 -> 2.0.0)\nRisk: **CRITICAL** | Releases: 1 | Latest: 2.0.0\n**Breaking:**\n- [2.0.0] Major SemVer bump 1.5.0 -> 2.0.0 (review API compatibility)\n- [2.0.0] feat!: dropped support for Node 16; minimum Node 18 required"
}
```

---

## Connect via Apify MCP Server

Use this Actor directly as a tool inside Cursor, Claude Desktop, or any MCP client via Apify's hosted MCP endpoint:

```json
{
  "mcpServers": {
    "apify": {
      "url": "https://mcp.apify.com?actors=aideafuture/apify-mcp-changelog-radar"
    }
  }
}
```

*(Replace actor ID slug with your published Apify username/slug if different.)*

---

## Local Development & Verification

```bash
# Zero-network unit tests (12 suites covering SemVer, 4 registries, <2.5 KB cap, PPE billing, .actor schemas)
npm test

# Syntax checks
npm run check

# Run locally without Apify Cloud credentials
npm run local -- --input='{"ecosystem":"npm","packages":[{"name":"express","fromVersion":"4.18.2","toVersion":"4.21.2"}]}'
```

## License

[MIT](./LICENSE) © 2026 AideaFuture
