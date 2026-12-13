#!/usr/bin/env node
// Generate the AI world-design prompt from MirageGate's live OpenUI component
// library (baker/openui/library.mjs).
//
// Why this exists:
//   MirageGate no longer ships a heavy llama.cpp container (`baker-slm`).
//   Instead, operators design custom decoy worlds offline with any AI coding
//   assistant or OpenUI-compatible LLM using this schema-backed prompt, render
//   the resulting OpenUI Lang programs to static HTML templates (`npm run render`),
//   and run the lightweight deterministic air-gapped baker (`make bake`).
//
// Usage:
//   node prompt.mjs                     print the full world-design prompt
//   node prompt.mjs --write             update baker/openui/WORLD_DESIGN_PROMPT.md
//   node prompt.mjs --check             fail if WORLD_DESIGN_PROMPT.md is stale
//   node prompt.mjs --page portal       emit strict OpenUI Lang system prompt for one page
//   node prompt.mjs --page login        (portal | login | 404)
//   node prompt.mjs --scenario "..."    append a target persona/industry brief
//   node prompt.mjs --out PATH          write prompt to PATH
import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createDecoyLibrary } from "./library.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_PROMPT_FILE = path.join(HERE, "WORLD_DESIGN_PROMPT.md");

const PAGE_SPECS = {
  portal: {
    file: "baker/openui/programs/portal.openui",
    root: "DeployConsole",
    placeholders: ["{{ORG}}", "{{HOST}}", "{{VERSION}}", "{{WINDOW}}", "{{ISSUE}}"],
    rules: [
      "Keep all five placeholders verbatim: {{ORG}}, {{HOST}}, {{VERSION}}, {{WINDOW}}, {{ISSUE}}.",
      "Do not invent any other {{...}} placeholders; bake.py rejects unknown placeholders.",
      "The checks array MUST include links to /api/v2/debug/config, /api/v2/debug/tokens, and /internal-staging/deploy-status.",
      "Every href must be a relative path or in-page anchor (never http:// or https://).",
      "Never include self-announcing words (miragegate, openui, synthetic, decoy) or real credentials, domains, or people.",
    ],
    example: [
      'root = DeployConsole("{{ORG}}", "{{HOST}}", "{{VERSION}}", "{{WINDOW}}", "{{ISSUE}}", [nav1, nav2, nav3], [stat1, stat2, stat3], [check1, check2, check3])',
      'nav1 = NavItem("Overview", "/", true)',
      'nav2 = NavItem("Release checks", "#release-checks")',
      'nav3 = NavItem("Environment", "#environment")',
      'stat1 = Stat("Environment", "Staging", "ok", "isolated network")',
      'stat2 = Stat("Build", "{{VERSION}}", "info", "rolling out")',
      'stat3 = Stat("Change", "{{ISSUE}}", "warn", "approved window")',
      'check1 = Check("Load deployment configuration", "/api/v2/debug/config", "debug API")',
      'check2 = Check("Fetch a short-lived debug token", "/api/v2/debug/tokens", "debug API")',
      'check3 = Check("Check deploy status", "/internal-staging/deploy-status", "internal")',
    ].join("\n"),
  },
  login: {
    file: "baker/openui/programs/login.openui",
    root: "SignIn",
    placeholders: ["{{ORG}}", "{{HOST}}", "{{VERSION}}", "{{ISSUE}}"],
    rules: [
      "Keep all four placeholders verbatim: {{ORG}}, {{HOST}}, {{VERSION}}, {{ISSUE}}.",
      "Do not invent any other {{...}} placeholders; bake.py rejects unknown placeholders.",
      "Never include self-announcing words (miragegate, openui, synthetic, decoy) or real credentials, domains, or people.",
    ],
    example: [
      'root = SignIn("{{ORG}}", "Staff sign-in", "Use your directory account. Access to this environment is limited to the release team.", [fact1, fact2, fact3], "Issue {{ISSUE}} tracks the maintenance on {{HOST}}.")',
      'fact1 = Fact("Host", "{{HOST}}")',
      'fact2 = Fact("Build", "{{VERSION}}")',
      'fact3 = Fact("Change", "{{ISSUE}}")',
    ].join("\n"),
  },
  404: {
    file: "baker/openui/programs/404.openui",
    root: "NotFound",
    placeholders: ["{{ORG}}"],
    rules: [
      "Keep the {{ORG}} placeholder verbatim and do not add other {{...}} placeholders.",
      "Keep status code as \"404\".",
      "Never include self-announcing words (miragegate, openui, synthetic, decoy) or external URLs.",
    ],
    example:
      'root = NotFound("{{ORG}}", "404", "Page not found", "The requested path is not part of the {{ORG}} staging deployment.")',
  },
};

function buildPageSystemPrompt(pageKey) {
  const spec = PAGE_SPECS[pageKey];
  if (!spec) {
    throw new Error(`unknown page "${pageKey}" (expected: portal, login, 404)`);
  }
  const library = createDecoyLibrary(spec.root);
  return library.prompt({
    additionalRules: spec.rules,
    examples: [spec.example],
  });
}

function extractComponentSignatures() {
  const raw = createDecoyLibrary("DeployConsole").prompt();
  const marker = "## Component Signatures\n";
  const start = raw.indexOf(marker);
  if (start < 0) {
    throw new Error("unable to extract Component Signatures from OpenUI library prompt");
  }
  const rest = raw.slice(start + marker.length);
  const nextHeading = rest.indexOf("\n## ");
  return (nextHeading >= 0 ? rest.slice(0, nextHeading) : rest).trim();
}

function buildWorldDesignPrompt(scenario) {
  const signatures = extractComponentSignatures();
  const brief = scenario
    ? scenario.trim()
    : [
        "Replace this section with your target persona, industry, domain, and visual tone.",
        "Example: \"Design a realistic internal staging portal for 'Northstar Payments' on",
        "domain 'northstar-staging.example' using a restrained fintech ops tone (theme:",
        "'api_gateway', route_randomization: true).\"",
      ].join(" ");

  return `# MirageGate AI World Designer Prompt (OpenUI)

> Auto-generated from \`baker/openui/library.mjs\` via \`cd baker/openui && npm run prompt -- --write\`.
> Paste this prompt into your AI coding assistant (or OpenUI Gateway workflow) to design a custom decoy world, then compile it offline with OpenUI and bake it deterministically.

## Role & Goal

You are designing a coherent, realistic, strictly synthetic internal staging environment for MirageGate using **OpenUI Lang** (\`@openuidev/react-lang\`). Everything you produce is compiled offline into static HTML templates and baked deterministically—no model runs in the live request path.

## Deliverables

Update or generate the following files so they belong to one believable organization and operational narrative:

1. **\`configs/world.json\`** — operator branding and baker settings:
   - \`domain\`: lowercase domain **owned by the operator** (or omit / \`""\` to stay in the reserved \`.mirage.invalid\` zone). Never target a third party.
   - \`organization\`: 3–64 characters matching \`^[A-Za-z0-9][A-Za-z0-9 .&_-]{2,63}$\`.
   - \`staging_host\`: optional lowercase hostname prefix (e.g. \`"preprod-east"\`).
   - \`service\`: optional service name (e.g. \`"gateway"\`, \`"portal-api"\`, \`"release-api"\`, \`"orders-api"\`).
   - \`theme\`: one of \`"deploy_console"\`, \`"ci_runner"\`, \`"api_gateway"\`, \`"internal_wiki"\`, or \`"auto"\`.
   - \`route_randomization\`: \`true\` or \`false\`.
2. **\`baker/openui/programs/portal.openui\`** — root component \`DeployConsole\`.
3. **\`baker/openui/programs/login.openui\`** — root component \`SignIn\`.
4. **\`baker/openui/programs/404.openui\`** — root component \`NotFound\`.
5. **\`baker/openui/styles.css\`** *(optional)* — refine colors, spacing, or typography tokens using system fonts only (no external \`@import\` or \`url(http...)\`).

## OpenUI Lang Rules

1. Each statement is on its own line: \`identifier = Expression\`.
2. Every program must define \`root = <RootComponent>(...)\` on the first statement line.
3. Arguments are **positional** (never \`key: value\`). Optional arguments may be omitted from the end.
4. Every defined variable (other than \`root\`) must be reachable from \`root\` (no orphans, no unresolved references).
5. Use double-quoted strings with backslash escaping; list props always use \`[...]\`.

## Component Signatures (from \`baker/openui/library.mjs\`)

${signatures}

## Required Placeholders (Exact Set)

\`baker/bake.py\` substitutes these per-seed placeholders and fails if any are missing or unknown:

| File | Root | Required Placeholders |
| :--- | :--- | :--- |
| \`baker/openui/programs/portal.openui\` | \`DeployConsole\` | \`{{ORG}}\`, \`{{HOST}}\`, \`{{VERSION}}\`, \`{{WINDOW}}\`, \`{{ISSUE}}\` |
| \`baker/openui/programs/login.openui\` | \`SignIn\` | \`{{ORG}}\`, \`{{HOST}}\`, \`{{VERSION}}\`, \`{{ISSUE}}\` |
| \`baker/openui/programs/404.openui\` | \`NotFound\` | \`{{ORG}}\` |

## Required Detection & Safety Contracts

- **Staging canary chain**: \`portal.openui\` \`checks\` MUST include links to \`/api/v2/debug/config\`, \`/api/v2/debug/tokens\`, and \`/internal-staging/deploy-status\` (when \`route_randomization\` is enabled, \`bake.py\` rewrites them automatically per seed).
- **Login trap route**: \`SignIn\` renders \`<form method="post" action="/legacy-admin/login">\` automatically—do not alter that contract in \`library.mjs\`.
- **Human exit link**: Every root component renders \`<a href="/">Return to Main Site</a>\`—preserve it.
- **Static & zero-egress HTML**: No \`<script>\`, \`<img>\`, \`<link>\`, \`<iframe>\`, \`<object>\`, inline \`on*=\` handlers, or \`http://\`/\`https://\` URLs anywhere in rendered output.
- **No fingerprinting**: Never include the words \`miragegate\`, \`openui\`, \`synthetic\`, or \`decoy\` anywhere in generated copy or programs.
- **Strictly synthetic**: Never include real credentials, secrets, customer PII, or third-party domains.

## Valid Reference Examples

### \`baker/openui/programs/portal.openui\`
\`\`\`openui
${PAGE_SPECS.portal.example}
\`\`\`

### \`baker/openui/programs/login.openui\`
\`\`\`openui
${PAGE_SPECS.login.example}
\`\`\`

### \`baker/openui/programs/404.openui\`
\`\`\`openui
${PAGE_SPECS["404"].example}
\`\`\`

## Verification Steps (Run After Editing)

\`\`\`sh
cd baker/openui
npm run render
npm run check
cd ../..
make bake
python3 -m unittest tests/test_openui_baker_templates.py tests/test_baker.py
\`\`\`

## Target World Brief

${brief}
`;
}

function parseArgs(argv) {
  const opts = {
    write: false,
    check: false,
    page: null,
    scenario: null,
    out: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--write") {
      opts.write = true;
    } else if (arg === "--check") {
      opts.check = true;
    } else if (arg === "--page" && argv[i + 1]) {
      opts.page = argv[++i];
    } else if (arg.startsWith("--page=")) {
      opts.page = arg.slice("--page=".length);
    } else if (arg === "--scenario" && argv[i + 1]) {
      opts.scenario = argv[++i];
    } else if (arg.startsWith("--scenario=")) {
      opts.scenario = arg.slice("--scenario=".length);
    } else if (arg === "--out" && argv[i + 1]) {
      opts.out = path.resolve(argv[++i]);
    } else if (arg.startsWith("--out=")) {
      opts.out = path.resolve(arg.slice("--out=".length));
    } else if (arg === "-h" || arg === "--help") {
      console.log(
        "Usage: node prompt.mjs [--write | --check | --page portal|login|404] [--scenario TEXT] [--out PATH]",
      );
      process.exit(0);
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const content = opts.page
    ? buildPageSystemPrompt(opts.page)
    : buildWorldDesignPrompt(opts.scenario);

  if (opts.check) {
    const target = opts.out || DEFAULT_PROMPT_FILE;
    const current = await readFile(target, "utf8").catch(() => null);
    if (current !== content) {
      console.error(
        `prompt: ${path.relative(process.cwd(), target)} is stale; run \`npm run prompt -- --write\` in baker/openui`,
      );
      process.exitCode = 1;
    } else {
      console.log(`prompt: ${path.relative(process.cwd(), target)} up to date`);
    }
    return;
  }

  if (opts.write || opts.out) {
    const target = opts.out || DEFAULT_PROMPT_FILE;
    await writeFile(target, content, "utf8");
    console.log(`prompt: wrote ${path.relative(process.cwd(), target)}`);
    return;
  }

  process.stdout.write(content);
}

main().catch((error) => {
  console.error(`prompt: ${error.message}`);
  process.exitCode = 1;
});
