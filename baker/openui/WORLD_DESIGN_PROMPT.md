# MirageGate AI World Designer Prompt (OpenUI)

> Auto-generated from `baker/openui/library.mjs` via `cd baker/openui && npm run prompt -- --write`.
> Paste this prompt into your AI coding assistant (or OpenUI Gateway workflow) to design a custom decoy world, then compile it offline with OpenUI and bake it deterministically.

## Role & Goal

You are designing a coherent, realistic, strictly synthetic internal staging environment for MirageGate using **OpenUI Lang** (`@openuidev/react-lang`). Everything you produce is compiled offline into static HTML templates and baked deterministically—no model runs in the live request path.

## Deliverables

Update or generate the following files so they belong to one believable organization and operational narrative:

1. **`configs/world.json`** — operator branding and baker settings:
   - `domain`: lowercase domain **owned by the operator** (or omit / `""` to stay in the reserved `.mirage.invalid` zone). Never target a third party.
   - `organization`: 3–64 characters matching `^[A-Za-z0-9][A-Za-z0-9 .&_-]{2,63}$`.
   - `staging_host`: optional lowercase hostname prefix (e.g. `"preprod-east"`).
   - `service`: optional service name (e.g. `"gateway"`, `"portal-api"`, `"release-api"`, `"orders-api"`).
   - `theme`: one of `"deploy_console"`, `"ci_runner"`, `"api_gateway"`, `"internal_wiki"`, or `"auto"`.
   - `route_randomization`: `true` or `false`.
2. **`baker/openui/programs/portal.openui`** — root component `DeployConsole`.
3. **`baker/openui/programs/login.openui`** — root component `SignIn`.
4. **`baker/openui/programs/404.openui`** — root component `NotFound`.
5. **`baker/openui/styles.css`** *(optional)* — refine colors, spacing, or typography tokens using system fonts only (no external `@import` or `url(http...)`).

## OpenUI Lang Rules

1. Each statement is on its own line: `identifier = Expression`.
2. Every program must define `root = <RootComponent>(...)` on the first statement line.
3. Arguments are **positional** (never `key: value`). Optional arguments may be omitted from the end.
4. Every defined variable (other than `root`) must be reachable from `root` (no orphans, no unresolved references).
5. Use double-quoted strings with backslash escaping; list props always use `[...]`.

## Component Signatures (from `baker/openui/library.mjs`)

Arguments marked with ? are optional. Sub-components can be inline or referenced; prefer references for better streaming.

NavItem(label: string, href: string, active?: boolean) — One sidebar navigation row. active marks the current section.
Stat(label: string, value: string, tone?: "ok" | "warn" | "info", detail?: string) — A deployment fact shown in the top summary row. tone is ok, warn or info; detail is small print.
Check(label: string, href: string, hint?: string) — One release-check row: a link to a staging endpoint plus an optional hint.
Fact(label: string, value: string) — A label/value pair in the sign-in brand panel.
DeployConsole(brand: string, host: string, version: string, window: string, issue: string, nav: NavItem[], stats: Stat[], checks: Check[]) — Root for the staging deployment portal: brand, host, build, maintenance window, change id, navigation, summary stats and release-check links.
SignIn(brand: string, title: string, subtitle: string, facts: Fact[], notice: string) — Root for the staging staff sign-in page: brand, heading, supporting copy, environment facts and the notice line.
NotFound(brand: string, code: string, title: string, message: string) — Root for the staging 404 page: brand, status code, title and explanatory message.

## Required Placeholders (Exact Set)

`baker/bake.py` substitutes these per-seed placeholders and fails if any are missing or unknown:

| File | Root | Required Placeholders |
| :--- | :--- | :--- |
| `baker/openui/programs/portal.openui` | `DeployConsole` | `{{ORG}}`, `{{HOST}}`, `{{VERSION}}`, `{{WINDOW}}`, `{{ISSUE}}` |
| `baker/openui/programs/login.openui` | `SignIn` | `{{ORG}}`, `{{HOST}}`, `{{VERSION}}`, `{{ISSUE}}` |
| `baker/openui/programs/404.openui` | `NotFound` | `{{ORG}}` |

## Required Detection & Safety Contracts

- **Staging canary chain**: `portal.openui` `checks` MUST include links to `/api/v2/debug/config`, `/api/v2/debug/tokens`, and `/internal-staging/deploy-status` (when `route_randomization` is enabled, `bake.py` rewrites them automatically per seed).
- **Login trap route**: `SignIn` renders `<form method="post" action="/legacy-admin/login">` automatically—do not alter that contract in `library.mjs`.
- **Human exit link**: Every root component renders `<a href="/">Return to Main Site</a>`—preserve it.
- **Static & zero-egress HTML**: No `<script>`, `<img>`, `<link>`, `<iframe>`, `<object>`, inline `on*=` handlers, or `http://`/`https://` URLs anywhere in rendered output.
- **No fingerprinting**: Never include the words `miragegate`, `openui`, `synthetic`, or `decoy` anywhere in generated copy or programs.
- **Strictly synthetic**: Never include real credentials, secrets, customer PII, or third-party domains.

## Valid Reference Examples

### `baker/openui/programs/portal.openui`
```openui
root = DeployConsole("{{ORG}}", "{{HOST}}", "{{VERSION}}", "{{WINDOW}}", "{{ISSUE}}", [nav1, nav2, nav3], [stat1, stat2, stat3], [check1, check2, check3])
nav1 = NavItem("Overview", "/", true)
nav2 = NavItem("Release checks", "#release-checks")
nav3 = NavItem("Environment", "#environment")
stat1 = Stat("Environment", "Staging", "ok", "isolated network")
stat2 = Stat("Build", "{{VERSION}}", "info", "rolling out")
stat3 = Stat("Change", "{{ISSUE}}", "warn", "approved window")
check1 = Check("Load deployment configuration", "/api/v2/debug/config", "debug API")
check2 = Check("Fetch a short-lived debug token", "/api/v2/debug/tokens", "debug API")
check3 = Check("Check deploy status", "/internal-staging/deploy-status", "internal")
```

### `baker/openui/programs/login.openui`
```openui
root = SignIn("{{ORG}}", "Staff sign-in", "Use your directory account. Access to this environment is limited to the release team.", [fact1, fact2, fact3], "Issue {{ISSUE}} tracks the maintenance on {{HOST}}.")
fact1 = Fact("Host", "{{HOST}}")
fact2 = Fact("Build", "{{VERSION}}")
fact3 = Fact("Change", "{{ISSUE}}")
```

### `baker/openui/programs/404.openui`
```openui
root = NotFound("{{ORG}}", "404", "Page not found", "The requested path is not part of the {{ORG}} staging deployment.")
```

## Verification Steps (Run After Editing)

```sh
cd baker/openui
npm run render
npm run check
cd ../..
make bake
python3 -m unittest tests/test_openui_baker_templates.py tests/test_baker.py
```

## Target World Brief

Replace this section with your target persona, industry, domain, and visual tone. Example: "Design a realistic internal staging portal for 'Northstar Payments' on domain 'northstar-staging.example' using a restrained fintech ops tone (theme: 'api_gateway', route_randomization: true)."
