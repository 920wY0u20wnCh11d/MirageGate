# OpenUI decoy templates

Source of truth for the three HTML decoy pages the baker ships:

| OpenUI program | Rendered template | Baked page |
| :--- | :--- | :--- |
| `programs/portal.openui` | `../templates/portal.html.tpl` | `index.html` |
| `programs/login.openui` | `../templates/login.html.tpl` | `login.html` |
| `programs/404.openui` | `../templates/404.html.tpl` | `404.html` |

The programs are written in [OpenUI Lang](https://www.openui.com/docs) and
rendered by the component library in [`library.mjs`](library.mjs) with
React server rendering. The output is plain static HTML with one inline
stylesheet: no JavaScript, no images, no external fonts, no network requests.

## Why OpenUI here

OpenUI turns a small component vocabulary into composable page programs. The
decoy pages need to look like a real internal deployment console without
importing a frontend framework into the edge. OpenUI gives us a declarative
page source, a typed component contract (Zod schemas) and static output.

OpenUI runs **only at template build time**, on a developer machine or CI. The
live stack and `make bake` never call a model or execute JavaScript: they read
the committed `.html.tpl` files exactly as before.

## Edit and render

```sh
cd baker/openui
npm ci          # once; pins OpenUI 1.2.1 / React 19.3.1 via package-lock.json
npm run render  # rewrite ../templates/*.html.tpl
npm run check   # exit 1 if the committed templates drift from the programs
```

Commit both the program change and the regenerated templates. `npm run check`
is the guard against editing a rendered template by hand.

## Placeholders

`baker/bake.py` replaces these placeholders with per-world values, so they must
survive rendering verbatim:

| Placeholder | Portal | Login | 404 |
| :--- | :---: | :---: | :---: |
| `{{ORG}}` | yes | yes | yes |
| `{{HOST}}` | yes | yes | no |
| `{{VERSION}}` | yes | yes | no |
| `{{ISSUE}}` | yes | yes | no |
| `{{WINDOW}}` | yes | no | no |

`bake.render()` fails on any unreplaced placeholder, and
[`tests/test_openui_baker_templates.py`](../../tests/test_openui_baker_templates.py)
checks the exact set.

## Safety rules for changes

- Keep the exact `<a href="/">Return to Main Site</a>` exit link on every page.
- No `<script>`, `<img>`, `<link>`, iframes, forms to third parties, or external
  URLs: the pages are served by the edge as static files and must not trigger
  network requests or platform fingerprints.
- No self-announcing words ("decoy", "synthetic", product name) and no real
  credentials, domains or people.
- The login form keeps `method="post"` and `action="/legacy-admin/login"`; the
  edge tiers that path.
- Keep copy generic and human-safe: no exploit payloads, no prompt injection.

## Component vocabulary

`DeployConsole` (portal root), `SignIn` (login root), `NotFound` (404 root),
with `NavItem`, `Stat`, `Check` and `Fact` children. Arguments are positional in
schema key order; optional args come last. Schemas live in `library.mjs` and are
the contract used for parse validation.