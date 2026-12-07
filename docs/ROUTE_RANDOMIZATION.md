# Optional Route Randomization

> English · [简体中文](ROUTE_RANDOMIZATION.zh-CN.md) · [繁體中文](ROUTE_RANDOMIZATION.zh-TW.md)

MirageGate can vary the **leaf names** of its baked debug/deploy/config routes
per seed. This is disabled by default. It is a diversity feature, not a
per-request randomizer: a seed’s route map is fixed, deterministic and written
into the ledger and manifest.

## Enable

Set either the environment flag:

```sh
WORLD_ROUTE_RANDOMIZATION=true make bake
```

or the world config key:

```json
{
  "route_randomization": true
}
```

The world config file wins over the environment. The default is `false`, so
existing deployments and E2E paths remain unchanged.

## What changes

When enabled, each seed gets:

```json
"routes": {
  "debug_config": "/api/v2/debug/environment",
  "debug_tokens": "/api/v2/debug/session-token",
  "debug_validate": "/api/v2/debug/tokens/verify",
  "deploy_status": "/internal-staging/deployment-state",
  "appsettings": "/config/application.json"
},
"route_files": {
  "debug_config": "api/v2/debug/environment.json",
  "debug_tokens": "api/v2/debug/session-token.json",
  "debug_validate": "api/v2/debug/tokens/verify.json",
  "deploy_status": "internal-staging/deployment-state.json",
  "appsettings": "config/application.json"
}
```

The ledger `chain` contains the actual seed paths. The portal links, chained
`config.json` endpoints, deploy-status `next_action` and artifact filenames are
rewritten to match.

The scoring prefixes are deliberately fixed:

```text
/api/v2/debug/
/internal-staging/
/config/
```

Only the leaf names vary. This is required because the edge scores a request
before it selects or loads the actor’s seed; `access.lua` must be able to
recognize a canary from a stable prefix.

## Edge behavior

The edge resolves routes from the locked seed’s ledger:

```text
routes.debug_config        -> actual lookup path
routes.debug_tokens        -> actual lookup path
routes.debug_validate      -> actual lookup path
routes.deploy_status       -> actual lookup path
routes.appsettings         -> actual lookup path

route_files.debug_config   -> baked artifact path
...
```

If a ledger has no route map, the edge uses the legacy fixed paths. A legacy
request such as `/api/v2/debug/config` against a randomized world returns the
normal 404/dead-end response rather than being silently rewritten.

The route map does **not** change tiering. It only changes where the baked
artifacts live and which paths the content handler recognizes.

## Verification

```sh
make test
python3 -m unittest tests.test_baker.RouteRandomizationTests -v
```

A focused runtime check can bake to a temporary directory, run an isolated edge
container against that world directory, and request the route map paths from the
resulting ledger. The route-map paths must return the baked content; the legacy
paths should not.

## Limits

- A single actor sees only one locked seed, so route variation does not help that
  actor by itself.
- It helps when an actor can sample multiple seeds (for example by rotating UA
  family or source IP).
- Route names must remain plausible. Random-looking names are a fingerprint.
- Never randomize per request. The seed map must stay byte-stable for the
  locked world.
- Different prefixes are intentionally not supported because they would break
  pre-seed canary scoring; changing that requires a separate two-phase routing
  design.
