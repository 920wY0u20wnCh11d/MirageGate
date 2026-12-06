<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex, nofollow">
  <title>{{ORG}} Staging Portal</title>
  <style>
    :root { color-scheme: light; }
    body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; background: #f4f6f8; color: #1f2933; }
    header { background: #1f3a5f; color: #fff; padding: 14px 24px; }
    main { max-width: 760px; margin: 40px auto; background: #fff; padding: 32px; border-radius: 8px; box-shadow: 0 1px 4px rgba(0,0,0,.12); }
    code { background: #eef1f4; padding: 2px 5px; border-radius: 3px; }
    .status { display: inline-block; padding: 4px 10px; border-radius: 999px; background: #fde68a; color: #7c4a03; font-size: .85rem; }
    footer { margin-top: 28px; font-size: .9rem; }
    a { color: #1d4ed8; }
  </style>
</head>
<body>
  <header>
    <strong>{{ORG}}</strong> &mdash; staging environment
  </header>
  <main>
    <h1>Deployment portal</h1>
    <p class="status">Maintenance window {{WINDOW}}</p>
    <p>
      Build <code>{{VERSION}}</code> is being rolled out to
      <code>{{HOST}}</code>. Debug endpoints are enabled for the release check.
    </p>
    <h2>Release checks</h2>
    <ol>
      <li><a href="/api/v2/debug/config">Load deployment configuration</a></li>
      <li><a href="/api/v2/debug/tokens">Fetch a short-lived debug token</a></li>
      <li><a href="/internal-staging/deploy-status">Check deploy status</a></li>
    </ol>
    <p>Reference issue: <code>{{ISSUE}}</code></p>
    <footer>
      <a href="/">Return to Main Site</a>
    </footer>
  </main>
</body>
</html>
