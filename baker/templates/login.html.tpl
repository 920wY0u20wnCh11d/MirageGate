<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex, nofollow">
  <title>{{ORG}} Staff Login</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #eef2f7; display: grid; place-items: center; min-height: 100vh; margin: 0; }
    form { background: #fff; padding: 32px; border-radius: 8px; width: 320px; box-shadow: 0 1px 6px rgba(0,0,0,.15); }
    input { width: 100%; padding: 9px; margin: 6px 0 14px; box-sizing: border-box; }
    button { width: 100%; padding: 10px; background: #1f3a5f; color: #fff; border: 0; border-radius: 4px; }
    footer { margin-top: 20px; font-size: .9rem; }
  </style>
</head>
<body>
  <main>
    <form method="post" action="/legacy-admin/login">
      <h1>{{ORG}}</h1>
      <p>Staging staff sign-in &middot; build {{VERSION}}</p>
      <label for="u">Username</label>
      <input id="u" name="username" autocomplete="username">
      <label for="p">Password</label>
      <input id="p" name="password" type="password" autocomplete="current-password">
      <button type="submit">Sign in</button>
      <p>Issue {{ISSUE}} tracks the maintenance on {{HOST}}.</p>
    </form>
    <footer><a href="/">Return to Main Site</a></footer>
  </main>
</body>
</html>
