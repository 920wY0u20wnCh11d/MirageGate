<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex, nofollow">
  <title>{{ORG}} Staging Portal</title>
  <style>
    :root {
      color-scheme: light;
      --ink: #0f172a;
      --muted: #64748b;
      --line: #e2e8f0;
      --paper: #ffffff;
      --canvas: #f1f5f9;
      --navy: #0f1f38;
      --brand: #1d4ed8;
      --brand-strong: #1e40af;
    }

    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      background: var(--canvas);
      color: var(--ink);
      -webkit-font-smoothing: antialiased;
    }

    a {
      color: var(--brand);
    }

    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
      font-size: 0.92em;
    }

    /* Portal shell */

    .app {
      display: grid;
      grid-template-columns: 250px minmax(0, 1fr);
      min-height: 100vh;
    }

    .sidebar,
    .workspace,
    .nav {
      min-width: 0;
    }

    .sidebar {
      background: var(--navy);
      color: #cbd5e1;
      padding: 22px 16px;
      display: flex;
      flex-direction: column;
      gap: 26px;
    }

    .brandmark {
      display: flex;
      gap: 10px;
      align-items: center;
    }

    .brandmark .mark {
      width: 32px;
      height: 32px;
      border-radius: 9px;
      background: linear-gradient(135deg, #38bdf8, #818cf8);
      color: #0b1220;
      display: grid;
      place-items: center;
      font-weight: 700;
      flex: none;
    }

    .brandmark .brand-text {
      display: flex;
      flex-direction: column;
      gap: 1px;
      color: #f8fafc;
      line-height: 1.2;
      min-width: 0;
    }

    .brand-text strong {
      font-size: 0.95rem;
      letter-spacing: 0.01em;
      overflow-wrap: anywhere;
    }

    .brand-text span {
      font-size: 0.7rem;
      color: #94a3b8;
      text-transform: uppercase;
      letter-spacing: 0.08em;
    }

    .nav {
      display: flex;
      flex-direction: column;
      gap: 2px;
    }

    .nav-item {
      display: flex;
      align-items: center;
      gap: 9px;
      padding: 9px 10px;
      border-radius: 7px;
      color: #cbd5e1;
      text-decoration: none;
      font-size: 0.88rem;
    }

    .nav-item:hover {
      background: #1a2c48;
      color: #ffffff;
    }

    .nav-item.is-active {
      background: var(--brand);
      color: #ffffff;
    }

    .nav-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: currentColor;
      opacity: 0.55;
      flex: none;
    }

    .nav-item.is-active .nav-dot {
      opacity: 1;
    }

    .sidebar-note {
      margin-top: auto;
      display: flex;
      gap: 8px;
      align-items: center;
      font-size: 0.72rem;
      color: #94a3b8;
      padding: 10px;
      border: 1px solid #24395a;
      border-radius: 8px;
    }

    .pulse {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: #34d399;
      box-shadow: 0 0 0 3px rgba(52, 211, 153, 0.18);
      flex: none;
    }

    .workspace {
      display: flex;
      flex-direction: column;
      min-width: 0;
    }

    .topbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      padding: 13px 28px;
      background: var(--paper);
      border-bottom: 1px solid var(--line);
    }

    .crumbs {
      font-size: 0.83rem;
      color: var(--muted);
      display: flex;
      gap: 8px;
      align-items: center;
      min-width: 0;
    }

    .crumbs .sep {
      color: #cbd5e1;
    }

    .crumb-host {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      color: #334155;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .chips {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      justify-content: flex-end;
    }

    .chip {
      display: inline-flex;
      gap: 6px;
      align-items: center;
      padding: 4px 9px;
      border-radius: 999px;
      background: #eff6ff;
      color: var(--brand);
      font-size: 0.75rem;
      border: 1px solid #dbeafe;
      white-space: nowrap;
    }

    .chip code {
      color: inherit;
    }

    .chip-warn {
      background: #fffbeb;
      color: #92400e;
      border-color: #fde68a;
    }

    .content {
      padding: 28px;
      max-width: 1080px;
      width: 100%;
    }

    .page-head h1 {
      margin: 0 0 6px;
      font-size: 1.55rem;
      letter-spacing: -0.01em;
    }

    .page-head p {
      margin: 0 0 20px;
      color: var(--muted);
      font-size: 0.9rem;
    }

    .banner {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
      background: #fffbeb;
      border: 1px solid #fde68a;
      color: #78350f;
      padding: 12px 16px;
      border-radius: 9px;
      font-size: 0.86rem;
      margin-bottom: 20px;
    }

    .banner strong {
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: #92400e;
    }

    .banner .banner-note {
      margin-left: auto;
      color: #a16207;
      font-size: 0.78rem;
    }

    .stat-grid {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 20px;
    }

    .stat {
      background: var(--paper);
      border: 1px solid var(--line);
      border-radius: 9px;
      padding: 14px 16px;
      display: flex;
      flex-direction: column;
      gap: 3px;
      border-top: 3px solid #94a3b8;
    }

    .stat.tone-ok {
      border-top-color: #10b981;
    }

    .stat.tone-info {
      border-top-color: #3b82f6;
    }

    .stat.tone-warn {
      border-top-color: #f59e0b;
    }

    .stat-label {
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.07em;
      color: var(--muted);
    }

    .stat-value {
      font-size: 1.05rem;
      font-weight: 650;
      overflow-wrap: anywhere;
    }

    .stat-detail {
      font-size: 0.75rem;
      color: #94a3b8;
    }

    .panel {
      background: var(--paper);
      border: 1px solid var(--line);
      border-radius: 10px;
      padding: 18px 20px;
      margin-bottom: 20px;
    }

    .panel h2 {
      margin: 0 0 12px;
      font-size: 1rem;
    }

    .panel-head {
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      gap: 12px;
    }

    .panel-hint {
      font-size: 0.72rem;
      color: #94a3b8;
      text-transform: uppercase;
      letter-spacing: 0.06em;
    }

    .checks {
      list-style: none;
      margin: 0;
      padding: 0;
      display: flex;
      flex-direction: column;
    }

    .check {
      display: flex;
      justify-content: space-between;
      gap: 14px;
      align-items: baseline;
      padding: 11px 2px;
      border-top: 1px solid #f1f5f9;
    }

    .check:first-child {
      border-top: 0;
    }

    .check-link {
      display: inline-flex;
      gap: 8px;
      align-items: baseline;
      text-decoration: none;
      font-weight: 550;
      font-size: 0.9rem;
    }

    .check-link:hover {
      text-decoration: underline;
    }

    .check-arrow {
      color: #93c5fd;
    }

    .check-hint {
      font-size: 0.75rem;
      color: #94a3b8;
    }

    .split {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 20px;
    }

    .split .panel {
      margin-bottom: 0;
    }

    .facts {
      margin: 0;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }

    .facts > div {
      display: flex;
      justify-content: space-between;
      gap: 12px;
      padding-bottom: 8px;
      border-bottom: 1px dashed var(--line);
      margin: 0;
    }

    .facts > div:last-child {
      border-bottom: 0;
      padding-bottom: 0;
    }

    .facts dt {
      color: var(--muted);
      font-size: 0.82rem;
    }

    .facts dd {
      margin: 0;
      font-size: 0.82rem;
      text-align: right;
      overflow-wrap: anywhere;
    }

    .muted {
      color: var(--muted);
      font-size: 0.83rem;
    }

    .page-footer {
      display: flex;
      justify-content: space-between;
      gap: 16px;
      align-items: center;
      margin-top: 28px;
      padding-top: 16px;
      border-top: 1px solid var(--line);
      font-size: 0.85rem;
    }

    .footer-note {
      color: #94a3b8;
      font-size: 0.78rem;
    }

    /* Sign-in */

    .login {
      display: grid;
      grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
      min-height: 100vh;
    }

    .login-brand {
      background:
        radial-gradient(900px 500px at 15% 0%, rgba(56, 189, 248, 0.16), transparent 60%),
        var(--navy);
      color: #e2e8f0;
      padding: 48px;
      display: flex;
      flex-direction: column;
      gap: 18px;
      justify-content: center;
    }

    .login-brand h1 {
      color: #ffffff;
      font-size: 2rem;
      margin: 10px 0 0;
      letter-spacing: -0.02em;
    }

    .login-kicker {
      color: #94a3b8;
      max-width: 36ch;
      line-height: 1.5;
      margin: 0;
    }

    .login-brand .facts {
      margin-top: 18px;
      max-width: 360px;
    }

    .login-brand .facts > div {
      border-color: #24395a;
    }

    .login-brand .facts dt {
      color: #94a3b8;
    }

    .login-brand .facts dd {
      color: #e2e8f0;
    }

    .login-foot {
      margin-top: auto;
      color: #64748b;
      font-size: 0.78rem;
    }

    .login-panel {
      background: var(--paper);
      padding: 48px;
      display: flex;
      align-items: center;
      justify-content: center;
      width: 100%;
      min-width: 0;
    }

    .login-inner {
      width: 100%;
      max-width: 400px;
    }

    .login-panel h2 {
      margin: 0 0 6px;
      font-size: 1.3rem;
    }

    .login-sub {
      margin: 0 0 22px;
      color: var(--muted);
      font-size: 0.88rem;
    }

    .login-form {
      display: flex;
      flex-direction: column;
    }

    .login-form label {
      font-size: 0.8rem;
      font-weight: 600;
      margin-bottom: 6px;
    }

    .login-form input {
      padding: 10px 12px;
      border: 1px solid #cbd5e1;
      border-radius: 7px;
      margin-bottom: 16px;
      font: inherit;
    }

    .login-form input:focus {
      outline: 2px solid #bfdbfe;
      border-color: #3b82f6;
    }

    .login-form button {
      padding: 11px;
      border: 0;
      border-radius: 7px;
      background: var(--brand);
      color: #ffffff;
      font: inherit;
      font-weight: 600;
      cursor: pointer;
    }

    .login-form button:hover {
      background: var(--brand-strong);
    }

    .notice {
      margin: 16px 0 0;
    }

    .back-link {
      margin-top: 22px;
      font-size: 0.85rem;
    }

    /* 404 */

    .error-page {
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }

    .error-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 16px 24px;
      background: var(--paper);
      border-bottom: 1px solid var(--line);
    }

    .error-card {
      margin: auto;
      width: min(560px, calc(100% - 48px));
      background: var(--paper);
      border: 1px solid var(--line);
      border-radius: 12px;
      padding: 36px;
      box-shadow: 0 8px 24px rgba(15, 23, 42, 0.06);
    }

    .error-code {
      margin: 0;
      font-size: 0.8rem;
      letter-spacing: 0.12em;
      color: #b45309;
      font-weight: 700;
    }

    .error-card h1 {
      margin: 6px 0 10px;
      font-size: 1.5rem;
    }

    .error-message {
      color: #475569;
      line-height: 1.55;
      margin: 0 0 22px;
    }

    .button {
      display: inline-block;
      background: var(--brand);
      color: #ffffff;
      text-decoration: none;
      padding: 10px 16px;
      border-radius: 7px;
      font-size: 0.88rem;
      font-weight: 600;
    }

    .button:hover {
      background: var(--brand-strong);
    }

    .error-hint {
      margin: 18px 0 0;
      font-size: 0.78rem;
      color: #94a3b8;
    }

    @media (max-width: 900px) {
      .app {
        grid-template-columns: 1fr;
      }

      .sidebar {
        flex-direction: row;
        align-items: center;
        gap: 14px;
        padding: 12px 16px;
        flex-wrap: wrap;
      }

      .sidebar-note {
        display: none;
      }

      .nav {
        flex-direction: row;
        flex-wrap: wrap;
        gap: 6px;
      }

      .nav-item {
        padding: 7px 9px;
        font-size: 0.8rem;
      }

      .crumb-host {
        max-width: 40vw;
      }

      .split,
      .stat-grid {
        grid-template-columns: 1fr;
      }

      .content {
        padding: 18px;
      }

      .login {
        grid-template-columns: 1fr;
      }

      .login-brand,
      .login-panel {
        padding: 28px;
      }

      .login-foot {
        margin-top: 10px;
      }
    }

    @media (prefers-reduced-motion: reduce) {
      * {
        transition: none !important;
      }
    }
  </style>
</head>
<body>
<div aria-busy="false" style="position:relative"><div style="opacity:1;transition:opacity 0.2s ease"><div class="app"><aside class="sidebar"><div class="brandmark"><span class="mark" aria-hidden="true">◈</span><span class="brand-text"><strong>{{ORG}}</strong><span>Platform engineering</span></span></div><nav class="nav" aria-label="Sections"><a class="nav-item is-active" href="/"><span class="nav-dot" aria-hidden="true"></span>Overview</a><a class="nav-item" href="#release-checks"><span class="nav-dot" aria-hidden="true"></span>Release checks</a><a class="nav-item" href="#environment"><span class="nav-dot" aria-hidden="true"></span>Environment</a><a class="nav-item" href="#change-management"><span class="nav-dot" aria-hidden="true"></span>Change management</a></nav><div class="sidebar-note"><span class="pulse" aria-hidden="true"></span>Staging cluster · internal use</div></aside><div class="workspace"><header class="topbar"><div class="crumbs"><span>Staging</span><span class="sep">/</span><span class="crumb-host">{{HOST}}</span></div><div class="chips"><span class="chip">build <code>{{VERSION}}</code></span><span class="chip chip-warn">maintenance</span></div></header><main class="content"><div class="page-head"><h1>Deployment portal</h1><p>Release checks and environment details for the current staging rollout.</p></div><section class="banner" id="release-checks"><strong>Maintenance window</strong><code>{{WINDOW}}</code><span class="banner-note">Writes paused; reads remain available.</span></section><div class="stat-grid"><div class="stat tone-ok"><span class="stat-label">Environment</span><span class="stat-value">Staging</span><span class="stat-detail">isolated network</span></div><div class="stat tone-info"><span class="stat-label">Build</span><span class="stat-value">{{VERSION}}</span><span class="stat-detail">rolling out</span></div><div class="stat tone-warn"><span class="stat-label">Change</span><span class="stat-value">{{ISSUE}}</span><span class="stat-detail">approved window</span></div></div><section class="panel"><div class="panel-head"><h2>Release checks</h2><span class="panel-hint">staging debug endpoints</span></div><ul class="checks"><li class="check"><a class="check-link" href="/api/v2/debug/config"><span class="check-arrow" aria-hidden="true">→</span>Load deployment configuration</a><span class="check-hint">debug API</span></li><li class="check"><a class="check-link" href="/api/v2/debug/tokens"><span class="check-arrow" aria-hidden="true">→</span>Fetch a short-lived debug token</a><span class="check-hint">debug API</span></li><li class="check"><a class="check-link" href="/internal-staging/deploy-status"><span class="check-arrow" aria-hidden="true">→</span>Check deploy status</a><span class="check-hint">internal</span></li></ul></section><div class="split"><section class="panel" id="environment"><h2>Environment</h2><dl class="facts"><div><dt>Host</dt><dd><code>{{HOST}}</code></dd></div><div><dt>Build</dt><dd><code>{{VERSION}}</code></dd></div><div><dt>Change</dt><dd><code>{{ISSUE}}</code></dd></div><div><dt>Window</dt><dd><code>{{WINDOW}}</code></dd></div></dl></section><section class="panel" id="change-management"><h2>Change management</h2><p>Change <code>{{ISSUE}}</code> is the only approved change during this window. The platform release team owns the rollout and the post-deploy verification.</p><p class="muted">For access questions, contact the platform team before opening a new ticket.</p></section></div><footer class="page-footer"><a href="/">Return to Main Site</a><span class="footer-note">Internal use only</span></footer></main></div></div></div></div>
</body>
</html>
