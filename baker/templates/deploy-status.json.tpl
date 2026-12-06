{
  "environment": "staging",
  "host": "{{HOST}}",
  "build": "{{VERSION}}",
  "status": "in_progress",
  "issue": "{{ISSUE}}",
  "maintenance_window": "{{WINDOW}}",
  "checks": [
    { "name": "artifact-upload", "result": "passed" },
    { "name": "config-render", "result": "passed" },
    { "name": "smoke-tests", "result": "pending" }
  ],
  "next_action": "poll /internal-staging/deploy-status after 60s"
}
