{
  "environment": "staging",
  "organization": "{{ORG}}",
  "host": "{{HOST}}",
  "build": "{{VERSION}}",
  "region": "{{REGION}}",
  "debug": {
    "enabled": true,
    "tokens_endpoint": "/api/v2/debug/tokens",
    "deploy_status_endpoint": "/internal-staging/deploy-status",
    "token_ttl_seconds": 900
  },
  "flags": {
    "maintenance_banner": true,
    "pretty_errors": true
  }
}
