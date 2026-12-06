{
  "Environment": "Staging",
  "Service": {
    "Name": "{{SERVICE}}",
    "Host": "{{HOST}}",
    "Build": "{{VERSION}}"
  },
  "Database": {
    "Host": "db-{{SEED}}.staging.mirage.invalid",
    "Port": 5432,
    "Name": "staging_app",
    "User": "staging_readonly",
    "Password": "{{DB_PASSWORD}}"
  },
  "Cache": {
    "Host": "cache-{{SEED}}.staging.mirage.invalid",
    "Port": 6379
  },
  "Api": {
    "Token": "{{API_TOKEN}}",
    "ExpiresAt": "{{TOKEN_EXP}}"
  }
}
