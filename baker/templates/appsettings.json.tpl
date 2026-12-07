{
  "Environment": "Staging",
  "Service": {
    "Name": "{{SERVICE}}",
    "Host": "{{HOST}}",
    "Build": "{{VERSION}}"
  },
  "Database": {
    "Host": "{{DB_HOST}}",
    "Port": 5432,
    "Name": "staging_app",
    "User": "staging_readonly",
    "Password": "{{DB_PASSWORD}}"
  },
  "Cache": {
    "Host": "{{CACHE_HOST}}",
    "Port": 6379
  },
  "Api": {
    "Token": "{{API_TOKEN}}",
    "ExpiresAt": "{{TOKEN_EXP}}"
  }
}
