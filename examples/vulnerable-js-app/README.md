# JavaScript review fixture

This file is for static analysis only. It is not a service to deploy or run.
No project dependencies are needed to scan it or check its syntax.

| # | Source | Planted issue |
|---|---|---|
| 1 | `app.mjs:9` | Hardcoded credential (synthetic literal) |
| 2 | `app.mjs:13` | SQL injection through a PostgreSQL template query |
| 3 | `app.mjs:17` | Code-executing deserialization |
| 4 | `app.mjs:21` | Command injection through a shell command string |
| 5 | `app.mjs:25` | Weak MD5 integrity hash |
| 6 | `app.mjs:29` | Predictable credential randomness |
| 7 | `app.mjs:34` | Path traversal in uploaded-file reads |
| 8 | `app.mjs:38` | Unescaped HTML assignment |
| 9 | `app.mjs:42` | Unhandled exception from parsing request JSON |
| 10 | `app.mjs:46` | Division by zero |
