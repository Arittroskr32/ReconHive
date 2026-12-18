Read {{files}} (ffuf JSON results for one host).
1. List the interesting paths found (admin, backups, config, API docs, .git, .env, logs) and their status codes.
2. For 401/403 paths, suggest safe bypass checks. For 200 paths, say what to look for.
3. Ignore obvious noise and false positives.
