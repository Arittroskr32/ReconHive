Read {{files}} (httpx JSON lines: url, status_code, title, tech, webserver, content_length, host IP, cname).
1. Rank the top 10 hosts by attack surface and explain why for each.
2. Flag admin panels, login pages, APIs, dev/staging/test environments, default install pages, and old or unusual technology versions.
3. Note 401/403 hosts that may be worth access-control bypass checks, and odd redirects.
4. Note any hosts whose CNAME points to a third-party service with an error page (possible takeover).
5. For each top host, suggest 2 or 3 concrete manual tests.
