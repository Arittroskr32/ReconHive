# ReconHive

A local-first bug bounty **recon + helper** web tool. Run `./run.sh`, your browser opens, and you get:

- **Projects** you can create, export as `.zip`, and import again later.
- A **scope engine** that understands `*.example.com`, `example.com`, `https://host/path` and IPs/CIDRs,
  is deny-by-default, and makes sure **out-of-scope assets never reach an active tool**.
- A small, proven **recon pipeline** you run one stage at a time (or "Run all"):

  | # | Stage | Tool | Output |
  |---|-------|------|--------|
  | 1 | Subdomains | subfinder (passive) | `01_subdomains/subdomains.txt` |
  | 2 | Live hosts | httpx (status, title, tech, server, IP, CNAME) | `02_live_hosts/live_hosts.txt`, `.json` |
  | 3 | URLs | gau (archives) + katana (crawl, same host only) | `03_urls/all_urls.txt` |
  | 4 | URL triage | built-in, no tool | `04_url_triage/params.txt`, `js_files.txt`, `api_endpoints.txt`, `interesting.txt`, `by_bug_class.txt` |
  | 5 | Ports | naabu top ports (off unless the program allows it) | `05_ports/open_ports.txt` |
  | 6 | Nuclei | nuclei, medium+ severity, focused tags | `06_nuclei/nuclei_results.txt`, `.jsonl` |
  | 7 | Content | ffuf on **one** host you pick (manual only) | `07_content/ffuf_<host>.json` |

- An **AI-Assistant note** beside every stage, built for **Claude Code CLI**: one click copies a
  ready prompt that points Claude at the exact output files and the note file. Claude writes under
  `## Claude analysis`, your text under `## My notes` is kept, and the panel refreshes by itself.
- A **Findings** area with a report template, live-host "tested" checkboxes, keyword highlighting,
  "new since last run" diffs, global search, command preview with editable flags, and an activity log.

Everything is plain files on disk (`projects/<name>/...`), so Claude Code can read and edit it directly.

> Use ReconHive only on targets you are authorised to test, and follow each program's rules
> (rate limits, forbidden techniques, required headers).

---

## Quick start

```bash
git clone https://github.com/Arittroskr32/ReconHive.git
cd ReconHive
./run.sh                 # creates .venv, checks tools, starts on 127.0.0.1:8080, opens the browser
```

Options:

```bash
./run.sh --port 9000       # other port
./run.sh --no-browser      # server only (VPS: ssh -L 8080:127.0.0.1:8080 you@vps)
./run.sh --check           # only check dependencies
./run.sh --install-tools   # go install the missing recon tools (asks first)
```

`run.sh` prints a URL with a one-time session token. If you close the tab, open that URL again.

### Requirements

- Linux, macOS or WSL, Python 3.10+
- Go recon tools on your `PATH` (`~/go/bin` is added automatically). Missing tools do not break the
  app: their stage just shows "tool missing" with the install command.

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest   # needs libpcap-dev
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/ffuf/ffuf/v2@latest                          # optional
npm install -g @anthropic-ai/claude-code                               # optional
```

Tips: add API keys for subfinder in `~/.config/subfinder/provider-config.yaml` (much better results),
run "Update nuclei templates" from Settings, and check the ffuf wordlist path in Settings (default: SecLists `/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt`, install with `sudo apt install seclists`).
If `httpx` is reported as WRONG, the Python `httpx` CLI is shadowing ProjectDiscovery's: put `~/go/bin`
first in your `PATH`.

---

## Workflow

1. **New project**: name, platform, program URL, notes, in-scope, out-of-scope, custom headers
   (e.g. `X-Bug-Bounty: yourname`), rate limit, "port scanning allowed". Press **Preview scope** to see
   how each line is parsed.
2. **Run** each stage (or **Run all** for 1-6). The exact command is shown before it runs; you can add
   extra flags per tool (flags that move input/output files are locked).
3. **Read the output** in the browser: tables for live hosts and nuclei, a file viewer with filters
   and keyword highlighting, and a live log. Tick hosts as **tested** as you go.
4. **Ask Claude**: press **Copy Claude prompt**, then in a terminal:

   ```bash
   cd ReconHive && claude
   # paste the prompt
   ```

   Claude writes its analysis into `projects/<name>/ai_notes/<stage>_note.md`, and the note panel
   updates. Optionally enable **Run with Claude** in Settings: it runs `claude -p "<prompt>"
   --allowedTools Read,Edit,Write` (no shell, no network tools) and streams the output.
5. **Master report**: one prompt that reads all notes and writes top leads + a testing plan.
6. **Findings**: create drafts from a live host (`+F`) or a nuclei result, write them up in
   `finding.md`, attach screenshots, and ask Claude to polish the report.
7. **Export** the project as `.zip` (optionally without big raw files and without your custom headers).

## Scope rules

| Line | Means |
|------|-------|
| `*.example.com` | any subdomain of example.com (not example.com itself) |
| `example.com` | exactly example.com (tick "treat root domains as wildcards" to include subdomains) |
| `https://api.example.com/v1` | that host, paths under `/v1` only |
| `10.0.0.0/24`, `1.2.3.4` | those IPs |

Out-of-scope uses the same formats and **always wins**. Anything that matches no in-scope rule is
treated as out of scope. Everything filtered away is saved to `<stage>/_filtered_out.txt` so you can
review it. Use the **Scope tester** on the project overview to check any URL.

Safety details: httpx only follows redirects on the same host (`-fhr`), katana stays on the same host
(`-fs fqdn`) and gets path-based out-of-scope rules as `-cos`, naabu uses a connect scan unless root and
skips full scans on CDN hosts (`-ec`), and every tool gets your rate limit and headers.

## Project folder

```
projects/<name>/
  project.json            config, scope, stage status, triage, findings index
  logs/activity.log       every run: time, status, duration
  01_subdomains/ ... 07_content/   outputs, run.log, _filtered_out.txt, new_since_last.txt, history/
  ai_notes/               01_subdomains_note.md ... master_report.md
  findings/<id>_<slug>/   finding.md, attachments/
```

`projects/` is git-ignored so recon data never gets pushed by accident.

## Customising

- `config/settings.yaml`: rate limit default, timeouts, nuclei severity/tags, ffuf wordlist, Claude button.
- `config/keywords.yaml`: highlighted words, URL triage keywords, parameter names per bug class.
- `config/prompts/*.md`: the Claude prompt for each stage (placeholders like `{{files}}`, `{{note}}`).
- `config/report_template.md`: the finding template.

## Security of the tool itself

ReconHive runs commands, so it is locked down: it binds to `127.0.0.1` only, checks the `Host` header
(blocks DNS rebinding), requires a random session token cookie, rejects cross-origin writes, runs every
tool as an argument list (never through a shell), blocks `../` paths, rejects zip-slip and symlink
entries on import, escapes all tool output in the UI (page titles can carry XSS), and sanitises
rendered Markdown.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

Tests use fake tools in `tests/fake_bin/` that deliberately print out-of-scope assets, to prove the
scope filter catches them at every stage. The full spec is in [`docs/SPEC.txt`](docs/SPEC.txt).

Layout: `app/scope.py` (scope engine), `app/stages.py` (pipeline), `app/runner.py` (subprocesses,
streaming, stop), `app/triage.py` (URL triage), `app/notes.py` (notes + prompts), `app/projects.py`
(projects, import/export, findings), `app/main.py` (API), `app/static/` (UI, no build step).
