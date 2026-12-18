#!/usr/bin/env bash
# ReconHive launcher.
#   ./run.sh                 start on http://127.0.0.1:8080 and open the browser
#   ./run.sh --port 9000     use another port
#   ./run.sh --no-browser    start the server only (e.g. on a VPS: ssh -L 8080:127.0.0.1:8080 vps)
#   ./run.sh --check         check dependencies and exit
#   ./run.sh --install-tools install missing Go recon tools (asks first)
set -euo pipefail

cd "$(dirname "$0")"
PORT=8080
OPEN_BROWSER=1
CHECK_ONLY=0
INSTALL_TOOLS=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port) PORT="$2"; shift 2 ;;
    --port=*) PORT="${1#*=}"; shift ;;
    --no-browser) OPEN_BROWSER=0; shift ;;
    --check) CHECK_ONLY=1; shift ;;
    --install-tools) INSTALL_TOOLS=1; shift ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
done

if [[ -t 1 ]]; then
  B=$'\e[1m'; G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; N=$'\e[0m'
else
  B=""; G=""; R=""; Y=""; N=""
fi

# Go tools usually live in ~/go/bin
export PATH="$HOME/go/bin:${GOPATH:-$HOME/go}/bin:$PATH"

echo "${B}ReconHive${N} - bug bounty recon helper"
echo

# ---- python ---------------------------------------------------------------
PY=""
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' 2>/dev/null; then
    PY="$c"; break
  fi
done
if [[ -z "$PY" ]]; then
  echo "${R}Python 3.10+ is required.${N} Install it and run again."; exit 1
fi

if [[ ! -x .venv/bin/python ]]; then
  echo "Creating virtualenv in .venv ..."
  "$PY" -m venv .venv || { echo "${R}Could not create venv (on Debian/Ubuntu: sudo apt install python3-venv)${N}"; exit 1; }
fi
if ! .venv/bin/python -c 'import fastapi, uvicorn, multipart, yaml' 2>/dev/null || [[ requirements.txt -nt .venv/.installed ]]; then
  echo "Installing Python dependencies ..."
  .venv/bin/pip install -q --upgrade pip >/dev/null 2>&1 || true
  .venv/bin/pip install -q -r requirements.txt
  touch .venv/.installed
fi

# ---- recon tools ----------------------------------------------------------
declare -A INSTALL=(
  [subfinder]="github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
  [httpx]="github.com/projectdiscovery/httpx/cmd/httpx@latest"
  [gau]="github.com/lc/gau/v2/cmd/gau@latest"
  [katana]="github.com/projectdiscovery/katana/cmd/katana@latest"
  [naabu]="github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
  [nuclei]="github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  [ffuf]="github.com/ffuf/ffuf/v2@latest"
)
ORDER=(subfinder httpx gau katana naabu nuclei ffuf)
MISSING=()
printf "%-11s %-9s %s\n" "TOOL" "STATUS" "PATH / INSTALL"
for t in "${ORDER[@]}"; do
  p="$(command -v "$t" 2>/dev/null || true)"
  if [[ -n "$p" ]]; then
    # capture first: with pipefail, "grep -q" closing the pipe early makes the check fail
    if [[ "$t" == "httpx" ]]; then
      if command -v timeout >/dev/null 2>&1; then help_txt="$(timeout 20 "$p" -h 2>&1 || true)"
      else help_txt="$("$p" -h 2>&1 || true)"; fi
    fi
    if [[ "$t" == "httpx" ]] && ! grep -q -- "tech-detect" <<<"$help_txt"; then
      printf "%-11s ${Y}%-9s${N} %s\n" "$t" "WRONG" "$p is not ProjectDiscovery httpx (Python httpx clash). Put ~/go/bin first in PATH."
      MISSING+=("$t"); continue
    fi
    printf "%-11s ${G}%-9s${N} %s\n" "$t" "OK" "$p"
  else
    opt=""; [[ "$t" == "ffuf" ]] && opt=" (optional)"
    printf "%-11s ${R}%-9s${N} go install -v %s%s\n" "$t" "MISSING" "${INSTALL[$t]}" "$opt"
    MISSING+=("$t")
  fi
done
if command -v claude >/dev/null 2>&1; then
  printf "%-11s ${G}%-9s${N} %s\n" "claude" "OK" "$(command -v claude)"
else
  printf "%-11s ${Y}%-9s${N} %s\n" "claude" "optional" "npm install -g @anthropic-ai/claude-code"
fi
echo

if [[ $INSTALL_TOOLS -eq 1 && ${#MISSING[@]} -gt 0 ]]; then
  if ! command -v go >/dev/null 2>&1; then
    echo "${R}Go is not installed.${N} Install Go 1.22+ from https://go.dev/dl/ first."; exit 1
  fi
  echo "Will install: ${MISSING[*]}"
  read -r -p "Continue? [y/N] " ans
  if [[ "$ans" =~ ^[Yy]$ ]]; then
    for t in "${MISSING[@]}"; do
      echo "-> go install ${INSTALL[$t]}"
      go install -v "${INSTALL[$t]}" || echo "${R}failed: $t${N} (naabu needs libpcap-dev: sudo apt install libpcap-dev)"
    done
  fi
  exit 0
fi

if [[ ${#MISSING[@]} -gt 0 ]]; then
  echo "${Y}Missing tools are OK:${N} their stage will show 'tool missing'. Install with ./run.sh --install-tools"
  echo
fi
[[ $CHECK_ONLY -eq 1 ]] && exit 0

# ---- start ----------------------------------------------------------------
if ! [[ "$PORT" =~ ^[0-9]+$ ]]; then echo "bad port"; exit 1; fi
if (exec 3<>/dev/tcp/127.0.0.1/"$PORT") 2>/dev/null; then
  echo "${R}Port $PORT is already in use.${N} Use ./run.sh --port <other>"; exit 1
fi

TOKEN="$(.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(24))')"
export RECONHIVE_TOKEN="$TOKEN" RECONHIVE_PORT="$PORT"
URL="http://127.0.0.1:${PORT}/?token=${TOKEN}"

.venv/bin/python -m app --host 127.0.0.1 --port "$PORT" &
SERVER_PID=$!
cleanup() { kill "$SERVER_PID" 2>/dev/null || true; wait "$SERVER_PID" 2>/dev/null || true; echo; echo "ReconHive stopped."; }
trap cleanup INT TERM EXIT

for _ in $(seq 1 50); do
  if (exec 3<>/dev/tcp/127.0.0.1/"$PORT") 2>/dev/null; then break; fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then echo "${R}Server failed to start.${N}"; exit 1; fi
  sleep 0.2
done

echo "${G}ReconHive is running${N} (local only, Ctrl+C to stop)"
echo "Open: ${B}${URL}${N}"
echo

if [[ $OPEN_BROWSER -eq 1 ]]; then
  if grep -qi microsoft /proc/version 2>/dev/null && command -v wslview >/dev/null 2>&1; then wslview "$URL" >/dev/null 2>&1 &
  elif [[ "$(uname)" == "Darwin" ]]; then open "$URL" >/dev/null 2>&1 &
  elif command -v xdg-open >/dev/null 2>&1; then xdg-open "$URL" >/dev/null 2>&1 &
  else echo "(Could not find a browser opener; open the URL above manually.)"
  fi
fi

wait "$SERVER_PID"
