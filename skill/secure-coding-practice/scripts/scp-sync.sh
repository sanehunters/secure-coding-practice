#!/usr/bin/env bash
# Ensure a local, read-only cache of the secure-coding-practice knowledge base and print its path.
# Fast path: if the cache was refreshed within 24h, prints the path immediately (no network).
# Falls back to the skill's bundled references/ if git or the network is unavailable.
set -u
REPO_URL="${SCP_REPO_URL:-https://github.com/sanehunters/secure-coding-practice.git}"
CACHE="${SCP_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/secure-coding-practice}"
MAX_AGE="${SCP_MAX_AGE_SECONDS:-86400}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
T="$(command -v timeout >/dev/null 2>&1 && echo "timeout 30" || echo "")"

stamp="$CACHE/.git/scp-last-sync"
now="$(date +%s)"
if [ -f "$stamp" ] && [ $(( now - $(cat "$stamp" 2>/dev/null || echo 0) )) -lt "$MAX_AGE" ]; then
  echo "$CACHE"; exit 0
fi

if command -v git >/dev/null 2>&1; then
  if [ -d "$CACHE/.git" ]; then
    # Only touch the cache if it really is our repo.
    if [ "$(git -C "$CACHE" remote get-url origin 2>/dev/null)" = "$REPO_URL" ] \
       && $T git -C "$CACHE" fetch -q --depth 1 origin main 2>/dev/null \
       && git -C "$CACHE" reset -q --hard FETCH_HEAD 2>/dev/null; then
      echo "$now" > "$stamp"; echo "$CACHE"; exit 0
    fi
    [ -f "$CACHE/INDEX.md" ] && { echo "$CACHE"; exit 0; }   # stale but usable
  else
    mkdir -p "$(dirname "$CACHE")"
    if GIT_TERMINAL_PROMPT=0 $T git clone -q --depth 1 --single-branch -b main "$REPO_URL" "$CACHE" 2>/dev/null; then
      echo "$now" > "$stamp"; echo "$CACHE"; exit 0
    fi
  fi
fi
echo "$HERE/references"   # offline fallback: bundled snapshot
