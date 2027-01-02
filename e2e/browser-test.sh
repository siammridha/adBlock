#!/usr/bin/env bash
# Drive the already-running proxy with a real browser (agent-browser + system
# Chromium) and confirm the engine parsed and applied the proxy's HTML edits —
# the cosmetic hide rule and the blur-on-load preload CSS. This is the gap curl
# and the Rust tests can't cover: they prove the right bytes were sent, not that
# a browser acted on them. It also runs a capture in the dashboard and checks
# that it shows the change made to that page.
#
# It does NOT launch a proxy. It configures whatever proxy is on
# 127.0.0.1:8080/8081, then restores every setting it changed on exit, so it
# never fights or pollutes the proxy you run during development. Set ADMIN and
# PROXY to test one on other ports.
set -uo pipefail
cd "$(dirname "$0")/.."

ADMIN=${ADMIN:-http://127.0.0.1:8081}
PROXY=${PROXY:-http://127.0.0.1:8080}
PAGE=https://example.com/
RULE='example.com##p'
# CSS after an operator, with the operator first and in the middle.
PATH_RULE='example.com##:matches-path(/) meta[name="viewport"]:remove()'
AFTER_RULE='example.com##body:has-text(documentation) > p'
SESSION=adblock-e2e
DASH_SESSION=adblock-e2e-dashboard
# Containers often have too little shared memory for two browsers.
CHROMIUM_ARGS=--no-sandbox,--disable-dev-shm-usage

CHROMIUM=${CHROMIUM:-/usr/bin/chromium}
[ -x "$CHROMIUM" ] || { echo "no chromium at $CHROMIUM — apt install chromium, or set CHROMIUM"; exit 1; }
command -v agent-browser >/dev/null || { echo "agent-browser not on PATH — cargo install agent-browser"; exit 1; }

# The tests drive the running proxy; they do not start one.
saved=$(curl -s -m 5 "$ADMIN/api/adblock") || true
[ -n "$saved" ] || { echo "proxy admin API not reachable on $ADMIN — start the proxy first"; exit 1; }
saved_custom=$(curl -s -m 5 "$ADMIN/api/blocklist?name=custom")

browser() { agent-browser --session "$SESSION" \
  --executable-path "$CHROMIUM" --args "$CHROMIUM_ARGS" \
  --proxy "$PROXY" --ignore-https-errors "$@"; }
dashboard() { agent-browser --session "$DASH_SESSION" \
  --executable-path "$CHROMIUM" --args "$CHROMIUM_ARGS" "$@" 2>/dev/null | tr -d '"'; }

restore() {
  echo "$saved" | python3 -c 'import json,sys
s=json.load(sys.stdin)
keys=["blur","blur_men","blur_images","blur_on_load","cosmetic"]
print(json.dumps({k:s[k] for k in keys}))' \
    | curl -s -m 30 -X POST "$ADMIN/api/adblock/config" \
        -H 'content-type: application/json' -d @- >/dev/null
  echo "$saved_custom" | python3 -c 'import json,sys
t=json.load(sys.stdin).get("text","")
print(json.dumps({"name":"custom","rules":t,"replace":True}))' \
    | curl -s -m 120 -X POST "$ADMIN/api/blocklists" \
        -H 'content-type: application/json' -d @- >/dev/null
  agent-browser --session "$SESSION" close >/dev/null 2>&1
  agent-browser --session "$DASH_SESSION" close >/dev/null 2>&1
}
trap restore EXIT

# Turn the two features on and add a cosmetic rule that hides <p> on the page.
curl -s -m 30 -X POST "$ADMIN/api/adblock/config" \
  -H 'content-type: application/json' \
  -d '{"blur":true,"blur_men":true,"blur_images":true,"blur_on_load":true,"cosmetic":true}' >/dev/null
# The POST returns only after the engine rebuilds; on the full list set that
# takes a while, so give it room.
echo "$saved_custom" | python3 -c 'import json,sys
t=json.load(sys.stdin).get("text","")
rules=(t+"\n" if t else "")+"\n".join(sys.argv[1:])
print(json.dumps({"name":"custom","rules":rules,"replace":True}))' "$RULE" "$PATH_RULE" "$AFTER_RULE" \
  | curl -s -m 120 -X POST "$ADMIN/api/blocklists" \
      -H 'content-type: application/json' -d @- >/dev/null

browser open "$PAGE" >/dev/null 2>&1

# One eval, both checks. display=='none' proves the cosmetic rule was parsed and
# applied; the abx-blur-processed marker in a parsed stylesheet proves the blur
# preload rule was too (read from cssRules, not the raw HTML).
result=$(browser eval "(()=>{const p=document.querySelector('p');const disp=p?getComputedStyle(p).display:'no-p';const seen=[...document.styleSheets].some(s=>{try{return[...s.cssRules].some(r=>r.cssText.includes('abx-blur-processed'))}catch(e){return false}});return disp+'|'+seen;})()" 2>/dev/null | tr -d '"')

fail=0
check() { if [ "$3" = "$2" ]; then echo "ok   $1 ($3)"; else echo "FAIL $1 (want $2, got $3)"; fail=1; fi; }
check "cosmetic rule applied in browser"  none "${result%%|*}"
check "blur preload CSS applied in browser" true "${result##*|}"
check "rule starting with :matches-path() applied" true \
  "$(browser eval "!document.querySelector('meta[name=viewport]')" 2>/dev/null)"
check "rule with a selector after an operator applied" true \
  "$(browser eval "document.querySelector('p').style.display==='none'" 2>/dev/null)"

# A capture, started and read the way a person does it.
second() { curl -s -m 3 -o /dev/null -w '%{http_code}' -X POST "$ADMIN/api/capture" \
  -H 'content-type: application/json' -d '{}'; }
dashboard open "$ADMIN/" >/dev/null
dashboard eval "document.querySelector('[data-pane=pane-requests]').click()" >/dev/null
# A quiet proxy has no rows to show, and a new one takes a moment to be drawn.
curl -s -m 5 -o /dev/null -x "$PROXY" http://example.com/
for _ in $(seq 20); do
  [ "$(dashboard eval "!!document.querySelector('#rq-log .vrow')")" = true ] && break
  sleep 0.25
done
check "a live log row opens nothing" "true false" \
  "$(dashboard eval "(()=>{const r=document.querySelector('#rq-log .vrow');r?.click();return !!r+' '+document.getElementById('drawer').classList.contains('open')})()")"
dashboard click "#cap-btn" >/dev/null
dashboard fill "#cap-site" example.com >/dev/null
dashboard click "#cap-start" >/dev/null
sleep 1
check "capture waits for a match" true \
  "$(dashboard eval "document.getElementById('cap-status').textContent.startsWith('waiting for a match')")"
check "a second page can't capture" 409 "$(second)"
browser open "$PAGE?capture" >/dev/null 2>&1
sleep 2
check "capture marks the changed page" true \
  "$(dashboard eval "[...document.querySelectorAll('#cap-log .vrow')].some(r=>r.textContent.includes('$PAGE')&&r.textContent.includes('response changed'))")"
dashboard eval "[...document.querySelectorAll('#cap-log .vrow')].find(r=>r.textContent.includes('response changed')).click()" >/dev/null
sleep 1
check "capture shows the added rule" true \
  "$(dashboard eval "[...document.querySelectorAll('#drawer-body ins')].some(e=>e.textContent.includes('display:none'))")"
dashboard eval "closeDrawer()" >/dev/null
dashboard click "#cap-btn" >/dev/null
check "stopped capture stays on screen" true \
  "$(dashboard eval "document.getElementById('cap-status').textContent.startsWith('stopped')&&!!document.querySelector('#cap-log .vrow')")"

exit $fail
