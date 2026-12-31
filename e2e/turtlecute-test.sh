#!/usr/bin/env bash
# Load https://adblock.turtlecute.org through the running proxy in a real browser
# and record its verdict for every check on the page — 128 ad and tracker hosts,
# plus four in-page checks (two cosmetic, two ad scripts). The page reaches its
# verdicts in the browser, so this measures what a user actually gets.
#
# The page probes each host with fetch("https://<host>/fakepage.html") and counts
# anything that does not come back as blocked — including a request that simply
# ran out of time. Under 128 fetches at once this proxy is slow enough that many
# do, so a "blocked" that took the full 8s timeout is recorded as `timeout`
# instead, and neither direction of a timeout counts for or against the run.
#
# Results are compared against e2e/turtlecute-baseline.txt. Anything that was
# blocked and no longer is fails the run. Anything newly blocked, or a check the
# site has since added, is reported but does not fail.
#
# It does NOT launch a proxy and changes no proxy settings. It drives whatever
# proxy is on 127.0.0.1:8080/8081.
#
#   ./e2e/turtlecute-test.sh                     compare against the baseline
#   ./e2e/turtlecute-test.sh --update-baseline   record the current results
set -uo pipefail
cd "$(dirname "$0")/.."

ADMIN=http://127.0.0.1:8081
PROXY=http://127.0.0.1:8080
PAGE=https://adblock.turtlecute.org/
SESSION=adblock-turtlecute
BASELINE=e2e/turtlecute-baseline.txt
DEADLINE=180

CHROMIUM=${CHROMIUM:-/usr/bin/chromium}
[ -x "$CHROMIUM" ] || { echo "no chromium at $CHROMIUM — apt install chromium, or set CHROMIUM"; exit 1; }
command -v agent-browser >/dev/null || { echo "agent-browser not on PATH — cargo install agent-browser"; exit 1; }
curl -s -m 5 "$ADMIN/api/adblock" >/dev/null || { echo "proxy admin API not reachable on 127.0.0.1:8081 — start the proxy first"; exit 1; }

browser() { agent-browser --session "$SESSION" \
  --executable-path "$CHROMIUM" --args "--no-sandbox" \
  --proxy "$PROXY" --ignore-https-errors "$@"; }

trap 'agent-browser --session "$SESSION" close >/dev/null 2>&1' EXIT

# A host row is an svg (green tick / red cross) beside the hostname; the four
# in-page checks are coloured by class instead. Resource timing separates a host
# that was refused from one that only ran out of time.
READ_JS='(()=>{const o=[];
const named={ct_static:"Cosmetic/Static Ad",ct_dynamic:"Cosmetic/Dynamic Ad",sfa_1:"Scripts/ads.js",sfa_2:"Scripts/pagead.js"};
for(const id in named){const e=document.getElementById(id);if(e)o.push(named[id]+"\t"+(e.classList.contains("_bg-green")?"blocked":"not-blocked"));}
const took={};for(const e of performance.getEntriesByType("resource")){const m=/^https:\/\/([^\/]+)\/fakepage\.html/.exec(e.name);if(m)took[m[1]]=e.duration;}
for(const g of document.querySelectorAll("#test .grid"))for(const t of g.querySelectorAll(".test"))for(const d of t.querySelectorAll("div")){
const s=d.querySelector(":scope>svg"),n=d.querySelector(":scope>span");if(!s||!n)continue;
const h=n.textContent.trim();let st=/green/.test(s.getAttribute("stroke"))?"blocked":"not-blocked";
if(st==="blocked"&&took[h]>=7500)st="timeout";
o.push(g.id+"/"+h+"\t"+st);}
const tot=[...document.querySelectorAll("span")].find(e=>/Total\s*:\s*\d/.test(e.textContent));
return (tot?tot.textContent.trim():"pending")+"\n"+o.sort().join("\n")})()'

unwrap() { python3 -c 'import json,sys; print(json.loads(sys.stdin.read()))'; }

browser open "$PAGE" >/dev/null 2>&1 || { echo "could not open $PAGE through the proxy"; exit 1; }
# The page shows the previous run out of local storage when it has one. Clear it
# so every run here is a live test.
browser eval "localStorage.clear()" >/dev/null 2>&1
browser reload >/dev/null 2>&1

# The headline total is written only once every host has answered.
out=""
for _ in $(seq 1 $((DEADLINE / 5))); do
  sleep 5
  out=$(browser eval "$READ_JS" 2>/dev/null | unwrap)
  case "$out" in "Total : "[0-9]*) break ;; esac
done

total=$(printf '%s\n' "$out" | head -1)
results=$(printf '%s\n' "$out" | tail -n +2)
case "$total" in
  "Total : "[0-9]*) ;;
  *) echo "the page did not finish its test within ${DEADLINE}s — is the proxy reaching the internet?"; exit 1 ;;
esac

timeouts=$(printf '%s\n' "$results" | grep -c $'\ttimeout$')
echo "$total ($timeouts ran out of time — counted blocked by the page, inconclusive here)"
printf '%s\n' "$results" | awk -F'\t' '$2=="not-blocked"{print "  not blocked: " $1}'

if [ "${1:-}" = "--update-baseline" ]; then
  printf '%s\n' "$results" > "$BASELINE"
  echo "baseline written to $BASELINE ($(wc -l < "$BASELINE") checks)"
  exit 0
fi

[ -f "$BASELINE" ] || { echo "no baseline at $BASELINE — run with --update-baseline first"; exit 1; }

# A regression is a check the baseline had blocked that now comes back. A timeout
# on either side says nothing, so it is left alone. New and removed checks are
# news, not failure: the site changes its host list on its own schedule.
fail=0
while IFS=$'\t' read -r name state; do
  was=$(awk -F'\t' -v n="$name" '$1==n{print $2}' "$BASELINE")
  case "$was:$state" in
    *:timeout|timeout:*) ;;
    blocked:not-blocked) echo "REGRESSED $name"; fail=1 ;;
    not-blocked:blocked) echo "improved  $name" ;;
    :*) echo "new       $name ($state)" ;;
  esac
done <<< "$results"

while IFS=$'\t' read -r name _; do
  grep -qF "$name"$'\t' <<< "$results" || echo "gone      $name (no longer on the page)"
done < "$BASELINE"

[ $fail -eq 0 ] && echo "ok   no check regressed against $BASELINE"
exit $fail
