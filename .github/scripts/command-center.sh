#!/usr/bin/env bash
# Rewrites the pinned "Command Center" issue with current product status, and comments on it
# when something turns red (comments reach Slack through the GitHub app; body edits do not).
# Needs: GH_TOKEN, REPO, RUN_URL; Go and Node on PATH; run from the repo root.
set -euo pipefail

SITE_URL="https://mangesh-bhattacharya.github.io/vnas-site/"
ok="✅"; bad="❌"; warn="⚠️"
red=()

issue=$(gh issue list -R "$REPO" -l command-center --state open --json number -q '.[0].number')
[ -n "$issue" ] || { echo "no open issue labelled command-center"; exit 1; }

# --- workflows on main -------------------------------------------------------------------
wf_row() { # name label
  local j; j=$(gh run list -R "$REPO" -w "$1" -b main -L 1 --json conclusion,status,url,createdAt -q '.[0] // empty')
  if [ -z "$j" ]; then echo "| $2 | $warn no runs yet | |"; return; fi
  local c s u t; c=$(jq -r '.conclusion' <<<"$j"); s=$(jq -r '.status' <<<"$j"); u=$(jq -r '.url' <<<"$j"); t=$(jq -r '.createdAt[:16]' <<<"$j" | tr T ' ')
  if [ "$s" != "completed" ]; then echo "| $2 | ⏳ $s | [$t UTC]($u) |"
  elif [ "$c" = "success" ]; then echo "| $2 | $ok passing | [$t UTC]($u) |"
  else echo "| $2 | $bad $c | [$t UTC]($u) |"; fi
}
ci_row=$(wf_row ci "CI: tests and security scans"); site_row=$(wf_row site "Website deploy")
# wf_row runs in a subshell, so red flags are derived from its output here
grep -q "$bad" <<<"$ci_row" && red+=("CI on main is failing")
grep -q "$bad" <<<"$site_row" && red+=("Website deploy is failing")

# --- website live ------------------------------------------------------------------------
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 "$SITE_URL" || echo 000)
if [ "$code" = "200" ]; then site_live="$ok HTTP 200"; else site_live="$bad HTTP $code"; red+=("Website returns HTTP $code"); fi

# --- vulnerabilities ---------------------------------------------------------------------
gv=$(cd server && go run golang.org/x/vuln/cmd/govulncheck@v1.8.0 ./... 2>&1 || true)
gv_n=$(grep -oE 'Your code is affected by [0-9]+' <<<"$gv" | grep -oE '[0-9]+$' || echo "?")
if [ "$gv_n" = "0" ]; then gv_row="$ok 0 in reachable code"; else gv_row="$bad $gv_n in reachable code"; red+=("govulncheck: $gv_n reachable Go vulnerabilities"); fi

npm ci --ignore-scripts --no-audit --no-fund >/dev/null 2>&1 || true
au=$(npm audit --json 2>/dev/null || true)
crit=$(jq -r '.metadata.vulnerabilities.critical // "?"' <<<"$au" 2>/dev/null || echo "?")
high=$(jq -r '.metadata.vulnerabilities.high // "?"' <<<"$au" 2>/dev/null || echo "?")
tot=$(jq -r '.metadata.vulnerabilities.total // "?"' <<<"$au" 2>/dev/null || echo "?")
if [ "$tot" = "0" ]; then npm_row="$ok 0"; elif [ "$crit" = "0" ] && [ "$high" = "0" ]; then npm_row="$warn $tot (none high or critical)"; else npm_row="$bad $tot ($crit critical, $high high)"; red+=("npm audit: $crit critical, $high high"); fi

# --- toolchain ---------------------------------------------------------------------------
go_repo=$(grep -oE 'go-version: "[0-9.]+"' .github/workflows/ci.yml | head -1 | grep -oE '[0-9.]+')
go_latest=$(curl -s --max-time 20 'https://go.dev/dl/?mode=json' | jq -r '.[0].version' | sed 's/^go//' || echo "?")
node_img=$(grep -oE 'node:[0-9.]+-alpine[0-9.]+' Dockerfile | head -1)
go_img=$(grep -oE 'golang:[0-9.]+-alpine[0-9.]+' Dockerfile | head -1)
if [ "$go_repo" = "$go_latest" ]; then go_state="$ok current"; else go_state="$warn $go_latest available"; fi

# --- pull requests -----------------------------------------------------------------------
prs=$(gh pr list -R "$REPO" --state open -L 100 --json number,title,url,author,labels,createdAt)
agent_prs=$(jq -r '[.[] | select(any(.labels[]; .name == "agent"))] | if length == 0 then "_None open._" else map("- [#\(.number)](\(.url)) \(.title)") | join("\n") end' <<<"$prs")
dep_count=$(jq '[.[] | select(.author.login == "app/dependabot")] | length' <<<"$prs")
dep_prs=$(jq -r '[.[] | select(.author.login == "app/dependabot")] | sort_by(.number) | map("- [#\(.number)](\(.url)) \(.title)") | join("\n")' <<<"$prs")
other=$(jq '[.[] | select(.author.login != "app/dependabot" and (any(.labels[]; .name == "agent") | not))] | length' <<<"$prs")

# --- overall state and alerting ------------------------------------------------------------
if [ ${#red[@]} -eq 0 ]; then overall="$ok **All green**"; state="green"
else overall="$bad **Needs attention** ($(printf '%s; ' "${red[@]}" | sed 's/; $//'))"; state="red:$(printf '%s|' "${red[@]}" | sha256sum | cut -c1-12)"; fi
prev=$(gh issue view "$issue" -R "$REPO" --json body -q .body | grep -oE '<!-- state:[^ ]+ -->' | sed -E 's/<!-- state:(.*) -->/\1/' || true)

now=$(date -u '+%Y-%m-%d %H:%M')
body=$(cat <<EOF
<!-- state:$state -->
# vNAS Command Center

$overall

_Updated $now UTC by [this workflow run]($RUN_URL). Refreshes after every CI or website run and daily at 12:00 UTC._

## Health
| Check | Status | Latest |
|---|---|---|
$ci_row
$site_row
| Website live ($SITE_URL) | $site_live | |
| Go vulnerabilities (govulncheck) | $gv_row | |
| npm vulnerabilities (npm audit) | $npm_row | |

## Toolchain
| Component | In repo | Status |
|---|---|---|
| Go | $go_repo | $go_state (latest $go_latest) |
| Go build image | \`$go_img\` | |
| Node image | \`$node_img\` | |

## Agent pull requests (label \`agent\`)
$agent_prs

## Dependabot pull requests ($dep_count open)
${dep_prs:-_None open._}

Other open pull requests: $other

## Agents
| Agent | Schedule (America/Toronto) | Does |
|---|---|---|
| Security patcher | 1st and 15th of each month, 9:00 | Finds vulnerabilities and outdated toolchains, fixes them, runs all tests, opens a PR labelled \`agent\` + \`security\` |
| Release reviewer | 1st and 15th of each month, 11:00 | Reviews open Dependabot and agent PRs and comments merge / hold / close with reasons |

Agents never merge. You review and merge every change.
EOF
)
gh issue edit "$issue" -R "$REPO" --body "$body" >/dev/null
echo "updated #$issue ($state)"

if [ "$state" != "green" ] && [ "$state" != "$prev" ]; then
  gh issue comment "$issue" -R "$REPO" --body "$bad **vNAS needs attention**
$(printf -- '- %s\n' "${red[@]}")

Details in the issue above. ([workflow run]($RUN_URL))" >/dev/null
  echo "alert comment posted"
elif [ "$state" = "green" ] && [ -n "$prev" ] && [ "$prev" != "green" ]; then
  gh issue comment "$issue" -R "$REPO" --body "$ok **vNAS is back to all green.** ([workflow run]($RUN_URL))" >/dev/null
  echo "recovery comment posted"
fi
