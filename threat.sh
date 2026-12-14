#!/usr/bin/env bash
#
#   threat.sh: keeps the theycallmethreat.sh library in shape.
#   i love shell. so what?
#
#   ./threat.sh help
#
# jq programs live in single quotes on purpose:
# shellcheck disable=SC2016
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DATA="${THREAT_DATA:-$ROOT/data/threats.json}"
SITE_URL="${THREAT_SITE_URL:-https://theycallmethreat.sh}"

TYPES=(ip domain url hash email software alias wallet)
KINDS=(state crew scam)
CONFS=(low medium high)
STATUSES=(active inactive unknown)

if [[ -t 2 && -z "${NO_COLOR:-}" ]]; then
  C_AMBER=$'\e[38;2;255;192;0m' C_RED=$'\e[38;2;255;43;43m' C_DIM=$'\e[2m' C_OFF=$'\e[0m'
else
  C_AMBER="" C_RED="" C_DIM="" C_OFF=""
fi

die()  { printf '%sthreat:%s %s\n' "$C_RED" "$C_OFF" "$*" >&2; exit 1; }
say()  { printf '%s#%s %s\n' "$C_DIM" "$C_OFF" "$*" >&2; }
ok()   { printf '%s$%s %s\n' "$C_AMBER" "$C_OFF" "$*" >&2; }
need() { command -v "$1" >/dev/null 2>&1 || die "needs '$1'. install it and run again."; }
today() { date -u +%F; }

in_list() {
  local needle="$1" w; shift
  for w in "$@"; do [[ "$w" == "$needle" ]] && return 0; done
  return 1
}

is_date() { [[ "$1" =~ ^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$ ]]; }

# ask VAR "prompt" [default]: only when stdin is a terminal
ask() {
  local __var="$1" __prompt="$2" __def="${3:-}" __reply
  [[ -t 0 ]] || die "missing ${__prompt%% *}. pass it as a flag (see ./threat.sh help)."
  if [[ -n "$__def" ]]; then
    read -r -p "${C_AMBER}?${C_OFF} ${__prompt} [${__def}]: " __reply || true
    __reply="${__reply:-$__def}"
  else
    read -r -p "${C_AMBER}?${C_OFF} ${__prompt}: " __reply || true
  fi
  printf -v "$__var" '%s' "$__reply"
}

# write_json JQ_FILTER [jq args...]: run a filter over the data file, atomically
write_json() {
  local filter="$1"; shift
  local tmp
  tmp="$(mktemp "${DATA}.XXXXXX")"
  if jq "$@" "$filter" "$DATA" > "$tmp"; then
    mv -- "$tmp" "$DATA"
  else
    rm -f -- "$tmp"
    die "could not write $DATA"
  fi
}

table() {
  if [[ -t 1 ]] && command -v column >/dev/null 2>&1; then column -t -s $'\t'; else cat; fi
}

# shared jq: defanging and actor lookup
JQ_LIB='
def lastdot: if test("\\.") then sub("\\.(?<t>[^.]*)$"; "[.]\(.t)") else . end;
def defang($t; $v):
  ( if $t == "ip" then (if ($v | test(":")) then ($v | sub(":"; "[:]")) else ($v | lastdot) end)
    elif $t == "domain" then ($v | lastdot)
    elif $t == "email" then ($v | capture("^(?<l>[^@]*)@(?<h>.*)$") | "\(.l)[@]\(.h | lastdot)")
    elif $t == "url" then ($v | capture("^(?<s>[A-Za-z][A-Za-z0-9+.-]*)://(?<h>[^/?#]*)(?<r>.*)$")
        | "\(.s | ascii_downcase | sub("^http"; "hxxp") | sub("^ftp"; "fxp"))://\(.h | lastdot)\(.r)")
    else $v end ) // $v;
def actors: (.actors // []) | map({key: .id, value: .}) | from_entries;
'

usage() {
  cat <<EOF
${C_AMBER}threat.sh${C_OFF}: keep the theycallmethreat.sh library in shape

usage: ./threat.sh <command> [options]

  ls       [--type T] [--kind K] [--actor ID] [--status S] [--raw]
           list indicators, newest first, defanged unless --raw
  grep     <text>            search values, notes, tags, actors and aliases
  add      [options]         add an indicator, asks for whatever is missing
  actor    [options]         add an actor
  actors                     list actors and their aliases
  retire   <TCT-id> [date]   mark an indicator inactive, last seen = date or today
  check                      validate data/threats.json
  feeds    [dir]             write blocklist feeds into dir/feeds (default _site)
  build    [dir]             build the website into dir (default _site)
  serve    [port]            build, then serve on http://localhost:port (default 8080)
  defang   <value>...        print values defanged
  refang   <value>...        undo defanging

add:
  --type $(IFS='|'; printf '%s' "${TYPES[*]}")
  --value V   --actor ID|none   --confidence low|medium|high
  --source URL|"own observation"   [--note TEXT] [--tags a,b,c]
  [--first-seen YYYY-MM-DD] [--last-seen YYYY-MM-DD] [--status active|inactive|unknown]

actor:
  --id slug   --name NAME   --kind state|crew|scam
  [--alias NAME]...  [--origin TEXT] [--confidence C] [--summary TEXT] [--ref URL]...

examples:
  ./threat.sh add --type domain --value login-verify-account.example --actor none \\
                  --confidence medium --source "own observation" --tags phishing
  ./threat.sh ls --type ip --kind state
  ./threat.sh grep heron
  ./threat.sh retire TCT-0002

data: $DATA
EOF
}

# ---------------------------------------------------------------- read

cmd_ls() {
  local type="" kind="" actor="" status="" raw=0
  while (($#)); do
    case "$1" in
      --type)     type="${2:?--type needs a value}"; shift 2 ;;
      --type=*)   type="${1#*=}"; shift ;;
      --kind)     kind="${2:?--kind needs a value}"; shift 2 ;;
      --kind=*)   kind="${1#*=}"; shift ;;
      --actor)    actor="${2:?--actor needs a value}"; shift 2 ;;
      --actor=*)  actor="${1#*=}"; shift ;;
      --status)   status="${2:?--status needs a value}"; shift 2 ;;
      --status=*) status="${1#*=}"; shift ;;
      --raw)      raw=1; shift ;;
      *) die "ls: unknown option '$1'" ;;
    esac
  done
  [[ -z "$type" ]] || in_list "$type" "${TYPES[@]}" || die "ls: --type must be one of: ${TYPES[*]}"
  [[ -z "$kind" ]] || in_list "$kind" "${KINDS[@]}" || die "ls: --kind must be one of: ${KINDS[*]}"
  [[ -t 1 ]] && printf '%sid\ttype\tvalue\tactor\tconfidence\tstatus\tlast seen%s\n' "$C_DIM" "$C_OFF"
  jq -r --arg type "$type" --arg kind "$kind" --arg actor "$actor" --arg status "$status" --argjson raw "$raw" \
    "$JQ_LIB"'
    actors as $A
    | .indicators
    | sort_by(.last_seen // .first_seen // "") | reverse
    | .[]
    | ($A[.actor // ""]) as $a
    | select($type == "" or .type == $type)
    | select($kind == "" or ($a.kind // "") == $kind)
    | select($actor == "" or (.actor // "unattributed") == $actor)
    | select($status == "" or .status == $status)
    | [.id, .type, (if $raw == 1 then .value else defang(.type; .value) end),
       ($a.name // "unattributed"), .confidence, .status, (.last_seen // "")]
    | @tsv' "$DATA" | table
}

cmd_grep() {
  (($#)) || die "grep: what should i look for?"
  local q="$*"
  jq -r --arg q "$q" "$JQ_LIB"'
    actors as $A
    | ($q | ascii_downcase) as $needle
    | (.actors[]
        | select([.id, .name, (.aliases // [] | join(" ")), (.summary // "")] | join("\n") | ascii_downcase | contains($needle))
        | ["actor", .id, .name, "[\(.kind)]", "aka \(.aliases // [] | join(", "))"] | @tsv),
      (.indicators[]
        | ($A[.actor // ""]) as $a
        | select([.id, .value, .type, (.note // ""), (.source // ""), (.tags // [] | join(" ")),
                  ($a.name // ""), ($a.aliases // [] | join(" "))] | join("\n") | ascii_downcase | contains($needle))
        | [.id, .type, defang(.type; .value), ($a.name // "unattributed"), .status] | @tsv)
  ' "$DATA" | table
}

cmd_actors() {
  jq -r '
    (.indicators | group_by(.actor) | map({key: (.[0].actor // ""), value: length}) | from_entries) as $n
    | .actors[]
    | [.id, "[\(.kind)]", .name, "\($n[.id] // 0) iocs", "aka \(.aliases // [] | join(", "))"]
    | @tsv' "$DATA" | table
}

# ---------------------------------------------------------------- write

cmd_add() {
  local type="" value="" actor="" conf="" source="" note="" tags="" first="" last="" status="active"
  while (($#)); do
    case "$1" in
      --type)        type="${2:?}"; shift 2 ;;
      --value)       value="${2:?}"; shift 2 ;;
      --actor)       actor="${2:?}"; shift 2 ;;
      --confidence)  conf="${2:?}"; shift 2 ;;
      --source)      source="${2:?}"; shift 2 ;;
      --note)        note="${2-}"; shift 2 ;;
      --tags)        tags="${2-}"; shift 2 ;;
      --first-seen)  first="${2:?}"; shift 2 ;;
      --last-seen)   last="${2:?}"; shift 2 ;;
      --status)      status="${2:?}"; shift 2 ;;
      *) die "add: unknown option '$1'" ;;
    esac
  done

  [[ -n "$type" ]]   || ask type "type (${TYPES[*]})"
  in_list "$type" "${TYPES[@]}" || die "add: type must be one of: ${TYPES[*]}"
  [[ -n "$value" ]]  || ask value "value (raw, not defanged)"
  value="$(printf '%s' "$value" | sed -e 's/\[\.\]/./g' -e 's/\[:\]/:/g' -e 's/\[@\]/@/g' -e 's/^hxxp/http/' -e 's/^fxp/ftp/' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
  [[ -n "$value" ]]  || die "add: empty value"
  case "$type" in hash|domain) value="$(printf '%s' "$value" | tr '[:upper:]' '[:lower:]')" ;; esac

  if [[ -z "$actor" ]]; then
    say "actors: $(jq -r '[.actors[].id] | join(", ")' "$DATA")"
    ask actor "actor id, or none" "none"
  fi
  [[ "$actor" == "none" || "$actor" == "unattributed" ]] && actor=""
  if [[ -n "$actor" ]]; then
    jq -e --arg a "$actor" 'any(.actors[]; .id == $a)' "$DATA" >/dev/null || die "add: no actor '$actor'. add it first: ./threat.sh actor --id $actor ..."
  fi
  [[ -n "$conf" ]]   || ask conf "confidence (low medium high)" "medium"
  in_list "$conf" "${CONFS[@]}" || die "add: confidence must be one of: ${CONFS[*]}"
  [[ -n "$source" ]] || ask source "source (url, or own observation)" "own observation"
  [[ -n "$first" ]]  || first="$(today)"
  [[ -n "$last" ]]   || last="$first"
  is_date "$first" || die "add: --first-seen must be YYYY-MM-DD"
  is_date "$last"  || die "add: --last-seen must be YYYY-MM-DD"
  [[ ! "$last" < "$first" ]] || die "add: last seen is before first seen"
  in_list "$status" "${STATUSES[@]}" || die "add: status must be one of: ${STATUSES[*]}"

  local dup
  dup="$(jq -r --arg t "$type" --arg v "$value" '.indicators[] | select(.type == $t and (.value | ascii_downcase) == ($v | ascii_downcase)) | .id' "$DATA")"
  [[ -z "$dup" ]] || die "add: already listed as $dup"

  # next free id. past TCT-9999 ids just get longer
  local n id
  n="$(jq -r '[.indicators[].id | ltrimstr("TCT-") | tonumber] | (max // 0) + 1' "$DATA")"
  printf -v id 'TCT-%04d' "$n"

  write_json '
    .indicators += [{
      id: $id, type: $type, value: $value,
      actor: (if $actor == "" then null else $actor end),
      first_seen: $first, last_seen: $last, status: $status, confidence: $conf,
      tags: ($tags | split(",") | map(gsub("^\\s+|\\s+$"; "")) | map(select(length > 0))),
      note: $note, source: $source
    }]
    | .updated = $today' \
    --arg id "$id" --arg type "$type" --arg value "$value" --arg actor "$actor" \
    --arg first "$first" --arg last "$last" --arg status "$status" --arg conf "$conf" \
    --arg tags "$tags" --arg note "$note" --arg source "$source" --arg today "$(today)"

  ok "added $id ($type) $(cmd_defang_one "$type" "$value")"
  cmd_check >/dev/null 2>&1 || cmd_check || true
}

cmd_actor() {
  local id="" name="" kind="" origin="" conf="medium" summary=""
  local -a aliases=() refs=()
  while (($#)); do
    case "$1" in
      --id)         id="${2:?}"; shift 2 ;;
      --name)       name="${2:?}"; shift 2 ;;
      --kind)       kind="${2:?}"; shift 2 ;;
      --alias)      aliases+=("${2:?}"); shift 2 ;;
      --origin)     origin="${2:?}"; shift 2 ;;
      --confidence) conf="${2:?}"; shift 2 ;;
      --summary)    summary="${2-}"; shift 2 ;;
      --ref)        refs+=("${2:?}"); shift 2 ;;
      *) die "actor: unknown option '$1'" ;;
    esac
  done
  [[ -n "$name" ]] || ask name "name, as you'll publish it"
  [[ -n "$id" ]] || id="$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]' | sed -e 's/[^a-z0-9]\{1,\}/-/g' -e 's/^-//' -e 's/-$//')"
  [[ "$id" =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "actor: id must be lowercase letters, digits and dashes"
  [[ -n "$kind" ]] || ask kind "kind (${KINDS[*]})"
  in_list "$kind" "${KINDS[@]}" || die "actor: kind must be one of: ${KINDS[*]}"
  in_list "$conf" "${CONFS[@]}" || die "actor: confidence must be one of: ${CONFS[*]}"
  if ((${#aliases[@]} == 0)) && [[ -t 0 ]]; then
    local list; ask list "aliases, comma separated (optional)" "-"
    [[ "$list" == "-" ]] || IFS=',' read -r -a aliases <<<"$list"
  fi
  jq -e --arg id "$id" 'any(.actors[]; .id == $id)' "$DATA" >/dev/null && die "actor: '$id' exists already"

  local aj rj
  aj="$(printf '%s\n' "${aliases[@]+"${aliases[@]}"}" | jq -R . | jq -s 'map(gsub("^\\s+|\\s+$"; "")) | map(select(length > 0))')"
  rj="$(printf '%s\n' "${refs[@]+"${refs[@]}"}" | jq -R . | jq -s 'map(select(length > 0))')"
  write_json '
    .actors += [{
      id: $id, name: $name, kind: $kind, aliases: $aliases,
      origin: (if $origin == "" then "unknown" else $origin end),
      confidence: $conf, summary: $summary, refs: $refs
    }]
    | .updated = $today' \
    --arg id "$id" --arg name "$name" --arg kind "$kind" --argjson aliases "$aj" \
    --arg origin "$origin" --arg conf "$conf" --arg summary "$summary" --argjson refs "$rj" --arg today "$(today)"
  ok "added actor $id [$kind] $name"
}

cmd_retire() {
  local id="${1:?retire: which TCT-id?}" when="${2:-$(today)}"
  is_date "$when" || die "retire: date must be YYYY-MM-DD"
  local first
  first="$(jq -r --arg id "$id" '.indicators[] | select(.id == $id) | .first_seen' "$DATA")"
  [[ -n "$first" ]] || die "retire: no indicator $id"
  [[ ! "$when" < "$first" ]] || die "retire: $id was first seen $first, it can't go inactive before that"
  write_json '(.indicators[] | select(.id == $id)) |= (.status = "inactive" | .last_seen = $when) | .updated = $today' \
    --arg id "$id" --arg when "$when" --arg today "$(today)"
  ok "$id is inactive since $when"
}

# ---------------------------------------------------------------- check

JQ_CHECK='
def str: type == "string" and length > 0;
def isdate: type == "string" and test("^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$");
def ipv4: test("^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(/([0-9]|[12][0-9]|3[0-2]))?$");
def ipv6: test(":") and test("^[0-9a-f:.]+(/([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8]))?$") and ([scan("::")] | length) <= 1;
def okvalue($t):
  if $t == "ip" then (ipv4 or ipv6)
  elif $t == "domain" then (length <= 253 and test("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{0,62}$"))
  elif $t == "url" then test("^(https?|ftp)://[^\\s/?#]+[^\\s]*$"; "i")
  elif $t == "hash" then test("^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")
  elif $t == "email" then test("^[^@\\s]+@([a-z0-9-]+\\.)+[a-z0-9-]{2,}$")
  elif $t == "wallet" then test("^[A-Za-z0-9]{20,120}$")
  else (length <= 200 and (test("[\\n\\r]") | not)) end;
def hint($t):
  { ip: "an IPv4 or IPv6 address, optional /cidr",
    domain: "a lowercase domain like bad.example",
    url: "a full http(s) or ftp url",
    hash: "lowercase md5, sha1 or sha256 hex",
    email: "an address with a lowercase domain",
    wallet: "20 to 120 letters and digits" }[$t] // "one line, at most 200 characters";
def e($m): "error: \($m)";
def w($m): "warn: \($m)";

. as $root
| ($types | split(" ")) as $T | ($kinds | split(" ")) as $K
| ($confs | split(" ")) as $C | ($statuses | split(" ")) as $S
| ($root.actors // []) as $A | ($root.indicators // []) as $I
| ([$A[] | .id] ) as $ids
| (if ($root.updated | isdate) then empty else e("updated: must be a YYYY-MM-DD date") end),
  (if ($root.actors | type) == "array" then empty else e("actors: must be a list") end),
  (if ($root.indicators | type) == "array" then empty else e("indicators: must be a list") end),
  ( $A[] | (.id // "?") as $id
    | (if (.id | str) and (.id | test("^[a-z0-9][a-z0-9-]*$")) then empty else e("actor \($id): id must be lowercase letters, digits and dashes") end),
      (if (.name | str) then empty else e("actor \($id): needs a name") end),
      (if (.kind as $k | $K | index($k)) then empty else e("actor \($id): kind must be one of \($K | join(", "))") end),
      (if (.aliases | type) == "array" and all(.aliases[]; str) then empty else e("actor \($id): aliases must be a list of names") end),
      (if .confidence == null or (.confidence as $c | $C | index($c)) then empty else e("actor \($id): confidence must be one of \($C | join(", "))") end)
  ),
  ( $ids | group_by(.) | map(select(length > 1))[] | e("actor \(.[0]): id used twice") ),
  ( $I[] | (.id // "?") as $id | (.type // "?") as $t
    | (if (.id | str) and (.id | test("^TCT-[0-9]{4,}$")) then empty else e("\($id): id must look like TCT-0001") end),
      (if ($T | index($t)) then empty else e("\($id): type must be one of \($T | join(", "))") end),
      (if (.value | str) | not then e("\($id): needs a value")
       elif ($T | index($t)) and (.value | okvalue($t) | not) then e("\($id): \(.value) is not \(hint($t))")
       else empty end),
      (if .actor == null or (.actor as $a | $ids | index($a)) then empty else e("\($id): actor \(.actor) does not exist") end),
      (if (.confidence as $c | $C | index($c)) then empty else e("\($id): confidence must be one of \($C | join(", "))") end),
      (if (.status as $s | $S | index($s)) then empty else e("\($id): status must be one of \($S | join(", "))") end),
      (if (.first_seen | isdate) then empty else e("\($id): first_seen must be YYYY-MM-DD") end),
      (if .last_seen == null or (.last_seen | isdate) then empty else e("\($id): last_seen must be YYYY-MM-DD") end),
      (if (.first_seen | isdate) and (.last_seen | isdate) and .last_seen < .first_seen then e("\($id): last_seen is before first_seen") else empty end),
      (if (.first_seen | isdate) and .first_seen > $today then e("\($id): first_seen is in the future") else empty end),
      (if (.source | str) then empty else e("\($id): needs a source (a url, or \"own observation\")") end),
      (if .tags == null or ((.tags | type) == "array" and all(.tags[]; str)) then empty else e("\($id): tags must be a list of words") end)
  ),
  ( $I | map(.id) | group_by(.) | map(select(length > 1))[] | e("\(.[0]): id used twice") ),
  ( $I | group_by([(.type // ""), (.value // "" | tostring | ascii_downcase)]) | map(select(length > 1))[]
       | e("\(.[0].type) \(.[0].value) is listed twice: \(map(.id) | join(", "))") ),
  ( ([$A[], $I[] | select(.sample == true)] | length) as $n
    | if $n > 0 then w("\($n) sample entries are still in the library. delete them before you go live.") else empty end )
'

cmd_check() {
  [[ -f "$DATA" ]] || die "check: $DATA not found"
  jq empty "$DATA" 2>/dev/null || die "check: $DATA is not valid json: $(jq empty "$DATA" 2>&1 | head -n1)"
  local out errors warns
  out="$(jq -r --arg types "${TYPES[*]}" --arg kinds "${KINDS[*]}" --arg confs "${CONFS[*]}" \
    --arg statuses "${STATUSES[*]}" --arg today "$(today)" "$JQ_CHECK" "$DATA")"
  errors="$(grep -c '^error:' <<<"$out" || true)"
  warns="$(grep -c '^warn:' <<<"$out" || true)"
  if [[ -n "$out" ]]; then
    sed -e "s/^error:/${C_RED}error:${C_OFF}/" -e "s/^warn:/${C_AMBER}warn:${C_OFF}/" <<<"$out" >&2
  fi
  local counts
  counts="$(jq -r '"\(.indicators | length) indicators, \(.actors | length) actors"' "$DATA")"
  if ((errors > 0)); then
    say "$counts, $errors error(s), $warns warning(s)"
    return 1
  fi
  ok "check passed: $counts${warns:+, $warns warning(s)}"
}

# ---------------------------------------------------------------- publish

cmd_feeds() {
  local out="${1:-$ROOT/_site}"
  mkdir -p -- "$out/feeds"
  local updated t
  updated="$(jq -r '.updated' "$DATA")"
  for t in "${TYPES[@]}"; do
    {
      printf '# theycallmethreat.sh feed: %s\n' "$t"
      printf '# updated %s, source %s/library/\n' "$updated" "$SITE_URL"
      printf '# active and unknown indicators only. TLP:CLEAR. check before you block.\n'
      jq -r --arg t "$t" '[.indicators[] | select(.type == $t and .status != "inactive") | .value] | unique | .[]' "$DATA"
    } > "$out/feeds/$t.txt"
  done

  jq -r "$JQ_LIB"'
    actors as $A
    | ["id","type","value","actor","actor_name","kind","confidence","status","first_seen","last_seen","tags","source","note"],
      (.indicators[] | ($A[.actor // ""]) as $a
        | [.id, .type, .value, (.actor // ""), ($a.name // ""), ($a.kind // ""), .confidence, .status,
           .first_seen, (.last_seen // ""), (.tags // [] | join(" ")), .source, (.note // "")])
    | @csv' "$DATA" > "$out/feeds/all.csv"

  {
    printf '#!/usr/bin/env bash\n'
    printf '# shellcheck disable=SC2034\n'
    printf '# theycallmethreat.sh feed as bash arrays. updated %s\n' "$updated"
    printf '# usage: source <(curl -s %s/feeds/threat.sh)\n' "$SITE_URL"
    printf '#        for ip in "${THREAT_IP[@]}"; do echo "$ip"; done\n'
    printf '# active and unknown indicators only. TLP:CLEAR.\n\n'
    for t in "${TYPES[@]}"; do
      printf 'THREAT_%s=(\n' "$(printf '%s' "$t" | tr '[:lower:]' '[:upper:]')"
      jq -r --arg t "$t" '[.indicators[] | select(.type == $t and .status != "inactive") | .value] | unique | .[] | "  " + @sh' "$DATA"
      printf ')\n'
    done
  } > "$out/feeds/threat.sh"
  say "feeds written to $out/feeds"
}

cmd_build() {
  local out="${1:-_site}"
  [[ "$out" == /* ]] || out="$ROOT/$out"
  [[ "$out" != "$ROOT" && "$out" != "/" ]] || die "build: refusing to build into $out"
  if [[ -e "$out" ]]; then
    [[ -f "$out/.threat-build" ]] || die "build: $out exists and was not made by threat.sh. pick another dir."
    rm -rf -- "$out"
  fi
  cmd_check >/dev/null 2>&1 || { cmd_check || true; die "build: fix the errors above first"; }
  mkdir -p -- "$out"
  : > "$out/.threat-build"
  : > "$out/.nojekyll"
  cp -R -- "$ROOT/index.html" "$ROOT/404.html" "$ROOT/library" "$ROOT/assets" "$ROOT/data" "$out/"
  [[ ! -f "$ROOT/CNAME" ]] || cp -- "$ROOT/CNAME" "$out/"
  cmd_feeds "$out"
  ok "built $out"
}

cmd_serve() {
  local port="${1:-8080}"
  need python3
  cmd_build _site
  ok "serving on http://localhost:$port (ctrl-c stops it)"
  exec python3 -m http.server "$port" --bind 127.0.0.1 --directory "$ROOT/_site"
}

# ---------------------------------------------------------------- (de)fang

guess_type() {
  local v="$1"
  if [[ "$v" == *://* ]]; then echo url
  elif [[ "$v" == *@* ]]; then echo email
  elif [[ "$v" =~ ^[0-9a-fA-F:]+(/[0-9]+)?$ && "$v" == *:* ]]; then echo ip
  elif [[ "$v" =~ ^[0-9.]+(/[0-9]+)?$ ]]; then echo ip
  elif [[ "$v" == *.* ]]; then echo domain
  else echo other
  fi
}

cmd_defang_one() {
  jq -rn --arg t "$1" --arg v "$2" "$JQ_LIB"'defang($t; $v)'
}

cmd_defang() {
  (($#)) || die "defang: give me something to defang"
  local v
  for v in "$@"; do cmd_defang_one "$(guess_type "$v")" "$v"; done
}

cmd_refang() {
  (($#)) || die "refang: give me something to refang"
  printf '%s\n' "$@" | sed -e 's/\[\.\]/./g' -e 's/\[:\]/:/g' -e 's/\[@\]/@/g' -e 's/^hxxp/http/' -e 's/^fxp/ftp/'
}

# ---------------------------------------------------------------- main

main() {
  local cmd="${1:-help}"
  (($#)) && shift
  case "$cmd" in
    help|-h|--help) usage; return ;;
    defang) cmd_defang "$@"; return ;;
    refang) cmd_refang "$@"; return ;;
  esac
  need jq
  [[ -f "$DATA" ]] || die "no data file at $DATA"
  case "$cmd" in
    ls|list)  cmd_ls "$@" ;;
    grep|find|search) cmd_grep "$@" ;;
    add)      cmd_add "$@" ;;
    actor)    cmd_actor "$@" ;;
    actors)   cmd_actors ;;
    retire)   cmd_retire "$@" ;;
    check)    cmd_check ;;
    feeds)    cmd_feeds "$@" ;;
    build)    cmd_build "$@" ;;
    serve)    cmd_serve "$@" ;;
    *) die "unknown command '$cmd'. try ./threat.sh help" ;;
  esac
}

main "$@"
