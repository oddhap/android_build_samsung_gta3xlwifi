#!/usr/bin/env bash
# notify.sh LEVEL TITLE  (body on stdin): push notification through ntfy.
# Called by notify() in spl-common.sh. The topic name is read from ntfy.topic next to
# this script (mode 0600, created on the server, never committed); without it nothing is sent.
# Optional: ntfy.server (default https://ntfy.sh).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
[[ -r $here/ntfy.topic ]] || exit 0
topic=$(tr -d ' \t\r\n' <"$here/ntfy.topic")
server=https://ntfy.sh
[[ -r $here/ntfy.server ]] && server=$(tr -d ' \t\r\n' <"$here/ntfy.server")
[[ $topic =~ ^[A-Za-z0-9_-]{16,64}$ ]] || { echo "notify.sh: invalid topic" >&2; exit 2; }

level=${1:-info} title=${2:-spl-auto}
case $level in
  error)   prio=high    tags=x ;;
  success) prio=default tags=white_check_mark ;;
  *)       prio=low     tags=information_source ;;
esac
# Keep the message short: ntfy truncates long bodies, and full logs stay on the server.
body=$(head -c 1800)
[[ -n $body ]] || body=$title

curl -fsS --max-time 30 -o /dev/null \
  -H "Title: [SM-T510] $title" -H "Priority: $prio" -H "Tags: $tags" \
  --data-binary "$body" "$server/$topic"
