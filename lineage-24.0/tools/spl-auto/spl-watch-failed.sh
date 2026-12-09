#!/usr/bin/env bash
# ExecStopPost of spl-watch.service: notify when the service itself fails (crash, killed,
# timeout) so failures outside the pipeline's own notify() calls are not silent.
here=$(cd "$(dirname "$0")" && pwd)
source "$here/spl-common.sh"
[[ ${SERVICE_RESULT:-success} == success ]] && exit 0
notify error "spl-watch.service failed ($SERVICE_RESULT, ${EXIT_CODE:-?} ${EXIT_STATUS:-?})" \
  "$(tail -n 20 "$STATE/watch.log" 2>/dev/null)"
