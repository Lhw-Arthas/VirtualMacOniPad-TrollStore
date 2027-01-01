#!/usr/bin/env bash
# The workflow supplies one literal script on stdin. Keep stdout of JSON
# producers redirected inside the script, outside the combined console log.
set -euo pipefail
stage=$1
script=$(cat)
start=$(date +%s)
printf '%s\t%s\tstart\n' "$stage" "$start" >> "$LOGS/stages.tsv"
record_status() {
    local status=$? end
    trap - EXIT
    end=$(date +%s)
    printf '%s\t%s\tend\t%s\t%s\n' "$stage" "$end" "$((end-start))" "$status" >> "$LOGS/stages.tsv"
    exit "$status"
}
trap record_status EXIT

# Run the commands in a separate Bash with errexit enabled, including when
# capturing a failed pipeline here. Name the failing command in the log.
prefix=$(cat <<'BASH'
trap 'printf "Failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
BASH
)
status=0
bash -eEuo pipefail -c "$prefix
$script" </dev/null 2>&1 | tee "$LOGS/$stage.log" || {
    codes=("${PIPESTATUS[@]}")
    status=${codes[0]}
    if (( status == 0 )); then status=${codes[1]}; fi
}
exit "$status"
