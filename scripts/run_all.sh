#!/usr/bin/env bash
# before · after · leak 세 번의 감사를 차례로 돌리고 reports/<run-id>/에 묶는다.
#   RUN_ID=kind-20261003 IDLE_SECONDS=600 scripts/run_all.sh [profiles...]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUN_ID="${RUN_ID:-kind-$(date -u +%Y%m%d)}"
PROFILES=("${@:-before after leak}")
read -r -a PROFILES <<< "${PROFILES[*]}"

# 앞의 감사가 멈추면 뒤의 것은 시작하지 않으므로, 이번에 돌릴 것의 이전 결과를 먼저 모두 지운다.
for p in "${PROFILES[@]}"; do rm -rf "$ROOT/results/$RUN_ID/${p:?}"; done
for p in "${PROFILES[@]}"; do
  "$ROOT/scripts/audit.sh" "$p" "$ROOT/results/$RUN_ID/$p"
done

args=()
for p in before after leak; do
  if [[ -f "$ROOT/results/$RUN_ID/$p/findings.csv" ]]; then
    args+=(--run "$p=$ROOT/results/$RUN_ID/$p")
  fi
done
cd "$ROOT"
uv run egress-audit report --out "reports/$RUN_ID" --title "외부 호출 감사 결과: $RUN_ID (kind on macOS, colima)" "${args[@]}"
