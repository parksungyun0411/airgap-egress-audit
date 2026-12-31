#!/usr/bin/env bash
# kindnet이 기본 거부 egress 정책을 실제로 적용하는지 확인한다.
# 파드가 뜨자마자 보낸 요청과 15초 기다린 뒤 보낸 요청을 각각 시도한다.
# 15초 뒤의 연결이 막힌 것을 확인하지 못하면 종료 코드 1로 끝난다.
set -uo pipefail

NS=policy-check
CONTEXT="$(kubectl config current-context)"
if [[ "$CONTEXT" != "kind-${CLUSTER:-airgap}" ]]; then
  echo "kubectl 컨텍스트가 kind-${CLUSTER:-airgap}가 아니라 ${CONTEXT:-없음}이다. 다른 클러스터의 네임스페이스를 지우지 않게 멈춘다." >&2
  exit 1
fi
# 앞선 점검의 파드가 남아 있으면 그 로그를 이번 결과로 읽게 되므로 새로 만든다.
kubectl delete namespace "$NS" --ignore-not-found --wait >/dev/null
kubectl create namespace "$NS" >/dev/null || exit 1
cat <<'EOF' | kubectl -n "$NS" apply -f - >/dev/null
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-egress
spec:
  podSelector: {}
  policyTypes: [Egress]
EOF

for delay in 0 15; do
  kubectl -n "$NS" run "probe-$delay" --image=airgap-rag-app:0.1.0 --image-pull-policy=Never \
    --restart=Never --command -- python -c "
import socket, time
time.sleep($delay)
s = socket.socket(); s.settimeout(5)
try:
    s.connect(('1.1.1.1', 443)); print('delay=${delay}s: CONNECTED')
except OSError as e:
    print('delay=${delay}s: BLOCKED', type(e).__name__)
" >/dev/null
done
for delay in 0 15; do
  kubectl -n "$NS" wait --for=jsonpath='{.status.phase}'=Succeeded "pod/probe-$delay" --timeout=120s >/dev/null
  result="$(kubectl -n "$NS" logs "probe-$delay")"
  echo "$result"
done
kubectl delete namespace "$NS" --wait=false >/dev/null
# 새 파드는 처음 1초 안팎 동안 정책 밖에 있을 수 있어, 마지막에 남은 15초 결과로만 판정한다.
[[ "$result" == "delay=15s: BLOCKED"* ]]
