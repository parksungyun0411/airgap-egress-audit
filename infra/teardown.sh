#!/usr/bin/env bash
# 측정이 끝난 날 클러스터와 과금 자원을 지운다.
# 기본은 클러스터만 지우고, --all을 주면 ECR 저장소와 GitHub 배포 역할도 지운다.
# 없는 자원은 건너뛴다. 권한이나 네트워크 때문에 지우지 못한 것이 있으면 종료 코드 1로 끝난다.
set -euo pipefail

REGION="${AWS_REGION:-ap-northeast-2}"
CLUSTER="${EKS_CLUSTER_NAME:-airgap-audit}"
ECR_REPOS="${ECR_REPOSITORIES:-airgap-llm airgap-embed airgap-rag-app}"
ROLE_NAME="${ROLE_NAME:-airgap-egress-audit-github-deploy}"
NAMESPACE="${NAMESPACE:-rag}"

FAILED=0
# remove <이름> <aws 인자...>
remove() {
  local what="$1" err
  shift
  if err="$(aws "$@" 2>&1 >/dev/null)"; then
    echo "지웠다: $what"
  elif [[ "$err" == *NotFound* || "$err" == *NoSuchEntity* ]]; then
    echo "이미 없다: $what"
  else
    echo "지우지 못했다: $what: $err" >&2
    FAILED=1
  fi
}

if err="$(aws eks describe-cluster --region "$REGION" --name "$CLUSTER" 2>&1 >/dev/null)"; then
  # 지금 kubectl 컨텍스트가 다른 클러스터를 가리킬 수 있어, 이 클러스터만 담은 임시 kubeconfig로 지운다.
  config="$(mktemp)"
  trap 'rm -f "$config"' EXIT
  # LoadBalancer 서비스가 남아 있으면 ELB가 클러스터 삭제 뒤에도 남는다. 먼저 정리한다.
  # 여기서 실패해도 과금되는 클러스터는 지운다.
  if aws eks update-kubeconfig --region "$REGION" --name "$CLUSTER" --kubeconfig "$config" >/dev/null \
    && { KUBECONFIG="$config" helm uninstall rag -n "$NAMESPACE" 2>/dev/null || true; } \
    && svcs="$(KUBECONFIG="$config" kubectl get svc -A -o jsonpath='{range .items[?(@.spec.type=="LoadBalancer")]}{.metadata.namespace} {.metadata.name}{"\n"}{end}')"; then
    while read -r ns name; do
      if [[ -n "$name" ]] && ! KUBECONFIG="$config" kubectl -n "$ns" delete svc "$name"; then
        echo "지우지 못했다: 서비스 $ns/$name. ELB가 남아 있는지 직접 확인한다." >&2
        FAILED=1
      fi
    done <<< "$svcs"
  else
    echo "지우지 못했다: LoadBalancer 서비스. 클러스터에서 목록을 읽지 못했다. ELB가 남아 있는지 직접 확인한다." >&2
    FAILED=1
  fi
  eksctl delete cluster --region "$REGION" --name "$CLUSTER" --wait
elif [[ "$err" == *ResourceNotFound* ]]; then
  echo "클러스터 ${CLUSTER}가 없다. 건너뛴다."
else
  echo "클러스터 ${CLUSTER}가 있는지 확인하지 못했다: $err" >&2
  exit 1
fi

if [[ "${1:-}" == "--all" ]]; then
  for repo in $ECR_REPOS; do
    remove "ECR 저장소 $repo" ecr delete-repository --region "$REGION" --repository-name "$repo" --force
  done
  remove "IAM 정책 $ROLE_NAME/deploy" iam delete-role-policy --role-name "$ROLE_NAME" --policy-name deploy
  remove "IAM 역할 $ROLE_NAME" iam delete-role --role-name "$ROLE_NAME"
else
  echo "ECR 저장소와 GitHub 배포 역할은 남겨 둔다(지우려면 --all). ECR은 저장 용량만큼 과금된다."
fi

echo "남은 자원 확인(비어 있어야 한다):"
aws eks list-clusters --region "$REGION" --output text
aws ec2 describe-instances --region "$REGION" \
  --filters "Name=tag:project,Values=airgap-egress-audit" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
  --query 'Reservations[].Instances[].InstanceId' --output text
aws ec2 describe-volumes --region "$REGION" --filters "Name=status,Values=available" \
  --query 'Volumes[].VolumeId' --output text
aws cloudformation list-stacks --region "$REGION" \
  --stack-status-filter CREATE_COMPLETE UPDATE_COMPLETE DELETE_FAILED \
  --query "StackSummaries[?starts_with(StackName, 'eksctl-${CLUSTER}')].StackName" --output text

if ((FAILED)); then
  echo "지우지 못한 것이 있다(위의 \"지우지 못했다\" 줄)." >&2
  exit 1
fi
