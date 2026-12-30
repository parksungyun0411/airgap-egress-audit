"""감사 스크립트를 가짜 명령으로 돌려, 실패해야 할 때 멈추는지 확인한다(클러스터 없음).

docker·kind·kubectl·helm 등은 stub_bin이 만든 셸 스크립트로 바꾼다. 실제 컨테이너나 tcpdump를
띄우지 않으므로, 캡처 컨테이너의 실제 동작은 이 테스트로 확인되지 않는다.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from egressaudit.report import RAW_FILES

ROOT = Path(__file__).parent.parent
STUB = r"""#!/usr/bin/env bash
name="$(basename "$0")"
echo "$name $*" >> "$STUB_LOG"
case "$name $*" in
  "sleep "*) exec /bin/sleep 0.05 ;;
  "uv run egress-audit "*) exec "$PYTHON" -m egressaudit.cli "${@:3}" ;;
  "docker info"*) [[ -z "$DOCKER_DOWN" ]] || exit 1; echo x86_64 ;;
  "docker stop"*) touch "$STUB_LOG.stopped" ;;
  "curl "*/ingest*) [[ "$FAIL_REQUEST" != ingest ]] || { echo "curl: (22) error: 500" >&2; exit 22; }
    printf '{"ingested":5}' ;;
  "curl "*/ask*) [[ "$FAIL_REQUEST" != ask ]] || { echo "curl: (22) error: 500" >&2; exit 22; }
    printf '{"answer":"14일 이내","sources":["move-in"]}' ;;
  "docker inspect"*State.Running*) echo "$CAPTURE_RUNNING" ;;
  "docker logs"*)
    now="$(date +%s)"
    echo "$now.000000 vetha In  IP 10.244.0.20.40000 > 10.96.0.10.53: 1+ A? qdrant.rag.svc.cluster.local. (46)"
    echo "listening on any" >&2
    # 실제 tcpdump처럼 통계는 멈춘 뒤에만 나온다.
    if [[ -f "$STUB_LOG.stopped" ]]; then echo "0 packets dropped by kernel" >&2; fi ;;
  "kubectl "*"apply -f -") cat > /dev/null ;;
  "kubectl create namespace policy-check") [[ -z "$NAMESPACE_EXISTS" ]] ;;
  "kubectl "*"get cm coredns"*) echo '{"data":{"Corefile":".:53 {\n    errors\n}"}}' ;;
  "kubectl "*component=kube-apiserver*)
    echo '{"items":[{"spec":{"containers":[{"command":["--service-cluster-ip-range=10.96.0.0/16"]}]}}]}' ;;
  "kubectl "*POD_SUBNET*) echo 10.244.0.0/16 ;;
  "kubectl "*"get svc kube-dns"*) echo 10.96.0.10 ;;
  "kubectl get nodes"*)
    echo '{"items":[{"status":{"addresses":[{"type":"InternalIP","address":"172.18.0.2"}]}}]}' ;;
  "kubectl get pods -A"*) echo '{"items":[]}' ;;
  "kubectl -n rag wait"*) [[ -z "$NOT_READY_PODS" ]] ;;
  "kubectl -n rag get pods --no-headers"*) printf '%s' "$NOT_READY_PODS" ;;
  "kubectl -n rag get pods"*) echo Running; [[ -z "$PHASE" ]] || echo "$PHASE" ;;
  "kubectl version"*) echo '{"serverVersion":{"gitVersion":"v0"}}' ;;
  "kubectl "*"logs probe-0") echo "delay=0s: CONNECTED" ;;
  "kubectl "*"logs probe-15") echo "$PROBE_15" ;;
  "kubectl -n policy-timing exec"*)
    if grep -q "^kubectl -n policy-timing apply" "$STUB_LOG"; then
      echo "t= 0.00s $AFTER_POLICY"
    else
      echo "t= 0.00s $BEFORE_POLICY"
    fi ;;
  "aws eks describe-cluster"*) echo "An error occurred ($CLUSTER_ERROR)" >&2; exit 254 ;;
  "aws ecr delete-repository"* | "aws iam delete-"*)
    [[ -z "$DELETE_ERROR" ]] || { echo "An error occurred ($DELETE_ERROR)" >&2; exit 254; } ;;
esac
"""
BLOCKED = "delay=15s: BLOCKED TimeoutError"
CONNECTED = "delay=15s: CONNECTED"


@pytest.fixture
def repo(tmp_path):
    """스크립트와 그것이 읽는 파일의 사본. run_all.sh는 결과를 저장소 안의 results/에 쓴다."""
    for name in ["charts", "infra", "kind", "policy", "scripts"]:
        shutil.copytree(ROOT / name, tmp_path / "repo" / name)
    return tmp_path / "repo"


@pytest.fixture
def run_script(tmp_path, repo):
    stub_bin = tmp_path / "bin"
    stub_bin.mkdir()
    for name in [
        "aws",
        "colima",
        "curl",
        "docker",
        "helm",
        "kind",
        "kubectl",
        "sleep",
        "sudo",
        "uv",
    ]:
        (stub_bin / name).write_text(STUB)
        (stub_bin / name).chmod(0o755)
    log = tmp_path / "calls.log"

    def run(
        script,
        *args,
        probe_15=BLOCKED,
        capture_running="true",
        not_ready="",
        fail_request="",
        phase="",
        **stub_env,
    ):
        env = os.environ | {
            "PATH": f"{stub_bin}{os.pathsep}{os.environ['PATH']}",
            "PYTHON": sys.executable,
            "STUB_LOG": str(log),
            "PROBE_15": probe_15,
            "CAPTURE_RUNNING": capture_running,
            "NOT_READY_PODS": not_ready,
            "FAIL_REQUEST": fail_request,
            "PHASE": phase,
            "RUNNING_TIMEOUT": "2",
            "IDLE_SECONDS": "1",
            "DOCKER_DOWN": "",
            "NAMESPACE_EXISTS": "",
            "BEFORE_POLICY": "CONNECTED",
            "AFTER_POLICY": "BLOCKED TimeoutError",
            "CLUSTER_ERROR": "ResourceNotFoundException",
            "DELETE_ERROR": "",
            "RUN_ID": "test",
        }
        env |= stub_env
        log.write_text("")
        Path(f"{log}.stopped").unlink(missing_ok=True)
        done = subprocess.run(
            ["bash", str(repo / "scripts" / script), *map(str, args)],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        return done, log.read_text().splitlines()

    return run


@pytest.mark.parametrize(
    ("probe_15", "code"),
    [(BLOCKED, 0), (CONNECTED, 1), ("", 1)],
    ids=["blocked", "connected", "no-result"],
)
def test_policy_check_exit_code(run_script, probe_15, code):
    done, calls = run_script("policy_check.sh", probe_15=probe_15)
    assert done.returncode == code
    assert "delay=0s: CONNECTED" in done.stdout
    assert calls[-1].startswith("kubectl delete namespace policy-check")


def test_policy_check_does_not_judge_by_the_pod_of_an_earlier_run(run_script):
    """네임스페이스가 남아 있으면 예전 파드의 로그가 이번 결과로 읽힌다."""
    done, calls = run_script("policy_check.sh", NAMESPACE_EXISTS="1")
    assert done.returncode != 0
    assert calls[0] == "kubectl delete namespace policy-check --ignore-not-found --wait"
    assert not any(" logs " in c for c in calls)


def test_audit_stops_when_policy_is_not_applied(run_script, tmp_path):
    done, calls = run_script("audit.sh", "after", tmp_path / "out", probe_15=CONNECTED)
    assert done.returncode != 0
    assert "정책이 적용된 것을 확인하지 못했다" in done.stderr
    assert CONNECTED in (tmp_path / "out" / "policy-check.txt").read_text()
    assert not any(c.startswith("helm ") for c in calls)
    # 중단해도 만든 클러스터는 지운다.
    assert calls[-1].startswith("kind delete cluster")


def test_audit_keeps_tcpdump_statistics(run_script, tmp_path):
    out = tmp_path / "out"
    done, _ = run_script("audit.sh", "after", out)
    assert done.returncode == 0, done.stderr
    assert "0 packets dropped by kernel" in (out / "capture-stderr.txt").read_text()
    assert (out / "gate.txt").read_text().startswith("PASS")


def test_audit_fails_when_capture_container_died(run_script, tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    for name in ("findings.csv", "gate.txt"):
        (out / name).write_text("이전 실행의 결과\n")
    done, _ = run_script("audit.sh", "after", out, capture_running="false")
    assert done.returncode != 0
    assert "캡처 컨테이너가" in done.stderr
    assert "PASS" not in done.stdout
    assert (out / "capture-stderr.txt").exists()
    assert not (out / "findings.csv").exists()
    assert not (out / "gate.txt").exists()


@pytest.mark.parametrize(
    ("broken", "reason"),
    [
        ({"not_ready": "llm-1 0/1 Running 0 25m\n"}, "Ready가 되지 않은 파드: llm-1"),
        # 기다리는 동안에는 Ready가 아니었지만 목록을 뽑을 때는 모두 1/1인 경우
        ({"not_ready": "llm-1 1/1 Running 0 25m\n"}, "Ready가 되지 않은 파드: unknown"),
        ({"fail_request": "ingest"}, "/ingest"),
        ({"fail_request": "ask"}, "/ask"),
    ],
    ids=["not-ready", "ready-late", "ingest-failed", "ask-failed"],
)
def test_audit_is_inconclusive_when_service_did_not_work(run_script, tmp_path, broken, reason):
    """앱이 뜨지 않아 외부 호출이 없던 실행이 "외부 호출 0건"으로 통과하면 안 된다."""
    out = tmp_path / "out"
    done, _ = run_script("audit.sh", "after", out, **broken)
    assert done.returncode == 2, done.stderr
    gate = (out / "gate.txt").read_text()
    assert gate.startswith("판정 불가") and reason in gate


def test_audit_does_not_wait_forever_for_running(run_script, tmp_path):
    """이미지를 못 받아 Pending에 머무는 파드. 기한이 지나면 상태를 남기고 판정 불가로 끝낸다."""
    out = tmp_path / "out"
    done, calls = run_script(
        "audit.sh", "after", out, phase="Pending", not_ready="llm-1 0/1 ErrImageNeverPull 0 2s\n"
    )
    assert done.returncode == 2, done.stderr
    assert "2초 안에 모든 파드가 Running이 되지 않았다" in done.stdout
    assert "Ready가 되지 않은 파드: llm-1" in (out / "gate.txt").read_text()
    # Ready를 25분 더 기다리지 않고, 파드 상태는 기록에 남긴다.
    assert not any(c.startswith("kubectl -n rag wait") for c in calls)
    assert (out / "pods-describe.txt").exists()


def test_audit_fails_when_the_gate_crashes(run_script, repo, tmp_path):
    """게이트가 예외로 죽은 것을 "외부 호출 있음"(1)으로 읽으면 판정 없이 정상 종료한다."""
    (repo / "policy" / "allowlist.toml").write_text("[[allow]\n")
    out = tmp_path / "out"
    done, _ = run_script("audit.sh", "before", out)
    assert done.returncode not in (0, 1, 2)
    assert "완료" not in done.stdout
    assert not (out / "gate.txt").exists()


def test_audit_removes_the_results_of_an_earlier_run_first(run_script, tmp_path):
    """같은 폴더에 다시 돌리다 일찍 멈추면, 남은 이전 결과가 새 결과로 읽힌다."""
    out = tmp_path / "out"
    out.mkdir()
    for name in RAW_FILES:
        (out / name).write_text("이전 실행의 결과\n")
    done, _ = run_script("audit.sh", "after", out, DOCKER_DOWN="1")
    assert done.returncode != 0
    assert list(out.iterdir()) == []


def test_unknown_profile_keeps_the_earlier_results(run_script, tmp_path):
    (tmp_path / "gate.txt").write_text("이전 실행의 결과\n")
    done, _ = run_script("audit.sh", "aftr", tmp_path)
    assert done.returncode == 2
    assert (tmp_path / "gate.txt").exists()


def test_run_all_removes_every_requested_profile_first(run_script, repo):
    """before에서 멈추면 after는 시작도 하지 않는다. 이전 after가 남아 있으면 게이트를 통과한다."""
    results = repo / "results" / "test"
    for profile in ("before", "after", "leak"):
        (results / profile).mkdir(parents=True)
        (results / profile / "findings.csv").write_text("이전 실행의 결과\n")
    done, _ = run_script("run_all.sh", "before", "after", DOCKER_DOWN="1")
    assert done.returncode != 0
    assert [p.parent.name for p in results.glob("*/findings.csv")] == ["leak"]


@pytest.mark.parametrize(
    ("broken", "reason"),
    [
        ({"AFTER_POLICY": "CONNECTED"}, "정책이 막는 것을 확인하지 못했다"),
        ({"BEFORE_POLICY": "BLOCKED TimeoutError"}, "정책을 걸기 전에도 연결되지 않는다"),
        ({"capture_running": "false"}, "캡처 컨테이너가"),
    ],
    ids=["never-blocked", "blocked-before-policy", "capture-died"],
)
def test_policy_timing_fails_without_a_valid_measurement(run_script, tmp_path, broken, reason):
    done, calls = run_script("policy_timing.sh", tmp_path / "out", "1", **broken)
    assert done.returncode != 0
    assert reason in done.stderr and "done:" not in done.stdout
    assert calls[-1] == "docker rm -f policy-capture"


def test_policy_timing_does_not_append_to_an_earlier_run(run_script, tmp_path):
    out = tmp_path / "out"
    for _ in range(2):
        done, _ = run_script("policy_timing.sh", out, "1")
        assert done.returncode == 0, done.stderr
    assert (out / "B-new-pods.txt").read_text().count("== new-1") == 1


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({}, 0),
        ({"DELETE_ERROR": "RepositoryNotFoundException"}, 0),
        ({"DELETE_ERROR": "NoSuchEntity"}, 0),
        ({"DELETE_ERROR": "AccessDeniedException"}, 1),
        ({"CLUSTER_ERROR": "ExpiredTokenException"}, 1),
    ],
    ids=["deleted", "no-repository", "no-role", "denied", "cluster-unknown"],
)
def test_teardown_fails_when_something_could_not_be_deleted(run_script, env, code):
    done, _ = run_script("../infra/teardown.sh", "--all", **env)
    assert done.returncode == code, done.stderr
    assert ("AccessDenied" in done.stderr) == ("AccessDenied" in str(env))
    assert ("클러스터 airgap-audit가 없다" in done.stdout) == ("CLUSTER_ERROR" not in env)


@pytest.mark.parametrize("script", ["audit.sh", "policy_timing.sh"])
def test_versions_marks_values_it_could_not_read(run_script, tmp_path, script):
    """가짜 명령은 버전을 내지 않는다. 읽지 못한 버전을 빈칸으로 남기지 않는다."""
    out = tmp_path / "out"
    args = ("after", out) if script == "audit.sh" else (out, "1")
    done, _ = run_script(script, *args)
    assert done.returncode == 0, done.stderr
    versions = (out / "versions.txt").read_text()
    assert "kind: 확인 불가\n" in versions
    assert not any(line.partition(":")[2].strip() == "" for line in versions.splitlines())
    if script == "audit.sh":
        assert "docker: 확인 불가 (" in versions


def test_policy_timing_keeps_tcpdump_statistics(run_script, tmp_path):
    out = tmp_path / "out"
    done, _ = run_script("policy_timing.sh", out, "1")
    assert done.returncode == 0, done.stderr
    assert "vetha In" in (out / "capture.txt").read_text()
    assert "0 packets dropped by kernel" in (out / "capture-stderr.txt").read_text()
