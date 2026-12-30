"""감사 스크립트를 가짜 명령으로 돌려, 실패해야 할 때 멈추는지 확인한다(클러스터 없음).

docker·kind·kubectl·helm 등은 stub_bin이 만든 셸 스크립트로 바꾼다. 실제 컨테이너나 tcpdump를
띄우지 않으므로, 캡처 컨테이너의 실제 동작은 이 테스트로 확인되지 않는다.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
STUB = r"""#!/usr/bin/env bash
name="$(basename "$0")"
echo "$name $*" >> "$STUB_LOG"
case "$name $*" in
  "sleep "*) exec /bin/sleep 0.05 ;;
  "uv run egress-audit "*) exec "$PYTHON" -m egressaudit.cli "${@:3}" ;;
  "docker info"*) echo x86_64 ;;
  "docker stop"*) touch "$STUB_LOG.stopped" ;;
  "docker inspect"*State.Running*) echo "$CAPTURE_RUNNING" ;;
  "docker logs"*)
    now="$(date +%s)"
    echo "$now.000000 vetha In  IP 10.244.0.20.40000 > 10.96.0.10.53: 1+ A? qdrant.rag.svc.cluster.local. (46)"
    echo "listening on any" >&2
    # 실제 tcpdump처럼 통계는 멈춘 뒤에만 나온다.
    if [[ -f "$STUB_LOG.stopped" ]]; then echo "0 packets dropped by kernel" >&2; fi ;;
  "kubectl "*"apply -f -") cat > /dev/null ;;
  "kubectl "*"get cm coredns"*) echo '{"data":{"Corefile":".:53 {\n    errors\n}"}}' ;;
  "kubectl "*component=kube-apiserver*)
    echo '{"items":[{"spec":{"containers":[{"command":["--service-cluster-ip-range=10.96.0.0/16"]}]}}]}' ;;
  "kubectl "*POD_SUBNET*) echo 10.244.0.0/16 ;;
  "kubectl "*"get svc kube-dns"*) echo 10.96.0.10 ;;
  "kubectl get nodes"*)
    echo '{"items":[{"status":{"addresses":[{"type":"InternalIP","address":"172.18.0.2"}]}}]}' ;;
  "kubectl get pods -A"*) echo '{"items":[]}' ;;
  "kubectl -n rag get pods"*) echo Running ;;
  "kubectl version"*) echo '{"serverVersion":{"gitVersion":"v0"}}' ;;
  "kubectl "*"logs probe-0") echo "delay=0s: CONNECTED" ;;
  "kubectl "*"logs probe-15") echo "$PROBE_15" ;;
esac
"""
BLOCKED = "delay=15s: BLOCKED TimeoutError"
CONNECTED = "delay=15s: CONNECTED"


@pytest.fixture
def run_script(tmp_path):
    stub_bin = tmp_path / "bin"
    stub_bin.mkdir()
    for name in ["colima", "curl", "docker", "helm", "kind", "kubectl", "sleep", "sudo", "uv"]:
        (stub_bin / name).write_text(STUB)
        (stub_bin / name).chmod(0o755)
    log = tmp_path / "calls.log"

    def run(script, *args, probe_15=BLOCKED, capture_running="true"):
        env = os.environ | {
            "PATH": f"{stub_bin}{os.pathsep}{os.environ['PATH']}",
            "PYTHON": sys.executable,
            "STUB_LOG": str(log),
            "PROBE_15": probe_15,
            "CAPTURE_RUNNING": capture_running,
            "IDLE_SECONDS": "1",
        }
        done = subprocess.run(
            ["bash", str(ROOT / "scripts" / script), *map(str, args)],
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
    assert (out / "capture-stderr.txt").exists()
    assert not (out / "findings.csv").exists()
    assert not (out / "gate.txt").exists()
