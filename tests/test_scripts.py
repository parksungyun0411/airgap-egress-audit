"""감사 스크립트를 가짜 명령으로 돌려, 실패해야 할 때 멈추는지 확인한다(클러스터 없음).

docker·kind·kubectl·helm 등은 stub_bin이 만든 셸 스크립트로 바꾼다. 실제 컨테이너나 tcpdump를
띄우지 않으므로, 캡처 컨테이너의 실제 동작은 이 테스트로 확인되지 않는다.
"""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from egressaudit.report import RAW_FILES

ROOT = Path(__file__).parent.parent
STUB = r"""#!/usr/bin/env bash
name="${0##*/}"
echo "$name $*" >> "$STUB_LOG"
case "$name" in helm | kubectl | eksctl) echo "$name $KUBECONFIG" >> "$STUB_LOG.kubeconfig" ;; esac
if [[ "$name $*" == "kubectl "*" -- python -c "* ]]; then
  (while [[ "$1" != -c ]]; do shift; done; printf '%s' "$2" > "$STUB_LOG.probe")
fi
case "$name $*" in
  "sleep "*) exec /bin/sleep 0.05 ;;
  "uv run egress-audit gate "*) [[ -z "$GATE_EXIT" ]] || exit "$GATE_EXIT"
    exec "$PYTHON" -m egressaudit.cli "${@:3}" ;;
  "uv run egress-audit "*) exec "$PYTHON" -m egressaudit.cli "${@:3}" ;;
  "docker info"*) [[ -z "$DOCKER_DOWN" ]] || exit 1; echo "$ARCH" ;;
  "kind create cluster "*) cp "$6" "$STUB_LOG.kind" ;;
  "kind delete cluster "*) [[ -z "$CLUSTER_STUCK" ]] ;;
  "docker stop"*) touch "$STUB_LOG.stopped" ;;
  *" modprobe nfnetlink_queue") touch "$STUB_LOG.modprobe" ;;
  "docker exec "*nfnetlink_queue*)
    [[ -z "$NFQUEUE" ]] || [[ "$NFQUEUE" == loadable && -f "$STUB_LOG.modprobe" ]] ;;
  "docker image inspect "*) [[ -z "$NO_IMAGES" ]] || exit 1; echo sha256:1 ;;
  "curl "*/ingest*) [[ "$FAIL_REQUEST" != ingest ]] || { echo "curl: (22) error: 500" >&2; exit 22; }
    printf '{"ingested":5}' ;;
  "curl "*/ask*) [[ "$FAIL_REQUEST" != ask ]] || { echo "curl: (22) error: 500" >&2; exit 22; }
    printf '{"answer":"14일 이내","sources":["move-in"]}' ;;
  "docker inspect"*State.Running*)
    [[ "$CAPTURE_RUNNING" != gone ]] || exit 1; echo "$CAPTURE_RUNNING" ;;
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
  "kubectl get pods -A"*) echo "{\"items\":$PODS}" ;;
  "kubectl -n rag wait"*) [[ -z "$NOT_READY_PODS" ]] ;;
  "kubectl -n rag get pods --no-headers"*) printf '%s' "$NOT_READY_PODS" ;;
  "kubectl -n rag get pods"*)
    [[ -z "$SLOW_START" || "$(grep -c "rag get pods" "$STUB_LOG")" != 1 ]] || { echo Pending; exit; }
    echo Running; [[ -z "$PHASE" ]] || echo "$PHASE" ;;
  "kubectl config current-context") echo "$CONTEXT" ;;
  "kubectl version"*) echo '{"serverVersion":{"gitVersion":"v0"}}' ;;
  "kubectl "*"logs probe-0") echo "delay=0s: CONNECTED" ;;
  "kubectl "*"logs probe-15") echo "$PROBE_15" ;;
  "kubectl -n policy-timing wait "*existing*) [[ -z "$POD_STUCK" ]] ;;
  "eksctl delete cluster "*) [[ -z "$CLUSTER_STUCK" ]] ;;
  "kubectl -n policy-timing exec"*)
    if [[ -n "$SLOW_POLICY" && "$(grep -c "timing exec" "$STUB_LOG")" == 2 ]]; then
      echo "t= 0.00s CONNECTED"
    elif grep -q "^kubectl -n policy-timing apply" "$STUB_LOG"; then
      echo "t= 0.00s $AFTER_POLICY"
    else
      echo "t= 0.00s $BEFORE_POLICY"
    fi ;;
  "aws eks describe-cluster"*)
    [[ -z "$CLUSTER_ERROR" ]] || { echo "An error occurred ($CLUSTER_ERROR)" >&2; exit 254; } ;;
  "aws eks update-kubeconfig"*) [[ -z "$KUBECONFIG_ERROR" ]] ;;
  "kubectl get svc -A"*) [[ -z "$SERVICES_ERROR" ]] || exit 1; printf 'rag web\nweb api\n' ;;
  "kubectl -n rag delete svc web") [[ -z "$SERVICE_STUCK" ]] ;;
  "helm uninstall"*) exit 1 ;;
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
    stub_bin, stub = tmp_path / "bin", tmp_path / "stub"
    stub_bin.mkdir()
    stub.write_text(STUB)
    stub.chmod(0o755)
    for name in [
        "aws",
        "colima",
        "curl",
        "docker",
        "eksctl",
        "helm",
        "kind",
        "kubectl",
        "sleep",
        "sudo",
        "uv",
    ]:
        (stub_bin / name).symlink_to(stub)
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
            "SERVICE_STUCK": "",
            "SERVICES_ERROR": "",
            "KUBECONFIG_ERROR": "",
            "KUBECONFIG": "/user/kubeconfig",
            "CONTEXT": "kind-airgap",
            "CLUSTER_STUCK": "",
            "POD_STUCK": "",
            "SLOW_START": "",
            "ARCH": "x86_64",
            "SLOW_POLICY": "",
            "GATE_EXIT": "",
            "NFQUEUE": "",
            "NO_IMAGES": "",
            "PODS": "[]",
            "RUN_ID": "test",
        }
        env |= stub_env
        log.write_text("")
        for state in ["stopped", "modprobe", "kubeconfig"]:
            Path(f"{log}.{state}").unlink(missing_ok=True)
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


def test_fetch_models_stops_on_a_model_with_another_checksum(run_script, repo):
    """받다 만 파일이나 다른 파일이 models/에 있으면 반입할 모델로 쓰지 않는다."""
    (repo / "models").mkdir()
    (repo / "models" / "kanana-1.5-2.1b-instruct-q4_k_m.gguf").write_text("다른 파일")
    done, calls = run_script("fetch_models.sh")
    assert done.returncode != 0
    assert "models ready" not in done.stdout
    assert not [call for call in calls if call.startswith("docker run")]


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


@pytest.mark.parametrize("script", ["policy_check.sh", "policy_timing.sh"])
def test_policy_scripts_do_not_touch_another_cluster(run_script, tmp_path, script):
    """이 스크립트들은 네임스페이스를 지우고 새로 만든다. 감사용 kind 클러스터에서만 그렇게 한다."""
    args = (tmp_path / "out", "1") if script == "policy_timing.sh" else ()
    done, calls = run_script(script, *args, CONTEXT="production")
    assert done.returncode == 1
    assert "kind-airgap" in done.stderr and "production" in done.stderr
    assert calls == ["kubectl config current-context"]
    done, _ = run_script(script, *args, CONTEXT="kind-other", CLUSTER="other")
    assert done.returncode == 0, done.stderr


def test_policy_check_runs_every_step_in_order(run_script):
    done, calls = run_script("policy_check.sh")
    assert done.stdout.splitlines() == ["delay=0s: CONNECTED", BLOCKED]
    assert in_order(
        calls,
        "kubectl delete namespace policy-check --ignore-not-found --wait",
        "kubectl create namespace policy-check",
        "kubectl -n policy-check apply -f -",
        "run probe-0",
        "run probe-15",
        "pod/probe-0",
        "pod/probe-15",
        "logs probe-15",
        "kubectl delete namespace policy-check --wait=false",
    )


@pytest.mark.parametrize(
    ("script", "output"),
    [
        ("policy_check.sh", r"delay=15s: {}\n"),
        ("policy_timing.sh", r"t= 0\.\d\ds {0}\nt= 0\.\d\ds {0}\n"),
    ],
)
@pytest.mark.parametrize("blocked", [False, True])
def test_probe_tells_a_connection_from_a_block(run_script, tmp_path, script, output, blocked):
    """파드 안에서 도는 코드를 가짜 소켓으로 돌려 본다."""
    done, _ = run_script(script, tmp_path / "out", "1")
    assert done.returncode == 0, done.stderr
    fake_socket = f"""
import socket, time
class FakeSocket:
    settimeout = close = lambda *_: None
    def connect(self, address):
        assert address == ("1.1.1.1", 443)
        if {blocked}:
            raise TimeoutError
socket.socket = FakeSocket
time.sleep = lambda _: None
"""
    code = fake_socket + (tmp_path / "calls.log.probe").read_text()
    probe = subprocess.run(
        [sys.executable, "-I", "-c", code, "0,0.01"], capture_output=True, text=True, check=True
    )
    expected = output.format("BLOCKED TimeoutError" if blocked else "CONNECTED")
    assert re.fullmatch(expected, probe.stdout)


def test_policy_check_does_not_judge_by_the_pod_of_an_earlier_run(run_script):
    """네임스페이스가 남아 있으면 예전 파드의 로그가 이번 결과로 읽힌다."""
    done, calls = run_script("policy_check.sh", NAMESPACE_EXISTS="1")
    assert done.returncode != 0
    # 컨텍스트를 확인한 다음 남은 것부터 지운다.
    assert calls[1] == "kubectl delete namespace policy-check --ignore-not-found --wait"
    assert not any(" logs " in c for c in calls)


def test_audit_stops_when_policy_is_not_applied(run_script, tmp_path):
    done, calls = run_script("audit.sh", "after", tmp_path / "out", probe_15=CONNECTED)
    assert done.returncode != 0
    assert "정책이 적용된 것을 확인하지 못했다" in done.stderr
    assert CONNECTED in (tmp_path / "out" / "policy-check.txt").read_text()
    assert not any(c.startswith("helm ") for c in calls)
    # 중단해도 만든 클러스터는 지운다.
    assert calls[-1].startswith("kind delete cluster")


def in_order(calls, *steps):
    calls = iter(calls)
    return [step for step in steps if not any(step in call for call in calls)] == []


def log_lines(done):
    return re.findall(r"^\[\d\d:\d\d:\d\d\] (.*)$", done.stdout, re.MULTILINE)


def test_audit_runs_every_step_in_order(run_script, tmp_path):
    out = tmp_path / "out"
    done, calls = run_script("audit.sh", "leak", out, IDLE_SECONDS="7")
    assert done.returncode == 0, done.stderr
    assert in_order(
        calls,
        "kind delete cluster --name airgap",  # 이전 실행의 클러스터
        "kind create cluster --name airgap",
        "test -e /proc/net/netfilter/nfnetlink_queue",
        "docker save ",
        "kind load image-archive",
        "kubectl apply -f -",  # CoreDNS 질의 로그
        "rollout restart deploy/coredns",
        "rollout status deploy/coredns",
        "kubectl create namespace policy-check",
        "docker rm -f egress-capture",
        "docker run -d --name egress-capture",
        "helm upgrade --install rag",
        "kubectl -n rag wait --for=condition=Ready pods --all",
        "port-forward svc/rag 18000:8000",
        "/ingest",
        "/ask",
        "sleep 7",
        "docker stop egress-capture",
        "docker logs egress-capture",
        "kubectl -n kube-system logs -l k8s-app=kube-dns",
        "helm get values rag -n rag --all",
        "crictl images --digests",
        "uv run egress-audit analyze",
        "uv run egress-audit gate",
        "docker rm -f egress-capture",
        "kind delete cluster --name airgap",
    )
    assert sum(call.startswith("kind load image-archive") for call in calls) == 4
    assert not any(call.startswith("docker pull") or "modprobe" in call for call in calls)
    (helm,) = [call for call in calls if call.startswith("helm upgrade")]
    values = ["values.yaml", "values-after.yaml", "values-leak.yaml"]
    assert [Path(v).name for v in re.findall(r"-f (\S+)", helm)] == values
    assert (out / "host-images.txt").read_text().count(" sha256:1\n") == 4
    assert log_lines(done) == [
        "클러스터 생성",
        "이미지 반입",
        f"정책 점검: {BLOCKED}",
        "설치 (leak)",
        "기동 대기",
        "첫 요청",
        "유휴 7초",
        f"완료: {out}",
    ]
    # 클러스터에는 실제 경로를 주고, 기록에는 경로를 가린다. 임시 파일은 남기지 않는다.
    used, kept = (tmp_path / "calls.log.kind").read_text(), (out / "kind-cluster.yaml").read_text()
    assert used == kept.replace("<repo>/models", f"{tmp_path / 'repo'}/models") != kept
    temporary = re.findall(r"(?:--config (\S+)|save .* -o (\S+)/img\.tar)", "\n".join(calls))
    temporary = [config or folder for config, folder in temporary]
    assert len(temporary) == 5 and not any(Path(p).exists() for p in temporary)
    stages = json.loads((out / "stages.json").read_text())
    assert list(stages.values()) == sorted(stages.values())
    pods = [json.loads(line) for line in (out / "pods.jsonl").read_text().splitlines()]
    assert pods and all(p["pods"] == [] for p in pods)


def test_audit_can_keep_the_cluster(run_script, tmp_path):
    _, calls = run_script("audit.sh", "after", tmp_path / "out", KEEP_CLUSTER="1")
    assert sum(call.startswith("kind delete cluster") for call in calls) == 1  # 처음 한 번


@pytest.mark.parametrize(
    ("arch", "platform", "tag"),
    [("x86_64", "amd64", "cpu-1.9.4"), ("aarch64", "arm64", "cpu-arm64-1.9.4")],
)
def test_audit_picks_the_image_for_the_architecture(run_script, tmp_path, arch, platform, tag):
    _, calls = run_script("audit.sh", "after", tmp_path / "out", ARCH=arch)
    saved = [call for call in calls if call.startswith("docker save")]
    assert all(f"--platform linux/{platform} " in call for call in saved)
    image = f"ghcr.io/huggingface/text-embeddings-inference:{tag}"
    assert sum(call.endswith(image) for call in saved) == 1
    assert any(f"components.embed.image={image}" in call for call in calls)


def test_audit_says_when_the_cluster_is_left_behind(run_script, tmp_path):
    done, _ = run_script("audit.sh", "after", tmp_path / "out", CLUSTER_STUCK="1")
    assert "클러스터 airgap를 지우지 못했다." in done.stderr


def test_audit_waits_until_the_pods_run(run_script, tmp_path):
    done, _ = run_script("audit.sh", "after", tmp_path / "out", SLOW_START="1", RUNNING_TIMEOUT="9")
    assert done.returncode == 0, done.stderr
    assert "Running이 되지 않았다" not in done.stdout


@pytest.mark.parametrize(
    ("broken", "line"),
    [
        ({"not_ready": "rag-1 0/1 Error\n"}, "Ready가 되지 않은 파드: rag-1 "),
        ({"fail_request": "ingest"}, "첫 요청 실패(기록은 계속한다)"),
        ({"fail_request": "ask"}, "첫 요청 실패(기록은 계속한다)"),
    ],
)
def test_audit_logs_a_service_that_does_not_work(run_script, tmp_path, broken, line):
    done, _ = run_script("audit.sh", "after", tmp_path / "out", **broken)
    assert line in log_lines(done)


@pytest.mark.parametrize("colima", [True, False])
def test_audit_loads_the_module_and_images_it_needs(run_script, tmp_path, colima):
    if not colima:
        (tmp_path / "bin" / "colima").unlink()
    done, calls = run_script(
        "audit.sh",
        "after",
        tmp_path / "out",
        NFQUEUE="loadable",
        NO_IMAGES="1",
        PATH=f"{tmp_path / 'bin'}:/usr/bin:/bin",
    )
    assert done.returncode == 0, done.stderr
    assert ("colima ssh -- sudo modprobe nfnetlink_queue" in calls) == colima
    assert ("sudo modprobe nfnetlink_queue" in calls) != colima
    assert ("colima: " in (tmp_path / "out" / "versions.txt").read_text()) == colima
    assert in_order(
        calls, "modprobe nfnetlink_queue", "restart ds/kindnet", "status ds/kindnet", "docker save"
    )
    assert sum(call.startswith("docker pull") for call in calls) == 4
    assert (tmp_path / "out" / "host-images.txt").read_text().count(" -\n") == 4


def test_audit_stops_when_policy_cannot_be_enforced(run_script, tmp_path):
    done, calls = run_script("audit.sh", "after", tmp_path / "out", NFQUEUE="missing")
    assert done.returncode != 0
    assert "nfnetlink_queue가 없어" in done.stderr
    assert not any(call.startswith(("docker save", "helm ")) for call in calls)


def test_audit_keeps_tcpdump_statistics(run_script, tmp_path):
    out = tmp_path / "out"
    done, _ = run_script("audit.sh", "after", out)
    assert done.returncode == 0, done.stderr
    assert "0 packets dropped by kernel" in (out / "capture-stderr.txt").read_text()
    assert (out / "gate.txt").read_text().startswith("PASS")


@pytest.mark.parametrize("state", ["false", "gone"])
def test_audit_fails_when_capture_container_died(run_script, tmp_path, state):
    out = tmp_path / "out"
    out.mkdir()
    for name in ("findings.csv", "gate.txt"):
        (out / name).write_text("이전 실행의 결과\n")
    done, _ = run_script("audit.sh", "after", out, capture_running=state)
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


def test_audit_fails_when_the_gate_never_ran(run_script, tmp_path):
    """uv나 파이썬이 뜨지 못해도 종료 코드는 1이다. 판정 파일이 없으면 "외부 호출 있음"으로 읽지 않는다."""
    out = tmp_path / "out"
    done, _ = run_script("audit.sh", "before", out, GATE_EXIT="1")
    assert done.returncode == 1
    assert "게이트가 판정을 남기지 못했다(종료 코드 1)" in done.stderr
    assert "완료" not in done.stdout


def test_audit_names_each_pod_by_its_component(run_script, tmp_path):
    """호출한 쪽을 가리는 이름. 라벨이 없으면 파드 이름에서 뒤의 해시 두 토막을 뗀다."""

    def pod(name, host_network=False, **labels):
        return {
            "metadata": {"namespace": "ns", "name": name, "labels": labels},
            "status": {"podIP": "10.244.0.9"},
            "spec": {"hostNetwork": host_network},
        }

    pods = [
        pod("llm-5d-x1", **{"app.kubernetes.io/name": "llm", "k8s-app": "other"}),
        pod("coredns-7d-x2", **{"k8s-app": "kube-dns"}),
        pod("local-path-provisioner-6f-x3"),
        pod("kindnet-x4", host_network=True),
    ]
    out = tmp_path / "out"
    done, _ = run_script("audit.sh", "after", out, PODS=json.dumps(pods))
    assert done.returncode == 0, done.stderr
    seen = json.loads((out / "pods.jsonl").read_text().splitlines()[0])["pods"]
    assert [p["component"] for p in seen] == ["llm", "kube-dns", "local-path-provisioner"]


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
    done, calls = run_script("run_all.sh", "before", "after", DOCKER_DOWN="1")
    assert done.returncode != 0
    assert [p.parent.name for p in results.glob("*/findings.csv")] == ["leak"]
    assert not any("egress-audit report" in call for call in calls)
    # 프로필을 주지 않으면 셋 다 새로 잰다.
    run_script("run_all.sh", DOCKER_DOWN="1")
    assert list(results.glob("*/findings.csv")) == []


def test_run_all_reports_the_profiles_that_have_results(run_script, repo):
    leak = repo / "results" / "test" / "leak"
    leak.mkdir(parents=True)
    (leak / "findings.csv").write_text("이전 실행의 결과\n")
    _, calls = run_script("run_all.sh", "after")
    assert sum(call.startswith("kind create cluster") for call in calls) == 1
    (report,) = [call for call in calls if call.startswith("uv run egress-audit report")]
    assert re.findall(r"--run (\w+)=(\S+)", report) == [
        ("after", str(leak.with_name("after"))),
        ("leak", str(leak)),
    ]


@pytest.mark.parametrize(
    ("broken", "reason"),
    [
        ({"AFTER_POLICY": "CONNECTED"}, "정책이 막는 것을 확인하지 못했다"),
        ({"BEFORE_POLICY": "BLOCKED TimeoutError"}, "정책을 걸기 전에도 연결되지 않는다"),
        ({"capture_running": "false"}, "캡처 컨테이너가"),
        ({"capture_running": "gone"}, "캡처 컨테이너가"),
    ],
    ids=["never-blocked", "blocked-before-policy", "capture-died", "capture-gone"],
)
def test_policy_timing_fails_without_a_valid_measurement(run_script, tmp_path, broken, reason):
    done, calls = run_script("policy_timing.sh", tmp_path / "out", "1", **broken)
    assert done.returncode != 0
    assert reason in done.stderr and "done:" not in done.stdout
    assert calls[-1] == "docker rm -f policy-capture"


def test_policy_timing_runs_every_step_in_order(run_script, tmp_path):
    out = tmp_path / "out"
    done, calls = run_script("policy_timing.sh", out, "2")
    assert done.returncode == 0, done.stderr
    assert in_order(
        calls,
        "kubectl delete namespace policy-timing --ignore-not-found --wait",
        "kubectl create namespace policy-timing",
        "docker rm -f policy-capture",  # 이전 실행의 캡처
        "docker run -d --name policy-capture",
        "run existing",
        "wait --for=condition=Ready pod/existing",
        "exec existing",
        "kubectl -n policy-timing apply -f -",
        "exec existing",
        "sleep 10",
        "run new-1",
        "pod/new-1",
        "logs new-1",
        "run new-2",
        "pod/new-2",
        "logs new-2",
        "docker stop policy-capture",
        "docker logs policy-capture",
        "kubectl delete namespace policy-timing --wait=false",
        "docker rm -f policy-capture",
    )
    existing = (out / "A-existing-pod.txt").read_text()
    # 막힌 것을 처음 본 자리에서 멈춘다.
    assert existing.count("CONNECTED") == 1 and existing.count("BLOCKED") == 1
    assert existing.index("CONNECTED") < existing.index("policy applied at")
    assert re.search(r"^since_policy=\d+\.\d\ds BLOCKED TimeoutError$", existing, re.MULTILINE)


def test_policy_timing_tries_until_the_policy_blocks(run_script, tmp_path):
    done, _ = run_script("policy_timing.sh", tmp_path / "out", "1", SLOW_POLICY="1")
    assert done.returncode == 0, done.stderr
    lines = (tmp_path / "out" / "A-existing-pod.txt").read_text().splitlines()
    tries = [line.split()[1] for line in lines if line.startswith("since_policy=")]
    assert tries == ["CONNECTED", "BLOCKED"]


def test_policy_timing_stops_when_the_pod_does_not_start(run_script, tmp_path):
    done, calls = run_script("policy_timing.sh", tmp_path / "out", "1", POD_STUCK="1")
    assert done.returncode != 0
    assert not any("exec existing" in call for call in calls)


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


def test_teardown_deletes_services_before_the_cluster(run_script):
    done, calls = run_script("../infra/teardown.sh", CLUSTER_ERROR="")
    assert done.returncode == 0, done.stderr
    assert in_order(
        calls,
        "aws eks describe-cluster",
        "helm uninstall rag -n rag",
        "kubectl get svc -A",
        "kubectl -n rag delete svc web",
        "kubectl -n web delete svc api",
        "eksctl delete cluster",
        "aws eks list-clusters",
        "aws ec2 describe-instances",
        "aws ec2 describe-volumes",
        "aws cloudformation list-stacks",
    )
    # --all이 없으면 ECR과 역할은 남긴다.
    assert "ECR 저장소와 GitHub 배포 역할은 남겨 둔다" in done.stdout
    assert not any("ecr delete" in call or "iam delete" in call for call in calls)


def test_teardown_stops_when_the_cluster_is_not_deleted(run_script):
    done, calls = run_script("../infra/teardown.sh", "--all", CLUSTER_ERROR="", CLUSTER_STUCK="1")
    assert done.returncode != 0
    assert calls[-1].startswith("eksctl delete cluster")


def test_teardown_reports_a_service_it_could_not_delete(run_script):
    done, calls = run_script("../infra/teardown.sh", CLUSTER_ERROR="", SERVICE_STUCK="1")
    assert done.returncode == 1
    assert "지우지 못했다: 서비스 rag/web." in done.stderr and "web/api" not in done.stderr
    # 하나를 지우지 못해도 나머지를 지우고 남은 자원을 보여 준다.
    assert in_order(calls, "delete svc api", "eksctl delete cluster", "cloudformation list-stacks")


def test_teardown_touches_only_this_cluster(run_script, tmp_path):
    """지금 kubectl이 다른 클러스터를 가리키고 있어도 그쪽의 릴리스와 서비스를 지우지 않는다."""
    env = {"CLUSTER_ERROR": "", "AWS_REGION": "us-east-1", "EKS_CLUSTER_NAME": "mine"}
    done, calls = run_script("../infra/teardown.sh", **env)
    assert done.returncode == 0, done.stderr
    prefix = "aws eks update-kubeconfig --region us-east-1 --name mine --kubeconfig "
    (config,) = [call.removeprefix(prefix) for call in calls if call.startswith(prefix)]
    used = [
        line.split(" ") for line in (tmp_path / "calls.log.kubeconfig").read_text().splitlines()
    ]
    assert {path for name, path in used if name in ("helm", "kubectl")} == {config}
    assert config != "/user/kubeconfig" and not Path(config).exists()
    # eksctl은 지운 클러스터의 접속 정보를 사용자의 kubeconfig에서 뺀다.
    assert [path for name, path in used if name == "eksctl"] == ["/user/kubeconfig"]


@pytest.mark.parametrize("failing", ["KUBECONFIG_ERROR", "SERVICES_ERROR"])
def test_teardown_deletes_the_cluster_even_if_its_api_does_not_answer(run_script, failing):
    """서비스를 정리하지 못해도 과금되는 클러스터는 지우고, 남았을 수 있는 ELB를 알린다."""
    done, calls = run_script("../infra/teardown.sh", CLUSTER_ERROR="", **{failing: "1"})
    assert done.returncode == 1
    assert "지우지 못했다: LoadBalancer 서비스" in done.stderr
    assert in_order(calls, "eksctl delete cluster", "aws cloudformation list-stacks")
    assert not any(" delete svc " in call for call in calls)
    if failing == "KUBECONFIG_ERROR":
        assert not any(call.startswith(("helm", "kubectl")) for call in calls)


def test_teardown_all_deletes_repositories_and_the_role(run_script):
    done, calls = run_script("../infra/teardown.sh", "--all", ECR_REPOSITORIES="one two")
    assert done.returncode == 0, done.stderr
    deleted = [line for line in done.stdout.splitlines() if line.startswith("지웠다: ")]
    role = "airgap-egress-audit-github-deploy"
    assert deleted == [
        "지웠다: ECR 저장소 one",
        "지웠다: ECR 저장소 two",
        f"지웠다: IAM 정책 {role}/deploy",
        f"지웠다: IAM 역할 {role}",
    ]
    assert "남겨 둔다" not in done.stdout
    assert not any(call.startswith(("helm", "kubectl", "eksctl")) for call in calls)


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
