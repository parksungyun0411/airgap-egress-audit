import shutil
from pathlib import Path

import pytest

from egressaudit import cli, gate
from egressaudit.analyze import (
    Context,
    analyze_dir,
    canonical_name,
    external_names,
    findings,
    matrix,
    stage_of,
)
from egressaudit.capture import parse, parse_line

FIXTURES = Path(__file__).parent / "fixtures"
REPORTS = Path(__file__).parent.parent / "reports"
STAGES = {
    "install_start": 1000.0,
    "pods_running": 1010.0,
    "pods_ready": 1050.0,
    "first_request_end": 1060.0,
    "idle_end": 1660.0,
}


@pytest.fixture
def clean_run(tmp_path):
    run = tmp_path / "run"
    shutil.copytree(FIXTURES / "run-clean", run)
    return run


@pytest.fixture
def leak_run(clean_run):
    """깨끗한 실행에 누출 패킷을 일부러 덧붙인다."""
    with (clean_run / "capture.txt").open("a") as f:
        f.write((FIXTURES / "leak-lines.txt").read_text())
    return clean_run


@pytest.fixture
def empty_allowlist(tmp_path):
    p = tmp_path / "allow.toml"
    p.write_text("# 비어 있음\n")
    return p


def test_parse_syn_dns_query_answer_udp():
    syn = parse_line(
        "1791010806.607479 vethf02ccfb0 In  IP 10.244.0.5.49060 > 172.66.147.243.80: "
        "Flags [S], seq 1736847909, win 64240, length 0"
    )
    assert (syn.kind, syn.src, syn.dst, syn.dport, syn.seq) == (
        "syn",
        "10.244.0.5",
        "172.66.147.243",
        80,
        1736847909,
    )
    q = parse_line(
        "1791010976.400354 veth98f28ac4 In  IP 10.244.0.12.40193 > 10.96.0.10.53: "
        "12491+ A? telemetry.qdrant.io. (37)"
    )
    assert (q.kind, q.dns_id, q.qname) == ("dns_query", 12491, "telemetry.qdrant.io")
    a = parse_line(
        "1791010989.408153 veth664359bb Out IP 10.96.0.10.53 > 10.244.0.13.45693: "
        "53285 2/0/0 A 23.23.139.54, A 3.218.239.237 (107)"
    )
    assert (a.kind, a.dns_id, a.answers) == ("dns_answer", 53285, ("23.23.139.54", "3.218.239.237"))
    nx = parse_line(
        "1791010964.116481 veth49f6ad40 Out IP 10.96.0.10.53 > 10.244.0.11.55616: "
        "42254 NXDomain*- 0/1/0 (156)"
    )
    assert (nx.kind, nx.answers) == ("dns_answer", ())
    udp = parse_line(
        "1791010989.408339 veth664359bb In  IP 10.244.0.13.36403 > 1.1.1.1.123: "
        "NTPv7, unspecified, length 1"
    )
    assert (udp.kind, udp.dport) == ("udp", 123)
    # SYN-ACK이나 헤더 없는 줄은 버린다.
    assert parse_line("1.0 eth0 In IP 1.1.1.1.443 > 10.0.0.1.5: Flags [S.], seq 1, ack 2") is None
    assert parse_line("listening on any, link-type LINUX_SLL2") is None


@pytest.mark.parametrize(
    ("flags", "counted"),
    [
        # SEW는 리눅스에서 net.ipv4.tcp_ecn=1일 때의 SYN, SEWe는 AccECN의 SYN이다.
        *[(f, True) for f in ("S", "SEW", "SE", "SW", "SEWe", "SP", "FS", "SR", "SU")],
        *[(f, False) for f in ("S.", "S.E", "FS.", ".", "P.", "F.", "R", "none")],
    ],
)
def test_every_syn_without_ack_is_counted(flags, counted):
    """캡처 필터는 다른 플래그와 관계없이 SYN이 있고 ACK가 없는 패킷을 남긴다."""
    p = parse_line(f"1.0 eth0 Out IP 10.0.0.1.5 > 1.1.1.1.443: Flags [{flags}], seq 7, win 1")
    assert (p is not None and p.kind == "syn" and p.seq == 7) == counted


# before 실행의 원자료에 실제로 나온 질의 이름들
QNAMES = [
    "huggingface.co.rag.svc.cluster.local",
    "huggingface.co.svc.cluster.local",
    "huggingface.co.cluster.local",
    "huggingface.co",
    "telemetry.qdrant.io.rag.svc.cluster.local",
    "telemetry.qdrant.io.svc.cluster.local",
    "telemetry.qdrant.io.cluster.local",
    "telemetry.qdrant.io",
    "qdrant.rag.svc.cluster.local",
    "kube-dns.kube-system.svc.cluster.local",
    "20.0.244.10.in-addr.arpa",
]


def test_external_names_from_capture():
    assert external_names(QNAMES, "rag") == {"huggingface.co", "telemetry.qdrant.io"}


@pytest.mark.parametrize(
    "qname, expected",
    [
        ("huggingface.co.rag.svc.cluster.local.", "huggingface.co"),
        ("huggingface.co.svc.cluster.local", "huggingface.co"),
        ("huggingface.co.cluster.local", "huggingface.co"),
        ("huggingface.co", "huggingface.co"),
        ("telemetry.qdrant.io.rag.svc.cluster.local", "telemetry.qdrant.io"),
        ("telemetry.qdrant.io.svc.cluster.local", "telemetry.qdrant.io"),
        ("telemetry.qdrant.io.cluster.local", "telemetry.qdrant.io"),
        ("telemetry.qdrant.io", "telemetry.qdrant.io"),
        ("qdrant.rag.svc.cluster.local", None),
        ("kube-dns.kube-system.svc.cluster.local", None),
        ("20.0.244.10.in-addr.arpa", None),
    ],
)
def test_every_search_variant_counts_as_the_same_name(qname, expected):
    """한 외부 이름의 모든 검색 경로 형태를 같은 규칙으로 센다(2점짜리 이름도 예외 없음)."""
    externals = external_names(QNAMES, "rag")
    assert canonical_name(qname, "rag", externals) == expected


def test_host_search_domain_is_folded_into_original_name():
    domain = ("abc.xx.internal.cloudapp.net",)
    names = ["huggingface.co.abc.xx.internal.cloudapp.net", "huggingface.co.rag.svc.cluster.local"]
    externals = external_names(names, "rag", domain)
    assert externals == {"huggingface.co"}
    assert canonical_name(names[0], "rag", externals, domain) == "huggingface.co"
    assert canonical_name("qdrant.rag.svc.cluster.local", "rag", externals, domain) is None


def test_service_in_another_namespace_is_not_external():
    names = [
        "minio.storage.rag.svc.cluster.local",
        "minio.storage.svc.cluster.local",
        "kube-dns.kube-system.rag.svc.cluster.local",
        "kubernetes.default.svc.rag.svc.cluster.local",
        "huggingface.co.rag.svc.cluster.local",
        "api.example.storage.rag.svc.cluster.local",
    ]
    externals = external_names(names, "rag", namespaces={"storage"})
    assert externals == {"huggingface.co", "api.example.storage"}
    assert canonical_name("minio.storage.svc.cluster.local", "rag", externals) is None


def test_findings_skip_service_in_namespace_seen_in_pods():
    ctx = Context.from_meta(
        {
            "kube_dns_ip": "10.96.0.10",
            "pod_cidr": "10.244.0.0/16",
            "service_cidr": "10.96.0.0/16",
            "node_ips": ["172.18.0.2"],
            "namespace": "rag",
        }
    )
    ctx.pods = {"10.244.0.20": ("rag", "rag"), "10.244.0.30": ("storage", "minio")}
    query = "{ts} vethaaaa In  IP 10.244.0.20.{port} > 10.96.0.10.53: {id}+ A? {name}. (60)"
    packets = parse(
        [
            query.format(ts=1005.0, port=40100, id=300, name="minio.storage.rag.svc.cluster.local"),
            query.format(ts=1005.1, port=40101, id=301, name="minio.storage.svc.cluster.local"),
        ]
    )
    assert findings(packets, ctx, STAGES) == []


def test_stage_boundaries():
    assert stage_of(1000.0, STAGES) == "install"
    assert stage_of(1010.0, STAGES) == "startup"
    assert stage_of(1055.0, STAGES) == "first_request"
    assert stage_of(1659.9, STAGES) == "idle"
    assert stage_of(999.0, STAGES) is None
    assert stage_of(1660.0, STAGES) is None


def test_clean_run_has_no_findings(clean_run, empty_allowlist):
    assert analyze_dir(clean_run) == []
    assert (
        cli.main(
            [
                "gate",
                "--findings",
                str(clean_run / "findings.csv"),
                "--allowlist",
                str(empty_allowlist),
            ]
        )
        == 0
    )


@pytest.mark.parametrize(
    ("keep", "reason"),
    [(lambda line: False, "패킷이 0건"), (lambda line: "A?" not in line, "DNS 질의가 0건")],
    ids=["no-packets", "no-dns-queries"],
)
def test_empty_capture_fails_analyze(clean_run, capsys, keep, reason):
    """캡처가 돌지 않은 실행이 "외부 호출 0건"으로 통과하면 안 된다."""
    assert cli.main(["analyze", "--run-dir", str(clean_run)]) == 0
    capture = clean_run / "capture.txt"
    lines = capture.read_text().splitlines(keepends=True)
    capture.write_text("".join(line for line in lines if keep(line)))
    assert cli.main(["analyze", "--run-dir", str(clean_run)]) == 1
    assert reason in capsys.readouterr().err
    assert not (clean_run / "findings.csv").exists()


@pytest.mark.parametrize(("last_ts", "code"), [("1630.000000", 0), ("1629.000000", 1)])
def test_capture_ending_before_idle_end_fails_analyze(clean_run, capsys, last_ts, code):
    """캡처가 관찰 구간(idle_end 1660초)보다 30초 넘게 먼저 끝나면 0건으로 통과하면 안 된다."""
    assert cli.main(["analyze", "--run-dir", str(clean_run)]) == 0
    capture = clean_run / "capture.txt"
    capture.write_text(capture.read_text().replace("1655.000000", last_ts))
    assert cli.main(["analyze", "--run-dir", str(clean_run)]) == code
    assert ("31초 앞서 끝났다" in capsys.readouterr().err) == bool(code)
    assert (clean_run / "findings.csv").exists() == (not code)


def test_real_capture_cut_to_first_lines_fails_analyze(tmp_path):
    """커밋된 after 실행의 캡처를 앞 30줄(612초 중 약 9초)만 남기면 실패해야 한다."""
    run = tmp_path / "after"
    shutil.copytree(REPORTS / "kind-20261003" / "after", run)
    assert cli.main(["analyze", "--run-dir", str(run)]) == 0
    capture = run / "capture.txt"
    capture.write_text("".join(capture.read_text().splitlines(keepends=True)[:30]))
    assert cli.main(["analyze", "--run-dir", str(run)]) == 1


def test_injected_leak_is_found_and_fails_gate(leak_run, empty_allowlist, tmp_path):
    rows = analyze_dir(leak_run)
    assert [
        (
            r["component"],
            r["stage"],
            r["protocol"],
            r["destination"],
            r["port"],
            r["attempts"],
            r["left_cluster"],
        )
        for r in rows
    ] == [
        # 질의 2건(검색 경로 형태 + 그대로), CoreDNS가 상위로 넘긴 질의 1건
        ("rag", "idle", "dns", "leak.example.test", 53, 2, 1),
        # 첫 SYN은 eth0 사본이 있어 밖으로 나갔고, 1초 뒤 재전송은 정책에 막혀 사본이 없다.
        ("rag", "idle", "tcp", "leak.example.test", 443, 2, 1),
    ]
    # NAT된 사본(eth0 Out)과 CoreDNS의 상위 리졸버 질의는 별도 시도로 세지 않는다.
    assert not any(r["component"] in ("node", "kube-system/kube-dns") for r in rows)
    out = tmp_path / "gate.txt"
    code = cli.main(
        [
            "gate",
            "--findings",
            str(leak_run / "findings.csv"),
            "--allowlist",
            str(empty_allowlist),
            "--out",
            str(out),
        ]
    )
    assert code == 1
    assert out.read_text().startswith("FAIL: 허용 목록 밖의 외부 호출 시도 2건")


def test_pod_dns_query_to_external_server_fails_gate(clean_run, empty_allowlist):
    """클러스터 DNS를 거치지 않고 외부 DNS 서버로 직접 보낸 질의도 외부 호출이다."""
    with (clean_run / "capture.txt").open("a") as f:
        f.write(
            # 첫 질의는 eth0 사본이 있어 밖으로 나갔고, 두 번째는 정책에 막혀 사본이 없다.
            "1100.000000 vethaaaa In  IP 10.244.0.20.40300 > 203.0.113.53.53: "
            "400+ A? leak.example.test. (35)\n"
            "1100.001000 eth0  Out IP 172.18.0.2.40300 > 203.0.113.53.53: "
            "400+ A? leak.example.test. (35)\n"
            "1101.000000 vethaaaa In  IP 10.244.0.20.40301 > 203.0.113.53.53: "
            "401+ A? qdrant.rag.svc.cluster.local. (46)\n"
        )
    assert [
        (
            r["component"],
            r["stage"],
            r["protocol"],
            r["destination"],
            r["ip"],
            r["port"],
            r["attempts"],
            r["left_cluster"],
        )
        for r in analyze_dir(clean_run)
    ] == [("rag", "idle", "udp", "203.0.113.53", "203.0.113.53", 53, 2, 1)]
    findings_csv = str(clean_run / "findings.csv")
    assert cli.main(["gate", "--findings", findings_csv, "--allowlist", str(empty_allowlist)]) == 1


# 질의 부분은 tcpdump 4.99.1이 실제로 찍은 형식이다(EDNS, CD 비트, 클래스, 번호로만 찍는 종류, 루트).
@pytest.mark.parametrize(
    ("query", "name"),
    [
        ("+ MX? leak.example.test. (35)", "leak.example.test"),
        ("+ [1au] MX? leak.example.test. (46)", "leak.example.test"),
        ("+% A? leak.example.test. (35)", "leak.example.test"),
        ("+ Type9999? leak.example.test. (35)", "leak.example.test"),
        ("+ NSAP_PTR? leak.example.test. (35)", "leak.example.test"),
        ("+ TXT CHAOS? leak.example.test. (35)", "leak.example.test"),
        ("+ MX (Class 9)? leak.example.test. (35)", "leak.example.test"),
        ("+ [b2&3=0x140] MX? leak.example.test. (35)", "leak.example.test"),
        ("+ NS? . (17)", "."),
    ],
)
def test_any_dns_query_type_through_coredns_fails_gate(clean_run, empty_allowlist, query, name):
    with (clean_run / "capture.txt").open("a") as f:
        f.write(
            f"1100.000000 vethaaaa In  IP 10.244.0.20.40101 > 10.96.0.10.53: 201{query}\n"
            f"1100.003000 vethcccc In  IP 10.244.0.3.50000 > 192.168.5.2.53: 77{query}\n"
            f"1100.004000 eth0  Out IP 172.18.0.2.50000 > 192.168.5.2.53: 77{query}\n"
        )
    assert [
        (r["component"], r["protocol"], r["destination"], r["attempts"], r["left_cluster"])
        for r in analyze_dir(clean_run)
    ] == [("rag", "dns", name, 1, 1)]
    findings_csv = str(clean_run / "findings.csv")
    assert cli.main(["gate", "--findings", findings_csv, "--allowlist", str(empty_allowlist)]) == 1


def test_unreadable_dns_packet_forwarded_by_coredns_fails_gate(clean_run, empty_allowlist):
    """질의 이름을 읽지 못해도 CoreDNS가 밖으로 보낸 패킷은 상위 리졸버 주소로 센다."""
    with (clean_run / "capture.txt").open("a") as f:
        f.write(
            "1100.003000 vethcccc In  IP 10.244.0.3.50000 > 192.168.5.2.53: 77+ [|domain]\n"
            "1100.004000 eth0  Out IP 172.18.0.2.50000 > 192.168.5.2.53: 77+ [|domain]\n"
        )
    assert [
        (r["component"], r["protocol"], r["destination"], r["port"], r["left_cluster"])
        for r in analyze_dir(clean_run)
    ] == [("kube-system/kube-dns", "udp", "192.168.5.2", 53, 1)]
    findings_csv = str(clean_run / "findings.csv")
    assert cli.main(["gate", "--findings", findings_csv, "--allowlist", str(empty_allowlist)]) == 1


@pytest.mark.parametrize(
    ("log", "reasons"),
    [
        (None, ["first-request.json이 없다"]),
        ('not_ready: none\n{"ingested":5}\n\n', ["/ask"]),
        ('not_ready: none\ncurl: (22) error: 500\n\n{"answer":"a","sources":[]}\n', ["/ingest"]),
        ('not_ready: llm-1 \n{"ingested":5}\n{"answer":"a"}\n', ["파드: llm-1"]),
        ("not_ready: llm-1 \n\n\n", ["파드: llm-1", "/ingest", "/ask"]),
        ('{"ingested":5}\n{"answer":"a"}\n', ["Ready 여부"]),
        # 응답을 받다가 끊기면 curl의 오류가 같은 줄에 붙는다.
        ('not_ready: none\n{"ingested":5}\n{"answer":"14일curl: (18) closed\n', ["/ask"]),
    ],
    ids=[
        "no-file",
        "ask-failed",
        "ingest-failed",
        "not-ready",
        "nothing-worked",
        "no-ready-line",
        "cut-response",
    ],
)
def test_run_without_working_service_is_inconclusive(clean_run, empty_allowlist, log, reasons):
    """외부 호출이 0건이어도 서비스가 동작한 기록이 없으면 통과(0)도 위반(1)도 아니다."""
    analyze_dir(clean_run)
    record = clean_run / "first-request.json"
    record.unlink()
    if log is not None:
        record.write_text(log)
    out = clean_run / "gate.txt"
    args = ["--allowlist", str(empty_allowlist), "--out", str(out)]
    assert cli.main(["gate", "--findings", str(clean_run / "findings.csv"), *args]) == 2
    text = out.read_text()
    assert text.startswith("판정 불가")
    assert len(text.splitlines()) == 1 + len(reasons)
    assert all(r in text for r in reasons)


def test_violation_is_still_a_failure_when_service_did_not_work(leak_run, empty_allowlist, capsys):
    analyze_dir(leak_run)
    (leak_run / "first-request.json").write_text("not_ready: llm-1 \n\n\n")
    args = ["--findings", str(leak_run / "findings.csv"), "--allowlist", str(empty_allowlist)]
    assert cli.main(["gate", *args]) == 1
    text = capsys.readouterr().out
    assert text.startswith("FAIL: 허용 목록 밖의 외부 호출 시도 2건")
    assert "파드: llm-1" in text


@pytest.mark.parametrize(("label", "code"), [("before", 1), ("after", 0), ("leak", 1)])
def test_committed_runs_keep_their_verdict(tmp_path, label, code):
    """커밋된 세 실행은 모든 파드가 Ready였고 첫 요청이 성공해, 서비스 확인을 더해도 판정이 같다."""
    run = REPORTS / "kind-20261003" / label
    out = tmp_path / "gate.txt"
    assert cli.main(["gate", "--findings", str(run / "findings.csv"), "--out", str(out)]) == code
    assert out.read_text() == (run / "gate.txt").read_text()


@pytest.mark.parametrize(
    ("findings", "allowlist"),
    [("component,stage\n", "[[allow]\n"), ("", ""), (None, "")],
    ids=["broken-allowlist", "empty-findings", "no-findings"],
)
def test_gate_that_cannot_judge_has_its_own_exit_code(tmp_path, findings, allowlist):
    """잡지 않은 예외는 종료 코드가 1이라 "외부 호출 있음"과 구분되지 않는다."""
    if findings is not None:
        (tmp_path / "findings.csv").write_text(findings)
    (tmp_path / "allow.toml").write_text(allowlist)
    (tmp_path / "gate.txt").write_text("PASS: 이전 실행의 결과\n")
    args = ["--findings", "findings.csv", "--allowlist", "allow.toml", "--out", "gate.txt"]
    args = [a if a.startswith("--") else str(tmp_path / a) for a in args]
    assert cli.main(["gate", *args]) == 3
    assert not (tmp_path / "gate.txt").exists()


def test_allowlist_can_accept_a_known_destination(leak_run, tmp_path):
    analyze_dir(leak_run)
    allow = tmp_path / "allow.toml"
    allow.write_text(
        '[[allow]]\ncomponent = "rag"\ndestination = "leak.example.test"\nreason = "test"\n'
    )
    rows = gate.read_findings(leak_run / "findings.csv")
    assert gate.check(rows, gate.load_allowlist(allow)) == []
    allow.write_text('[[allow]]\ncomponent = "rag"\ndestination = "leak.example.test"\nport = 53\n')
    assert [r["protocol"] for r in gate.check(rows, gate.load_allowlist(allow))] == ["tcp"]


def test_node_originated_connection_is_attributed_to_node():
    ctx = Context.from_meta(
        {
            "kube_dns_ip": "10.96.0.10",
            "pod_cidr": "10.244.0.0/16",
            "service_cidr": "10.96.0.0/16",
            "node_ips": ["172.18.0.2"],
            "namespace": "rag",
        }
    )
    packets = parse(
        [
            "1005.0 eth0  Out IP 172.18.0.2.33333 > 140.82.112.3.443: Flags [S], seq 777, win 1",
        ]
    )
    rows = findings(packets, ctx, STAGES)
    assert [(r["component"], r["stage"], r["destination"], r["port"]) for r in rows] == [
        ("node", "install", "140.82.112.3", 443)
    ]


def test_matrix_counts_distinct_destinations():
    rows = [
        {
            "component": "qdrant",
            "stage": "startup",
            "protocol": "dns",
            "destination": "a",
            "port": 53,
        },
        {
            "component": "qdrant",
            "stage": "startup",
            "protocol": "tcp",
            "destination": "a",
            "port": 443,
        },
        {
            "component": "qdrant",
            "stage": "idle",
            "protocol": "tcp",
            "destination": "a",
            "port": 443,
        },
    ]
    m = matrix(rows, ["llm", "qdrant"])
    assert m["qdrant"] == {"install": 0, "startup": 2, "first_request": 0, "idle": 1}
    assert m["llm"] == {"install": 0, "startup": 0, "first_request": 0, "idle": 0}


def test_report_builds_from_runs(clean_run, tmp_path):
    analyze_dir(clean_run)
    (clean_run / "capture-stderr.txt").write_text("0 packets dropped by kernel\n")
    out = tmp_path / "report"
    assert cli.main(["report", "--run", f"before={clean_run}", "--out", str(out)]) == 0
    text = (out / "REPORT.md").read_text(encoding="utf-8")
    assert "## before" in text and "외부 목적지로 향한 시도가 관찰되지 않았다" in text
    assert (out / "before.png").stat().st_size > 0
    assert (out / "before" / "capture.txt").exists()
    assert (out / "before" / "capture-stderr.txt").exists()
    # 다시 만들 때 이번 실행에 없는 파일은 이전 리포트의 것을 남기지 않는다.
    (clean_run / "capture-stderr.txt").unlink()
    assert cli.main(["report", "--run", f"before={clean_run}", "--out", str(out)]) == 0
    assert not (out / "before" / "capture-stderr.txt").exists()
