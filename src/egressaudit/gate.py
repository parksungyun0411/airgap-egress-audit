"""회귀 게이트: 허용 목록에 없는 외부 호출이 하나라도 있으면 실패한다.

허용 목록(policy/allowlist.toml)이 비어 있으면 '외부 호출 0건'을 요구하는 것과 같다.
외부 호출이 없어도 서비스가 동작한 기록이 없으면 통과시키지 않고 '판정 불가'로 끝낸다.
"""

from __future__ import annotations

import csv
import fnmatch
import json
import tomllib
from pathlib import Path


def load_allowlist(path: Path) -> list[dict]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    return data.get("allow", [])


def allowed(row: dict, rules: list[dict]) -> bool:
    for rule in rules:
        if not fnmatch.fnmatch(row["component"], rule.get("component", "*")):
            continue
        if not fnmatch.fnmatch(row["destination"], rule.get("destination", "*")):
            continue
        if "port" in rule and int(rule["port"]) != int(row["port"]):
            continue
        return True
    return False


def check(rows: list[dict], rules: list[dict]) -> list[dict]:
    """허용되지 않은 행만 돌려준다."""
    return [r for r in rows if not allowed(r, rules)]


def read_findings(path: Path) -> list[dict]:
    with path.open(newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:  # 0행으로 읽으면 "외부 호출 0건"이 된다
            raise ValueError(f"{path}가 비어 있다(머리글도 없다)")
        return list(reader)


def service_problems(path: Path) -> list[str]:
    """첫 요청 기록(first-request.json)에서 서비스가 동작하지 않은 이유를 모은다.

    기록은 scripts/audit.sh가 쓴다. 첫 줄은 Ready가 되지 않은 파드(`not_ready: none`이면 없음)이고,
    그 뒤에 /ingest와 /ask의 응답이 한 줄씩 온다. 요청이 실패하면 응답 대신 curl의 오류가 남는다.
    """
    if not path.exists():
        return [f"{path.name}이 없다"]
    not_ready = None
    responses: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("not_ready:"):
            not_ready = line.removeprefix("not_ready:").strip()
        elif line.startswith("{"):
            try:
                responses |= json.loads(line).keys()
            except ValueError:  # 받다가 끊긴 응답
                continue
    problems = []
    if not_ready is None:
        problems.append("파드의 Ready 여부가 기록되지 않았다")
    elif not_ready != "none":
        problems.append(f"Ready가 되지 않은 파드: {not_ready}")
    for key, request in (("ingested", "문서 적재(/ingest)"), ("answer", "질의(/ask)")):
        if key not in responses:
            problems.append(f"첫 요청 가운데 {request}의 응답이 없다")
    return problems


def render(violations: list[dict], problems: list[str]) -> str:
    if not violations and not problems:
        return "PASS: 허용 목록 밖의 외부 호출 시도 0건"
    if violations:
        lines = [f"FAIL: 허용 목록 밖의 외부 호출 시도 {len(violations)}건"]
    else:
        lines = [
            "판정 불가: 허용 목록 밖의 외부 호출 시도는 0건이지만 서비스가 동작한 것을 확인하지 못했다"
        ]
    for r in violations:
        lines.append(
            f"  {r['component']} [{r['stage']}] {r['protocol']} {r['destination']}:{r['port']}"
            f" x{r['attempts']}"
        )
    lines += [f"  서비스: {p}" for p in problems]
    return "\n".join(lines)
