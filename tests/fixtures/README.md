# 테스트 픽스처 — 합성 데이터

`run-clean/`은 실제 kind 캡처 형식(tcpdump `-nn -tt -i any`)을 본떠 손으로 만든 **합성 실행 폴더**다.
외부로 향한 시도가 하나도 없도록 만들었다. `first-request.json`의 응답도 지어낸 값이다.

`leak-lines.txt`는 회귀 게이트를 시험하려고 **일부러 넣는 누출**이다. RAG 앱 파드가 유휴 단계에서
`leak.example.test`(문서용 예약 도메인)를 조회하고 `203.0.113.10:443`(문서용 예약 대역 TEST-NET-3)으로
연결을 시도한 것처럼 꾸몄다. 측정 결과가 아니며 README나 `reports/`의 표에 쓰지 않는다.
