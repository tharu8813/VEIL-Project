# VEIL CEF 남은 작업 로드맵

기준일: 2026-11-27 (KST). 이 문서는 기존 [CEF 전환 로드맵](cef-transition-roadmap.md)의 후속 실행 계획이다. main의 실제 제품 엔진은 WebView2이며, CEF 실험 코드의 구현 여부와 제품 런타임 검증 여부를 분리한다. 코드 병합, 제품 활성화, 공개 배포는 서로 다른 결정이다.

## 2026-11-30 사용자 우선순위 변경

**실제 보호 Windows VM 시험은 보류한다.** 사용자가 CEF 전환의 나머지 독립 개발을 우선하도록 결정했다. 이는 검증 면제나 출시 승인이 아니다.

- 보류: P1-01~05의 실측, P2-03~05의 보호 런타임 실측 및 admission 활성화, P3-02의 라이브러리 실제 등록/복구, VM-R01~R10, Gate A~E, P5-03~04의 최종 활성화/배포. 독립 리뷰 및 연속 바이트/장치 custody 문제 역시 미해결로 유지한다. 기존 증거와 [VM 인계 문서](cef-recovery-vm-handoff-5b0b31e.md)를 보존한다.
- 우선 진행: P3-01/02의 개발용 브라우저 탐색·탭·창·내부 페이지 및 UI, P3-04의 접근성/성능, P4의 합성 다운로드/네트워크 오류 처리, P5-01/02의 비활성 데이터 이전 계획·패키징 및 배포 준비. 실제 보호 런타임에 의존하는 부분은 분리한다.
- 기존 WebView2 기본 엔진, CEF startupEnabled=false, 보호 등록/복구 차단, CI/독립 리뷰/병합 정책은 유지한다. VM 후보 빌드는 필요한 경우에만 수행한다. 이 우선순위는 이전 운영 규칙의 작업 순서보다 우선하지만 검증 기준은 변경하지 않는다.

## 0. 통합 이력 및 현재 차단점 (P0)

**2026-11-27 사용자 결정:** 기존 작업을 즉시 main에 통합하고 실패 및 미검증 항목은 이 로드맵으로 관리한다. 아래 PR 표는 통합 전 스냅샷이다. 통합 커밋은 기존 main, #226, #180, #181의 정확한 head를 부모로 보존하고 #222~#225/#227/#228의 조상 이력도 유지한다. 다운로드 fixture 충돌은 최신 per-view/parallel 구현에 redirect/인증 GET 변경을 재적용하고 최신 표준 사용자 runtime runner를 유지하는 방식으로 해소한다. 코드 통합 자체는 CI 성공, 독립 리뷰, 제품 활성화 또는 배포 승인이 아니다.

조회 당시 main 코드 기준: `fd04e0088048acd783c8e7eddb8fec3991e9ece0`. 통합 PR은 [#226](https://github.com/tharu8813/VEIL-Project/pull/226), head `e48f6bebb0918c58a3fad58021325406f27244fd`. 다음 목록은 조회 시점 스냅샷이며, 이후 작업에서는 정확한 최신 SHA를 다시 확인한다.

| PR | 조회 당시 head | 관계 / CI | 남은 병합 조치 |
|---|---|---|---|
| #222 | cafa33b | #226 조상, 일반/native PASS | 개별 중복 병합 금지; 통합에 포함 |
| #223 | de2f223 | #226 조상, 일반/native PASS | 동일 |
| #224 | f646e9a | #226 조상, 일반 PASS | 동일 |
| #225 | 2a9370f | #226 조상, 일반/native PASS | 동일 |
| #227 | 7665a9e | #226 조상, 일반 PASS | 동일 |
| #226 | e48f6be | draft; 일반 FAIL, native PASS | 통합 후 P0 실패 해결 및 최신 main CI/독립 리뷰 |
| #180 | 531882e | 별도 분기; 일반/native PASS, main과 충돌 | 충돌 해소, redirect fixture 재검증 |
| #181 | 6d170b2 | #180 기반 draft; 일반 PASS | #180 의존성 유지, 인증 쿠키 fixture 재검증 |

[#228](https://github.com/tharu8813/VEIL-Project/pull/228)은 #226에 이미 통합된 이력으로, main에 별도로 병합하지 않는다. #222~#225와 #227의 정확한 head가 #226의 조상임을 비교 API로 확인했지만 최종 통합 내용이 모든 기능을 보존하는지는 리뷰로 검증한다. 현재 승인된 독립 리뷰 없음. Copilot quota 실패는 승인 아님.

- [x] P0-01: [#226 합성 다중 프로세스 시험 실패](https://github.com/tharu8813/VEIL-Project/actions/runs/45960862547)를 로컬 Windows에서 재현하고 수정했다. root handle 신원과 Job 소속은 정상이고, `CREATE_NO_WINDOW`로 자식을 시작했을 때 `conhost`까지 포함되어 accounting이 active=3, total=3, terminated=0이었다. 자식이 루트의 콘솔을 상속하도록 수정한 뒤 기존 검사와 production cap=1을 유지한 상태로 통과했다. 별도 Job을 생성하는 실제 CEF는 P2-01에서 검증한다.
- [x] P0-02: #226의 CI 실패 이력을 보존하고, 후속 [#229](https://github.com/tharu8813/VEIL-Project/pull/229)의 검증 커밋에서 일반 CI와 native compile CI가 모두 PASS했다. 합성 root/descendant 쌍, 외부 PID, 변조 생성시각, cap=1, 두 Job 종료/강제 종료, 프로세스 핸들 보존을 검사했다.
- [ ] P0-03: 통합 범위와 기존 PR 변경의 보존 여부를 독립 리뷰. 승인 리뷰를 가장하지 않는다. 사용자 결정으로 이번 통합은 독립 리뷰 전에 수행하며, 이후 보안 검토 및 제품 활성화 기준은 유지한다.
- [x] P0-04: 통합된 #180/#181의 합성 GET/redirect/401/HttpOnly cookie/취소/원본 hash, 기존 per-view 및 parallel 동작을 실제 CEF로 검증했다. Rust 금고 회귀도 통과했다.
- [ ] P0-05: 이번 통합 후 정확한 main SHA의 CI 및 PR 상태 확인. 실패를 삭제하거나 성공으로 바꾸지 않고 해결 작업 기록. 이후 일반 병합에는 CI/리뷰/충돌 검사 기준 적용. 브랜치/PR 이력 및 실패 증거 보존.

**완료 조건:** 통합 코드가 main에 있고 필수 CI 성공 및 필요한 검토 기록이 존재하며, 기존 WebView2 제품이 회귀하지 않는다. 제품 CEF 활성화는 여전히 금지.

## 1. 보호된 사전 검사 실측 (P0/P1)

#226에는 별도 CefPreflight 구성, 보호 세션/프로필 lock, 등록 런타임 SHA-256 및 retained file handles, broker one-shot admission, 독립 Job, 종료 확인, 패키지 CMS/게시 및 복구 저널, 비활성 SCM 등록/시험, HKLM bootstrap 등록, 일반 사용자 토큰 관측과 시험 기록 재검증 코드가 작성되어 있다. 이번 통합 대상에 포함, 실제 Windows BitLocker 설치 시험 NOT RUN.

- [ ] P1-01: 폐기용 Windows x64 VM, 별도 관리자/일반 사용자, 독립 서명 인증서, 시험용 VHDX 및 복구 보호기를 준비한다. 실사용 설치/파일/계정 금지.
- [ ] P1-02: 정확한 통합 커밋에서 CEF 후보/desktop/broker 빌드, 서명, 전체 CMS 검증, 제한 ACL staging, 등록 형식 2, 게시 및 HKLM 등록, SCM Disabled/Stopped 등록. VM runbook은 #226의 `docs/cef-preflight-vm-runbook.md` 참조.
- [ ] P1-03: 실제 ACL/registry link/ancestor reparse/hardlink 및 경합을 검증하고 설치 트랜잭션의 중간 실패·전원 차단·부분 등록 대응을 검증한다. 관리자 작업 직렬화 및 증거 교체 방지 보완. 실제 SCM DACL/서비스 설정 재검증.
- [ ] P1-04: 표준 사용자 Secondary Logon 토큰 관측, BitLocker unlock, 정확한 등록 GUID, 독점 lock, protected child env, native broker redemption, 코드 29, 정상 drain/relock/detach. 정상 종료/강제 종료, owner death, lock/절전, attach/detach 변경, 알림 펌프 중단/경합, 오류 및 timeout을 검증한다.
- [ ] P1-05: 읽기 전용 검사로 signed package, registry, broker registration, service-only probe, protected session evidence를 대조. Procmon/ETW 등 독립 OS 증거를 보존한다. 관리자 수집 저널 자체는 독립 실행 증명이 아니다.

**완료 조건:** 실제 VM에서 정확한 사전 검사 증거 및 실패 시 재잠금/분리 증거 확보. 코드 29는 verified-but-disabled이며 브라우징 성공이 아님.

## 2. CEF 다중 프로세스와 샌드박스 (P1)

- [x] P2-01: 일반 사용자 Windows에서 nested Win32 smoke를 실제 실행해 제한 토큰과 낮은 무결성의 renderer 표본을 확인하고, 두 Job이 정상 종료 후 비었음을 검증했다. 역할별 전체 수명 검증은 P2-02 이후에 남아 있다.
- [x] P2-02: CEF browser/renderer/GPU/utility/network의 역할, 모듈, 토큰, AppContainer 및 Job 소속을 합성 실행에서 관측했다. 교차 사이트 renderer 분리와 오프라인 VM의 독립 Procmon 추적을 확인했다. 이 결과는 시험한 실행에 한정되며, 제품 전체 수명 보증은 P2-03/P2-04에 남아 있다.
- [ ] P2-03: 등록된 image와 runtime lease 및 broker 세션 generation을 전체 브라우저 수명에 결합하는 별도 다중 프로세스 admission 설계. 하위 프로세스마다 동일 계정/세션 및 적절한 sandbox 권한/역할, retained object, 모듈 핀을 검증. unknown role/image, breakaway, sandbox disable, 권한 철회/재인증 실패를 fail closed 처리. 기존 one-shot disabled candidate와 별도 protocol 및 tests.
- [ ] P2-04: 보호 세션 권한 철회/desktop 또는 broker crash 때 모든 프로세스와 runtime lease 정리, job empty 확인 후 relock. timeout/강제 정리를 정상 종료와 구별.
- [ ] P2-05: 별도 시험 빌드에서 제한된 보호 경로와 로컬 합성 페이지로 실제 CefInitialize/CefExecuteProcess/CefShutdown 연결. 암호화 볼륨 부재 또는 초기화 오류 시 시작 차단, 임시 프로필 fallback 금지.

**완료 조건:** 실제 CEF 다중 프로세스 sandbox 및 보호 세션 수명/정리 검증. 제품 startupEnabled=false는 완료 기준 충족 전 유지.

## 3. 브라우저 기능 통합 (P1/P2)

- [ ] P3-01: 실제 VEIL WPF 창과 IBrowserEngine/IBrowserEngineView 연결. 주소창, 탭, 팝업, 탐색/리다이렉트/오류, 새로고침, 종료의 실제 사용자 시나리오.
- [ ] P3-02: 다중 탭/창, private context, veil:// 내부 페이지, 북마크/기록, 권한, 사이트 데이터, 로그인 저장/채우기, 다운로드 UI. 개발용 capability를 product로 허위 승격 금지.
- [ ] P3-03: 보호된 쿠키/스토리지/캐시/임시 파일/로그/덤프 경로 및 실제 재시작 지속성. private 탭의 비지속성, 디스크 부족/강제 종료/복구. 보호 볼륨 밖 쓰기 전수 추적과 Windows OS 잔여 정보 평가.
- [ ] P3-04: IME, DPI, 키보드/접근성, GPU/동영상, 탭 안정성, 메모리/CPU/시작 시간 회귀. WebView2와 기능 비교 및 안전한 오류 UX.

**완료 조건:** 실제 보호 CEF 제품 후보에서 기능 및 보호 증거 확보. 현재 WebView2를 그대로 유지하는 동안 격리된 시험만 진행.

## 4. 다운로드 및 네트워크 보호 (P1/P2)

- [ ] P4-01: #180/#181 통합 후 로컬 fixture에서 redirect, 인증 쿠키, 401, 중복 요청 방지, 정확한 GET origin, 잘림/큐 포화/취소를 실제 CEF로 실행. 원본과 복호화 SHA-256 일치.
- [ ] P4-02: 금고 연결을 제품 다운로드 UI/실제 보호 프로필로 통합. 지원 가능한 요청만 허용, POST/blob/data/service worker/지원 불명 유형은 실증 전 차단. 디스크 부족, 취소, 강제 종료, 암호화 복구, 다운로드 경로 외 쓰기 추적.
- [ ] P4-03: 프록시 및 DoH/HTTPS 보호 연동, DNS/IPv6/WebRTC/QUIC 직접 연결 우회 검증. proxy outage와 live 전환 fail closed. Gate C/D 결과와 네트워크 모드별 지원 상태 명확화.

**완료 조건:** 지원된 다운로드/네트워크 모드의 Gate C/D 독립 증거 확보.

## 5. 이전, 배포 및 최종 엔진 전환 (P2)

- [ ] P5-01: 기존 WebView2 데이터 보존, 별도 CEF 프로필의 설정/북마크/기록 등 지원 범위 이전 및 롤백. 비밀번호/쿠키는 안전하고 호환되는 명시적 경로만 제공; 이전 불가 항목을 안내.
- [ ] P5-02: pinned prebuilt CEF 버전/해시, 라이선스·NOTICE·SBOM, 서명 및 보안 업데이트 정책, 패키지 크기/설치, update/rollback/uninstall/recovery.
- [ ] P5-03: 깨끗한 Windows VM의 실제 설치, 권한/잠금/복구/업데이트/중단 시험 및 [Gate A~E](11-security-release-gates.md), [Internal Alpha 기준](decisions/ADR-0010-internal-alpha.md) 재검증. 기존 WebView2 증거를 CEF 증거로 재사용하지 않는다.
- [ ] P5-04: 별도 후보 빌드에서 출시 판단, 사용자 안내 및 독립 검토 후 CEF 기본 엔진 전환. 오류 시 비보호 fallback 금지. 안정화 후에만 WebView2 제거 및 의존성 정리.
- [ ] P5-05: 최종 문서/README/SECURITY_STATUS/CHANGELOG 및 릴리스 기록 갱신. 실제 통과한 범위만 지원·보안 주장.

## 운영 규칙

1. 우선순위는 P0 병합 차단점 → P1 실제 보호 런타임 → P2 제품 기능 및 배포. 여러 단계의 독립 작업은 병행 가능하되 선행 검증에 의존하는 활성화는 금지.
2. 각 일감에 정확한 SHA, PR/CI 링크, 변경 파일, 시험 종류(compile/synthetic/runtime/VM), 결과(PASS/FAIL/NOT RUN), 남은 위험을 기록한다.
3. 정량 진행률은 실제 검증 근거가 없으면 추정치로만 표시한다. 임의로 전체 완료율을 높이지 않는다.
4. 이번 통합은 사용자가 명시적으로 요청한 예외로 기록한다. 이후 기본 정책은 테스트·보안 검증 실패, 독립 리뷰 미완료, 충돌 시 해당 코드 병합 보류 및 차단점 갱신이다. 코드 통합은 제품 배포 승인이 아니다.
5. 기존 자동 개발 작업에 Chromium 직접 포크 지시가 남아 있다면 별도 사용자 승인으로 CEF 전환 로드맵에 맞춰 변경한다. 중복 작업과 병합 충돌을 방지한다.

## 이번 통합 시점의 오류 및 검증 부채

- #226 일반 CI 45960862547 FAIL: `Fixture pair refused (mode 1): root-membership` (CefContainmentCheck/Program.cs:180). 정확한 원인은 아직 미확정. Rust/.NET/소스 검사 통과, 해당 job 시험 실패. native CI 45960862278 PASS (compile 및 제한된 검사, 실제 브라우저 실행 아님).
- #180/#181의 오래된 전역 상태와 최신 per-view 소유 요청 구현 간 충돌을 수동 해소. 통합 후 native/managed compile 및 소스 계약, 실제 Windows CEF 테스트는 NOT RUN. 최신 runtime wrapper를 유지했으므로 기존 `-ReuseExtractedCef` 옵션은 도입하지 않는다.
- 독립 리뷰 없음. 실제 BitLocker/SCM/HKLM/CEF 실행, OS 쓰기 추적, Gate A~E는 미검증. 기존 WebView2와 startupEnabled=false 유지.

## 통합 후 P0 검증 기록 (2026-11-27 KST)

- 기준 커밋 `66b4c8221563ef8d905e3ee0b77ba10fcdef543b`. [#226](https://github.com/tharu8813/VEIL-Project/pull/226)은 이 커밋으로 병합됐고, PR head는 `e48f6bebb0918c58a3fad58021325406f27244fd`다. PR 일반 CI FAIL, native compile CI PASS, 승인 리뷰 없음.
- [기준 커밋의 일반 CI](https://github.com/tharu8813/VEIL-Project/actions/runs/45962004465) FAIL. 다운로드 handoff와 parallel fixture의 소스 계약 두 개가 통합 전 코드 형태를 검사하고 있었다. `tests/security/tab-lifetime-contract.test.mjs`에서 현재의 동일 출처 검사, parallel별 원본 경로, handoff의 원본 URL 및 일회성 상태 초기화를 검사한다. 로컬 소스 계약 139개 PASS.
- 로컬 미커밋 수정으로 `apps/broker/Veil.VolumeBroker/CefBrokerOwnedJob.cs`에 시험 전용 거절 진단을 추가하고, `tests/security/CefContainmentCheck/Program.cs`에서 자식의 콘솔 상속과 두 Job 각각의 명시적 강제 종료를 검증했다. Windows 합성 시험 PASS. 프로세스 핸들을 보존해 두 프로세스의 종료와 강제 종료 코드 35를 확인했다.
- 로컬 Rust 금고 회귀 PASS, CEF WPF 관리 코드 Release compile PASS. 수정본의 원격 일반/native CI, 실제 CEF 다운로드·nested sandbox 실행과 보호 VM 검증은 NOT RUN. P0-02~P0-05는 열린 상태로 유지한다.

## 후속 PR 및 CEF 실행 기록 (2026-11-27 KST)

- [초안 #229](https://github.com/tharu8813/VEIL-Project/pull/229), `d378a5eda5e5d4b27f5423b68beebe32961be802`. [일반 CI PASS](https://github.com/tharu8813/VEIL-Project/actions/runs/45963056358), [native compile CI PASS](https://github.com/tharu8813/VEIL-Project/actions/runs/45963053759). #226 및 #180/#181과 #222~#225/#227의 로드맵 head가 통합 커밋의 조상임을 재확인했다. 독립 승인 리뷰는 대기 중이다.
- 같은 SHA의 로컬 Windows 일반 사용자 합성 실행에서 native/managed build, Rust 금고 빌드, Win32, nested Win32 및 WPF 다운로드 PASS. 다운로드는 한 번의 인증 GET, HttpOnly 쿠키 전송, 익명 요청의 자격 증명 부재, redirect 미추적, 잘림·포화·병렬 취소, 각 정상 응답을 복호화한 전체 바이트와 예상 원본의 일치를 확인했다. 명시적 SHA-256 비교와 인증 실패 401 응답의 실제 CEF 경로는 별도 증거가 필요하다.
- nested Win32는 종료 코드 0, 두 Job 정리 및 낮은 무결성의 제한 토큰 표본을 기록했다. 프로세스 역할별 표본 대응과 전체 수명 검증은 남아 있다.
- 전체 로컬 실행 FAIL. 긴 임시 경로에서 탭 단계 2의 CacheStorage.open이 내부 오류로 실패했다. 짧은 경로를 사용한 진단에서는 양쪽 저장소 초기화와 쿠키 검증을 통과했으나 활성 탭 닫기에서 종료가 완료되지 않았다. 실패 로그와 실행 증거는 로컬 임시 디렉터리 `veil-cef-p0-d378a5e-17dd7ad5b9124af3b3f869781ba6468a/evidence`에 보존했다. 보호 VM과 제품 게이트는 NOT RUN.
- P0-04 후속 변경은 인증 handoff를 두 번 명시적으로 요청해 각각 401/200을 한 번씩 관측한다. 401에서는 응답 바이트와 금고 객체가 없고, 성공한 인증 및 병렬 전송에서는 금고에서 복원한 SHA-256이 HTTP 원본과 일치한다. 새 WPF 합성 다운로드 시험 PASS, 소스 계약 139개 PASS. 변경 파일은 `apps/cef-smoke/wpf/FixtureVault.cs`, `apps/cef-smoke/wpf/WpfSmoke.cs`, `tests/cef/wpf-smoke.mjs`다. 전용 시험의 실행 로그는 같은 evidence 폴더의 `download-auth-wpf.stdout.log`에 보존했다.
- 기준 `00427191d80bcf1bd8e49fe9ebc18cddd8e9de5a`에서 [일반 CI](https://github.com/tharu8813/VEIL-Project/actions/runs/45965912473) 및 [native compile CI](https://github.com/tharu8813/VEIL-Project/actions/runs/45965912543) PASS. 후속 탭 수정은 CEF의 개별 탭 닫기 준비 알림을 WPF 호스트에 전달하고, 디스크 캐시 삭제를 합성 전용 `Default` 요청 컨텍스트로 제한한다. 짧은 임시 경로의 전용 탭 실행 PASS. 러너는 빌드 폴더와 별도로 짧은 임시 경로를 만들고 결과 JSON에 기록한다.
- 탭 수정 커밋 `5947ea2410f6f864e09f0a3f480380832c7f0fc0`의 [일반 CI](https://github.com/tharu8813/VEIL-Project/actions/runs/45967544723), [native compile CI](https://github.com/tharu8813/VEIL-Project/actions/runs/45967544558), 일반 사용자 전체 합성 실행 PASS. `veil-cef-5947ea2-f7fec5ef81164bef8df495524f519f75/evidence/result.json` SHA-256은 `88E4783BEC79AB28B2D9992C833ED971DE84E416EF2E4D30B6740A26C1BC11C8`이다.
- 독립 nested 번들의 첫 실행은 종료 코드 0 및 양쪽 Job 정리 후, Windows 캐시 파일이 번들 안에 생성되어 인벤토리 FAIL. `CefNestedSmoke`의 시험 전용 자식 환경에서 Windows 캐시 경로를 scratch로 고정한 뒤 번들 실행과 전후 인벤토리 PASS. 역할별 renderer 토큰 대응과 제품 보호 VM 검증은 남아 있다.
- 기준 `abd3af3e1647ddfbfa27c38e65a32d6b8ab5c024`의 [일반 CI](https://github.com/tharu8813/VEIL-Project/actions/runs/45968280506), [native compile CI](https://github.com/tharu8813/VEIL-Project/actions/runs/45968280510), 전체 Windows 합성 실행 및 독립 nested 번들 PASS. 후속 nested 러너는 한 프로세스 핸들에서 역할·토큰을 대조해 renderer, GPU, network, utility 및 AppContainer 여부를 기록한다. 일반 사용자 로컬 실행에서 무결성 RID 0의 제한 renderer를 확인했다. 원본 명령행은 기록하지 않으며, Windows 내부 명령행 조회를 사용할 수 없으면 해당 역할을 unknown으로 취급한다. 새 증거는 제한된 renderer 표본을 요구하고 이전 증거에는 renderer 판정을 부여하지 않는다.
- 역할 시험 커밋 `699450ed873f90bcb9d6f461e1f95be572dab617`의 [일반 CI](https://github.com/tharu8813/VEIL-Project/actions/runs/45974362401), [native compile CI](https://github.com/tharu8813/VEIL-Project/actions/runs/45974362240), 일반 사용자 nested 번들 및 증거 검사 PASS.
- P2-02 진행: 시험용 러너에서 살아 있는 process handle로 각 표본이 양쪽 Job에 속하는지 확인한다. browser와 descendant의 모듈 기본 파일명 및 실행 경로 기준 분류(runtime/Windows/other)를 기록하고, 조회가 불가능하면 목록을 null로 남긴다. 실제 실행에서 browser, renderer, GPU, utility, network 표본과 런타임 디렉터리의 `libcef.dll` 로드를 확인했다. 이는 모듈 해시 핀이나 전체 수명 보증이 아니다. 사이트 간 renderer 분리와 전체 수명 관측은 미검증이다.
- 모듈 관측 커밋 `ec1f16a38627833fbf1377f8f434c28dd6a935ed`의 [일반 CI](https://github.com/tharu8813/VEIL-Project/actions/runs/45982006989), [native compile CI](https://github.com/tharu8813/VEIL-Project/actions/runs/45982007022), 일반 사용자 nested 번들 및 증거 검사 PASS.
- P2-02 사이트 격리 시험: CEF Win32 smoke가 `127.0.0.1` 상위 페이지에 동일 사이트 프레임과 `localhost` 교차 사이트 프레임을 실제 로드했다. 로컬 CDP 호출에서 교차 사이트 프레임의 정확한 URL에 해당하는 out-of-process iframe target 한 개와 동일 사이트 대조군의 target 부재를 확인했다. 전용 런타임 시험 PASS. 제품 구성 및 전체 renderer 수명 관측은 남아 있다.
- 사이트 격리 시험 커밋 `affd601e7bd6c2587b5085b5e7e5a24697df68d1`의 [일반 CI](https://github.com/tharu8813/VEIL-Project/actions/runs/45983496116), [native compile CI](https://github.com/tharu8813/VEIL-Project/actions/runs/45983496193), 일반 사용자 전체 합성 실행 8단계 PASS.
- P2-02 수명 관측: root가 정지된 상태에서 두 Job을 완료 포트에 연결해 시작·종료·비어 있음 알림을 수집한다. 일반 사용자 초기 실행에서 두 Job 각각 시작 10건, 종료 10건, 비어 있음 1건을 확인했다. 증거 검사기는 알림에만 나타난 PID, 시작 또는 종료 알림에 없는 표본, 짝이 없는 시작·종료를 표시한다. Windows의 Job 알림은 전달을 보장하지 않고 PID를 전달하므로, 최종 종료 판정은 기존 root 핸들과 양쪽 Job의 실제 상태 확인을 사용한다. 완전한 수명 추적 및 독립 OS 증거는 남아 있다.
- Job 관측 커밋 `6728ba8aa8c617059e0dc12b810ac0b8544e8426`의 [일반 CI](https://github.com/tharu8813/VEIL-Project/actions/runs/45993327625), [native CI](https://github.com/tharu8813/VEIL-Project/actions/runs/45993327493), 일반 사용자 전체 합성 실행 8단계 및 독립 nested 번들 PASS. 두 Job에서 알림으로만 관측한 PID는 각각 3개였다.
- 독립 OS 추적 준비: 호스트 일반 사용자 세션의 CEF 전용 WMI 시작 이벤트 구독이 거부됐다. 오프라인 `Veil-VM-TESTER`는 확인 당시 전원이 꺼져 있었다. Procmon CSV와 번들 증거를 대조하는 분석기에 대해 일치, 누락, 다른 이미지, PID 재사용을 합성 시험했다. 실제 관리자 VM Procmon 수집은 NOT RUN.

### P2-02 Procmon 대조 실행

폐기용 오프라인 VM의 관리자 세션에서 Procmon으로 프로세스 활동을 캡처한다. 일반 사용자 세션에서 같은 SHA의 nested 번들을 한 번 실행한다. 번들 실행 전에 수집을 시작하고 종료 후 수집을 멈춘다. 하위 프로세스 이름이나 경로로 수집 단계에서 제외하면 예기치 않은 자식이 빠질 수 있다. 내보낼 때 `Process Create`와 `Process Exit`를 유지하고, 영어 열 이름과 원래 이벤트 순서를 보존한다.

```powershell
node scripts/check-cef-process-trace.mjs <commit> <bundle-manifest.json> <bundle-evidence-dir> <trace.csv> <guest-smoke-exe-path>
```

원본 PML, 내보낸 CSV, 번들 매니페스트, `result.json`과 `stdout.json`을 같은 실행의 증거로 보존한다. 분석기는 root 생성과 각 종료, 두 Job과의 불일치, 살아 있는 표본이 없는 PID, PID 재사용 모호성을 출력한다. `MATCHED_CAPTURE`는 내보낸 추적의 대조 결과이며, 수집 손실 확인과 제품 게이트 판정은 별개다.

**실제 오프라인 VM 결과.** 커밋 `60b4f37b87f3d5f7202afd2e65b648437f11de01`의 nested 번들을 일반 사용자로 실행하고, 별도 관리자 셸의 Procmon으로 동시에 수집했다. 번들 PASS, 두 Job 종료 후 비어 있음 확인. Procmon은 root와 자식 7개의 시작 및 종료를 모두 기록했고, 모든 시작은 두 Job 알림과 일치했다. GPU PID 2844의 정상 종료는 Procmon에만 있었으며 두 Job의 종료 알림에는 없었다. 그 외 종료 불일치, 다른 실행 이미지 및 PID 모호성은 관측되지 않았다. 분석기 결과 `INCOMPLETE_OR_MISMATCHED_CAPTURE`를 보존했다. 알림 누락 원인과 제품 게이트는 미검증이다.

호스트 로컬 증거는 임시 폴더 `veil-cef-guest-export-dc3e1303`의 `trace.pml`, `trace.csv`, `comparison.json`, `manifest.json`, `evidence/result.json`, `evidence/stdout.json`에 있다. CSV SHA-256은 `371B69CA2931D8218A1E0AF7303C87D5524A07607D3DBBA8D28B8AB896783BD7`이고, PML SHA-256은 `7DF40EBFC993213447651BAFF29D4BD3EAF5E68783874F9B3E3EAB4F2CF7F5AA`다. 호스트의 시험 전용 임시 VirtualBox 공유는 내보낸 뒤 해제했다.

GPU PID 2844의 Procmon 종료는 root 종료보다 약 60ms 앞섰다. 이 기록만으로 완료 포트 알림이 생성되지 않았는지 또는 전달 과정에서 빠졌는지는 판단할 수 없다. 후속 시험 러너는 살아 있을 때 검증한 각 프로세스의 핸들을 보존하고, 반복 표본의 핸들이 동일한 객체인지 확인한 뒤 정상 정리 후 각 핸들의 종료 신호와 종료 코드를 기록한다. 로컬 CEF 실행에서 표본 7개의 종료 코드 0과 두 Job의 정리를 확인했다. 새 증거 검사는 핸들로 확인한 종료와 Procmon 종료의 차이를 별도로 표시한다. 이전 VM의 Job 알림 불일치는 보존한다.

**보존 핸들 검증 후속 VM 실행.** 커밋 `308e8e832b6b5e7beb91ad452ff9c054923105ff`의 번들을 일반 사용자로 실행했다. Procmon 시작·종료 각 7건과 두 Job의 알림이 일치했고, 관측한 7개 프로세스 모두 보존 핸들에서 종료 코드 0을 확인했다. 두 Job은 비었으며, 분석기 결과는 `MATCHED_CAPTURE`다. 이전 실행의 GPU 종료 알림 누락 원인은 여전히 미확정이다. 호스트 임시 폴더 `veil-cef-retained-guest-308e8e8-r`에 증거를 보존했다. CSV SHA-256 `55282378DB9DE91D11284A86B9E14BA0DE81AA7AD9088A4F4B55BF2C55B4F266`, PML SHA-256 `849C887024EE2EED79F4608CE1AA33B0F70A9DD16173EDEA03B4463720E27CD0`. VirtualBox 임시 공유는 내보낸 뒤 해제했으며, 보호 VM 설치·제품 게이트는 NOT RUN이다.

### P1 보호 VM 준비 기록

- 커밋 `308e8e832b6b5e7beb91ad452ff9c054923105ff`의 소스 아카이브로 Desktop CefPreflight, Broker Release와 CEF 비활성 후보를 빌드했다. 네이티브 후보 인벤토리 234개 PASS. 빌드에서 나온 PDB와 WebView2 API XML 문서는 전달본에서 제외했다. 비서명 묶음 SHA-256은 `2678F22C4B3D74855CAC782EF1D369874F2ADF9988536980B46E381327D72EB2`다.
- 오프라인 `Veil-VM-TESTER`의 기존 VEIL 서비스, Program Files/ProgramData 설치 폴더 및 HKLM 등록 키가 없는 것을 확인했다. 게스트에서 아카이브 해시와 CefPreflight 빌드 표식을 확인하고 `C:\Users\vboxuser\VeilPreflight308Input`에 풀었다. 임시 공유를 해제했다.
- 폐기용 자체 서명 코드 서명 인증서의 개인 키는 게스트 관리자 계정의 반출 불가 저장소에 두고, 공개 인증서는 오프라인 게스트의 신뢰 저장소에 등록했다. 인증서 지문은 `016D4ED89AE4F7ACADFACEFBCDEC8AF1E2CE45AE`다. 관리자 제한 ACL에서 데스크톱, 브로커, CEF 후보의 EXE/DLL 6개 Authenticode 검증 PASS. 시험 서명에는 타임스탬프를 사용하지 않았다.
- CEF 후보 CMS 및 후보 스테이징 재검증 PASS. 독립 런타임 핀 계획의 최초 실행은 상위 staging 폴더까지 열거해 CMS 확장자를 후보 파일로 처리하면서 FAIL. `scripts/plan-cef-runtime-pins.ps1`의 대상 경로를 실제 `candidate` 하위 폴더로 수정했다.
- 수정한 도구의 해시를 게스트에서 대조한 뒤 독립 런타임 핀 계획, 전체 payload 분리 CMS, 제한 ACL 전체 스테이징 및 복사본 재검증 PASS. 계획의 `startupEnabled=false`와 `installable=false`를 확인했다. VM 결과 화면은 호스트 임시 폴더 `veil-preflight-308e8e8-7704bf5e/vm-media/staging-result.png`에 보존했다.
- 게스트의 제한 ACL 폴더에 동적 2 GiB 시험 VHDX `C:\Program Files\VEIL.cef-preflight-test-media\profile-test.vhdx`를 생성하고 GPT/NTFS로 초기화했다. 볼륨 레이블 `VEILCEFTEST`, 관측한 볼륨 GUID `4e366859-18a3-4bf4-8d77-620faef2bb8b`, 분리 상태 `Attached=False`를 확인했다. 결과 화면은 같은 호스트 임시 폴더의 `vhdx-ntfs.png`에 보존했다.
- 게스트에서 별도 로컬 계정 `VeilCefTest`를 임의 암호로 생성했다. 계정 활성 상태와 Users 직접 구성원을 확인했고 Administrators 직접 구성원 검사도 통과했다. 임시 DPAPI 파일의 삭제를 확인하고 운영자가 시험용 Windows 암호를 직접 설정할 보안 프롬프트를 열었다. BitLocker PowerShell 명령의 존재와 VHDX 분리 상태를 확인했다. 보호기 설정, 게시, HKLM/SCM 등록 및 보호 세션 실행은 NOT RUN.
- VHDX를 다시 연결하여 동일 GUID를 Windows `Win32_EncryptableVolume`에서 확인했다. 드라이브 문자 없음, `ProtectionStatus=0`, 검사 후 `Attached=False`. 운영자 Windows 암호 및 별도 BitLocker 암호의 연속 보안 입력을 열었다. 보호기 생성 스크립트는 호스트 임시 폴더에서 구문 검사를 통과했다.
- 운영자 입력 후 시험 VHDX의 BitLocker 암호화 100%, 보호 활성, 잠금 및 분리 상태를 확인했다. 초기 복구 암호가 콘솔 경고에 출력되어 해당 보호기를 교체하고 그 값이 담긴 임시 화면 파일을 삭제했다. 현재 Password 보호기 ID는 `3131BE9A-0075-4896-8B84-35EA659A1776`, RecoveryPassword 보호기 ID는 `89ED40F1-D12C-4C40-9229-8A33F09BC225`다. 기본 암호로 잠금 해제한 뒤 볼륨의 `VeilProfile`에 SYSTEM/Administrators FullControl 및 `VeilCefTest` Modify ACL을 확인하고 재잠금·분리했다. 등록 초안 도구의 운영자 외부 복구 백업 및 확인은 진행 중이다.
- 최초 등록 초안 실행은 GUID 형식의 프로필 경로를 거부했다. 실제 권한을 확인한 드라이브 문자 경로 `E:\VeilProfile`와 별도 볼륨 GUID로 재실행하여 기본 암호 보안 프롬프트에 도달했다. 외부 복구 백업 검증 및 초안 재검증은 대기 중이다.

### 2026-11-28 진단 시험 준비 보완

- P2-04 코드 경로: 서명된 진단 패키지, 별도 스테이징/등록/게시, Disabled SCM 등록, 독립 기준 신뢰 등록, 표준 사용자 코드 30 준비 및 코드 31 정지 프로세스 시험 실행 도구를 연결했다. 코드 31은 동일 등록의 검증된 코드 30 정리 기록을 요구한다.
- 위 기록은 코드/합성 시험 증거이며 실제 Windows VM, BitLocker, 독립 키, SCM/HKLM/ACL/OS 추적 및 CEF 초기화 증거가 아니다. P1 및 P2-03~05 완료 체크는 유지하지 않고 미완료로 둔다. 기존 WebView2 및 startupEnabled=false 유지.

### P2-05 초기화 설정 준비 (미완료)

- 보호 경로용 네이티브 설정 계획 및 CEF 설정 어댑터를 컴파일 후보에 추가했다. 독립 등록과 고정 CEF 하위 경로를 요구하고 환경/경로를 두 차례 검증하며 임시 프로필 fallback을 허용하지 않는다. 고정 data 시험 페이지는 실행하지 않는다.
- 이 단계는 설정 준비뿐이며 기존 `RunWinMain`은 변경하지 않았다. 브로커의 borrowed creation resume 차단, 일회성 기존 redemption, 실제 지속 권한 및 하위 프로세스 admission 문제는 미해결이다. 다음 단계에서 별도 런타임 권한 및 종료 프로토콜이 필요하다. 실제 CefInitialize/CefExecuteProcess/CefShutdown, BitLocker/VM 및 네트워크 격리 NOT RUN. P2-03~05 및 Gate A~E 미완료 유지.

### P2-05 네이티브 수명주기 준비 (미완료)

- 별도 컴파일 어댑터와 합성 수명주기 시험을 추가했다. 명시적 역할/권한 콜백이 필요한 CEF 실행 분기, 보호 설정, 초기화 실패, 브라우저 닫힘 확인 후 단일 종료 호출 및 권한 철회 시 성공 거부를 모델링한다. 브라우저 닫힘 미확인 시 정상 종료 증거를 생성하지 않고 외부 소유 브로커의 drain에 의존한다.
- 기존 제품 진입점은 호출하지 않는다. 실제 권한 콜백, 하위 프로세스 admission, 고정 페이지 브라우저 생성/닫힘 검증, 네트워크 차단 및 실제 VM 시험은 아직 없다. P2-03~05 미완료, startupEnabled=false 유지.

### P2-05 실행 권한 철회 모델 보완 (미완료)

- 네이티브 수명주기에서 거부/예외를 해당 호출에 영구 반영하고 동일 검증 콜백을 시험 fixture에 전달한다. 하위 프로세스 반환 후도 재검증하며 철회 후 정상 성공을 반환하지 않는다. 브로커 주기 감시는 점유 슬롯의 정확한 generation/객체를 관측 중 보유하고, 불일치·실패·철회 시 정리 경로로 전환한다.
- 새 IPC, 실제 권한 공급자, 지속적인 프로세스 admission, fixture 및 보호 VM 실행은 미구현/미검증이다. 주기 샘플은 실시간 연속 보안 보증이 아니며 기존 정지 후보 활성화 차단은 유지한다. P2-03~05 미완료.

### P2-05 실행 권한 IPC 준비 (미완료)

- 진단 빌드에만 별도 `CheckCefRuntimeAuthority` 명령과 정확한 응답을 추가했다. 등록된 보호 볼륨의 현재 generation 및 실제 retained browser root 객체만 검사 대상으로 하며, 전체 Job/모듈 관측 전후 권한을 재검증한다. 기존 redemption과 응답은 혼용할 수 없다. 일반 데스크톱/개발 브로커/하위 프로세스는 허용하지 않는다.
- 현재 borrowed creation의 활성화는 여전히 금지되어 긍정 응답을 생성할 수 있는 실제 실행 경로가 없다. 네이티브 요청 함수는 제품 진입점에 연결하지 않았다. 연속 호출 사이의 동일 SCM 프로세스 고정 및 하위 프로세스별 admission, 실제 권한/CEF/VM 검증은 후속 작업이다. P2-03~05 및 Gate A~E 미완료.

### P2-05 브로커 객체 고정 (미완료)

- 네이티브 권한 요청을 호출마다 SCM 프로세스를 새로 열던 함수 대신 한 실행의 고정 `RuntimeAuthoritySession`으로 변경했다. 원본 프로세스 핸들을 유지하며 각 연결 전후 SCM/pipe PID 및 원본 생존 상태를 검사한다. 거부/예외/재진입은 해당 객체에 영구 반영된다. 새 객체 생성으로 복구하는 실행 경로는 추가하지 않았다. 합성 latch 및 wire 테스트만 추가했다. 실제 SCM 재시작/IPC/CEF/보호 VM 검증과 하위 프로세스 admission은 미완료. 기존 시작 차단 유지.

### P2-05 하위 프로세스 권한 검증 준비 (미완료)

- 진단 전용 권한 요청자를 브라우저 루트 외에 두 private Job의 실제 멤버까지 검사하도록 확장했다. IPC의 retained process handle을 브로커가 독립 수집한 멤버 객체와 비교하며, 전체 관측의 Job accounting, 이미지, 모듈, 토큰 및 세션 검증을 유지한다. 클라이언트가 역할/PID를 제출하지 않는다.
- 현재 역할 정책은 Browser 및 Renderer의 기존 잠정 토큰 기준만 허용 대상으로 분류한다. GPU/Utility/Network/Unknown 및 불일치 역할은 거부한다. 잠정 기준은 실제 sandbox admission 증명이 아니다. 기존 활성화 금지 및 production Job cap=1을 유지하며 네이티브 진입점 연결, 실제 멀티프로세스 CEF, SCM/BitLocker/VM 검증은 NOT RUN. P2-03~05 미완료.

### P2-05 고정 페이지 fixture 준비 (미완료)

- 네이티브 수명주기 어댑터를 고정 data 페이지 시험에 연결했다. 정확한 URL/제목과 단일 브라우저 식별자, `OnBeforeClose` 관측을 요구하며, 로드 및 정리 시간 예산과 주기 권한 검사 및 실패 시 닫기 요청을 추가했다. 추가 브라우저나 모호한 닫힘은 정상 `CefShutdown` 허가가 아니며 외부 broker drain이 필요하다. 합성 관측 정책 시험 9개를 추가했다.
- 시간 예산은 CEF/IPC 호출 자체가 반환된다는 전제의 제한이며 OS 수준 hard timeout이 아니다. 고정 data 페이지는 네트워크 격리 증명이 아니다. GPU/Utility/Network 역할은 실제 독립 보안 기준이 없으므로 계속 거부한다. 제품 진입점, Job cap=1 및 borrowed activation 차단을 유지한다. 실제 CEF 생성/렌더링/닫힘, 보호 볼륨/VM 및 다중 프로세스는 NOT RUN. P2-03~05 미완료.

### P2-05 고정 페이지 증거 강화 (미완료)

- 정확한 제목을 관측한 뒤 모순되는 제목/페이지 콜백이 오면 성공을 영구 거부한다. 알려지지 않은 브라우저의 load/title 콜백 또는 생성 전 콜백은 모호한 수명으로 분류하여 정상 shutdown 증거를 금지한다. 초기 제목 변경은 허용한다. 닫기 메시지 펌프에서도 권한을 주기적으로 확인하고 철회 후 닫기 시도는 계속하되 성공을 금지한다. 합성 회귀 6개 추가.
- 실제 CEF 콜백 순서/닫기, Windows native CI 및 보호 VM 실행은 이 변경 시점에 NOT RUN. #265의 진입점 차단, Job cap=1, GPU/Utility/Network 거부와 제품 WebView2 유지. P2-03~05 미완료.

### P2-05 주기 감시 역할 정책 일치 (미완료)

- 브로커의 활성 진단 세션 주기 감시와 IPC 실행 권한 확인에 동일한 `RequireMemberRole` 검사를 적용한다. 두 private Job에서 독립 수집한 retained handle이 유지되는 동안 모든 멤버에 Browser-root/Renderer-descendant 잠정 정책을 적용한다. GPU/Utility/Network/Unknown 및 잘못된 역할 또는 token decision은 거부하며, 기존 관측 실패→slot retirement→drain 경로를 사용한다. 역할/결정 조합 및 미정의 enum, GPU 관측 후 slot 정리 합성 시험과 source contract를 추가했다.
- #265/#266의 직전 정확한 head Windows/native CI는 PASS, 독립 리뷰는 없음. 새 CI와 실제 보호 VM, 연속 admission, 실제 CEF 역할별 sandbox 기준은 NOT RUN. 샘플링은 전체 수명 보안 증명이 아니다. 생산 Job cap=1, borrowed activation 차단 및 WebView2 제품 시작을 변경하지 않는다. P2-03~05 미완료.

### P2-05 런타임 토큰 관측 결합 (미완료)

- 기존 role/token 요약뿐 아니라 Windows kernel TokenId, ModifiedId, AuthenticationId를 포함한 내부 스냅샷을 모듈 관측 전후 비교한다. 각 멤버는 루트와 동일 사용자 SID, 세션 및 인증 LUID를 요구하고 전체 관측 전후 루트 스냅샷을 비교한다. 값은 IPC나 로그로 내보내지 않는다. 합성 변조/다른 logon 거부, 동일 실제 프로세스의 독립 handle 비교 및 종료 후 거부 시험을 추가했다.
- #267 정확한 head Windows CI PASS, 독립 리뷰 없음. 새 CI 및 실제 CEF sandbox 토큰 호환성/보호 VM 검증 NOT RUN. 같은 LUID는 잠정적 엄격한 요구사항이며 실제 역할별 baseline이 아니다. 샘플 사이 변경/복원 및 스레드 impersonation은 검증하지 않는다. GPU/Utility/Network/Unknown 차단, Job cap=1, borrowed activation 차단 및 WebView2 유지. P2-03~05 미완료.

### P2-05 Utility 역할 및 sandbox claim 관측 (미완료)

- 기존 role 관측을 닫힌 enum 조합으로 세분화한다. Network/Audio/Other service 및 Missing/Network/Audio/Other sandbox claim을 구분하되 원문 인수는 내보내지 않는다. Network는 정확한 subtype 및 network claim 조합을 요구하며 알려진 claim과 다른 service 조합은 거부한다. Audio의 누락 claim 및 기타 서비스는 여전히 미검증 Utility로만 관측한다. GPU와 Renderer에 Utility claim을 허용하지 않는다. 모듈 관측 전후 role record 비교에 세부 정보가 포함되고 진단 결과에도 유지된다. 합성 분류 및 불일치 회귀 추가.
- #268 정확한 head Windows CI PASS, 독립 리뷰 없음. 이 분류는 명령행 주장일 뿐 실제 sandbox 정책 증명이 아니며 기타 값의 동일 범주 내 변경도 구분하지 못한다. 실제 pinned CEF GPU/Audio/Network 샌드박스 호환성, OS 권한/mitigation 검증 및 보호 VM NOT RUN. 기존 역할 차단, Job cap=1, startupEnabled=false 유지.

### P2-05 Windows 프로세스 완화 정책 관측 (미완료)

- `GetProcessMitigationPolicy`의 6개 DWORD 정책(ASLR, DynamicCode, SystemCallDisable, CFG, ImageLoad, ChildProcess)을 읽기 전용으로 조회한다. 원본 retained handle과 동일한 live object의 query/synchronize handle만 사용하고 두 차례 스냅샷 및 모듈 관측 전후를 비교한다. 0은 관측된 실제 값이며 실패는 예외로 구분한다. 원본 비트를 보존하되 허용 정책으로 해석하지 않는다. 합성 조회 실패/정책 변경 및 실제 합성 프로세스 handle/종료 검사, 소스 계약을 추가했다.
- API 기준: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocessmitigationpolicy 및 https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-process_mitigation_policy. #269 정확한 head Windows CI PASS, 독립 리뷰 없음. 새 CI 및 실제 CEF GPU/Utility/Network 정책 실측은 NOT RUN. 다른 정책, thread opt-out, 변경 후 복원 및 전체 sandbox 동작은 미검증. 조회 권한 거부도 실패로 처리하며 실제 CEF 제한 token 호환성은 별도 확인 필요. 역할 허용 범위, Job cap=1, borrowed activation 차단 및 WebView2 유지.

### P2-05 독립 nested smoke mitigation 증거 준비 (미완료)

- #270 최초 Windows CI 46163370054의 실패는 CefMitigationTests.cs의 int→uint 변환(CS0266/CS1662)이며 `0u` 수정 head `0e64dfbaca0f377dec454976339728e0e90a8d26`에서 재검증 중(46163853866). Rust 검사 PASS. 수정 head 성공은 아직 미확인.
- 기존 독립 `CefNestedSmoke`가 Browser/Renderer/GPU/Utility/Network 마지막 live 표본에 6개 Windows mitigation raw flag와 관측 상태를 추가한다. 원래 process와 query handle의 동일 object 및 양쪽 Job 소속/생존을 확인하고 두 스냅샷을 비교한다. 실패·불안정은 null flags 및 명시 상태로 보존하며 0으로 대체하지 않는다. 추가 필드는 schema 5의 선택적 진단 확장이다. 기존 종료 및 renderer 제한 확인 기준은 변경하지 않으며, mitigationCoverage는 마지막 표본만 집계한다. 전체 생애, 모든 자식, 정책의 적정성 또는 보호 VM 증명이 아니다. 새 Windows CI, 번들 검증 및 실제 일반 사용자 VM 측정 NOT RUN. 기존 역할 차단, Job cap=1 및 startupEnabled=false 유지.

### P2-05 mitigation 증거 구조 및 역할별 집계 (미완료)

- 기존 hash-bound `check-cef-nested-evidence.mjs`에서 schema 5의 선택적 mitigation 확장을 검증한다. 확장이 없던 과거 증거는 null로 유지하되 일부 필드만 존재하거나 관측 수/상태/정확한 6개 uint32 flags/오류가 모순이면 거부한다. 역할별 관측 수, 누락 PID 및 서로 다른 raw flag 조합을 집계하며 0을 누락과 혼동하거나 값 평균으로 정책 차이를 숨기지 않는다. 새로운 구조 검증 및 이전 schema 호환 회귀 시험을 추가했다. 자체 보고의 일관성일 뿐 실제 신뢰성/전체 수명/허용 기준은 NOT ESTABLISHED.
- #270 수정 head Windows CI 46163853866 PASS, #271 head Windows CI 46163947798 PASS, Native 46163947800 실행 중 확인. 독립 리뷰 없음. 새 CI 및 실제 일반 사용자 CEF/보호 VM 실행 NOT RUN. 역할 허용 범위, Job cap=1, startupEnabled=false, WebView2 유지.

### P2-05 실측 수집 목표 검사 및 실행 번들 확보 (미완료)

- #271 exact head Windows 46163947798 / Native 46163947800 PASS, #272 exact head Windows 46164440580 PASS. Native 실행에서 mitigation 지원 nested bundle artifact 15270802631 확인(merge checkout `287cd139cc779765c59d09221914647f009c948a`, PR head `08f52fa25c67d1741581a7317a3cfcf412b69453`). 만료 전 사용하거나 정확한 새 checkout으로 재빌드한다. README에 일반 사용자 실행 및 분석 명령을 기록했다.
- 기존 분석 CLI에 `--require-mitigation-collection` 선택 모드를 추가한다. Browser/Renderer/GPU/Network/Utility 표본, 정책 조회 성공, Unknown 부재 및 기록된 Job start의 live sample 대응을 요구한다. 미충족은 JSON 진단과 exit 1, 이전 증거는 일반 검토에서 호환한다. 다섯 역할이 모든 환경에서 반드시 실행된다는 보장은 없으며 best-effort Job 알림 및 마지막 표본에 한정된다. 실제 VM 실측, 독립 리뷰, 새 CI 및 역할별 보안 허용 기준 NOT RUN/NOT ESTABLISHED. 제품 실행 차단/Job cap=1/WebView2 유지.

### P2-05 mitigation 수집 및 독립 lifecycle trace 대조 (미완료)

- #273 정확한 head Windows CI 46164985493 PASS, Native 46164985482 실행 중 확인. 별도 미병합 #230의 head `17be1ebd8c7f7f7dc3658ff46e6ea75a2bee0814`에 있는 엄격한 CSV parser, 추적 중 잘못된 lifecycle row/보존 handle exit 누락 거부 및 회귀를 두 파일의 base blob이 동일함을 확인해 이 stack에 재적용했다. #230 자체는 병합/닫지 않았다.
- `check-cef-process-trace.mjs`에 `--require-mitigation-correlation` 추가. 기존 수집 목표, 일치하는 OS trace 및 모든 trace PID의 live sample/보존 exit 대응을 함께 요구하며 불완전하면 JSON 진단과 exit 1. manifest/report/sample/trace digest를 출력한다. 새 회귀 및 README 명령 추가. 실제 VM 수집, 보안 완화 flags 독립 증명, 전체 수명 및 역할 허용 기준은 NOT RUN/NOT ESTABLISHED. 새 CI와 독립 리뷰 미확인. startupEnabled=false, Job cap=1, WebView2 및 기존 역할 차단 유지.

### P3-01 개발용 WPF view 명령 수명 검증 (미완료)

- P2 실제 VM 차단과 독립적인 제품 통합 준비. CEF development adapter의 GoBack/GoForward/Reload/Stop 및 ZoomFactor 읽기에 dispatcher/live view guard를 추가한다. RequireView는 disposed, zero HWND/ID, 닫힌 native ID를 거부한다. Dispose 시작 시 권한 세대를 폐기하고 late callbacks를 거부한다. 개발용 합성 WPF runner에서 미연결/폐기 view의 명령 거부 및 기존 view mute 보존을 확인하는 코드, JS 로그 계약과 source tests를 추가했다. 제품 엔진/기능을 변경하지 않는다.
- #273 exact Windows/native PASS, #274 Windows PASS, Native 46165492128 실행 중 확인. 새 CI, 실제 WPF runtime 및 보호 CEF VM NOT RUN. P2-03~05 및 P3-01 미완료; startupEnabled=false 및 WebView2 유지.

### P3-01 native navigation callback 수명 및 redirect 검증 (미완료)

- #275 최초 Windows CI 46166085021 FAIL: 기존 source contract가 base.Dispose 이후 disposed 설정을 요구했다. 신규 사전 권한 폐기 순서를 검사하도록 수정 head `78af961bea2ca05792b9904cb994ba69891d04d7`. 수정 head CI 대기. #274 Windows/native PASS.
- CEF WPF fixture OnBeforeBrowse에서 URL username/password 거부, ID overflow 차단, host callback 후 closing/callback/active ID/URL 재확인으로 stale decision 거부, 닫힌/비활성 load completion 무시를 추가한다. 기존 loopback HTTP 제한은 유지한다. 합성 WPF fixture는 non-HTTP redirect를 원래 navigation ID의 canceled completion으로 관측하고 정상 탐색 재개를 요구한다. 소스 계약 추가. 실제 runtime NOT RUN, URL 기반 completion은 동일 URL의 오래된 callback을 완전히 식별하지 못하며 전체 수명/네트워크 보호 증명이 아니다. 신규 CI, 독립 리뷰, 보호 VM 미검증. WebView2 및 startupEnabled=false 유지.

### P3-01 탭별 탐색 상태 및 UI 이벤트 분리 (미완료)

- #275 수정 head `78af961bea2ca05792b9904cb994ba69891d04d7` Windows 46166527119 / Native 46166527123 PASS. #276 exact head Windows 46166617260 PASS, Native 46166617290 실행 중 확인. 독립 리뷰 없음.
- 개발용 TabbedDevelopmentHost에서 tab별 pending/last navigation ID 및 상태 메시지를 보존한다. 동일 ID의 redirect 및 현재 ID의 completion만 적용하고, 닫히거나 제거된 tab과 shutdown 중 이벤트를 무시한다. 선택된 tab만 전역 상태 표시를 변경하며 전환 시 해당 tab 상태를 복원한다. child failure 및 command error도 tab별로 보존한다. 실제 두 tab 탐색 완료와 합성 background status 변경의 분리 검사를 fixture 및 source contracts에 추가했다. 합성 상태 갱신은 실제 background renderer crash 실측이 아니다. 동일 URL의 오래된 native callback 한계 유지. 신규 CI, WPF runtime, 보호 VM NOT RUN. WebView2 및 startupEnabled=false 유지.

### P3-02 개발용 탭별 팝업 차단 피드백 (미완료)

- #276 exact head Windows 46166617260 / Native 46166617290 PASS, #277 exact head Windows 46167133738 / Native 46167133734 PASS. 승인 리뷰 없음.
- 개발용 탭 toolbar에 선택된 live view의 native popup denial count만 읽는 별도 안내를 추가한다. 닫힌/종료 중 view와 0건에서는 숨기고 기존 탐색 상태 메시지를 덮어쓰지 않는다. 팝업 URL을 전달하거나 재실행하지 않고 기존 OnBeforePopup 무조건 거부 및 NewWindowRequested 미지원 유지. 합성 loopback 페이지에서 한 번 window.open 요청을 발생시켜 첫 탭 1건, 두 번째 0건, 전환 UI 및 native view count=2, 대상 HTTP 요청 부재를 요구하는 runtime/source 회귀 추가. 실제 WPF 실행 및 새 CI NOT RUN, 이 구현은 다중 창 adoption 지원이나 제품 popup 허용이 아니다. WebView2 및 startupEnabled=false 유지.

### P3-02 다중 창 개발 fixture의 소유권/종료 수명 (미완료)

- #277 Windows/native PASS, #278 exact head Windows 46167628799 PASS, Native 46167628733 실행 중 확인. 독립 승인 리뷰 없음.
- 기존 WpfSmoke 두 창의 secondary reservation은 이전 창 및 native view drain 이후에만 교체한다. 각 closure의 managed view/window와 current native ID, closing/loaded 상태를 대조하고 일치하는 pending navigation만 완료 처리한다. 종료 시 login 세대 및 pending ID 폐기, 비동기 Loaded 후 소유권 재검사. 기존 창 재사용 회귀에서 이전 completion delegate의 합성 실패 이벤트를 직접 호출해 새 창 상태가 유지되는지 검사한다. 실제 stale native callback/renderer crash 실측 아님. 새 CI/WPF runtime/보호 VM NOT RUN. 일반 사용자 제품의 새 창/popup adoption 기능은 여전히 미지원이며 WebView2/startupEnabled=false 유지.

### P3-02 페이지 내 검색 개발 fixture (미완료)

- #278 Windows/native PASS, #279 exact head Windows 46168165728 PASS, Native 46168165795 실행 중 확인. 독립 리뷰 미완료.
- CEF native Find/GetFindHandler 연결과 per-view ticket, final update/monotonic CEF ID, 취소·탐색·종료·timeout 시 stale result 거부, 미완료 검색이 중단되면 해당 view의 검색 재사용 차단을 추가했다. 관리 코드의 document/selection epoch 검사를 유지하며 결과 unknown은 null로 처리한다. 256 UTF-16 unit 제한, fixture_enabled 전용, fresh search만 지원(다음/이전 일치 순환 및 검색 UI 미구현). CEF가 내부 ID를 부여하므로 실제 callback 상관 관계 검증 필요. 두 창의 동일 검색어 match/no match와 두 번째 fresh search의 회귀 코드를 작성했다. 실제 WPF 실행, 새 CI, 독립 리뷰 및 보호 VM 미검증. 제품 엔진/보안 게이트/startupEnabled=false 유지.

### P3-02 개발용 검색창 및 WPF 단축키 (미완료)

- #279 Windows/native PASS, #280 exact head Windows 46168780848 PASS, Native 46168780842 실행 중 확인. 독립 리뷰 없음.
- TabbedDevelopmentHost에 fixture 전용 검색 버튼/검색창/결과 안내, WPF routed Ctrl+F/Esc/Enter/Shift+Enter 연결. 검색 요청 객체와 tab/native ID/navigation ID/source/query를 모두 대조하고 선택/탐색/주소 변경/오류/종료/검색어 변경에서 결과를 폐기한다. 한 번에 한 요청만 dispatch. 실제 두 tab의 match/no match와 이전 요청을 통한 합성 stale publication 거부 검사를 추가했다. 검색창은 native HWND 키 포커스 통합, 지속 강조, 항목 순환 및 제품 검색 기능을 주장하지 않는다. 새 CI, 실제 WPF runtime, 보호 VM, 독립 리뷰 NOT RUN. 기존 WebView2 및 startupEnabled=false 유지.

### P3-02 개발용 확대/축소 및 배율 표시 (미완료)

- #280 exact Windows/native PASS. #281 최초 Windows 46169261111 FAIL: ProcessFailed 소스 계약이 검색 UI 폐기 추가 이전 순서를 검사했다. 수정 head `e35778eee85145ca3b26c8b697d3ed06a0d69cb5`, CI 대기.
- TabbedDevelopmentHost에 25%p 확대/축소, 100% 초기화 버튼 및 WPF routed Ctrl+Plus/Minus/0, 현재 선택된 live view의 실제 native readback 표시를 추가한다. managed/native 50~300% 유한값 제한, native closing/UI thread 검사. 서로 다른 loopback origin의 두 view에서 125%/100% readback 및 선택/초기화 회귀를 작성했다. Chromium origin별 zoom 공유 가능성을 유지하므로 동일 origin tab 독립성이나 저장/복원 보증은 하지 않는다. native HWND 단축키 전달, 실제 WPF runtime, 새 CI, 보호 VM 및 독립 리뷰 미검증. WebView2/startupEnabled=false 유지.

### P3-02 개발용 브라우저 전체 화면 및 페이지 전체 화면 분리 (미완료)

- #281 수정 head Windows 46169740661 / Native 46169740665 PASS, #282 exact Windows 46169834248 PASS / Native 46169834303 실행 중 확인. 독립 리뷰 없음.
- WPF 창의 F11/버튼 host fullscreen은 기존 style/state/resize를 복원하고 탭/toolbar만 숨기며 하단 종료 제어는 남긴다. 페이지 전체 화면은 선택된 view의 관측 상태만 별도 안내하며 host fullscreen을 자동 활성화하지 않는다. 사용자 요청 시 native IsFullscreen/ExitFullscreen(false) 및 managed ID/epoch/timeout 확인을 추가한다. 실제 페이지 fullscreen 진입/종료 실측은 없음. 합성 fixture는 WPF host fullscreen 전환/복원과 page state 불변 조건을 요구한다. 새 CI, 실제 WPF runtime, native HWND keyboard routing, 보호 VM, 독립 리뷰 미검증. WebView2/startupEnabled=false 유지.

### P3-02 개발용 북마크 라이브러리 준비 (미완료)

- #282 exact Windows 46169834248 / Native 46169834303 PASS, #283 exact Windows 46170338813 / Native 46170338825 PASS. 독립 리뷰 없음.
- 기존 제품 BrowserWindow의 PageEntry/SettingsReady/암호화 상태 저장 경로는 변경하지 않았다. 개발 TabbedDevelopmentHost fixture에서만 64개 한도의 메모리 북마크 목록, 추가/열기/삭제, 현재 live 성공 탐색 source 검증, exact duplicate 차단, fixture port 및 loopback HTTP/userinfo 제한, 종료 시 폐기를 추가했다. 두 origin의 추가/중복/정확 삭제 및 외부/credential URL 거부 회귀를 작성했으며 실제 bookmark reopen, 저장/복원, 폴더, 제품 보호 데이터 연동 및 방문 기록은 미구현/미검증. 신규 CI/WPF runtime/보호 VM/독립 리뷰 NOT RUN. WebView2/startupEnabled=false 유지.

### P3-02 개발용 방문 기록 (미완료)

- #284 exact Windows 46170874531 / Native 46170874524 PASS, 독립 리뷰 없음.
- fixture 전용 128개 메모리 history, 성공 completion의 native ID/navigation ID/expected URL/source 일치 검증, 동일 ID 중복 방지, 최신순 조회/열기/선택 삭제/전체 삭제 및 종료 폐기. title callback에는 탐색 ID가 없어 URL+시간만 기록한다. 두 창의 성공 기록, 삭제/전체 삭제, HTTP 404 제외 및 후속 정상 탐색 기록을 요구하는 회귀 작성. history reopen, 제품 암호화 저장/복원, same-URL stale native callback 구분 및 실제 WPF runtime 미검증. 새 CI/보호 VM/독립 리뷰 NOT RUN. WebView2/startupEnabled=false 유지.

### P3-02 제품 라이브러리 공통 저장 경계 준비 (미완료)

- #285 exact Windows 46172371655 / Native 46172371697 PASS, 독립 리뷰 없음.
- 기존 PageEntry/BrowserData JSON schema 및 mounted profile 경로를 유지한다. 엔진 독립 LibraryMutation 동기 transaction을 추출해 기존 제품 북마크 버튼/라이브러리 편집에서 사용하고 변경 전/저장 직전 권한 재검사, 실패/예외 시 entry/folder rollback, 성공 후 UI publish 분리를 유지했다. BrowserSession.TrySaveLibrary는 소유 dispatcher, private/ending/engine lost/not ready 및 호출자 권한을 확인하며 기존 session 소유 경로만 사용한다. 이는 세션 수명 검사이며 물리 볼륨 잠금/ACL/암호화 권한의 독립 증명은 아니다. 기존 WebView2에도 편집 저장 경계 변경이 적용된다. 기존 desktop smoke에 합성 revoke/save-fail/success 케이스와 source contract 추가. CEF fixture 메모리 데이터는 제품 저장소에 연결하지 않으며 방문 기록 자동 저장 경로/보호 볼륨 실측/새 CI/실제 runtime/독립 리뷰 미검증. startupEnabled=false 유지.

### P3-02 자동 방문 기록 공통 저장 경계 (미완료)

- #286 exact Windows 46174176704 PASS; native workflow not triggered. 독립 리뷰 없음.
- 기존 제품 완료 이벤트에서 동일 navigation ID 중복 방지, live owner/session/tab/navigation epoch/current source 검증과 LibraryMutation history rollback, 저장 성공 후 history UI publish를 연결했다. TrySaveLibrary 선택적 captureTabs로 기존 완료 시 tab+history 한 번의 저장을 유지하며 복원/이동 중에는 마지막 완전한 layout을 보존한다. 실패 시 history를 복구하고 자동 중복 저장을 피한다(메모리 tab layout snapshot은 기존 방식처럼 이후 저장 대상). 기존 JSON schema 및 저장 경로 유지. 기존 WebView2 동작에 적용되며 CEF fixture 영구 저장은 여전히 비활성. Desktop smoke에 합성 실패/성공 및 중복 완료와 실제 state readback 검사를 작성. 신규 CI/desktop runtime/보호 VM/독립 리뷰 미검증. 실제 물리 volume lock/relock 증거 아님. startupEnabled=false 유지.

### P3-02 방문 기록과 탭 배치 저장 실패의 동시 rollback (미완료)

- #287 정확한 head `5ff4262ea91afe88d64769fbd63536adad680386` Windows/Rust CI 46175279128 PASS. 독립 리뷰 없음. #229의 main 실패 수정 Windows/Rust/native CI PASS이나 아직 미병합.
- 방문 기록 저장 실패/권한 거부/예외 때 history와 같은 상태 파일에 포함되는 primary tabs, selected, pinned count, additional windows의 이전 메모리 스냅샷을 함께 복원한다. 모든 창의 snapshot 수집 후에만 배치를 갱신한다. 새 합성 desktop smoke 및 source contract 작성. 일반 Save() 실패의 rollback, 물리 디스크/BitLocker 및 실제 WPF runtime 검증은 범위 밖. CEF fixture는 메모리 전용, 제품 WebView2 및 startupEnabled=false 유지. 신규 CI/독립 리뷰 미확인.

### P3-02 일반 탭 배치 저장과 엔진 종료 결과 (미완료)

- #288 exact head `51805c07a8588a51976d60267fc0dc8382fa3b04` Windows/Rust CI 46175662851 PASS, 독립 리뷰 없음.
- 일반 BrowserSession.Save에도 이전 배치 rollback을 적용하고 실제 쓰기 성공 여부를 bool로 반환한다. dispatcher 확인, private/ending/transfer 및 불완전 복원 중 쓰기 거부. 엔진 손실 직후에는 기존 managed snapshot 저장을 허용하되 종료 후 쓰기는 거부한다. 엔진 crash 안내가 skip을 성공으로 표시하지 않도록 수정했다. 보호 종료 finally 순서 유지. fixture 프로필 scratch에서 .new 경로를 디렉터리로 막아 실제 파일 열기 실패, 기존 바이트/메모리 복원, 정상 재시도/readback을 확인하는 smoke 및 source contracts 작성. 새 CI, 실제 WPF runtime 및 보호 VM NOT RUN; 설정 데이터 직접 저장 경로는 별도 작업. CEF startupEnabled=false, WebView2 유지.

- #289 최초 head `29633997f15180e524332f5c3f444d7c1f337c91` Windows CI 46176414282 FAIL: 이전 탭 이동 source contract가 `void Save()`의 return 형식을 요구했다. 일반 저장의 새 bool 반환/종료/transfer guard 및 실제 쓰기 전 snapshot 거부 조건을 검사하도록 수정했다. Rust PASS. 새 head CI 확인 필요; 기존 실패 증거 유지.

### P3-02 검색 설정 공통 저장 경계 (미완료)

- #289 수정 exact head `44d711133b2c27145f22ea812be49e93e89c396f` Windows/Rust CI 46176834359 PASS, 독립 리뷰 없음.
- 검색 엔진/로컬 주소창 제안을 하나의 transaction으로 변경. 허용 provider, UI 및 session/dispatcher/engine 수명, private/ending/lost 상태를 검사하고 기존 library profile writer로 저장. 거부/예외 시 두 값 복원, 성공 후 일반 session의 창 UI만 갱신. 기본 provider 및 nullable suggestion schema 유지. 합성 거부/철회/실패/예외/성공 및 source contract 추가. 실제 WPF/보호 VM, 새 CI/독립 리뷰 미검증. 기존 WebView2 동작에 적용, CEF fixture 지속 저장 미연결, startupEnabled=false 유지.

### P3-02 사이트 권한 공통 저장 경계 (미완료)

- #290 exact head `c6b2ea360e8276ae3c6abc2fd127572af198cb2a` Windows/Rust CI 46177523014 PASS, 독립 리뷰 없음.
- 기존 WebView2 사이트 권한 편집을 session-owned profile writer에 연결. 독립 복제한 규칙 목록의 HTTPS canonical origin, 지원 종류, Ask/Allow 및 중복 검사, private/ending/lost/dispatcher/engine/UI 권한 검사를 유지한다. 실패/예외/철회 시 원본 목록 복원, 빈 목록은 null/default deny, 성공한 이후 안내. 합성 회귀 7개와 source contract 작성. 이미 사용 중인 권한의 즉시 철회나 CEF permission callback 연결은 아님. 실제 WPF/보호 VM, 신규 CI/독립 리뷰 NOT RUN. WebView2 및 startupEnabled=false 유지.

### P3-02 네트워크 설정 공통 저장 경계 (미완료)

- #291 exact head `a1042ded8588eb7d6a5efb4361c3a244e779b341` Windows/Rust CI 46177932325 PASS, 독립 리뷰 없음.
- 네트워크 저장을 session-owned profile writer에 연결. 기존 NetworkSettings.Problem 검증 및 private/ending/lost/dispatcher/engine/UI guard 유지. 저장 거부/철회/예외에서 이전 선택을 복원하며, 현재 적용된 session.Network, 엔진, vault transport는 변경하지 않는다. 표준 기본값 null 및 DoH 저장 형식 유지. 합성 회귀 6개 및 source contract 작성. 기존 프록시/DoH 런타임 정책 변경 없음. 신규 CI 및 실제 WPF/보호 VM/독립 리뷰 미검증, CEF startupEnabled=false 유지.

### P3-02 SmartScreen 보안 설정 공통 저장 경계 (미완료)

- #292 exact head `109e3c1ed3eabc1fefc99a1802d38c9d1b532c32` Windows/Rust CI 46178371861 PASS, 독립 리뷰 없음.
- 보안 설정 저장을 session-owned writer에 연결. private/ending/lost/dispatcher/engine/UI authorization 유지. SecurityManager.Change는 bool persist 거부 시 Saved/State/뷰를 변경하지 않으며 예외에서도 저장 이전 값을 보존한다. 저장 성공 후에만 기존 다중 창 적용을 수행하고 Pending/Failed를 적용 성공으로 표시하지 않는다. 기본 SmartScreen on/null 및 복구 마커 의미 유지. 합성/기존 live smoke 확장 및 source contracts 작성. 실제 CEF SmartScreen 대체 구현이 아니며 신규 CI/실제 Windows 및 보호 VM/독립 리뷰 미검증. CEF startupEnabled=false 유지.

### P3-02 CEF fixture 공통 라이브러리 트랜잭션 연결 (미완료)

- #293 exact head `c0edbcb3efa6cf7d203d3a461ace5c40bec26375` Windows/Rust CI 46178804539 PASS, 독립 리뷰 없음.
- WebView2 LibraryMutation의 스냅샷/검증/권한 재확인/저장/rollback을 engine-neutral CollectionMutation으로 추출하고 CEF fixture bookmark/history 추가·삭제·초기화에 연결했다. UI는 commit 후 변경, 종료 정리는 무조건 메모리 삭제. CEF fixture commit은 메모리 전용이며 파일 writer/제품 profile 경로를 받지 않는다. 실제 fixture에 권한 철회 및 쓰기 거부 rollback 검사 추가. 기존 WebView2 folder validation과 writer 유지. P1/P2 보호 runtime 및 session lifetime 미완료로 제품 CEF 영구 저장 연결은 차단 상태; preflight lease는 launch 권한 아님. 신규 CI, 실제 CEF/WPF/보호 VM/독립 리뷰 NOT RUN. startupEnabled=false 유지.

### P3-02 CEF 라이브러리 수명/권한 철회 경계 (미완료)

- #294 exact head `30dde1caa6a1ac3f69ec96aa6dcd0ec019bc89e6` 일반 Windows/Rust CI 46179282326 PASS; native compile CI 46179282448 미완료 (runtime 아님), 독립 리뷰 없음.
- 공통 CefLibraryLifetime에서 owner thread, 재진입, terminal revocation, 세션 probe 예외/거부, 변경 후 및 writer 직전 재확인. 개별 요청 거부는 세션 철회와 구분한다. CEF fixture는 메모리 전용 callback 유지하고 shutdown 시작 시 revoke. 일반 CI에서 실행되는 NetworkPolicyCheck에 synthetic lifetime 회귀 검사 추가. 실제 보호 runtime authority는 아직 연결하지 않으며 preflight lease를 launch/save 권한으로 승격하지 않는다. 저장 중 lock 경합은 실제 보호 writer/broker lifecycle에서 별도 검증해야 한다. 새 CI/보호 VM/실제 CEF/독립 리뷰 미검증. startupEnabled=false 유지.

### P3-02 보호 라이브러리 권한 바인딩 모델 (미완료)

- #294 exact head native compile CI 46179282448 최종 PASS (runtime 아님). #295 exact head `c5fc5cf4f7849cae121ec81f866e91590c1213cf` Windows/Rust CI 46179722555 PASS; native compile CI 46179722552 미완료, 독립 리뷰 없음.
- CefProtectedLibraryAuthority prospective model: 정확한 unlock generation/retained runtime lease/profile lease identity, authenticated owner, 별도 runtime admission, lease current, lock 요청, 보호 상태와 volume GUID의 일치가 모두 필요. CefLibraryLifetime에 연결하여 전/후 변경 및 writer 진입 시 검사; 불일치 후 재사용 거부. NetworkPolicyCheck에 15개 부정 context의 전/후 변경 검사와 예외/명시 철회/직전 lock/success 추가. 실제 broker IPC·runtime admission·파일 writer·제품 연결 없음. 이 모델은 검증된 로컬 관측을 미래 caller가 제공해야 하며 preflight나 일반 Status로 대체 불가. 실제 writer publish 경합은 broker 수명과 별도 결합 필요. P1/P2/실제 VM 미완료, 새 CI 및 독립 리뷰 미검증, startupEnabled=false 유지.

### P3-02 라이브러리 staged publication 및 철회 경합 준비 (미완료)

- #295 exact native compile 46179722552 최종 PASS (runtime 아님). #296 exact head `81d9c81699be2d1eeacea2deb229d95b5a9fc87a` Windows/Rust CI 46180159555 PASS; native compile CI 46180159559 미완료, 독립 리뷰 없음.
- CefLibraryLifetime/Authority에 stage → authority/request/data 재검증 → irreversible publish → abort cleanup 경계 추가. cleanup 실패 시 lifetime revoke, 이미 완료된 publish는 이후 revoke로 rollback하지 않는다. NetworkPolicyCheck의 실제 synthetic JSON 파일에서 flush, same-directory rename, lock/lease 교체/요청 거부/예외/충돌/cleanup 실패/commit 후 철회와 디스크·메모리 일치 회귀 작성. 실제 파일 접근은 test harness만 수행, 제품/CEF fixture 연결 및 브로커 IPC/atomic lock-replace는 미구현. 실제 publish와 revocation의 직렬화 및 retained handle 기반 경로 검증이 필요하다. 신규 CI/보호 VM/실제 CEF/독립 리뷰 미검증. startupEnabled=false 유지.

### P3-02 브로커 저장/잠금 공통 직렬화 경계 (미완료)

- #296 exact native compile 46180159559 최종 PASS (runtime 아님). #297 exact head `7ac765e528b2cf236812d90511eb6787af7265c2` Windows/Rust CI 46180598778 PASS; native compile CI 46180598781 미완료, 독립 리뷰 없음.
- 기존 Broker.serial의 SemaphoreSlim(1,1)을 동등한 WaitAsync/Release를 제공하는 CefBrokerOperationGate로 감싼다. 기존 lock/detach/SCM revoke/crash/monitor와 동일 gate 아래 미래의 synchronous trusted publisher를 위한 TryPublishAsync 추가. 획득 후 current 재검증 및 cancellation 확인, 예외에도 release, publish 이후 cancellation으로 commit 결과 뒤집지 않음. NetworkPolicyCheck에 lock-first/old generation/cancelled waiter/cancel during observation/refusal/exception/publish-first 동시성 회귀 작성. 실제 publisher/IPC/파일 경로 권한 부여 없음; 기존 broker 명령에서 신규 publish 호출 금지. future caller는 retained handle/current generation 및 별도 runtime admission 검증, bounded publication, non-reentrant 규칙 및 OS lock race 검증 필요. 신규 CI/실제 보호 VM/독립 리뷰 미검증, startupEnabled=false 유지.

### P3-02 고정 CEF 라이브러리 파일 핸들 검사 (미완료)

- #297 exact native compile 46180598781 최종 PASS (runtime 아님). #298 exact head `e4598c6018925e7eeac315fdb45809281e675a6b` Windows/Rust CI 46181058474 PASS, 독립 리뷰 없음.
- CefProfileLayout에 CEF 전용 library-state.json/library-state.stage 고정 경로 정의. 기존 broker-owned exclusive profile lease 하에서 두 기존 파일의 실제 핸들, 단일 링크, no-follow, DOS/GUID 위치, 파일 identity 및 보호 상태 검사 재사용. no-delete-sharing 유지, 권한 변경 후 lease 재사용 금지. 기존 파일 모두 있어야 하며 첫 생성/rename/실제 writer 권한은 제공하지 않는다. 실제 Windows synthetic 파일 핸들 검사 추가 (읽기 전용 profile 거부, 교체 거부, hardlink, authority loss, missing stage); 실제 BitLocker 상태는 합성. 보존된 핸들을 버린 뒤 경로 기반 교체하는 방식 금지. 최종 handle-relative replace, 파일 내용 변경 방지 및 token/ACL, broker generation/runtime admission 및 cleanup coupling 미완료. 신규 CI/실제 보호 VM/독립 리뷰 미검증. startupEnabled=false 유지.

### P3-02 합성 전용 native handle first publication (미완료)

- #299 exact head `26ba190c59ec3b0200d059f524e45dde3e4ee0eb` Windows/Rust CI 46181468760 PASS; native compile CI 46181468761 success, 독립 리뷰 없음.
- VEIL_CEF_PROFILE_ACCESS_TEST 한정 실제 Windows NtSetInformationFile(FileRenameInformation) no-overwrite, 같은 디렉터리 고정 단일 이름, retained directory/data-access handle 및 DELETE-capable source handle, no-write/delete sharing, canonical/volume/single link 및 권한 검사. 기존 파일 덮어쓰기/파일 생성/제품 호출/IPC 없음. 실제 synthetic Windows collision, revoked callback, hardlink, busy source, first publication 회귀 작성. Microsoft FILE_RENAME_INFORMATION/NtSetInformationFile 문서 참조. 기존 파일 교체는 destination identity와 rename 사이 경합 및 사용자 ACL/토큰·브로커 직렬화·보호 runtime 증명 필요; 일반 경로 rename fallback 금지. 새 CI/실제 Windows 실행/보호 VM/독립 리뷰 미검증. startupEnabled=false 유지.

- #299 exact native compile 46181468761 최종 PASS (runtime 아님). #300 최초 head `fa27975fe90f81cbc20a129223800cc96d301afe` CI 46181952385 Windows FAIL: source contract 131 (installed broker acquires existing exclusive profile lock without takeover or mutation), 166/167 PASS; Rust PASS. 기존 ExclusiveProfileLock 검사 범위에 새 test-only native helper가 위치하여 CreateFileW 금지 assertion 실패. helper 블록을 lock class 앞쪽으로 이동하고 기존 assertion과 실제 코드 내용은 변경하지 않았다. 해당 CI는 Windows native fixture 실행 이전에 중단되었으므로 native first publication 결과는 미검증. 수정 head CI 확인 필요; 기존 파일 교체 및 제품 activation은 보류.

### P3-02 라이브러리 사용자 토큰 접근 검사 (미완료)

- #300 수정 exact head `b87477734e2228affaf0b1823f022aee105cc063` Windows/Rust CI 46182351424 PASS (native first-publication fixture 포함), 독립 리뷰 없음.
- LibraryFileInspection의 기존 retained identity pin 및 exclusive profile lock 아래 실제 사용자 impersonation으로 CEF directory list/add-file/traverse/delete-child/read-attributes, committed read-data, staged read/write/append를 OPEN_EXISTING 검사한다. 검사 후 동일 identity 및 session 재확인, 실패 시 owner retire. LaunchTokenLease에서 비상속 impersonation token duplicate와 전후 token snapshot 일치 확인을 추가. 파일 자체 DELETE 접근은 no-delete-sharing pin과 충돌하므로 이번 단계에서는 검사/승인하지 않는다. 실제 rename/replace authority 아님. Windows 합성 ACL fixture에 read/write/append/add-file/delete-child 거부 및 복원 후 재사용 거부, 데이터 불변성 검사 추가. 실제 standard-user token 경로는 opt-in, 실환경 미검증. 제품 writer/IPC/기존 파일 교체 미연결, 신규 CI/독립 리뷰/보호 VM 미검증. startupEnabled=false 유지.

- #301 최초 head `5bd810a9401e961369ef234b14b30bc4534eb580` CI 46182790386 Windows FAIL: source contract 133 (registered CEF environment requires actual user-token filesystem access without service fallback), 167/168 PASS; Rust PASS. 기존 테스트가 첫 impersonation 블록을 검사하여 새 LibraryFileInspection의 블록을 잘못 선택했다. outer profile RequireUserAccess 메서드로 정확히 범위를 한정하고 library impersonation도 별도 범위에서 권한 호출 순서 및 broker status/authority/file mutation 금지를 검사한다. 기존 제품 코드/권한 검사 완화 없음. 실제 ACL fixture 실행 전 중단된 CI이므로 수정 head 전체 CI와 실제 ACL 검증은 미완료. 제품 활성화 및 기존 파일 교체는 보류.

- #301 수정 head `f75c793063bf7e4aabfdbe7ae087fa0d23067e83` CI 46183187321: source checks 통과, Rust PASS; Windows CefProcessBindingCheck에서 fixture line 486 File.ReadAllText(library-state.json) UnauthorizedAccessException. 기존 native first publication 및 profile/handle 회귀 PASS 로그 확인. ACL 거부 후 GetAccessControl로 읽기만 한 원본 객체를 SetAccessControl에 넘기면 변경 플래그가 없어서 DACL 복원이 반영되지 않는 것으로 판단. 파일/CEF directory/scratch 원본 Access descriptor bytes 저장, finally에서 SetSecurityDescriptorBinaryForm(..., AccessControlSections.Access)로 명시 복원 후 DACL SDDL readback 확인. 기존 revoked lifetime은 계속 거부하고 새 exclusive lifetime의 user access 재검증 및 기존 데이터 불변성 검증 유지. 제품 코드/ACL 완화 없음. 수정 head CI 및 실제 보호 VM 미검증, 제품 startupEnabled=false 유지.

- #301 exact head `e779c8a93ddd84dde087cc886a817c9dd519d4f5` CI 46183615053 Windows FAIL: explicit DACL readback mismatch at fixture line 473; source checks/Rust and native first publication PASS. Instead of reapplying old descriptor, change only disposable fixture: require no preexisting explicit deny for fixture SID, add one deny ACE, reload actual ACL in finally, RemoveAccessRuleSpecific for that exact rule, persist, compare complete normalized access rule list and inheritance protection. Verify retired leases remain refused, fresh exclusive user access (library and scratch) succeeds and bytes unchanged. No product ACL changes or relaxed access checks. Revised head CI and actual protected VM unverified; startupEnabled=false.

### P3-02 legacy native replacement boundary experiment (미완료)

- #301 final exact head `e6f1b35bdb10ee382438e0a83a127aff423ff0fc` Windows/Rust CI 46184033011 PASS; ACL denial/restoration fixture passed, no independent review.
- Test-only VEIL_CEF_PROFILE_ACCESS_TEST legacy FileRenameInformation ReplaceIfExists probe uses retained source/data-access directory and existing single-link destination data handle. Test pinned destination refusal, authority loss, linked/busy target refusal and isolated unpinned replacement success. Releasing the destination handle creates an identity-to-rename race; the controlled success case is deliberately NOT a product publication implementation. No POSIX sharing override, no path fallback, no broker call. Microsoft reference https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information . Next assess a race-safe namespace/immutable generation strategy before connecting writer; prove user-token and retained broker/runtime authority and actual protected VM. New CI/review pending; startupEnabled=false.

### P3-02 immutable generation namespace and no-overwrite experiment (미완료)

- #302 exact head `5dbd706373bd0a1b10dd2f47085a5d4ef8db2af7` Windows/Rust CI 46184524319 PASS, no independent review. Legacy pinned target refusal and controlled unpinned replacement pass; no production authority.
- Introduce prospective pure broker catalog: canonical library-<19 ASCII decimal>.json/.stage, bounded 1..1024, complete contiguous committed names, explicit empty initialization, independently trusted minimum required for rollback detection, single pending next stage blocks further allocation; no pruning, rollover, or auto recovery. Unknown names and duplicate/gaps fail closed. Separate test-only native generation append uses no-overwrite source handle and fixed derived name, verifies prior pinned generation does not block next publication, revocation and competing target collision. No payload verification, authenticated rollback anchor, protected namespace ACL, durable flush, staging ownership, runtime admission, or product integration. Test-only directory uses synthetic status; no change to actual profile layout. Next design authenticated content chain/recovery and retained ACL enforcement; bound requires reviewed compaction. New CI/protected VM/review pending; startupEnabled=false.

### P3-02 authenticated immutable library content model (미완료)

- #303 exact head `b1e2396d08b72dba94b4aaef0bb7a621e2a59b55` Windows/Rust CI 46184985128 PASS, independent review absent.
- Pure CefLibraryGenerationChain: HMAC-SHA256 transcript domain/version, store GUID, LE generation, previous 32-byte tag, length and exact payload; constant-time tag comparisons and detached copies, temporary transcript/payload zeroing. Verify contiguous committed prefix against independently supplied anchor generation/tag; valid unanchored suffix or pending stage requires recovery (no replay, no anchor update). 4 MiB per payload, 64 MiB total verification and catalog 1024 generations are provisional fail-closed test bounds, not production quotas. Synthetic tests for payload/tag/previous-link tampering, missing/reordered records, wrong key/store, alternate authenticated fork, rollback and pending recovery. This is not a disk envelope, key management, rollback anchor durability, or runtime authority; same-profile key/anchor protection, staged file ownership, durable publication, readback, recovery/compaction and real protected VM remain open. No product caller or startup activation. New CI/review pending; startupEnabled=false.

### P3-02 authenticated generation JSON envelope (미완료)

- #304 exact head `ad915d2327b61b630f69d3b867245fc03c1e2b01` Windows/Rust CI 46185429068 PASS; independent review absent.
- New prospective v1 UTF-8 JSON envelope fixed field order (version, store, generation, previous, payload, tag), bounded encoded input, strict exact schema, canonical base64, no duplicate/unknown/escaped field names or trailing JSON values; decode requires caller-supplied expected store/generation/previous tag and HMAC before returning bytes. Existing Seal now checks limits before allocation. Synthetic roundtrip, deterministic encoding, all truncated prefixes, malformed schema/base64, wrong context, tampering and oversized payload tests. No filesystem writer, schema migration, trusted anchor advancement or real key management. Envelope contains base64 plaintext payload, NOT encryption; must stay inside independently verified protected storage. Callers must own/clear returned buffers and supply immutable input; new CI/review/protected VM pending. startupEnabled=false.

### P3-02 profile-scoped in-memory library key custody (미완료)

- #305 exact head `6b8eb1a35ecd6ced60bdd0dc0b8698a687f68516` Windows/Rust CI 46185876690 PASS; independent review absent.
- Prospective CefLibraryKeyLease derives dedicated HMAC key from independently supplied high-entropy 32-byte root with standard .NET HKDF-SHA256, store GUID salt and fixed purpose info. Private typed encode/decode only, no raw derived key export, synchronous authority before/after crypto, monitor serialization/reentry refusal, irreversible revoke latch, owned key zeroing and rejected result buffer clearing. Synthetic same-store/wrong-store, raw-root refusal, revoked/exception/reentry and post-crypto loss tests. Authority callback must not wait on other operations/disposal. Already returned buffers cannot be revoked; managed/native crypto memory, paging/dumps and administrator access are not fully protected by zeroing. Real root generation/provisioning/storage, authenticated store identity, durable independent anchor, broker gate/lease wiring, actual protected VM, recovery and compaction remain open. No IPC or production caller. New CI/review pending, startupEnabled=false.

### P3-02 Windows account-scoped DPAPI root protection experiment (미완료)

- #306 exact head `b4541139ddbe00c0dba4e82c45ce09bff63bc45d` Windows/Rust CI 46186326606 PASS; independent review absent.
- Windows test project only: random 32-byte root, DPAPI current process account scope with UI forbidden, store GUID and purpose entropy, no impersonation, no machine-wide option or fallback; bounded protected blob and exact root size, unmanaged plaintext cleared before LocalFree, managed root cleared after HKDF lease acquisition. Explicit creation separate from Open. Disposable fixture persists only DPAPI blob via CreateNew + Flush(true), reopens and verifies authenticated data, refuses wrong store/truncation/missing/oversize/independent root/impersonation/revoked authority, asserts failed opens leave blob unchanged. Reference https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata . DPAPI does not establish ACLs or prevent rollback, and the fixture runs under runner account, not the installed service. No real root provisioning, durable independent anchor, product writer or IPC. Actual service account identity/profile loading, administrator-only storage ACL/retained handle, explicit enrollment and recovery, lock and real protected VM remain required. New CI/review pending; startupEnabled=false.

### P3-02 retained protected root file ACL fixture (미완료)

- #307 exact head `151eede5b943d5be081cc769e2206245dfcf95a2` Windows/Rust CI 46186742421 PASS; independent review absent.
- Test project only: strict protected owner/DACL policy for SYSTEM/Administrators full access (fixture-only explicit runner SID allowance), handle-based GetSecurityInfo owner/DACL, canonical local directory and single-link no-reparse file, OPEN_EXISTING no delete/write sharing on root file, bounded exact read and retained ACL/authority recheck through DPAPI key lease. Disposable tests for strict descriptor refusal, missing/hard-linked file, write/rename contention, ACL change retiring derived key and fresh reopen after restoring fixture-only rule. No installation changes. Fixture uses runner SID allowance and does not prove installed service account, full ancestor custody, actual non-admin account denial, durable rollback anchor or atomic enrollment; root file lease must outlive key and be disposed after key. No production caller or writer. New CI/review/protected VM pending, startupEnabled=false.

### P3-02 independent anchor record and transition model (미완료)

- #308 exact head `376264e6a22c41d7e1c8f7581c12920de13ba214` Windows/Rust CI 46187231060 PASS; independent review absent.
- Prospective fixed 92-byte v1 anchor binds store GUID, SHA-256 of exact protected root blob, generation and 32-byte tag. Explicit genesis only, immutable detached record, immediate successor and identical store/root binding. Key lease proposes candidate only after authenticating next envelope with expected prior tag and live authority, clears decoded payload. Caller must independently require root binding and read from retained durably published file; candidate is not a commit permit. Readback classifier distinguishes exact old, exact candidate, and missing/fork/other recovery-required state; no blind reset/rollback/retry, no storage writes. Synthetic malformed record, root mismatch, rollback, skipped generation, tamper, fork and revocation tests. Real independent admin-only durable anchor store, root binding and enrollment transaction, service identity, serialization, flush, recovery/compaction, review and protected VM still open. No product caller. startupEnabled=false.

### P3-02 disposable Windows registry anchor persistence experiment (미완료)

- #309 exact head `29870e2796a05fb65c7a4f11df4c5b82dd37496b` Windows/Rust CI 46187635352 PASS; independent review absent.
- Test-only unique HKCU Software fixture leaf, explicit create-new disposition and genesis only, fixed binary anchor value, bounded RegQueryValueExW read, retained/fresh readback, RegFlushKey, immediate successor/current authority and exact expected comparison. Stale or ambiguous state retires writer, simulated failure before/after flush never reports success, no blind retry. Fixture cleanup is explicit and scoped to its own disposable leaf. This is NOT installed HKLM administrator-only storage or a hardware rollback counter; fixture monitor is instance-local, no cross-process writer exclusion or strict registry ACL, actual crash/power-loss/reboot durability not proven. Next require independently registered protected HKLM namespace, ACL/identity, cross-process serialization, root binding and staged publication/readback under real broker gate; recovery/compaction and protected VM pending. No production caller; startupEnabled=false. New CI/review pending.

### P3-02 local-session cross-process anchor writer exclusion experiment (미완료)

- #310 exact head `fbc1ce280872fd573ca85061b60f9238549bb403` Windows/Rust CI 46188059393 PASS; independent review absent.
- Disposable registry fixture retains unique local-session named mutex, create-new refusal on collision, explicit runner/SYSTEM/Administrators DACL and owner checked before/after wait. Nonblocking cooperative contention refuses write; abandoned acquisition releases ownership then fails closed, retiring registry writer. Actual child apphost test holds mutex until clean exit or forced termination while parent retains handle; check original bytes during contention, success after clean release and no retry after abandonment. Only same-session cooperative writers, no protection against noncooperating registry modifications; abandoned state is not durable across all handle closure. Real machine-wide protected writer, registered HKLM ACL/identity, crash recovery and cross-store durable transaction remain open. New CI/review/protected VM pending; no product caller, startupEnabled=false.

### P3-02 prospective protected HKLM anchor reader (미완료)

- #311 exact head `0541919fbdc662219582e5b6cede61c6524677f9` Windows/Rust CI 46188515674 PASS; independent review absent.
- Disconnected read-only native x64 HKLM64 SOFTWARE/VEIL.CefLibraryAnchors/<trusted-store-GUID-N>, no caller-controlled path, no links, no HKCU fallback, strict SYSTEM/Administrators owner + protected explicit full-access-only DACL on container and leaf, bounded exact REG_BINARY record, root binding and double independent read. No enrollment/writer/IPC. Test-only conditional HKCU reader with explicit runner SID verifies real disposable registry ACL/layout, wrong store/root, missing/oversize and ACL changes; strict descriptors tested separately. No actual HKLM provisioning, service identity or standard-user denial test; parent SOFTWARE trust and installed configuration, machine-wide writer serialization, durable commit/recovery and protected VM remain required. No claim of administrator-resistant rollback. New CI/review pending, startupEnabled=false.

- #312 initial head `28ba0777377165fe6ff98fc4858d605ec3fa1fd8` Windows CI 46188931473 failed in ACL fixture DeleteSubKeyTree (UnauthorizedAccessException); Rust PASS and earlier DPAPI/registry/mutex fixtures PASS. Cleanup may have masked an earlier error. Repair same PR: explicit native create-new with protected descriptor and full-control 64-bit handle, native DACL-only protected update, delete only known created leaf/container, preserve both trial and cleanup exceptions. No change to production reader or ACL policy. Revised CI pending.

### P3-02 disconnected protected existing-anchor writer (미완료)

- #312 repaired exact head `5f26560e5be2566af3930573c10efbd1fa849d57` Windows/Rust CI 46189318912 PASS; independent review absent.
- Add existing-only HKLM64 writer partial, no enrollment/reset/delete. Non-impersonated SYSTEM/elevated admin, distinct machine-wide mutex via existing strict owner/DACL lock, exact expected independently read root-bound anchor, authenticated next envelope via key lease, existing leaf minimal set-value handle, retained exact value and ACL recheck, RegFlushKey and fresh readback. Uncertain failures return RecoveryRequired; caller must stop/reconcile, not retry. Test-only HKCU path uses same write core in serial fixture; verifies denied/unauthenticated/stale/ACL refusal, valid update and simulated interruption. Global mutex and actual installed HKLM/service identity not exercised by this fixture. No proof of durable generation origin, root lease binding, actual power-loss atomicity or integrated broker gate; caller must retain authenticated published file and serialize revocation. No production caller. Explicit enrollment, recovery, cross-store transaction and protected VM remain open. New CI/review pending; startupEnabled=false.

### P3-02 disconnected explicit anchor enrollment (미완료)

- #313 exact head `a8a9bf07d9bb19ece219aa5a92ff16e34c5c7662` Windows/Rust CI 46189804041 PASS; independent review absent.
- Existing protected HKLM64 container only, same machine-wide writer mutex and non-impersonated admin/SYSTEM identity. Explicit trusted fresh-authority callback and independently expected SHA-256 protected-root digest, native missing-only leaf creation with protected descriptor and create disposition, genesis flush and fresh readback. Missing container, existing/partial leaf, denied authority and ambiguous failure never reset or delete. Disposable HKCU fixture checks digest, revocation, successful enrollment, duplicate refusal and interrupted empty leaf preservation. No installed caller, actual proof of fresh registration/empty generation namespace or protected root provisioning; callback and digest must come from independent trusted evidence, never request input. Container provisioning, real service identity and cross-store commit/recovery remain open. New CI/review pending; startupEnabled=false.

- #314 initial head `73fd05398c6212640b70e0a4a10221ed5e788fd4` Windows CI 46190234903 failed compilation of new test block (CS0136 for identity/id/child); broker CefDiagnostic build succeeded, Rust PASS. Repair same PR: rename enrollment-local identity, store ID parameter/iteration variable and registry leaf to unique names, add targeted source regression. No change to enrollment implementation or protection policy. Revised CI pending.

- #314 repaired head `5084357718284881b831ea14cb5b30aa42ee22b5`: CI 46190628567 Rust PASS; Windows compile progressed to runtime, DPAPI/root ACL fixtures PASS; pre-existing abandonment regression failed at combined outcome/byte assertion, cause not distinguishable from log. Repair same PR: dedicated forced-exit child never returns via stdin EOF; explicit ready flush, nonzero termination assertion, bounded 5-second native mutex wait only after confirmed child exit, default nonblocking unchanged, independently assert preserved anchor bytes and exact RecoveryRequired result with outcome diagnostic. No weakened acceptance or production changes. Revised CI pending; actual abandonment delivery and enrollment execution not yet verified.

### P3-02 enrollment interruption and non-reset regression (미완료)

- #314 exact head `de8030269bfb169dbcd241f94739ddedbe14d689` Windows/Rust workflow [46191098939](https://github.com/tharu8813/VEIL-Project/actions/runs/46191098939) PASS; independent review absent.
- Extend disposable HKCU enrollment tests: revoke fresh authority after native create-only leaf creation, inject errors immediately after value write and after successful RegFlushKey. Preserve partial empty leaf or observed exact genesis; subsequent enrollment must refuse and never overwrite. Fault switches default false and installed entry hardcodes false. Source contracts updated; no installed caller, no change to startup or protection policy. Observed registry bytes after a synthetic exception are not reboot/power-loss durability evidence. New CI/review NOT RUN at implementation; protected VM, trusted fresh-store/root provisioning and cross-store recovery remain open. startupEnabled=false.

### P3-02 read-only authenticated cross-store recovery observation (미완료)

- #315 exact head `0b093d86b4d35b0414777d4d275ed24886f567be` Windows/Rust CI [46218758181](https://github.com/tharu8813/VEIL-Project/actions/runs/46218758181) PASS; independent review absent.
- Add typed key-lease inspection of canonical generation names against the independently supplied root-bound anchor, authenticate each bounded committed envelope in sequence, require exact anchored tag, clear owned input and decoded payload buffers, recheck authority around reads and final return. Counts only; distinguish anchored chain, pending stage, unanchored suffix and combined evidence; never read partial stage, replay, reset or advance anchor. Missing/forged/rollback/root-mismatch/revoked state refuses. Synthetic tests and source contracts; no actual retained-file or registry reader integration, snapshot stability or root/key binding proof, recovery journal, startup, service or protected VM. Caller must independently establish same root/key, retained identities and broker-gate serialization. New CI/review pending; startupEnabled=false.

### P3-02 disconnected cross-store commit transaction (미완료)

- #316 exact head `1eb6f08fa386f5325760aaddb59ea6f614224b79` Windows/core CI [46219249234](https://github.com/tharu8813/VEIL-Project/actions/runs/46219249234) PASS; independent review absent.
- One-shot synchronous coordinator with independent anchor and authenticated chain preflight, cumulative payload bound, create-new flushed stage, no-overwrite publication contract, exact authenticated published readback, expected anchor recheck and flushed successor receipt plus independent readback. Any uncertain state requires recovery and revokes the key; no delete, retry, reset or rollback. Confirmed commit not reinterpreted by later revocation. Synthetic callback storage tests and source contracts; no actual filesystem/registry adapter or broker-gate caller, no durability proof, no installed root provisioning or recovery action. New CI/review pending; startupEnabled=false.

### P3-02 disposable Windows cross-store commit experiment (미완료)

- #317 exact head `a5c1d2ea4e12a3633ac3fe734607fa36baf516ea` Windows/core CI [46219920496](https://github.com/tharu8813/VEIL-Project/actions/runs/46219920496) PASS; independent review absent.
- Test-only adapter in a unique temporary directory and protected disposable HKCU ACL fixture, real create-new/Flush(true)/no-overwrite move/readback and existing registry enrollment/advance core. Six scenarios: clean two-generation append, interrupted stage, authority refusal after stage, interrupted publication, anchor refusal, interrupted anchor value write. Reopen with independent key lease and fresh anchor; distinguish pending stage, unanchored suffix and observed consistent chain after ambiguous write. Never reinterpret that observation as successful original commit or permission to retry. Fixed-name test cleanup only. Path-based cooperative fixture is not retained-handle production storage, independently protected root, actual HKLM/service or power-loss durability. New Windows CI/review pending; real protected VM, retained namespace and broker-gate integration remain open. startupEnabled=false.

### P3-02 retained committed-generation recovery snapshot (미완료)

- #318 exact head `a9d1ef53cd0b2fc9e9fcda4d50eca4b3e783d5c8` Windows/core CI [46220546734](https://github.com/tharu8813/VEIL-Project/actions/runs/46220546734) PASS; independent review absent.
- Disconnected read-only snapshot retains directory and all committed data-read handles without write/delete sharing; no-follow leaf open, single-link, DOS/volume GUID and fresh file identity recheck, bounded canonical namespace and authenticated read with pre/post checks. Pending stage observed by name only. Namespace or authority failure retires snapshot and revokes key. Windows disposable reopen test uses snapshot, checks write/delete denial, busy pending stage, multiple generations, namespace mutation, no revival and hardlink refusal. Still no installed ancestor/profile custody binding, directory-relative stage creation, protected root or broker serialization, actual BitLocker/VM or power-loss proof. New CI/review pending; startupEnabled=false.
- #319 initial head `997c2d8a038791f18a258ca2ff5d3744567639e6` CI [46221120238](https://github.com/tharu8813/VEIL-Project/actions/runs/46221120238) failed with CS0841 in CefProcessBindingCheck/Program.cs: fixtureVolume and fixtureStatus were referenced before declaration. Rust and ordinary/diagnostic broker builds passed. Move the fixture call after both initializers and the diagnostic-wire-only exit; pin ordering and single invocation in source checks. Full corrected Windows CI pending; no test bypass in ordinary execution.

### P3-02 retained source-handle write/publication experiment (미완료)

- #319 corrected exact head `e27a3636a7113b8cab3a354e675879f8145ba16b` Windows/core CI [46221376214](https://github.com/tharu8813/VEIL-Project/actions/runs/46221376214) PASS; independent review absent.
- Test-only native x64 stage uses canonical path CREATE_NEW with no sharing, read/write/delete rights, retained directory and regular single-link identity checks; write/flush, same-handle no-overwrite native rename, flush and bounded readback, source remains open through registry update. Refuse repeated publication, collisions and revocation; preserve partial evidence. Windows cross-store fixture uses retained stage for both generations; additional collision, duplicate stage and terminal revocation tests. Prior committed read handles are not retained throughout write transaction yet. Path-based initial create, complete ancestor custody, actual installed adapter/gate, protected root, directory metadata durability and BitLocker VM remain unproven. New CI/review pending; startupEnabled=false.

### P3-02 retained committed prefix throughout append (미완료)

- #320 exact head `ab3c8489da520ff95f9aa365339f64fd47ae295f` Windows/core CI [46222524813](https://github.com/tharu8813/VEIL-Project/actions/runs/46222524813) PASS; independent review absent.
- Test-only append adapter pins all original committed file handles and directory before authenticated preflight, reads old generations from retained handles, allows exactly one phase-specific stage/final name, rechecks old identity and namespace through native publication and registry update. Both old/new handles remain held until transaction returns. Tests exercise competing write/delete denial on existing files during append, unexpected extra stage after publication, recovery/key revocation and unchanged anchor/evidence. No product caller, relative creation, actual registered ancestor/user-token binding, protected root or broker gate, installed HKLM/BitLocker or power-loss proof. New CI/review pending; startupEnabled=false.

### P3-02 directory-handle-relative stage creation and publication (미완료)

- #321 exact head `07df91de745d981693f435f06dfa97d5f76cb43b` Windows/core CI [46224690368](https://github.com/tharu8813/VEIL-Project/actions/runs/46224690368) PASS; independent review absent.
- Test-only x64 stage now opens and retains a verified directory data-access handle, creates canonical relative name using NtCreateFile FILE_CREATE, no sharing, no reparse traversal, non-directory and synchronous flags; validates FILE_CREATED receipt. Native rename binds RootDirectory to same retained handle, no overwrite or absolute-path fallback. Same source handle write/flush/readback and old-prefix retention unchanged. Tests include closed existing stage, directory collision, initial authority refusal, prior collision/revocation and cross-store cases. Initial directory acquisition remains path-based; no production ancestor/user-token/registered profile binding, real root or broker gate, installed HKLM/BitLocker or power-loss proof. New CI/review pending; startupEnabled=false.

### P3-02 fixed registered profile recovery and user-access bridge (미완료)

- #322 exact head `b3eb08ad543a0de7f0e11e5afdb39a1b6c16141d` Windows/core CI [46225172613](https://github.com/tharu8813/VEIL-Project/actions/runs/46225172613) PASS; independent review absent.
- Add fixed existing cef/library-generations namespace, exclusive profile ownership and retained snapshot binding; read-only user-token access probes compare exact directory/file identities, no backend calls inside impersonation. One observation per access check; failures retire owner and key. Disconnected registered-profile bridge uses retained launch token with identity checks before/after. Disposable Windows cases: missing namespace refusal, no exclusive lock, authenticated recovery, repeated unverified observation, file/directory ACL denial and restored fresh lifetime; opt-in standard-user token path. No installed registration execution, namespace provisioning, actual write connection or gate/root custody, HKLM/BitLocker/power-loss evidence. New CI/review pending; startupEnabled=false.
- #323 initial head `e3fc5b8c19d4cce7bd239dbcd65800a17ea124a9`: Windows/core CI [46225694715](https://github.com/tharu8813/VEIL-Project/actions/runs/46225694715) failed at diagnostic fixture compilation with CS0136 (nested `originalAcl` declaration conflicts with enclosing scratch ACL variable). Rust, ordinary/diagnostic broker builds and CEF native [46225694721](https://github.com/tharu8813/VEIL-Project/actions/runs/46225694721) passed. Rename only the recovery-local variable and its deny/restore references; no ACL test or policy removed. Corrected CI pending.

### P3-02 profile-bound user append experiment (미완료)

- #323 corrected exact head `4aa9f444f2cdd5765757a9efa67bd85926634f32` Windows/core [46226171600](https://github.com/tharu8813/VEIL-Project/actions/runs/46226171600) and native x64 [46226171592](https://github.com/tharu8813/VEIL-Project/actions/runs/46226171592) PASS; independent review absent.
- Test-only exclusive profile append lifetime pins fixed generation namespace, verifies existing file read and directory add/delete-child rights under fixture user token, rechecks ancestors/lock/volume/authority across transaction. Native directory access, create and rename use same user impersonation; backend status and registry operations remain outside. No general subtree walker during exclusive stage custody. Disposable profile + HKCU anchor matrix denies create ACL without mutation or lifetime revival, commits with restored fresh authority and authenticates on independent reopen. Actual installed retained launch-token write bridge, provisioned root/anchor, serialized broker operation, user identity revocation handling, BitLocker and durability remain open. New CI/review pending; startupEnabled=false.

### P3-02 serialized library commit coordinator (미완료)

- #324 exact head `3f55bc777e4db77623b4b86bbd84fa07797a78f5` Windows/core [46226780611](https://github.com/tharu8813/VEIL-Project/actions/runs/46226780611) PASS; independent review absent.
- Disconnected coordinator accepts existing CefBrokerOperationGate; synchronous operation-local custody acquired and released inside the gate, cancellation/authority checked after queue acquisition and through transaction, exact committed receipt not downgraded by later cancellation, uncertain receipt or thrown callback quarantines this coordinator and revokes key. No reuse/reset. Portable regression matrix tests queued cancellation/revocation, simultaneous appends, cancellation at stage vs after anchor receipt, fresh key refusal on quarantined lifetime and gate release. Disposable Windows profile append now uses the coordinator; installed Broker.cs still has no caller. Actual installed root/anchor/token ownership, gate lifecycle binding, recovery policy, BitLocker and durability evidence remain open. New CI/review pending; startupEnabled=false.

### P3-02 broker owner-bound dormant commit coordinator (미완료)

- #325 exact head `4e6a566e5e8477445b3131580b4927332da5f7f2` Windows/core [46227225532](https://github.com/tharu8813/VEIL-Project/actions/runs/46227225532) PASS; independent review absent.
- Broker creates a dormant coordinator only after a verified unlock, binding the existing serial gate and exact authenticated owner/unlock generation. ClearAuthenticatedOwner retires and drops the coordinator before cleanup on lock/detach/session revocation/owner failure. Queued operations on an old coordinator are refused, owner loss during staging preserves evidence, supplied keys are revoked on retirement, no lifetime revival or reentrant revocation bypass. No installed commit invocation or persisted key custody yet; a new unlock is NOT permission to clear on-disk recovery evidence. Real protected root/anchor provisioning, native installed adapter, independent recovery policy and BitLocker/power-loss evidence remain open. New CI/review pending; startupEnabled=false.

### P3-02 existing service root and independent anchor lease (미완료)

- #326 exact head `7f29f08bb7f0c69059758a5d6ea395dcd74f2da8` Windows/core [46227798006](https://github.com/tharu8813/VEIL-Project/actions/runs/46227798006) PASS; independent review absent.
- Disconnected installed-reader entry requires non-impersonated LocalSystem and exact installed broker image. Fixed ProgramData/VEIL/library-roots/{store:N}/root.dpapi; retains non-root ancestor directories and root file, verifies protected store and parent DACL, no write/delete sharing on root file, bounded DPAPI blob and root digest against independent HKLM anchor before user-scope unprotect and after. Derived key is owned/revoked by lease, plaintext cleared, no create/reset/fallback. Shared reader runs with disposable account/path/HKCU anchor inputs only under test symbol; tests include wrong anchor, impersonation, installed refusal, fresh anchor observation and revocation/disposal. Store ID still requires independent trusted provisioning/registration; no installed caller, real service DPAPI enrollment/ACL validation, protected profile adapter, persistent recovery policy or BitLocker/power-loss evidence. New CI/review pending; startupEnabled=false.

### P3-02 explicit cross-store enrollment transaction (미완료)

- #327 exact head `addffb5d23e85af336f903d1801acd77cf50976a` Windows/core [46228377472](https://github.com/tharu8813/VEIL-Project/actions/runs/46228377472) PASS; independent review absent.
- Disconnected one-shot enrollment checks independent freshness and absence of root, anchor and generations before generating DPAPI blob; retains create-new root, flushes and verifies exact readback/digest, enrolls genesis with retained root and empty generation namespace checks, verifies independent final receipt. Existing or ambiguous evidence requires recovery, never reset/delete/retry. Disposable Windows matrix with ACL at root file creation, actual DPAPI and HKCU tests denial/existing evidence/root-write/revocation/tampered readback/registry-create-write-flush interruption and independently reopened root. No installed service enrollment caller, independent store registration, native protected directory provisioning/custody, actual LocalSystem DPAPI provisioning or BitLocker/power-loss proof. New CI/review pending; startupEnabled=false.

### P3-02 independent registered store identity and enrollment preflight (미완료)

- #328 exact head `aded43283f2c5708b51a8fc7018d58047f2498ad` Windows/core [46228978669](https://github.com/tharu8813/VEIL-Project/actions/runs/46228978669) PASS; independent review absent.
- Fixed administrator-controlled `ProgramData/VEIL/library-registration.json` read-only schema v1 (`version`, canonical nonempty `storeId` N GUID, `volumeId`, `volumeGuid`, `profilePath`); validates exact retained client/profile and volume identity, no alternate path or freshness input, LocalSystem installed image only, bounded pinned registration/ACL/file identity checks. Retained registered profile bridges to existing protected root reader; missing/malformed registration is not permission to create. Negative-only fresh namespace preflight pins existing generation directory under exclusive profile and refuses legacy library files or any generation evidence, even after evidence is removed from retired lifetime. Pure parser and disposable profile tests. No registration creation, installed enrollment caller, independently proven historical freshness, native create-only provisioning or actual BitLocker/LocalSystem validation. New CI/review pending; startupEnabled=false.

### P3-02 explicit installer library preparation (미완료)

- #329 exact head `8ecd2f78478ae98faccaaff277d5769687317a53` Windows/core [46229553941](https://github.com/tharu8813/VEIL-Project/actions/runs/46229553941) PASS; independent review absent.
- Optional `-PrepareCefLibrary` on fresh package/broker install only; ordinary install/update does not initialize CEF storage. Creates fixed administrator-only ProgramData/VEIL/library-roots and store-ID directory using native create-only security descriptors, an empty HKLM64 SOFTWARE/VEIL.CefLibraryAnchors container (native create disposition and flush), then v1 library-registration.json with creation ACL, flush/readback. Refuses existing/partial evidence, preserves all files on attempted preparation failure; legacy removal preserves ProgramData when library evidence exists. No key creation, anchor leaf, generation-directory creation, actual CEF activation or historical freshness proof. Static and pure PowerShell schema/ACL checks; actual installer opt-in path and LocalSystem/BitLocker/power-loss evidence NOT RUN. New CI/review pending; startupEnabled=false. Next: explicit independently authorized enrollment under retained protected profile, then installed read/write adapter.

### P3-02 explicit service-account root enrollment adapter (미완료)

- #330 exact head `506b1dce59f2c25c63f7d64ef1f60b690c1621c1` Windows/core [46230108552](https://github.com/tharu8813/VEIL-Project/actions/runs/46230108552) PASS; independent review absent.
- Separate installed enrollment adapter requires non-impersonated installed LocalSystem, explicit independent historical freshness callback, registered profile exclusive ownership and repeat empty-library checks. Native HKLM64 anchor presence distinguishes only ERROR_FILE_NOT_FOUND and refuses unrelated/ambiguous container state; root ancestors retained, strict parent/store ACL, create-new root with final ACL, actual user-scope DPAPI protect/unprotect roundtrip, zero plaintext, flush/readback, existing one-shot registry genesis transaction. No auto-enrollment/reset/delete. Shared disposable Windows adapter cases cover success, denied freshness, existing root/anchor, revocation immediately after root create and independent reopen. Internal entry linked to registered profile, **no installed Broker.cs or IPC caller**; historical freshness provider and full gate integration not implemented. Actual LocalSystem provisioning, relative create and complete directory custody proof, BitLocker/VM and power-loss verification remain open. New CI/review pending; startupEnabled=false.

### P3-02 broker owner-gated explicit enrollment entry (미완료)

- #331 exact head `e48b372c085b22520b3a820625712cddb8b7a5f2` Windows/core [46230687868](https://github.com/tharu8813/VEIL-Project/actions/runs/46230687868) PASS; independent review absent.
- Dormant private Broker.cs enrollment entry obtains existing serial gate, refuses stale/busy/development owner, binds one-shot coordinator to authenticated generation, retains verified launch token and registered exclusive profile within gate, rechecks independent historical freshness and token/owner state through enrollment. ClearAuthenticatedOwner retires coordinator; uncertain receipt retires owner; no automatic retry or downgrade of exact receipt. Portable cases cover queued cancellation/retirement, missing freshness, concurrent duplicate, mid-operation revocation, late cancellation, reentrant retirement and thrown callback quarantine. No IPC/unlock invocation, independent historical freshness provider or generation directory provisioning yet. Actual installed enrollment, relative root create/custody, real BitLocker/LocalSystem and power-loss evidence remain open. New CI/review pending; startupEnabled=false.
- #332 initial head `ebd51b87dafa1091c74e11fc8154ce24d5f66f85`: Windows/core [46231255521](https://github.com/tharu8813/VEIL-Project/actions/runs/46231255521) failed the local-write source contract (199 passed, one failed: historical global prohibition of `LaunchTokenLease` in Broker.cs). Debug/Release, diagnostic builds, installer checks and Rust passed; downstream runtime tests skipped. Correct the contract to permit exactly the retained-owner acquisition in the dormant private serialized enrollment entry, disallow every other reference and raw `DuplicateTokenEx`, and require no invocation of the entry. No production code, token privileges or activation settings changed. Corrected CI pending.

### P3-02 independent fresh-store approval and one-shot claim (미완료)

- #332 corrected exact head `3958a4f96f5ebe9d4bee441c025e5977271c7f1c` Windows/core [46231509617](https://github.com/tharu8813/VEIL-Project/actions/runs/46231509617) PASS; independent review absent.
- Explicit enrollment additionally requires fixed administrator-protected `library-enrollment.approval` record (VEILNEW1, 16-byte store GUID, SHA-256 of exact registration, nonzero SHA-256 of independently reviewed historical-freshness evidence). The digest is a binding, NOT proof of history by itself. LocalSystem installed-only reader pins approval and creates a strict-ACL `library-enrollment.claim` (VEILUSE1 + SHA-256 of approval) with CREATE_NEW, flush and retained readback before root creation. Even a partial claim blocks a new attempt; no delete/reset/retry. Existing installer preparation/removal protects both evidence files. Disposable fixture tests missing/invalid approval, mismatched registration/store, denied authority, partial claim, revoked authority after claim, independent retry refusal. No approved evidence producer or verification of real historical facts, no generation-directory provisioning, no installed IPC/unlock caller, actual LocalSystem/BitLocker or crash/power-loss proof. Administrators/SYSTEM trusted; not hardware anti-rollback. New CI/review pending; startupEnabled=false.

### P3-02 explicit independently reviewed approval issuance (미완료)

- #333 exact head `ba19cd20e86e1b7fded63f15ec16c507764d11fe` Windows/core [46232057723](https://github.com/tharu8813/VEIL-Project/actions/runs/46232057723) PASS; independent review absent.
- Separate administrator-only `scripts/approve-cef-library-enrollment.ps1` requires stopped/disabled registered LocalSystem broker, detached registered VHDX, exact canonical installer registration, empty protected root/anchor container and no prior approval/claim. Retains read handles to registration/config/image/review/signature, hashes full detached image; verifies detached CMS with one independently supplied trusted reviewer certificate thumbprint, SHA-256 and certificate chain. Creates only the existing 88-byte approval format, final ACL at CREATE_NEW, flush/readback. No self-signing, automatic issuance, service/volume mutation or key enrollment. Synthetic CMS checks verify binding and tamper refusal; trust-chain bypass is test-only with ephemeral cert. No real independent historical review supplied, no installed execution, generation namespace provisioning or broker invocation. A signature attests reviewer judgment, not proof of no historical data; image hash at issuance alone does not prove unchanged history at enrollment. Actual LocalSystem/BitLocker and crash/power-loss validation open; startupEnabled=false.

### P3-02 explicit protected generation namespace provisioning (미완료)

- #334 exact head `5f403abb095cbfdef4016266a9de9201d495adeb` Windows/core [46232684257](https://github.com/tharu8813/VEIL-Project/actions/runs/46232684257) PASS; independent review absent.
- Fixed `cef/library-generations` native relative FILE_CREATE only under a verified impersonation token, retained parent identity and volume, inherited ACL (no privilege bypass), no reparse traversal or existing-directory acceptance. Exclusive profile retains new child handle and checks user append rights and empty namespace; existing legacy data, missing approval, wrong owner/access or later authority loss retires the lifetime without deleting evidence. Registered-profile and launch-token bridges are dormant: actual approval claim must span namespace provisioning and enrollment before connecting the Broker.cs caller. Synthetic Windows fixtures check denied approval/ownership/create rights, legacy evidence, no delete sharing and duplicate creation refusal. No installed invocation, historical evidence continuity or actual BitLocker/LocalSystem/power-loss validation yet. New CI/review pending; startupEnabled=false.
- #335 initial head `4727551fac8ac70cdd7ca6b7805f2716f70a25ba`: Windows/core [46233337585](https://github.com/tharu8813/VEIL-Project/actions/runs/46233337585) failed local-write source contract (201 passed, one failed). Historical exact validation sequence omitted the newly retained `provisionedLibrary?.RequireCurrent(readStatus)` check. Require that check in the existing ordered assertion, retaining ancestor, lock, log, subtree and authority checks. Debug/Release, installer and Rust checks passed; subsequent Windows runtime fixtures were skipped. No product code or activation change; corrected full CI pending.
- #335 corrected-source head `3cf589b359c0de1fe995dad80eea3f5d5cefc3c6`: Windows/core [46233700571](https://github.com/tharu8813/VEIL-Project/actions/runs/46233700571) passed source checks and portable tests but failed actual synthetic Windows directory deletion refusal (`Program.cs:1247`). The new native directory handle requested only READ_ATTRIBUTES | SYNCHRONIZE (0x00100080), which does not establish data read sharing protection. Request FILE_LIST_DIRECTORY as well (0x00100081) at the same relative FILE_CREATE call, still omit FILE_SHARE_DELETE, retain the original handle, and preserve user impersonation and ACL checks. Keep deletion refusal, add rename refusal while held and successful rename after disposal. Existing metadata-only directory pins are not claimed to guarantee delete sharing; broader custody review remains open. Rust passed; corrected Windows runtime CI pending. No activation or installed invocation change.

### P3-02 integrated explicit initialization custody (미완료)

- #335 corrected exact head `8095fd612b675eb6a50cc03fcf74f8b5d51dad63` Windows/core [46234114500](https://github.com/tharu8813/VEIL-Project/actions/runs/46234114500) PASS; independent review absent.
- One initialization transaction requires existing trusted registration, live owner/token and independent historical-freshness callback. Negative-only preflight refuses existing legacy/generation namespace, root and anchor before claiming; repeat preflight under durable approval custody, then create-only user-relative directory, retain child, require empty profile and current approval across DPAPI root/anchor enrollment. Any refusal after claim attempt requires recovery; exact enrollment receipt retained, no automatic retry/reset. Broker's private serialized entry now passes its verified token into integrated flow but still has no caller. Portable 12-case ordering/interruption/retry matrix; existing separate Windows fixtures retained. No actual independently verified historical continuity provider, installed invocation or end-to-end Windows integration/BitLocker/LocalSystem/power-loss proof. Prior source checks updated without broadening IPC/startup authority. New CI/review pending; startupEnabled=false.

### P3-02 integrated Windows initialization fixture (미완료)

- #336 exact head `6498e4f65d9723b9286509060251d41e402f5e65` Windows/core [46237742305](https://github.com/tharu8813/VEIL-Project/actions/runs/46237742305) PASS; independent review absent.
- New disposable Windows fixture runs shared initialization transaction with real approval claim, native relative generation directory creation under user token, DPAPI root and protected HKCU registry genesis, then independent reopen and authenticated empty-library recovery. Ten cases cover success, denied authority, existing legacy/directory/root/anchor, partial claim, authority loss after claim/provision/root; checks persistent evidence and new-lifetime retry refusal. Fixture-only synthetic backend status and independent review; not installed LocalSystem or real BitLocker. No production code or activation changed. Full new CI and review pending. Historical continuity provider, installed invocation, installed commit adapter and power-loss verification remain open; startupEnabled=false.

### P3-02 shared product bound commit adapter (미완료)

- #337 exact head `8dc2ab2415694699f1f02b026fa9f2ca4555464b` Windows/core [46238247588](https://github.com/tharu8813/VEIL-Project/actions/runs/46238247588) PASS; independent review absent.
- Promote previously test-only retained append prefix, stage, and exclusive user access to shared implementation; null user token bypass remains fixture-build only. Recovery snapshot retains actual directory list access with no delete sharing. Bound commit storage uses the root lease's private DPAPI blob/key and exact observed anchor, same retained stage through flush/rename/readback/anchor advancement; installed entry requires LocalSystem and existing HKLM anchor. Shared fixture appends two generations after real disposable initialization and independently authenticates chain. No Broker.cs caller yet: registration's general tree-walk callback must be replaced by a stage-safe registered profile lifetime and verified token/serialized coordinator before installed use. Actual installed LocalSystem/BitLocker, historical evidence continuity, broader ancestor custody and power-loss proof remain open. New CI/review pending; startupEnabled=false.
- #338 initial head `dc9b8f8abb3424a177d899d311dbcfb3e2baf8f4`: Windows/core [46238963256](https://github.com/tharu8813/VEIL-Project/actions/runs/46238963256) failed local-write source checks (204 passed, one failed). The old legacy replacement fixture boundary ended at `StructLayout`, now correctly outside the fixture guard because the interop declarations are shared. Scope the probe to its closing `#endif`, assert the whole method remains test-only with no outside references, retain all native overwrite and refusal assertions. Verified the corrected boundary against exact source. Debug/Release, installer and Rust passed; downstream Windows runtime checks skipped. No product code or activation changed. Corrected CI pending.

### P3-02 private broker existing-store commit entry (미완료)

- #338 corrected exact head `0aa03ccad68e73790d4858022ec404bc18672f60` Windows/core [46239363875](https://github.com/tharu8813/VEIL-Project/actions/runs/46239363875) PASS; independent review absent.
- Private dormant broker entry copies bounded payload, acquires shared serial gate before opening key/profile/token, binds exact authenticated owner and idle state, uses coordinator's gate-owned operation and zeroes payload copy. Registered profile retains both registration files and verifies owner/token; stage-safe authority switches to retained append snapshot, checks legacy evidence and all other subtree entries without reopening exclusive generation stage. Recovery/exception retires owner and quarantines coordinator; exact commit receipt not downgraded by late cancellation. Portable tests cover queued cancellation, revocation, repeat successful commits and recovery latch. No startup, unlock or IPC caller, no installed real LocalSystem/BitLocker, historical continuity, durable recovery quarantine across service restart or power-loss evidence yet. New CI/review pending; startupEnabled=false.

- #339 initial head `1e8d1e87d71d12380a9cb4cf1fdced018de8773e`: [Windows/core CI 46239995305](https://github.com/tharu8813/VEIL-Project/actions/runs/46239995305) failed only at the older chain boundary source assertion (test 163, line 1560); Rust PASS. The new private broker entry references the shared maximum payload constant, not chain/anchor operations. Repair `b515a8a36d9c07b6d742d86a2575627b57684eae` permits exactly one size-guard expression in that exact private entry and continues to reject all other chain/anchor references. No production policy changes. Full repaired-head CI and independent review pending.
- Next durable quarantine increment (not implemented): fixed independently protected per-store record bound to the exact anchor, explicitly provisioned clean state, flush/readback of armed state before any stage mutation, refuse missing/malformed/stale/armed state on every fresh lifetime, exact committed receipt before clean successor, no automatic clearing or recovery from a consistent-looking chain. Cross-process serialization, explicit provisioning, crash/reopen tests and actual installed/power-loss verification required. Keep startupEnabled=false.

### P3-02 anchor-bound recovery journal contract (미완료)

- #339 repaired exact head `6c7bf3af5e2b4fa0511f86b4419341d3271d094d` [Windows/core CI 46240265016](https://github.com/tharu8813/VEIL-Project/actions/runs/46240265016) PASS; independent review absent.
- Add disconnected fixed-size strict journal record (clean/armed, complete exact anchor identity), existing-only compare/flush/readback adapter contract, one-shot wrapper that arms before underlying commit, refuses missing/malformed/foreign/stale/armed journal, preserves uncertainty and key revocation, and permits clean successor only after exact authenticated commit receipt and independent readback. Distinguish committed-but-recovery-required from refusal; never retry the original request.
- Portable synthetic 16-case tests simulate fresh lifetime from retained bytes, including arm-before/after, false acknowledgement, stage/publication/anchor interruption, late authority loss and final journal write uncertainty. If the arm never became durable, no underlying mutation was attempted; if the exact commit already occurred and clean successor actually persisted despite an acknowledgement failure, a fresh matching clean record may admit a DIFFERENT subsequent operation. No general recovery/reset from a consistent-looking chain. A trusted adapter and cross-process exclusion for the entire attempt remain prerequisites; no physical durability, rollback resistance, installed provisioning, Windows registry implementation, real crash/reboot/BitLocker/LocalSystem proof, IPC/startup caller or independent review yet. New CI pending; startupEnabled=false.

### P3-02 existing protected recovery journal registry adapter (미완료)

- #340 exact head `acc95b36cc27e306c9fe8b233c234332a3417fcf` [Windows/core CI 46242423038](https://github.com/tharu8813/VEIL-Project/actions/runs/46242423038) PASS; independent review absent.
- Add disconnected existing-only HKLM64 journal lease at fixed VEIL.CefLibraryRecoveryJournals/store:N/Journal, non-impersonated LocalSystem only, retained software/container/leaf handles, protected owner/DACL checks, strict value layout, bounded binary parse and root binding. Hold the existing machine-wide anchor writer mutex for the synchronous thread-bound lease, compare retained and fresh readbacks, require exact independently observed anchor before and after allowed clean-to-armed or armed-to-successor transitions, flush and read back, retire on any failure. No create/reset/delete or installed fallback.
- Windows fixture uses disposable HKCU protected keys and real independent fixture anchor; ten cases exercise missing/empty/wrong-type/foreign-root/extra value, authority denial, invalid transition, early clear, injected post-write interruption, and successful reopen/anchor advancement/clean successor. Fixture reopen is not process termination or power-loss evidence; fixture does not acquire the installed global mutex. New CI and independent review pending. Explicit journal provisioning, broker integration including receipt propagation, actual cross-process exclusion and killed-process/reboot/BitLocker/LocalSystem validation remain open. startupEnabled=false.

### P3-02 explicit recovery journal preparation and enrollment (미완료)

- #341 exact head `59780c383c960a12664b332b5a7239b8e4a9c5e0` [Windows/core CI 46242986908](https://github.com/tharu8813/VEIL-Project/actions/runs/46242986908) PASS; independent review absent.
- Explicit installer preparation now rejects existing anchor OR journal container evidence, creates a separate protected empty HKLM64 journal container and verifies both containers before publishing registration. Approval issuance checks both are empty. Existing installations without this container are not silently migrated.
- Add disconnected, LocalSystem-only create-only journal enrollment under the anchor writer mutex. Require independent freshness callback, exact protected root digest and observed genesis anchor; reject any existing/partial leaf or other journal container evidence, check authorization around creation, flush and independently read back exact genesis. Never reset or delete evidence. Nine disposable HKCU fixture cases include denied authority, digest mismatch, absent/advanced anchor, occupied journal, partial create/write and revocation; repeat attempts preserve evidence. New CI and independent review pending.
- No installed journal leaf enrollment caller yet: integrate with retained approval claim, root and empty generation namespace before reporting enrollment success; preflight must check journal evidence before any mutation. Broker journal commit integration, real crash/reboot, cross-process mutex and installed LocalSystem/BitLocker validation remain open. startupEnabled=false.

### P3-02 retained approval, root, anchor and recovery journal initialization (미완료)

- #342 exact head `3cb67216c194ab92f406a69c00587a6ef1e266cf` [Windows/core CI 46243708798](https://github.com/tharu8813/VEIL-Project/actions/runs/46243708798) PASS; independent review absent.
- Installed negative preflight requires an existing, protected, empty recovery journal container before approval claim or generation namespace creation; repeats before DPAPI root mutation under shared machine-wide anchor writer mutex. The synchronous installed root enrollment holds this mutex across root, anchor and journal publication; recursive native writer acquisition is same-thread only. Existing anchor publication must be observed, retained approval/root/empty namespace authority rechecked, and exact clean genesis journal flushed and read back before root enrollment returns success. Missing, existing or partial journal evidence never reset or migrated.
- Extend the disposable integrated Windows initialization fixture with five journal cases (success, existing/missing journal container evidence, interrupted create/write), including fresh-lifetime refusal and independent clean genesis reopen; preserve original standalone root/anchor/append fixture coverage. No actual installed mutex recursion, service identity, power loss or historical freshness verification. New CI and independent review pending.
- Next: integrate journal-backed commit under retained profile/root and broker gate, propagate committed-but-recovery-required receipts without retry, add cross-process forced-termination and protected VM checks. No new IPC or startup caller; startupEnabled=false.

### P3-02 mandatory journal-backed broker commit (미완료)

- #343 exact head `83101881f9b74e49616b79ea38cfc84d8a704dc9` [Windows/core CI 46244277272](https://github.com/tharu8813/VEIL-Project/actions/runs/46244277272) PASS; independent review absent.
- Installed retained root commit now requires the protected journal lease, holding its shared machine writer mutex through the existing append transaction, anchor advance and clean successor readback. No unjournaled installed fallback; legacy standalone fixture path compile-guarded. Preserve committed-but-recovery-required receipt through root/registered-profile/broker custody release; coordinator latches either recovery outcome and broker retires authenticated owner. No IPC/startup caller.
- Integrated disposable Windows fixture tests two journal-backed appends, exact clean successor, injected arm-write interruption and fresh-root refusal without additional generation writes. Portable coordinator test preserves committed recovery receipt and blocks subsequent same-owner requests. These are synthetic interruptions and fixture reopens, not actual process termination or installed LocalSystem mutex tests. New CI and independent review pending.
- Next: cross-process protected writer exclusion and killed-process/reopen tests, installed service/BitLocker validation, independently authorized recovery path and historical continuity. No automatic repair or activation; startupEnabled=false.

### P3-02 real killed-process journal fixture (미완료)

- #344 exact head `35fac27b4253c3d65db994da3fa69f028423aaf9` [Windows/core CI 46244844740](https://github.com/tharu8813/VEIL-Project/actions/runs/46244844740) PASS; independent review absent.
- Add test-only child worker and parent supervisor using disposable protected HKCU anchor/journal, actual DPAPI fixture root, existing retained native generation stage/prefix and local ACL-checked writer mutex. Kill separate child at five acknowledged boundaries (armed journal, staged file, published file, advanced anchor, clean successor). Verify competing writer is refused while child lives and native mutex abandonment is observed after death. Recreate mutex and start a new process to verify durable armed journal refuses new writes independently of abandoned or in-memory state; exact clean successor admits a different new append. Authenticate retained envelopes and compare persistent root/anchor/journal/generation bytes; clean restart must advance exactly once.
- New CI and independent review pending. Actual process termination fixture is not machine power loss, service restart on installed LocalSystem/HKLM or BitLocker evidence. Fixture uses synthetic protection status and local test mutex, not installed writer. No production activation or recovery/reset authority added; startupEnabled=false. Next: installed protected VM validation plan and explicit independently authorized recovery contract.

### P3-02 read-only authenticated recovery evidence and narrow review binding (미완료)

- #345 exact head `13db9fd06fde34d97aabf1a6738984696aaf6599` [Windows/core CI 46245415356](https://github.com/tharu8813/VEIL-Project/actions/runs/46245415356) PASS; independent review absent.
- Add read-only recovery inspector with two complete bounded observations under caller-owned retained root/namespace/independent registry custody and writer exclusion. Classify clean, armed unchanged, stage (possibly partial, hash only), published unanchored and authenticated anchored successor. Authenticate published chain against old journal anchor and prove the exact successor when anchor advanced. Missing/malformed/mismatched/changed evidence, multiple operations and revoked authority refuse and revoke key. Fingerprint binds exact journal, anchor, canonical names and entry digests.
- Add fixed recovery review binding VEILREC1: exact store, registration digest, evidence fingerprint and independent review record digest. Only already anchored successor may be considered for non-destructive journal completion; all other interrupted states remain quarantined. This is not signature verification, durable approval custody, a claim, or repair authority. 22 portable cases plus invalid approval variants; new CI and independent review pending.
- Next: implement retained Windows read-only evidence adapter and connect to actual crash fixtures, then independently signed review and durable one-shot approval claim, narrowly authorized anchored-only journal finalization. No rollback, delete, stage promotion, automatic retry, installed recovery caller or startup activation. Actual installed LocalSystem/HKLM/BitLocker and reboot/power-loss checks remain open; startupEnabled=false.

### P3-02 retained Windows recovery evidence adapter (미완료)

- #346 exact head `36ba6feaac01e7f94c896829e2b62d3e46f03a39` [Windows/core CI 46246013175](https://github.com/tharu8813/VEIL-Project/actions/runs/46246013175) PASS; independent review absent.
- Extend existing native recovery snapshot with explicit optional pending-stage custody (read-only handle, no write/delete sharing, canonical single-link identity, bounded reads, exact namespace rechecks and impersonated read probes). Existing append snapshot behavior remains default. Partial stage bytes are hashed, not promoted.
- Dormant installed protected-root evidence bridge requires service identity, retained exclusive profile, verified user access and external serialized authority; journal opens with native read-only rights while retaining machine writer mutex. Two observations of pinned generations, anchor and journal; revoke root key at end. No broker request or repair entry point.
- Extend actual killed-child Windows fixture to classify all five checkpoints via native retained snapshot and read-only journal, deny competing file write and journal mutation. Integrated fixture also verifies root/profile binding and retirement. New CI and independent review pending.
- Next: independent signed review issuer/verification and durable create-only one-shot recovery claim, then anchored-only finalization under continuous evidence custody. Installed LocalSystem/HKLM/BitLocker and actual reboot/power loss remain unverified. No automatic repair, activation, or startup permission; startupEnabled=false.

### P3-02 signed recovery review and create-only evidence claim (미완료)

- #347 exact head `f05d407ea4fd8d3afa66b7e5fb3694e76a3a4256` [Windows/core CI 46246741710](https://github.com/tharu8813/VEIL-Project/actions/runs/46246741710) PASS; independent review absent.
- Dedicated domain-separated ECDSA P-256/SHA-256 fixed P1363 signature, canonical SPKI and independently trusted SHA-256 public-key pin; exact registration, evidence and independent review digest binding. Trust pin MUST come from independently protected installed authority, not the same request. No installed issuer or trust key provider yet.
- One-shot transaction owns bounded detached signed inputs; exact anchored evidence reobserved before and after claim; immutable slot keyed by store + evidence fingerprint (not signature or reviewer identity). Existing empty/partial/complete slot refuses replay, including newly signed approval. Durable claim is not repair authority.
- Dormant LocalSystem HKLM64 protected existing-container claim lease uses the shared native anchor mutex, strict ACL/no-link reads, native create-new disposition and exact independent readback after leaf/parent flush. Fixture-only HKCU path and synthetic interrupted create/write. 17 portable cases and 5 native registry cases; CI/review pending.
- Next: explicit installer provisioning of separate claim container, independently protected review trust key and approval issuer/custody; integrate with continuous retained evidence and narrowly authorized already-anchored journal finalization. No repair caller, reset, automatic replay, production activation, or installed LocalSystem/BitLocker/power-loss evidence. startupEnabled=false.

### P3-02 protected recovery claim preparation and independent reviewer trust (미완료)

- #348 exact head `0653613337c8a0fcce3fb9094affea224715958a` [Windows/core CI 46247519605](https://github.com/tharu8813/VEIL-Project/actions/runs/46247519605) PASS; independent review absent.
- Explicit fresh preparation creates separate protected HKLM64 recovery claims and trust containers before registration; pre-existing/partial container refuses preparation. Fresh enrollment approval also requires empty recovery claim container. No migration or automatic reset.
- Repository administrator command `scripts/enroll-cef-recovery-reviewer.ps1` accepts only an independently authenticated SPKI SHA-256 digest plus explicit attestation and ShouldProcess, requires registered LocalSystem service stopped/disabled, empty claim/trust roots; creates Reviewer leaf once, exact protected ACL, flush and readback. No key generation, signing, service start or rotation. Admin must independently verify fingerprint, not derive trust from approval data.
- Dormant service-side reviewer trust lease reads the fixed HKLM64 pin under shared anchor mutex with strict protected layout, read-only native handles, independent reopen and live authority checks. Test-only HKCU fixture: ten cases including alternate signer, tampered pin and lost authority. New CI/review pending.
- Next: independent signed recovery approval package issuer/custody and retained trust/claim integration, then narrowly authorized already-anchored journal finalization. New installer command is repository-side, not automatically invoked; packaging and installed LocalSystem/BitLocker/reboot validation remain open. No actual reviewer key provisioned or recovery performed. startupEnabled=false.

- #349 initial head `d83161b3e618f3ecc830a11ca054ab61bf9c1b12` [CI 46248238566](https://github.com/tharu8813/VEIL-Project/actions/runs/46248238566) failed installer safety invariant because the explicit reviewer enrollment value write was placed in the shared preparation class. Rust AEAD passed. Corrected by moving the single create-only pin write to independent `CefLibraryRecoveryReviewerEnrollment.cs`, loaded solely by explicit admin enrollment command. Original no-SetValue preparation invariant remains unchanged; new source guards verify separation, one write, create-only disposition, flush/readback, and no deletion or service activation. PowerShell preflight compiles the separate helper and rejects invalid pins before registry access. Corrected source predicates checked; new Windows CI pending. No installation, reviewer enrollment or recovery performed.

### P3-02 detached signed recovery package publication and retained claim custody (미완료)

- #349 corrected exact head `d646c4a0f89372f4e49d3864f60ec02cd346b098` [Windows/core CI 46248680125](https://github.com/tharu8813/VEIL-Project/actions/runs/46248680125) PASS; independent review absent.
- Define fixed 283-byte VEILRPK1 package: eight-byte header, exact 120-byte VEILREC1 approval, 64-byte IEEE P1363 ECDSA P-256 signature and 91-byte canonical SPKI. No trust pin or private key in package. Independent reviewer signs ASCII VEIL-CEF-RECOVERY-REVIEW-SIGNATURE-v1 concatenated with approval; approval binds store GUID in .NET byte order, SHA-256 registration, authenticated evidence fingerprint and independent review-record digest. Signing/export remains external; no production evidence export command or private-key handling added.
- Explicit repository-side administrator publisher `scripts/publish-cef-recovery-approval.ps1` requires stopped/disabled registered LocalSystem broker, exact registration and detached approval/signature/SPKI, independent HKLM64 protected pin, CNG verification and ShouldProcess. Fixed evidence-keyed ProgramData file, CreateNew, restrictive ACL, flush and readback; no overwrite or automatic repair. Publication does not establish live evidence authenticity; broker must reobserve it.
- Dormant protected read-only package lease pins file identity/ACL/bytes; source exposes independently retained trust digest. Packaged claim model rechecks package and trust throughout one-shot evidence-keyed claim transaction. 11 portable cases, 8 Windows file cases, synthetic CNG issuer preflight and source guards. New CI/review pending.
- Next: retained installed profile/evidence/trust/package/claim lifetime integration and narrowly authorized already-anchored journal finalization; independent evidence export and installed packaging/VM validation remain open. No installed request handler, recovery execution, actual approval publication or CEF activation. startupEnabled=false.

### P3-02 signed anchored-only recovery finalization transaction (미완료)

- #350 exact head `339bd721464c145a0b60dc5c96a392645d6cf80c` [Windows/core CI 46264289365](https://github.com/tharu8813/VEIL-Project/actions/runs/46264289365) PASS; independent review absent.
- One-shot synchronous finalization requires live retained evidence, authenticated exact already-anchored successor, signed package and independent trust, unchanged registration and durable evidence-keyed claim. Predict clean fingerprint through a read-only journal projection while requiring actual armed journal and exact anchor, compare real evidence again, consume claim, reobserve before the sole armed-to-clean replacement, then require exact journal/anchor/claim/package/trust and projected clean fingerprint readback. No generation/anchor modification, deletion, promotion, rollback or retry. Distinguish refusal, consumed/blocked recovery, uncertain completion after journal write attempt, and exact finalized receipt. Key revoked on completion of each attempt; an uncertain result is not proof that the journal stayed armed.
- 19 portable cases including partial claim, post-claim authority and evidence loss, refused/throwing journal writes, post-write corruption, trust/claim changes, and replay. Extend actual killed-child anchor checkpoint fixture: first prove fresh process is quarantined, then use synthetic independent signer plus real retained Windows generation, journal, trust, approval file and claim leases under local fixture mutex; compare prior bytes and anchor; new child appends after successful finalization. New CI and independent review pending.
- Next: integrate finalization with continuously retained installed registered profile/token/root and broker owner gate, provide independent review evidence export and explicit authorized invocation, protect package evidence in installer lifecycle, then validate installed LocalSystem/HKLM/BitLocker/reboot. No production request handler or installed recovery executed; startupEnabled=false.

### P3-02 retained registered profile and dormant broker recovery entry (미완료)

- #351 exact head `1ee210ddf29488cce11db827e939f7c5b6f7b210` [Windows/core CI 46264846429](https://github.com/tharu8813/VEIL-Project/actions/runs/46264846429) PASS; independent review absent.
- Add installed root recovery bridge retaining journal mutex, read-only generation snapshot and verified user read access, independent reviewer trust lease, exact evidence-keyed package and create-only claim through signed finalization. Profile/root/key retire at terminal return. Existing registration lease provides detached exact original bytes after live check; registered profile and duplicate token revalidate throughout synchronous operation.
- Private dormant broker recovery entry acquires existing serial gate, checks exact authenticated idle owner, cancellation and independent maintenance authority, retains token/profile, retires admitted owner regardless of outcome without resetting commit coordinator. No startup/unlock/IPC caller. Preserve known irreversible receipts across nested lease disposal.
- Add real Windows bound-profile fixture for unanchored refusal and synthetic anchored successor (test-only existing unjournaled commit) followed by signed finalization and unchanged generation bytes. Prior real killed-child fixture remains. Source guards restrict launch-token acquisition to three dormant serialized entries and verify retained custody. CI and independent review pending.
- Next: explicit authenticated maintenance invocation and independent read-only evidence export, lifecycle preservation of recovery package/registry evidence, then installed LocalSystem/HKLM/BitLocker/reboot validation. No actual installed recovery or CEF activation; startupEnabled=false.

### P3-02 detached independent review evidence export (미완료)

- #352 exact head `046dc72326c026ec3ca3696d8d989310e86c0edb` [Windows/core CI 46265581047](https://github.com/tharu8813/VEIL-Project/actions/runs/46265581047) PASS; independent review absent.
- Fixed 89-byte VEILREX1 export: 8-byte magic, 16-byte store GUID, one disposition byte (0 clean, 1 armed unchanged, 2 staged, 3 published, 4 anchored), 32-byte registration SHA-256 and 32-byte authenticated evidence fingerprint. No key, DPAPI blob, user payload, paths or original registration exported. Unsigned detached record is not origin attestation or approval; independent authenticated delivery and separate review are mandatory.
- Private dormant broker export entry under serial gate, explicit independent maintenance authority, pinned registered profile, duplicate token and existing root read-only evidence inspector. Recheck registration and token; retire admitted owner after operation. No normal request caller or installed file export command. Generic synchronous token callback is reused; neither token nor key escapes.
- Offline `scripts/prepare-cef-recovery-review.ps1` requires explicit independent review confirmation and review digest; only anchored records produce exact unsigned VEILREC1 and domain-separated signing message via create-new files in reviewer-controlled directory. No private key generation, signing, publication, or recovery. Partial outputs preserved. Existing independent signer/publisher and live evidence revalidation remain necessary.
- Portable format and malformed input tests, actual bound Windows evidence-to-approval roundtrip, PowerShell offline output byte parity and refusal of duplicate/nonanchored input, source boundaries. New CI/review pending.
- Next: separately authenticated maintenance invocation and actual evidence delivery, lifecycle preservation of recovery package/registry evidence, installed LocalSystem/HKLM/BitLocker/reboot verification. No actual production recovery execution or CEF activation; startupEnabled=false.

### P3-02 separate administrator recovery maintenance admission (미완료)

- #353 exact head `9361f6d0dd7abf3232b89b736d833afa20b2d18b` [Windows/core CI 46266370855](https://github.com/tharu8813/VEIL-Project/actions/runs/46266370855) PASS; independent review absent.
- Separate fixed nine-byte VEILMNT1 request format (1 review export, 2 finalize); no passwords, paths, store or process nominations, generic commands or transferable bearer credentials. Retained connection authenticates actual pipe PID/session and live process object, primary token and actual impersonated client token (same logon, elevation/integrity/account and enabled Administrators role), rechecks exact primary token identity and modification generation. Separate high-integrity elevated administrator account in same interactive session required; reject owner account, service identities, filtered/restricted/AppContainer token.
- One connection/operation and one captured authenticated owner generation. Dispatcher captures under shared serial gate, releases before existing operation acquires the same gate, and revalidates independent administrator plus original owner throughout. Retire admission after return, no replay or recovery retry. Existing signed package/claim remains independently mandatory for finalization. No generic callback supplied by a network client.
- Portable frame and administrator policy tests (including twelve invalid administrator variants, nine admission scenarios), source constraints on native pipe token verification and dispatcher. New CI and independent review pending. No real administrator pipe connection fixture yet.
- Next: separate admin-only local transport with fixed ACL, bounded one-request framing, authenticated server identity, explicit administrator client and evidence delivery, then lifecycle preservation and installed LocalSystem/HKLM/BitLocker/reboot validation. Dispatcher has no caller; no listener created, normal IPC unchanged, no installed recovery executed, startupEnabled=false.

- #354 initial head `6bc2e4a37a79a344295701c360e31167f2466499` [CI 46267248996](https://github.com/tharu8813/VEIL-Project/actions/runs/46267248996) failed at suspended CEF child containment fixture compilation (CS0246, CefRecoveryAdministratorObservation unavailable). Rust passed. Shared token observer exposed the new maintenance method to the containment-only build, which deliberately has no maintenance model dependency. Scope the method to existing VEIL_CEF_BROKER or VEIL_CEF_PROFILE_ACCESS_TEST compilation symbols; leave containment-only source dependencies and all administrator validation unchanged. Add source checks for compile isolation and intended broker/profile fixture references; five targeted source predicates passed. Full corrected Windows CI pending. No listener or recovery activation.

### P3-02 separate local maintenance message transport (미완료)

- #354 corrected exact head `ed492fadc85301fa8daebc4f65ee75a8b76f1fc8` [Windows/core CI 46267732487](https://github.com/tharu8813/VEIL-Project/actions/runs/46267732487) PASS; independent review absent.
- Fixed distinct local message pipe VEIL.VolumeBroker.RecoveryMaintenance.v1, installed nonimpersonated x64 LocalSystem broker identity, protected ACL denies network logons, grants System full access and Administrators exact data rights excluding FILE_CREATE_PIPE_INSTANCE; first-instance exclusive creation, one instance, native remote client rejection. No registered-user ACE. Test-only random fixture name/ACE never available to installed endpoint.
- Single nine-byte message with five-second request deadline and exact message boundary, no stream concatenation or trailing bytes inside message. One authenticated connection and dispatch; no second request. Bounded VEILMNR1 response: nine bytes for refusal/finalization status or 98 for detached review; strict operation-specific parse. Unknown exception after dispatch starts conservatively maps finalization to CompletionUncertain. Lost reply is not authority to retry.
- Dormant one-connection broker endpoint created, no service/normal IPC/startup caller. Real Windows fixture for six message/first-instance cases using exact data rights and portable response tests plus source contracts. New CI/review pending. Actual elevated independent administrator authentication on installed pipe and server identity verification by client not yet tested.
- Next: mutually authenticated administrator client (verify SCM service PID, image and LocalSystem before writing request), explicit evidence file delivery and receipt handling, service-owned lifecycle/drain and secure enablement, preserve all recovery artifacts across install/update/uninstall, installed LocalSystem/HKLM/BitLocker/reboot verification. No actual listener startup, installed recovery or CEF activation; startupEnabled=false.

### P3-02 authenticated administrator maintenance client (미완료)

- #355 exact head `a8f4b7c7c1754a9fd6995e0897be29f898d1af5e` [Windows/core CI 46274931001](https://github.com/tharu8813/VEIL-Project/actions/runs/46274931001) PASS; independent review absent.
- Explicit installed broker executable client modes `--cef-recovery-export --confirm-maintenance` and `--cef-recovery-finalize --confirm-maintenance`. Elevated administrator role, nonimpersonated native x64, no arbitrary endpoint, volume, store, owner, or output path. One exact local connection with limited pipe data rights and impersonation SQOS. No auto-connect retry, service start or ordinary broker mode fallback.
- Client pins SCM manager/service handles, exact own-process LocalSystem service registration/image/command, running PID, pipe server PID/session, live process object, LocalSystem token and its exact modification snapshot, canonical single-link admin-protected executable read handle. Recheck before request and after response. No data sent on failed pre-send verification; any lost/malformed response or post-send identity failure is unconfirmed and never authorizes retry. Five-minute bounded exchange.
- Detached export delivered only to fixed create-new admin/System-protected ProgramData VEIL library-review-<store>-<fingerprint>.evidence, flush and exact readback; existing/partial output preserved. No independent origin attestation or approval created. Explicit exit codes distinguish refusal, recovery required and unconfirmed outcome.
- Extend real Windows transport fixture with five synthetic server/exchange scenarios (valid, identity failure before/after send, malformed/lost response), four invalid server-policy identities and evidence publication/replay tests. Source guards. Actual SCM/LocalSystem/elevated separate-account exchange not yet validated; server lease can conservatively refuse a response if pipe identity becomes unavailable before final recheck. New CI/review pending.
- Next: service-owned maintenance listener lifecycle and shutdown drain, explicit secure enablement, native installed end-to-end client/server validation; preserve all recovery artifacts across installer operations and validate BitLocker/reboot. No listener is enabled and no actual production recovery or evidence file created; startupEnabled=false.

### P3-02 SCM-owned maintenance listener lifecycle (미완료)

- #356 exact head `e63a749ef0447148c3da4357eac05c25a9998b80` [Windows/core CI 46275762328](https://github.com/tharu8813/VEIL-Project/actions/runs/46275762328) PASS; independent review absent.
- Service starts an owned maintenance lifetime only after ordinary pipe claim and initial secure volume cleanup, before reporting Running. InstalledEnabled remains hardcoded false; no config/command switch, no console broker caller or actual listener activation. Linked service cancellation, worker joined before session worker and final secure volume cleanup; faults propagate on drain, never auto-restart, no disposal while worker active.
- Future enabled listener retains one exclusive native pipe instance across sequential connections, no name recreation gap, checks stop before serving, one request per connection; malformed/disconnected clients cannot replay an operation. Unexpected pipe failure terminates the worker. Receipt delivery keeps connected server identity available until peer closes or bounded five-second read; any second message is discarded, never dispatched. Stop cancels pending accept/read and reaches existing operation authority checks; no forced thread or volume cleanup before join.
- Portable disabled/default, cancellation, drain and fault tests; native retained instance across two distinct clients and post-response verification, source contracts. New CI and independent review pending. No installed service test or actual production request.
- Next: installer/update/uninstall evidence preservation and explicit activation readiness review; real disposable LocalSystem/independent administrator/HKLM/BitLocker/reboot validation, then consider enabling listener only with independent review. Existing WebView2 and startupEnabled=false remain unchanged.

### P3-02 installer recovery evidence preservation (미완료)

- #357 exact head `1e7942ada82435011bb040e6d0604798681bb81a` [Windows/core CI 46276591137](https://github.com/tharu8813/VEIL-Project/actions/runs/46276591137) PASS; independent review absent.
- Legacy removal now preserves the entire ProgramData VEIL tree, including registration, protected roots, signed packages, detached review exports and unknown/partial evidence. Binary removal helper accepts only the fixed Program Files VEIL tree. Failed install after any data-root creation/presence preserves all state; only an owned pre-data binary tree may be rolled back after confirming no retained registry. This intentionally requires administrator review for partial installs instead of destructive retry.
- Both fresh install entrypoints refuse any of the four retained native HKLM64 recovery containers even when the file registration is absent, using existing native no-follow/error-2-only probes. Direct library preparation also refuses any library-* item (including incomplete approval/export). No registry or VHDX deletion/reset.
- Package cleanup restricted to exact known binary/staging/previous/failed/update-transaction roots. Update journal cleanup and interrupted rollback check only expected ordinary transaction files (including generated pending names); unknown files, nested directories, links or unverified ACLs refuse before deletion. The update transaction journal is distinct from the persistent recovery journal. Existing package commit/rollback ordering preserved.
- Static regression contracts and synthetic PowerShell cleanup tests (whole data/direct evidence refusal, unknown/nested/ACL refusal, valid transaction cleanup, unchanged detached evidence). New CI and independent review pending; no actual installed registry/volume mutation tested.
- Next: activation readiness and disposable installed VM validation plan/evidence, real SCM/LocalSystem/independent administrator/HKLM/BitLocker/reboot execution and independent review before enabling maintenance. InstalledEnabled=false, startupEnabled=false; WebView2 remains default.

### P3-02 disposable VM preservation observations and qualification matrix (미완료)

- #358 exact head `41da0ac8ec059822ffcd6bfe2e3f851e0bc19083` [Windows/core CI 46277540078](https://github.com/tharu8813/VEIL-Project/actions/runs/46277540078) PASS; independent review absent.
- Read-only disposable offline VirtualBox observation runner requires explicit confirmation, exact batch commit and guest UUID, native x64 elevated PowerShell, stopped/disabled or removed exact service, closed VEIL processes and detached image. Captures library file/ACL SHA-256 inventory, four HKLM64 no-follow registry container/leaf ACL and bounded binary digests, full encrypted VHDX digest. Double sample; create-only snapshots, comparison binds trial/commit/guest and distinct boot for reboot. No registry writes, plaintext/key export or actual recovery. Missing/empty inventory is not positive coverage.
- Synthetic filesystem/hash/binding/reboot/overwrite tests, compilation of read-only registry collector and static boundaries added to existing CI tests. New CI/review pending. Actual installed VM execution not performed.
- `docs/cef-recovery-vm-validation.md` defines ten installed qualification cases; all NOT RUN. Next: reviewed VM-only activation/owner setup and real SCM, independent administrator, HKLM, BitLocker crash/reboot trials. No activation on CI or based solely on equality. InstalledEnabled=false, startupEnabled=false.

### P3-02 isolated VM recovery candidate build (미완료)

- #359 exact head `e260bba52901686cf394ce3fcf32db8e0c0c4051` [Windows/core CI 46278358403](https://github.com/tharu8813/VEIL-Project/actions/runs/46278358403) PASS; independent review absent.
- Dedicated CefRecoveryVm compile configuration and distinct product marker, compiled-out VM gate in ordinary builds. Fixed installed image paths, VirtualBox BIOS model, native x64, all nonloopback interfaces down/not present, protected exact 32-byte managed image hash marker and LocalSystem service authority; recheck during maintenance authorization, retire on gate failure. No arbitrary config/console broker mode in candidate. Existing administrator and signed approval policy unchanged.
- Ordinary manifest write/read, legacy installer and CEF preflight paths refuse candidate marker. CI compiles candidate, verifies distinct marker and four uninstalled execution refusals plus ordinary package marker rejection. Source contract tests added. New CI/review pending.
- VM gate is containment only, not hardware attestation, independent review or permission to recover. No marker publisher, dedicated VM installer or real authenticated owner setup yet. Next: reviewed VM-only staging/publication and guest-bound marker procedure, then actual installed cases. All ten installed cases NOT RUN. Production InstalledEnabled=false, startupEnabled=false, WebView2 unchanged.

### P3-02 VM-only staged broker publication and instance binding (미완료)

- #360 exact head `9c076ca9b25d0ba644aa4ddb2072673c7459540f` [Windows/core CI 46279241970](https://github.com/tharu8813/VEIL-Project/actions/runs/46279241970) PASS; independent review absent.
- Explicit disposable offline VirtualBox VM publication script uses guest UUID and HKLM64 MachineGuid, exact batch/source commit, disabled/stopped LocalSystem SCM identity, detached registered VHDX, maintenance mutex and ShouldProcess. Existing signed ordinary package must match same commit; separate four-file broker candidate requires independently supplied manifest digest, detached CMS and Authenticode exe/dll from pinned candidate signer, exact bounded inventory and VM build marker. Staged bytes reverified.
- Create-only intent, preserve original Broker tree by rename, publish staged candidate by rename, reverify and write verified record before private create-only binding. New VEILVMR1 88-byte marker binds MachineGuid and both image hashes; runtime rechecks it. No service startup, registry mutation, volume mutation, deletion or automatic rollback. Ordinary package and legacy maintenance refuse any staging/original/journal/marker state. Restore disposable VM snapshot; no ordinary manifest rewrite.
- Synthetic transaction boundary and binding tests, source guards. New CI and independent review pending. Candidate signing/manifest preparation and genuine authenticated owner setup still operator/review prerequisites; no real VM publication or test performed. All ten cases NOT RUN. Production InstalledEnabled=false, startupEnabled=false.

### P3-02 VM-only candidate build and signing automation (미완료)

- #361 exact head `93dfe682e060c5611a52f4158c4407d7e1af4e53` [Windows/core CI 46280111739](https://github.com/tharu8813/VEIL-Project/actions/runs/46280111739) PASS; independent review absent.
- Separate unprivileged host build entry: exact clean commit, locked restore, framework-dependent CefRecoveryVm publish, product marker, four-file unsigned directory and create-only manifest. Guest signing entry: fixed batch paths, explicit offline VirtualBox/guest/MachineGuid binding, independently supplied unsigned manifest hash, exact copied bytes, existing short-lived disposable code-signing certificate with matching VM trust stores, Authenticode exe/dll, retained unsigned sidecar, unchanged non-image files, detached CMS and create-only signed manifest/signature. Existing candidate verifier rechecks final output. No trust changes or production signing key use.
- Synthetic filesystem and transient CMS tests plus static contracts; new CI/review pending. Actual build/guest signing, installation and service start not performed in this turn. Next: genuine authenticated owner session path and bounded VM service trial, real SCM/BitLocker/reboot cases. All ten installed cases NOT RUN. Production InstalledEnabled=false, startupEnabled=false.

### P3-02 VM-only request-free SCM identity trial (미완료)

- #362 exact head `c48d3d33c1e0e8b774508fc56e4a8e6799b99345` [Windows/core CI 46281035572](https://github.com/tharu8813/VEIL-Project/actions/runs/46281035572) PASS; independent review absent.
- VM-only explicit identity probe connects to fixed maintenance pipe with existing exact rights and retains SCM/process/token/image verification, writes no request bytes and never consumes owner authority. Ordinary builds refuse the mode. Guest trial validates protected signed installed candidate, instance binding, publication records, offline guest, exact disabled SCM service and detached VHDX; explicit confirmation, maintenance mutex, create-only evidence. Manual start, bounded SCM state/probe waits, same PID observation, disable and graceful stop attempted in finally even on startup/probe fault. No forced service kill or volume mutation. Completion requires final disabled/stopped/detached verification.
- Seven synthetic orchestration scenarios and source guards; CI extends outside-install refusal matrix. New CI/review pending; actual VM trial NOT RUN. SCM calls themselves not hard deadlines, abrupt termination remains uncertain. No positive owner/recovery result.
- Existing interactive unlock sets genuine owner, but normal desktop WebView2 holds profile.lock. Next: separately built/pinned owner-only desktop entry using ProtectedProfileSession without browser/profile lock, bounded same-process owner hold and explicit cleanup; then installed enrollment and recovery scenarios. No fake owner, normal IPC or production activation changes. All ten installed cases NOT RUN.

### P3-02 isolated genuine owner-only desktop entry (미완료)

- #363 exact head `528d386bf94a4ef0f8757d7208aa8229665f1a83` [Windows/core CI 46281973044](https://github.com/tharu8813/VEIL-Project/actions/runs/46281973044) PASS; independent review absent.
- Separate CefRecoveryOwnerVm desktop compile configuration and distinct marker, explicit fixed installed standard-user offline VirtualBox mode, protected image checks and VM broker marker, existing launch mutex (no forwarding/listener), fixed installed broker registration. Fresh detached-state interactive ProtectedProfileSession unlock, immediate password clearing, exact same-process owner check, independent session notification pump, cooperative ten-minute hold with two-second checks, acknowledged non-forced lock/detach cleanup. No profile.lock, profile data, engine, vault or maintenance dispatch. Loss of owner does not certify recovery success.
- Ordinary package and legacy paths reject VM owner marker; CI compiles separate candidate and checks outside-install refusal and marker exclusion. Source contracts added. New CI/review pending. Next: separately signed full owner desktop inventory, protected publication and single-client pin binding in the disposable guest, then installed owner/enrollment/recovery trials. No real VM authentication or installed test performed; all ten cases NOT RUN. Production and CEF startup disabled.

### P3-02 owner-only desktop build/signing and read-only pin plan (미완료)

- #364 exact head `856785e654ba9ab551a1907f04d26a5e82fe6084` Windows/core CI 46282729394 and native CEF x64 CI 46282729367 PASS; independent review absent.
- Dedicated exact clean commit locked restore and framework-dependent CefRecoveryOwnerVm publish. Full bounded recursive file inventory, ordinal ordering and distinct manifest domain; vault executable excluded and other executables refused. Protected guest signing uses existing disposable certificate, independently pinned unsigned bytes, retained sidecar, Authenticode apphost/DLL and detached CMS, all other runtime bytes unchanged; final candidate verification.
- Read-only single-client pin plan verifies existing protected registration shape, exact client path and old hash; derives distinct candidate apphost hash without writing registration. Synthetic tamper/mismatch tests and source contracts added. New CI/review pending. No live signing, installation, pin mutation or VM authentication performed.
- Next: stopped-service owner desktop publication transaction with preserved original directory/config, exact signed candidate and old registration binding, client pin-only replacement, readback, and no automatic start or rollback; then genuine installed owner/enrollment/recovery cases. Production and CEF startup disabled. All ten installed cases NOT RUN.

### P3-02 owner desktop publication and exact client pin transaction (미완료)

- #365 exact head `6513aaf12909b32551d130e0ea6f6532837d16cc` [Windows/core CI 46283583667](https://github.com/tharu8813/VEIL-Project/actions/runs/46283583667) PASS; independent review absent.
- Fixed offline guest publication verifies signed installed VM broker and its binding, signed original desktop inventory and complete independently pinned owner candidate. Exact stopped/disabled service and detached VHDX required. Under maintenance mutex, stage candidate, preserve original desktop and broker.json, write create-only intent and new config, rename trees, reverify installed candidate, replace only the clientSha256 bytes and read back exact old/new digests. No account, volume, policy or path change. No automatic rollback, deletion or activation.
- Final create-only VEILVMO1 binding records the registration and apphost digests; VM-only broker refuses partial owner publication or mismatched digests. Ordinary maintenance refuses owner staging/original/journal remnants. Six synthetic transaction scenarios and static boundary tests; new CI/review pending.
- Next: real owner-session observation trial with bounded service cleanup, then enrolled library setup and authorized recovery scenarios. No actual installation, pin mutation or VM execution performed in this turn. All ten installed cases NOT RUN. Production InstalledEnabled=false, startupEnabled=false.

- #366 initial head `773e49f46931d9bec23732934026bd11035ed4a2` [CI 46284489926](https://github.com/tharu8813/VEIL-Project/actions/runs/46284489926) FAIL in VM package evidence completeness: PowerShell automatic `$Matches` collided with local regex MatchCollection in exact pin replacement. Debug/Release, VM candidate compilation and Rust checks passed; later Windows checks skipped. Renamed collection to `$pinMatches`, preserved strict format validation, added automatic-variable and repeated replacement regression checks and updated source contract. Corrected head CI pending; no real VM changes or activation.

- #366 corrected head `3883b13b445769964287057eb3ea902d0838353a` [CI #879 / 46284944167](https://github.com/tharu8813/VEIL-Project/actions/runs/46284944167) FAIL at Windows PowerShell 5.1 parse: the previous test edit inserted a duplicate fixture tail inside the anchored regex literal in `tests/install/package-checkpoints.test.ps1`. Rust tests/Clippy and all preceding .NET builds passed; VM package checks and later tests skipped. Fix `1f50ad1eb74aa0af0536df7e34989dd8221c12a8` restores the complete anchored literal and one six-mode fixture, retaining exact-byte, repeated replacement, invalid pin and replay/refusal tests. No production changes or test relaxation. Corrected Windows CI pending; independent review and actual VM cases remain NOT RUN.

### P3-02 installed VM owner lifecycle observer (미완료)

- #366 exact head `3b471709919f86d2801fdd951974b10cd14f0566` [Windows/core CI #881 / 46286126790](https://github.com/tharu8813/VEIL-Project/actions/runs/46286126790) PASS; independent review absent. Preserve stacked draft branches, no main merge.
- Separate offline owner trial revalidates signed broker/desktop manifests, retained original registration and exact current client pin/binding; requires disabled/stopped service, detached image, explicit confirmation and distinct administrator. Standard user manually launches the existing owner-only desktop; observer retains process handle, samples fixed command/account/session, same service PID, attachment and successful exit/detachment. No password collection, recovery dispatch or forced termination. Disable and graceful stop attempted on failure; completion requires reverified idle/candidates. Eleven synthetic ordering/refusal cases and source contracts. New CI pending; actual Windows VM execution NOT RUN.
- Owner exit status is a self-check, not independent proof of broker owner authorization; attachment samples are not continuous attestation. All installed cases remain NOT RUN. Next: independently observed broker authority/receipt and enrolled library recovery trial after actual reviewed VM run. Production startup and maintenance remain disabled.

### P3-02 VM broker-side owner evidence correlation (미완료)

- #367 exact head `97b5ae32292cd4ac2e896cf10067f0a3bc8e946d` [Windows/core CI #882 / 46288686487](https://github.com/tharu8813/VEIL-Project/actions/runs/46288686487) PASS; independent review absent. Preserve stacked draft branches, no main merge.
- VM-only broker emits a protected create-only receipt after the existing AuthenticatedOwner check succeeds; bind exact trial intent digest, broker and owner process creation times/PIDs and owner session. No new command, token/password export or authority grant. The guest retains both handles, verifies exact intent and receipt, correlates independent process observations and records receipt digest. Missing/mismatched evidence refuses trial; sink failure does not change normal authentication or cleanup. Added missing/invalid evidence orchestration tests and field mutation fixtures/source guards. New CI pending.
- Actual installed Windows VM trial and independent review remain NOT RUN. Cross-process corroboration is not independent attestation or proof of continuous authority. Next: reviewed installed VM run and enrolled library recovery evidence; all recovery and production activation gates remain disabled.

### P3-02 offline VM owner evidence review (미완료)

- #368 exact head `73fa7de9fbf33ffc980c8a6d949fdad6257f4a8a` [Windows/core CI #883 / 46289553520](https://github.com/tharu8813/VEIL-Project/actions/runs/46289553520) PASS; independent review absent. Preserve stacked drafts.
- Retain independently observed creation FILETIMEs/session and final stopped-record link to observation digest. Offline read-only reviewer requires independently supplied final digest and exact commit/guest/machine/broker/owner pins, four exact records, bounded reads, matching record context, digest chain and process identity correlation. Reject missing, extra, tampered or mismatched records; repeat reads check collection consistency. Synthetic fixtures and source guard added. No authority, enrollment or recovery activation.
- New CI pending; actual VM trial and independent review NOT RUN. Next: run the reviewed offline disposable Windows VM trial, transfer independently pinned evidence, and obtain real enrollment/recovery authorization and fixture. The dormant enrollment entry must not be invoked with fabricated historical freshness. All installed qualification cases remain NOT RUN; production WebView2 and disabled CEF gates unchanged.

### P3-02 enrollment review input inspection (미완료)

- #369 exact head `604e5cc9b3a6ff6e53c99e786fa3cf756b0a0cb5` [Windows/core CI #884 / 46290218644](https://github.com/tharu8813/VEIL-Project/actions/runs/46290218644) PASS; independent review absent. Preserve stacked drafts.
- Extend existing explicit enrollment approval tool with mutually exclusive read-only InspectReviewInputs parameter set, shared package maintenance mutex and exact stopped service/no-process checks. Reuse retained canonical registration and detached image hash/empty preparation checks; return store and input digests only, historicalFreshnessVerified=false, approvalIssued=false, startupEnabled=false. Normal signed approval requirements retained. Nine synthetic assertions and source guards; new CI pending.
- Document fresh ordinary base preparation before VM publication and rehash after authenticated owner trial. Actual VM access, independent historical review/signature and installed enrollment invocation remain unavailable. Next: execute reviewed VM owner trial and obtain legitimate enrollment authorization; do not manufacture historical freshness or qualify from CI. Production activation unchanged.

### P3-02 unsigned enrollment review signing input (미완료)

- #370 exact head `ed2293b6bb835b6b853680dd463d47ca7700f7ba` [Windows/core CI #885 / 46290935792](https://github.com/tharu8813/VEIL-Project/actions/runs/46290935792) PASS; independent review absent. Preserve stacked drafts.
- Add reviewer-workstation create-only unsigned VEILREV1 writer, exact 120-byte store/registration/image/historical evidence digest binding, bounded evidence summary read and independent digest match, explicit confirmation, flush/readback and no overwrite. No automatic signing, historical freshness decision, approval publication or enrollment. Synthetic wire format/signature interoperability, invalid digest and CLI refusal tests; new CI pending.
- Actual Windows VM, independently reviewed historical evidence/signature and installed enrollment caller remain unavailable. Next: obtain reviewed actual VM evidence and genuine historical authorization; do not infer it from empty storage, CI or an unsigned record. Existing WebView2 and production activation gates unchanged.

### P3-02 signed enrollment historical evidence binding (미완료)

- #371 exact head `2af8561215195d85d1243ed1e42c01094d8da694` [Windows/core CI #886 / 46291579150](https://github.com/tharu8813/VEIL-Project/actions/runs/46291579150) PASS; independent review absent. Preserve stacked draft branches.
- Close an approval audit gap: require actual retained historical evidence summary and independently supplied digest in the approval parameter set. Compare exact bounded bytes against both the external pin and signed VEILREV1 digest, verify existing CMS and current registration/image binding, recheck evidence and signature/record after confirmation before create-only approval. Inspection unchanged; previous approval commands must supply new inputs. Synthetic refusal/retained stream cases and source contract; new CI pending.
- Actual offline Windows VM access, independent historical review/signature and installed enrollment invocation remain unavailable. No automatic approval, enrollment, recovery or production activation. Next: genuine independently reviewed VM evidence and authorized enrollment integration; do not substitute additional synthetic evidence for installed qualification. All ten installed cases remain NOT RUN.

### P3-02 retained enrollment review custody (미완료)

- #372 exact head `efe729b7591a0be90b6feeb9fac00dc6ce5772a4` [Windows/core CI #887 / 46292261438](https://github.com/tharu8813/VEIL-Project/actions/runs/46292261438) PASS; independent review absent. Preserve stacked drafts.
- Publish protected exact review bytes before approval, both create-only, partial evidence refused. Existing enrollment claim lease requires and retains the review, checks store/registration and SHA-256 binding to approval, nonzero digest fields, and rechecks across claim lifetime. Missing/tampered/truncated review refuses before claim. Updated integrated Windows fixture and mutation/competing write tests, source guards, documentation; new CI pending. Older approval-only artifacts must be preserved and cannot authorize enrollment.
- This is not fresh signature verification, image continuity proof or historical authority. Actual independent review, Windows VM and enrollment invocation remain NOT RUN. Next: real reviewed VM evidence and authorized enrollment integration. No production activation or main merge.

### P3-02 VM detached reviewed image observation (미완료)

- #373 exact head `3dd6975f651c5d32959b9559971f0fcc040db98d` [Windows/core CI #888 / 46293036121](https://github.com/tharu8813/VEIL-Project/actions/runs/46293036121) PASS; independent review absent. Preserve stacked drafts.
- Add explicit VM-only administrator detached check using protected retained broker/client/registration/approval/review/image handles, maintenance mutex, registered backend detached samples and full image SHA-256 comparison. No existing claim allowed. No new IPC, service start, claim, enrollment or production activation. Synthetic digest refusal and source guards; new CI pending.
- Detached hash observation does not prove historical authority or custody after handle release/attachment. Actual offline VM and independent review remain NOT RUN; installed enrollment invocation remains dormant. Next: reviewed VM execution and safe attachment-to-authenticated-owner authority integration; no fabricated freshness callback.

### P3-02 native VM attach/unlock image identity sampling (미완료)

- #374 exact head `c642a9cb7759260499798157f22ddf2ab3727fa8` [Windows/core CI #889 / 46293712149](https://github.com/tharu8813/VEIL-Project/actions/runs/46293712149) PASS; independent review absent. Preserve stacked drafts.
- VM-only native metadata identity handle with canonical single-link validation; sample serial/index before and after actual backend attach, reopen path for match and compare before/after normal unlock. Refuse unknown attachment in VM and retire sample on detach/mismatch. Native Windows synthetic file replacement/write fixture and source guards; new CI pending. Ordinary builds unchanged.
- Actual virtual disk sharing compatibility, continuous image/content custody, independent historical freshness, real VM tests and enrollment dispatch remain NOT RUN. Next: validate this integrated path in the disposable VM and obtain independently verified authority; no activation or main merge.

### P3-02 reviewed detached digest on native VM attach (미완료)

- #375 exact head `242a14737e6b20a24c85a92e3dc5b585dde88b5e` [Windows/core CI #890 / 46294589984](https://github.com/tharu8813/VEIL-Project/actions/runs/46294589984) PASS; independent review absent. Preserve stacked drafts.
- Reuse detached observation inside VM-only actual backend attach, when review and approval are present and claim absent. Refuse incomplete publication; compare service registration, reviewed bytes and native metadata identity before attachment; bounded incremental digest (10-second soft read-boundary budget), existing metadata checks before/after attachment. Ordinary owner trial and claimed-store recovery retain existing behavior. Synthetic digest/time-budget tests and source guards; new CI pending.
- Metadata handle does not deny writes: gap after full-byte handle closes and before attachment remains. Real VM sharing/timing, independent review and historical freshness remain NOT RUN. No claim, enrollment dispatch, production activation or main merge. Next: establish reviewed continuous custody or explicitly refuse enrollment, validate real VM lifecycle, and obtain independent authorization.

### P3-02 VM native mounted-device correlation (미완료)

- #376 exact head `4e274129a02a1b62e3d2abe8e394c5baf3bb4ed9` [Windows/core CI #891 / 46295329673](https://github.com/tharu8813/VEIL-Project/actions/runs/46295329673) PASS; independent review absent. Preserve stacked drafts.
- VM-only native attachment observes physical device path from the actual virtual disk handle, with GET_INFO access. Correlate strict PhysicalDrive path, Get-DiskImage DevicePath, disk number and registered volume GUID at status; check disk/volume again inside unlock child script. Retire file/device samples on mismatch, status failure and detach; preserve observed lock/attachment state for non-forced cleanup. Synthetic device parser and mismatch cases plus source contracts. 21 focused source regex checks passed by independent evaluation; new Windows CI pending.
- Actual VM compatibility, continuously retained mount identity, byte custody gap before attach, historical freshness and independent review remain NOT RUN. No claim or enrollment dispatch, no production activation or main merge. Next: real VM validation of native attachment and cleanup, then independently authorized enrollment only if evidence supports it.

### P3-02 VM owner trial independent device correlation (미완료)

- #377 exact head `e94da47b03b179adb1f67cb38ba05dda3079dacd` [Windows/core CI #892 / 46296559649](https://github.com/tharu8813/VEIL-Project/actions/runs/46296559649) PASS; independent review absent. Preserve stacked drafts.
- Existing authenticated-owner VM receipt version 2 records native disk number. Guest administrator independently checks unique mounted image/device/disk and volume path while owner is live after receipt; require exact comparison in guest and offline four-record chain. Synthetic missing/ambiguous/mismatched samples, rehashed tampered disk record and source contracts; new CI pending. No service or enrollment activation changes.
- Actual disposable offline Windows VM, independent review and continuous byte/mount custody are unavailable; no installed enrollment authority or dispatch. Next milestone is real VM execution of the existing signed owner trial and review, not synthetic evidence substitution. No production activation or main merge.

### P3-02 matching unsigned VM candidate pair artifacts (미완료)

- #378 exact head `5b2daa48d6c8b8019d6c923a7ea1b01c7f88e955` [Windows/core CI #893 / 46297249349](https://github.com/tharu8813/VEIL-Project/actions/runs/46297249349) PASS (Windows and Rust jobs); independent review absent, no workflow artifacts. Preserve stacked drafts.
- Dedicated Windows CI builds exact PR head unsigned broker/owner candidates using existing clean-source locked build scripts, checks both manifests, emits create-only build observation and uploads separate seven-day artifacts. No signing secrets, production package, install or activation. Source contract added; new CI and artifact generation pending.
- No accessible disposable offline Windows VM or independent reviewer. Actual owner trial, continuous custody, enrollment and all installed cases remain NOT RUN. Once artifacts are available, use reviewed same-commit ordinary VM base and existing offline disposable signing/publication procedures. No main merge or product activation.

### P3-02 actual unsigned artifact verification and execution handoff (VM blocked)

- #379 exact head `5b0b31eb1d4eb388f3de1e131728970a79cb24f2` [Windows/core CI #894](https://github.com/tharu8813/VEIL-Project/actions/runs/46297958559) PASS; [unsigned candidate CI #1](https://github.com/tharu8813/VEIL-Project/actions/runs/46297958618) PASS. Independent review absent; no main merge.
- Downloaded all three artifacts, matched ZIP hashes to GitHub metadata, matched both manifest hashes to job logs, checked exact commit and complete payload inventory (4 broker and 16 owner files), each file length and SHA-256, and negative build observation flags. No binaries executed. Exact pins, artifact IDs and operator steps: [handoff for 5b0b31e](cef-recovery-vm-handoff-5b0b31e.md).
- The critical path is blocked on a reviewed same-commit ordinary signed base, disposable offline VirtualBox Windows guest with synthetic BitLocker data and test signing identity, plus independent review. All installed VM-R01–R10 cases remain NOT RUN. No claim, enrollment dispatch, startup activation or fabricated evidence. Do not advance the release gate based on CI artifact consistency alone.

### P3-01/04 개발용 브라우저 탐색 단축키와 중지 버튼 (미완료)

- #380 exact head `edc5013f6d85b726bed92f01d43f12f2a28f9b1b` [Windows/core CI #895](https://github.com/tharu8813/VEIL-Project/actions/runs/46298685098) PASS; VM candidate workflow #2 intentionally skipped; independent review absent. 사용자 결정에 따라 보호 VM 실측 및 의존 활성화는 보류하고 기능 개발로 전환.
- WPF 개발 호스트의 Ctrl+L/T/W/Tab/Shift+Tab/R, Alt+Left/Right, F5, Esc 및 Stop 버튼을 추가. 종료 중 탭 제외, 기존 native view/ID 보존, 중지 요청은 matching native completion을 기다리며 가짜 완료를 만들지 않음. 합성 탭 순환/idle stop 거부 fixture와 source guards 추가.
- 실제 WPF interactive runtime, 로딩 도중 Stop 콜백 및 native HWND focus keyboard routing은 NOT RUN. 제품 엔진 및 활성화 정책 불변. 다음: 독립적인 UI/UX 기능 및 native focus, 오류/탭 수명 개선.

### P3-01/04 개발용 CEF 네이티브 키보드 연동 (미완료)

- #381 exact head `654c7528d54e87f98a2eb68acd3bcd16a7cb3baa` [Windows/core CI #896](https://github.com/tharu8813/VEIL-Project/actions/runs/46299371323) PASS, [native CI #202](https://github.com/tharu8813/VEIL-Project/actions/runs/46299371338) PASS; VM workflow skipped by design; independent review absent.
- Opt-in development tab host registers a per-view CEF keyboard handler callback. OnPreKeyEvent maps only reserved raw keydown combinations to eleven command IDs, excludes AltGr/extra modifiers and repeated host actions, does not export typed text, and detaches the callback with the view. WPF queues a command outside the native callback and rechecks active window, selected tab, selection epoch and native ID before existing navigation/find/fullscreen actions. Pending commands are coalesced by a single slot; normal nonreserved keys continue to CEF. Native compile-time mapping assertions and source contracts added.
- Actual focused HWND input, Korean IME, repeated key handling and WPF/CEF interactive runtime NOT RUN. Zoom keyboard shortcuts inside native HWND are not included in this iteration. VM deferral, WebView2 default, startupEnabled=false and existing security gates remain unchanged. Next: interactive keyboard evidence and tab usability improvements independent of protected VM.

### P3-02/04 개발용 탭 관리 편의 기능 (미완료)

- #382 exact head `1601c46b298ebb4fd6ccbbbffe66ce4beebb6a95` [Windows/core CI #897](https://github.com/tharu8813/VEIL-Project/actions/runs/46300412877) PASS, [native CI #203](https://github.com/tharu8813/VEIL-Project/actions/runs/46300412856) PASS; VM workflow intentionally skipped, independent review absent.
- Development tab header context menu provides move left/right, close this tab and close other tabs, plus middle-click close. Reorder only the tab list and header, preserving the parented HwndHost, native identity, active selection and navigation. Refuse moves into closing slots; invalidate queued shortcut epoch when order changes. Normal close completion chooses the nearest surviving right tab, otherwise left, rather than always jumping to the first tab. Close other tabs uses the existing normal close lifecycle and retains the selected tab. Add synthetic WPF reorder/close-other assertions and log contracts.
- Actual WPF context menu/mouse interaction and CEF runtime fixture NOT RUN; source-level checks are not runtime proof. VM deferral, WebView2 default and startupEnabled=false unchanged. Next: window/tab usability and independent runtime fixture coverage.


### P3-02/04 개발용 탭 드래그 재정렬 (미완료)

- Parent #383 exact head `a942cca438d53ca877b283413c3c8f1a706d3559`: [Windows/core CI #898](https://github.com/tharu8813/VEIL-Project/actions/runs/46301139337) and [native CI #204](https://github.com/tharu8813/VEIL-Project/actions/runs/46301139318). Observed before writing: VEIL Windows build and core checks #898: in_progress; CEF native compile (Windows x64) #204: in_progress; CEF recovery VM unsigned candidates #5: skipped. Independent review absent. Do not treat this draft as merge-ready.
- The development WPF header uses the existing Button mouse capture and system drag thresholds; a normal click is unchanged, loss of capture cancels, and only a release over another live header in the same strip can reorder. Release capture before reordering. Menu and drag share one list/header reorder transaction; reject self drops, closing targets and crossing closing tabs. Existing HWND parent, selected view, navigation and native IDs are retained. No OS drag/drop payload, nested drag message loop or cross-window transfer.
- 133 focused CEF source regex assertions passed by independent evaluation. Add synthetic fixture assertions for threshold, self-drop rejection and reorder/restore with two native identities. Actual WPF mouse gestures, Windows CEF runtime and new CI NOT RUN at authoring. Multi-window/tab detachment remains open. No main merge, product engine activation, VM or security policy changes.


### P3-02/04 개발용 다중 창 세션 (미완료)

- #384 exact head `d58a51ec324cf9f11bf6de733553d3ac7fd74d49`: [Windows/core CI #899](https://github.com/tharu8813/VEIL-Project/actions/runs/46301537486) PASS and [native CI #205](https://github.com/tharu8813/VEIL-Project/actions/runs/46301537519) PASS. VM candidate workflow skipped by design; independent review absent.
- A single development session owns one WPF Application, initialized engine and CEF external message pump. New window creates a fresh tab; each window retains its own selected tab, HWND parent and close lifecycle. Global reservations include closing/retired tabs and native live count; cap at four windows, also subject to existing native view limit. Closing one window does not shut down other windows; application shutdown requires every window to close and the global native registry to drain. Fixture-only root failure also closes its test children. Existing loopback-only policy and popup denial remain.
- 147 focused CEF source assertions passed by independent evaluation. Added offscreen two-window fixture: verify distinct native IDs, close the second window normally, confirm its removal and preserve first window identity, URL and live count. New CI, actual WPF/CEF multi-window runtime and interactive focus NOT RUN. No cross-window tab transfer, native Ctrl+N or product engine/VM/security policy changes. Existing stacked draft policy preserved.


### P3-02/04 창 사이 HWND 재부모화 시험 준비 (미완료)

- #385 exact head `3a99f0d50681ced2b0ab7fc64b6d982bd1e79220`: [Windows/core CI #900](https://github.com/tharu8813/VEIL-Project/actions/runs/46302312333) PASS and [native CI #206](https://github.com/tharu8813/VEIL-Project/actions/runs/46302312323) PASS; VM candidate workflow intentionally skipped; independent review absent.
- Add a read-only native-parent observation (exact existing CEF ID, HwndHost wrapper HWND, Win32 GetParent and WPF presentation source). In the offscreen synthetic fixture only, load a dedicated loopback page in the second window, synchronously hide and temporarily reparent the existing view into the first window, observe the exact parent and live identity, restore in finally, and recheck after another shared pump iteration. The HTTP fixture demands exactly one request to the dedicated page. No direct SetParent, new CEF view, replay navigation, manual disposal or CEF pump during the round trip. The source remains the tab/callback owner throughout; this is deliberately not user-facing tab transfer.
- 225 focused source regex/count assertions passed by independent evaluation. Actual WPF reparent/DPI/keyboard/focus and CEF runtime NOT RUN; new CI pending. Cross-window tab ownership, routed callbacks, menu/drag transfer, failure recovery and user interaction remain open. Keep WebView2 product, startupEnabled=false, VM deferral and stacked draft policy unchanged.


### P3-02/04 개발용 탭 이벤트 소유권 분리 (미완료)

- #386 exact head `3d53d1d4a04aed8ddc306ad9102bc11f942ea408`: [Windows/core CI #901](https://github.com/tharu8813/VEIL-Project/actions/runs/46303127603) PASS and [native CI #207](https://github.com/tharu8813/VEIL-Project/actions/runs/46303127653) PASS. Job steps explicitly compile/no interactive browser runtime; offscreen HWND reparent fixture NOT RUN. VM candidate skipped; independent review absent.
- Each tab explicitly holds its current owner. Static subscriptions resolve a live owner on the dispatcher for navigation, source, process failure, native shortcuts, header click, context menu and drag. Missing/mismatched/closing owners refuse events; navigation refuses without a live owner. Drag retains owner and epoch across gesture, close and selection verify ownership, and normal disposal clears it. Navigation ID checks and native lifetime remain unchanged.
- 165 focused source regex/count assertions passed by independent evaluation. Synthetic routed header click with temporarily missing/restored owner and cross-window mismatch checks added. Actual event routing/transfer runtime and new CI NOT RUN. No live tab owner transfer, user-facing detach, product engine, activation, VM or main merge changes.


### P3-02/04 창 사이 탭 이전 트랜잭션 및 복구 (개발용 시험, 미완료)

- #387 exact head `7ef4f6bd4d41b3247db0f3911358e48655ad54c4`: [Windows/core CI #902](https://github.com/tharu8813/VEIL-Project/actions/runs/46303955728) PASS and [native CI #208](https://github.com/tharu8813/VEIL-Project/actions/runs/46303955711) PASS. Job steps confirm compile/source checks, not interactive WPF/CEF runtime. VM intentionally skipped, independent review absent.
- Fixture-root-only transfer transaction checks both windows idle, same session, ownership, attached visuals and exact native parent. Temporarily remove ownership, reattach existing view/header and list, observe native ID/HWND/source/title/navigation/count before publishing new owner. Restore original indexes, selected tabs and owner on refusal after mutation; distinguish rejected, moved, rolled back and recovery failed. No direct SetParent, replay, new view, disposal or message pump during transaction. Failure without proved recovery stops fixture, not a claim of safe live recovery.
- 175 focused source regex/count assertions passed by independent evaluation. Synthetic tests reject same-window request, force rollback after attachment, transfer and validate after another pump, dispatch header through destination owner, return and close second window. Actual WPF/CEF runtime, interactive focus, recovery and new CI NOT RUN. No user-visible menu/drag transfer yet; product WebView2, startup disabled, protected VM deferral and stacked draft policy unchanged.


### P3-02/04 다중 창 단축키 및 정상 종료 UX (미완료)

- #388 exact head `706603e883ea63dcd9338959fb69be7b76e9bdd2`: [Windows/core CI #903](https://github.com/tharu8813/VEIL-Project/actions/runs/46304746152) PASS and [native CI #209](https://github.com/tharu8813/VEIL-Project/actions/runs/46304746113) PASS; VM candidate skipped, independent review absent. Compile success is not actual HWND transfer/rollback runtime evidence.
- Add Ctrl+N and Ctrl+Shift+W in development-only WPF host and native CEF focused-key routing, preserving Ctrl+W tab close and exact modifier matching (AltGr/Alt/Shift exclusions). Shared open helper uses existing global limits; close helper invokes normal asynchronous per-window drain. Existing owner/active/epoch/dispatcher checks protect native actions. Both shortcuts refuse in synthetic fixture windows; no fixture interaction or product activation is added.
- 261 focused source regex/count assertions passed by independent evaluation. Native compile-time assertions and fixture refusal checks added; new CI and actual keyboard interaction NOT RUN. Defer user-facing live transfer/menu/drag until real runtime evidence; proceed with independent internal page/settings tasks. Product WebView2, startup disabled, protected VM deferral and stacked draft policy unchanged.


### P3-02 개발용 veil:// 내부 페이지 기본 구조 (미완료)

- #389 exact head `93f3a057eb7d551497dfc6088b5d5a29d3fbacf1`: [Windows/core CI #904](https://github.com/tharu8813/VEIL-Project/actions/runs/46305423289) PASS and [native CI #210](https://github.com/tharu8813/VEIL-Project/actions/runs/46305423291) PASS; VM candidate skipped, independent review absent.
- Exact host-only veil://settings and veil://about routes render static WPF chrome with per-tab page state, no custom CEF scheme, HTML, IPC bridge, real profile reads or settings writes. Unknown/malformed internal addresses are refused. Existing HWND remains parented and hidden; return restores selected browser without navigation. Native actions, title/address polling and transfer are restricted for internal tabs. External navigation remains subject to the original CEF loopback-only validator; rejected navigation restores the local page.
- 197 focused source regex/count assertions passed by independent evaluation. Added synthetic fixture route, refusal, tab isolation and return checks. New CI and actual WPF/CEF runtime NOT RUN. Real settings adapters, navigation history semantics for local routes, design polish and interactive verification remain open. Product WebView2, startup disabled, protected VM deferral and stacked draft policy unchanged.


### P3-02 개발용 설정 페이지 카테고리 세분화 (미완료)

- #390 exact head `2ebd44a7da7f493f4086d6ee9431de0b440708da`: [Windows/core CI #905](https://github.com/tharu8813/VEIL-Project/actions/runs/46306411468) PASS and [native CI #211](https://github.com/tharu8813/VEIL-Project/actions/runs/46306411480) PASS; VM candidate skipped, independent review absent.
- Add exact host-only security, network, search/address bar, site-data and permissions routes alongside settings/about, a category navigation column and read-only policy descriptions. No profile reads, settings mutations, real capability readback, native calls from rendering, HTML/IPC or network changes. Bind each button to the current render epoch, selected tab and exact route; stale controls cannot navigate. Existing native view remains attached, and unknown variants are refused.
- 205 focused source regex/count assertions passed by independent evaluation. Synthetic fixture visits each category via actual routed button events, verifies same native identity and route, rejects stale control and malformed addresses; new CI and actual WPF/CEF runtime NOT RUN. Product settings adapters and editable controls remain open, and live tab transfer/VM evidence remains deferred. Product WebView2 and startup-disabled policy unchanged.


### P3-02 개발용 내부 페이지 탐색 기록 (미완료)

- #391 exact head `0c4c9920ccb6edaee692927e268596003f957f5e`: [Windows/core CI #906](https://github.com/tharu8813/VEIL-Project/actions/runs/46307242567) PASS and [native CI #212](https://github.com/tharu8813/VEIL-Project/actions/runs/46307242559) PASS; VM candidate skipped, independent review absent.
- Per-tab memory-only internal trail (32 route entries, native document anchor at index -1). Back/forward use the local trail before CEF history; forward from the native anchor requires matching source and navigation ID. Local reload rerenders host chrome only. Duplicate routes do not append; a new branch discards forward entries. Explicit Return closes the local trail; accepted new native navigation clears it. Toolbar and WPF/native shortcut routing share the same actions. This is a local route trail, not a fully integrated persistent mixed browser history.
- 216 focused source regex/count assertions passed by independent evaluation. Synthetic fixture covers local back/forward/reload, native anchor, branch truncation, duplicate routes, isolation and explicit return. New CI and actual WPF/CEF runtime NOT RUN. No persisted history, profile access, product policy changes, activation, live tab transfer or main merge. Protected VM deferred as before.


### P3-02 개발용 북마크/방문 기록 내부 페이지 (미완료)

- #392 exact head `cba84944a9bc1e169b94d69547b1bc0f6945416c`: [Windows/core CI #907](https://github.com/tharu8813/VEIL-Project/actions/runs/46307938275) PASS and [native CI #213](https://github.com/tharu8813/VEIL-Project/actions/runs/46307938319) PASS; VM candidate skipped, independent review absent.
- Add exact host-only veil://bookmarks and veil://history routes. Reuse existing per-fixture-window bounded memory collections (64 bookmarks, 128 visits) and mirrors, existing lifetime transaction for removal/clear, current render authorization and validated loopback navigation via address action. Existing bookmark toolbar creates entries. Non-fixture windows show unavailable, no real history or protected profile access, persistence, network policy or product activation. Refresh current library after mutation and recorded completion, invalidating stale controls.
- 226 focused source regex/count assertions passed by independent evaluation. Synthetic fixture adds routed deletion, clear and stale open/remove checks, verifies same native identity and existing mirrors. New CI and actual WPF/CEF runtime NOT RUN; successful open through library button remains to be verified. No main merge; live transfer and protected VM deferred.


### P3-02 개발용 세션 외형 설정 연동 (미완료)

- #393 exact head `b43f52fcc49eff6d4960bafce4e4b9752e0d9502`: [Windows/core CI #908](https://github.com/tharu8813/VEIL-Project/actions/runs/46308948449) PASS and [native CI #214](https://github.com/tharu8813/VEIL-Project/actions/runs/46308948400) PASS; VM candidate skipped, independent review absent.
- Add immutable session-only appearance preferences (normal/compact tab width; show/hide zoom toolbar; reset). Current render epoch, selected tab and dispatcher checks gate changes. Apply to all live windows and initialize future windows/tabs from the current value. Zoom shortcuts and essential controls remain unchanged. No file storage, protected profile read, engine/network policy change or activation; defaults reset on process restart.
- 237 focused source regex/count assertions passed by independent evaluation. Synthetic two-window fixture adds button toggles, stale refusal and reset with native identity preservation. New CI and actual WPF/CEF runtime NOT RUN; real product settings adapters remain deferred. No main merge.


### P3-02/P4 개발용 다운로드 진단 페이지 (미완료)

- #394 exact head `a78a5630b60fb24f3bfde6aef7c227e975f0b8df`: [Windows/core CI #909](https://github.com/tharu8813/VEIL-Project/actions/runs/46309761429) PASS and [native CI #215](https://github.com/tharu8813/VEIL-Project/actions/runs/46309761394) PASS; VM candidate skipped, independent review absent.
- Add exact host-only veil://downloads and toolbar entry. Read current window's live owned native views' existing download/Blob denial counters, show tab ordinal and selected flag; no URL, file name, path, payload or retry token. Counts are callbacks, not unique downloads; Blob included in total. Manual refresh validates current render/owner, closed tabs are excluded from refreshed snapshot. No transfer authorization, vault access, persistence or native policy change.
- 246 focused source regex/count assertions passed by independent evaluation. Added synthetic two-tab readback and stale refresh checks, no new actual download attempt or nonzero counter runtime evidence. New CI and actual WPF/CEF runtime NOT RUN. Actual transfer/vault management and protected VM remain deferred; no product activation or main merge.


- #395 compile failure at exact head `2a2076a09cec39a68f40dca30d7d6f81e9edc954`: [Windows/core CI #910](https://github.com/tharu8813/VEIL-Project/actions/runs/46310777112) FAIL at managed smoke adapter; [native CI #216](https://github.com/tharu8813/VEIL-Project/actions/runs/46310777145) FAIL at smoke host build. Both job logs report CS7036 at TabbedDevelopmentHost.cs:1559,1568 (three-argument WPF Thickness constructor). Existing product Debug/Release and Rust tests PASS. Correct both to four arguments with bottom spacing 12/8, add numeric Thickness arity regression source check. 24 numeric constructor calls and 246 focused source regex/count checks pass independent inspection; actual compile/CI and runtime pending. No change to download policy or product activation.


### P3-02/P4 개발용 네트워크 결과 및 오류 진단 (미완료)

- #395 corrected exact head `603270d54ebd8fbdc68db8a514b029ab81d52998`: [Windows/core CI #912](https://github.com/tharu8813/VEIL-Project/actions/runs/46311302433) PASS and [native CI #218](https://github.com/tharu8813/VEIL-Project/actions/runs/46311302427) PASS; VM candidate skipped, independent review absent. Previous Thickness compile failure resolved.
- Store only the current tab's latest accepted navigation outcome and safe diagnostic detail. CEF HTTP errors and known negative network codes are distinguished; canceled, success, foreign engine codes and process failure remain separate. No URL, raw exception, profile read, retry token, automatic retry, network configuration change or fallback. Selected web tab shows failure detail; network settings shows a read-only snapshot with guarded refresh.
- 256 focused source regex/count checks and 26 numeric Thickness arity checks passed by independent inspection. Synthetic fixture extends existing HTTP 404/recovery path with stale completion refusal and network panel readback; code classification for refusal/cancellation/foreign domain is synthetic, not actual network outage evidence. New CI and actual runtime NOT RUN. Proxy/DoH and protected network mode verification remain deferred; no product activation or main merge.


### P3-02 개발용 사이트 권한 차단 진단 (미완료)

- #396 exact head `39278861d96fee1ef1c85eb6f3e6ebaeb8674969`: [Windows/core CI #913](https://github.com/tharu8813/VEIL-Project/actions/runs/46340057973) PASS and [native CI #219](https://github.com/tharu8813/VEIL-Project/actions/runs/46340057881) PASS; VM candidate skipped, independent review absent.
- Existing exact veil://settings/permissions renders separate permission-prompt and media-access denial callback counters from current window's owned live native views, selected flag and tab ordinal. Manual refresh is render/owner bound; closed/foreign views excluded. No origin, device identifiers, request replay, permission grant, persistence, protected settings access or native policy change. Zero callbacks do not establish permission availability; counters are not unique requests or a permission database.
- 264 focused source regex/count and 28 numeric Thickness arity checks passed by independent inspection. Synthetic fixture adds two-tab readback, stale refresh refusal and closed-tab/other-window exclusion; no newly triggered actual permission prompt or nonzero runtime evidence. New CI and actual WPF/CEF runtime NOT RUN. Protected permission exceptions, product activation and VM remain deferred; no main merge.


### P3-02 개발용 사이트 데이터 조회 UI (미완료)

- #397 exact head `fc683e8a4d196062200b14faca871cf6a9a5d321`: [Windows/core CI #914](https://github.com/tharu8813/VEIL-Project/actions/runs/46340941669) PASS and [native CI #220](https://github.com/tharu8813/VEIL-Project/actions/runs/46340941678) PASS; VM candidate skipped, independent review absent.
- Existing exact veil://settings/site-data displays an explicit read action only in authorized synthetic fixture with current live view, native capability and fixture URL checks. Read shared fixture cookie domain names (exact loopback allowlist) and preserved current origin usage, null usage is unavailable, never zero by assumption. No cookie values, deletion controls, files, protected profile, persistence or network policy change. Single in-flight UI read; revalidate route/render epoch, owner, source, native ID and navigation before each publication and next query; defer fixture transfer during scan.
- 273 focused source regex/count and 30 numeric Thickness arity checks passed by independent inspection. Added fixture successful readback and stale publication after switching tabs; actual WPF/CEF runtime and new CI NOT RUN. Destructive UI controls and protected profile capability remain deferred; no product activation or main merge.


### P3-02 개발용 정확한 쿠키 도메인 삭제 UI (미완료)

- #398 exact head `e54bb5e20be35ccb31fe0f01da51552ca4476846`: [Windows/core CI #915](https://github.com/tharu8813/VEIL-Project/actions/runs/46341983195) PASS and [native CI #221](https://github.com/tharu8813/VEIL-Project/actions/runs/46341983543) PASS; VM candidate skipped, independent review absent.
- Exact observed synthetic loopback domain deletion only, with explicit per-domain selection and one-shot inline confirmation; shared fixture profile warning. Bind action to current snapshot, render epoch, native ID, source and navigation; recheck existing native deletion authorization before mutation. Invalidate snapshot and serialize read/write; cancel, new confirmation, rerender and duplicate actions cannot reuse authorization. Report issued request count, not verified deletion; require new scan. No full profile or origin storage deletion UI yet, no protected profile, persistence or activation.
- 282 focused source regex/count and 31 numeric Thickness arity checks passed by independent inspection. Existing fixture exact-domain deletion now uses page buttons, cancellation and duplicate refusal, then other-view readback proves other domain remains if actually executed. New CI and actual WPF/CEF runtime NOT RUN. Origin storage clear UI next, actual protected VM deferred; no main merge.


### P3-02 개발용 정확한 출처 저장 공간 삭제 UI (미완료)

- #399 exact head `76bbee93f5dca18a53c4f7e1d965f469a609755b`: [Windows/core CI #916](https://github.com/tharu8813/VEIL-Project/actions/runs/46342814658) PASS and [native CI #222](https://github.com/tharu8813/VEIL-Project/actions/runs/46342814723) PASS; VM candidate skipped, independent review absent.
- Only observed finite usage of the preserved authorized fixture origin permits storage clear. Derive origin from captured source, never user input. Share confirmation token and read/write exclusion with cookie action; cancel, duplicate, stale render and changed identity refused. Reuse fixed native origin-storage allowlist (local_storage,indexeddb,cache_storage,service_workers,websql,file_systems), excluding cookies and HTTP cache. Recheck authorization before native dispatch; do not imply rollback after dispatch or zero usage after command completion. Explicit reread. No full profile, protected profile, persistence or activation.
- 290 focused source regex/count and 32 numeric Thickness arity checks passed by independent inspection. Existing exact-origin fixture now routes successful clear through UI with cancellation/duplicate refusal; existing other-origin/cookie preservation assertions retained. New CI and actual WPF/CEF runtime NOT RUN; no main merge. Next independent UX/performance improvements.


### P3-04 개발용 유휴 탭 제목 갱신 최적화 (미완료)

- #400 exact head `4787b10503697c3d9e5d6044d755157e4dd739c8`: [Windows/core CI #917](https://github.com/tharu8813/VEIL-Project/actions/runs/46343594457) PASS and [native CI #223](https://github.com/tharu8813/VEIL-Project/actions/runs/46343594558) PASS; VM candidate skipped, independent review absent.
- Replace unconditional per-tick native title reads with owner-routed dirty flag and monotonic 250 ms fallback; new tabs and internal route transitions mark dirty, preserve internal titles, skip unchanged header assignment. One capacity observation serves add/new-window toolbar buttons; action guards remain live and authoritative. Single 10 ms pump, close/drain, navigation and security checks unchanged. Nominal stable title polling goes from 100 to about 4 reads/sec/tab (theoretical, not measured); callbacks can trigger additional reads. No memory or CPU benchmark claim.
- 300 focused source regex/count and 32 numeric Thickness arity checks passed independent inspection. Deterministic fixture title scheduling and internal-title preservation probes added. New CI and actual CEF/WPF runtime NOT RUN. No protected profile, product activation or main merge. Next inspect idle toolbar native polling and allocation costs.


### P3-04 개발용 도구 모음 반복 갱신 최적화 (미완료)

- #401 exact head `d526a9c30ac4da686bc877b15c236354cd658b78`: [Windows/core CI #918](https://github.com/tharu8813/VEIL-Project/actions/runs/46344465425) PASS and [native CI #224](https://github.com/tharu8813/VEIL-Project/actions/runs/46344465429) PASS; VM candidate skipped, independent review absent.
- Evaluate current internal-page gate once per synchronous toolbar refresh instead of repeating it for settings, reload and both history buttons; actual command checks unchanged. Capture current bookmark source once before scanning entries. Retain only rounded zoom percent and popup count as window-local formatting keys; unchanged labels skip formatting and writes, unknown zoom and zero popup count reset display. All live native observations, 10 ms pump, close/drain and security checks retained.
- 311 focused source regex/count and 32 numeric Thickness arity checks passed independent inspection. Deterministic fixture presentation probe added; actual CPU/memory gains and WPF/CEF runtime NOT MEASURED/RUN. New CI pending. No protected profile, product activation or main merge. Next inspect per-tick collection allocation and lifecycle.


### P3-04 개발용 메시지 처리 임시 할당 및 종료 객체 정리 (미완료)

- #402 exact head `fc2a0794515ead2b6ea3670e44c34019d2b21dbc`: [Windows/core CI #919](https://github.com/tharu8813/VEIL-Project/actions/runs/46345454930) PASS and [native CI #225](https://github.com/tharu8813/VEIL-Project/actions/runs/46345454931) PASS; VM candidate skipped, independent review absent.
- Reuse session and per-window stable iteration snapshots; clear references in finally, guard nested session ticks before CEF pump, keep rare action snapshots unchanged. No change to 10 ms pump, close order, adjacent selection or native drain. Replace capacity LINQ sum with direct iteration. Reap disposed managed view reservations every session tick only under existing IsSlotReleased (native close observed or explicitly disposed unattached view); creation still rechecks limits. No forced GC, no native callback lifetime shortcut.
- Nominal idle snapshot arrays avoided: one session + one per nonempty window each tick, approximately 200 arrays/s with one window or 500 with four at nominal 100 ticks/s, not measured memory or CPU improvement.
- 394 focused source regex/count and 32 numeric Thickness arity checks passed independent inspection. Fixture adds post-child-close reservation and empty reusable-buffer checks. New CI and actual WPF/CEF runtime NOT RUN; no protected profile, product activation or main merge.


### P3-05 개발용 브라우저 크롬 접근성 메타데이터 (미완료)

- #403 exact head `3e9b7ec294133e46a13cb2312e344fbe719956c7`: [Windows/core CI #920](https://github.com/tharu8813/VEIL-Project/actions/runs/46346383450) PASS and [native CI #226](https://github.com/tharu8813/VEIL-Project/actions/runs/46346383496) PASS; VM candidate skipped, independent review absent.
- WPF UI Automation names distinguish address, tab/window commands, zoom, navigation, find and fixture selectors; existing shortcuts advertised without new command routing. Tab visible title and selected/background/closing metadata updated on owner selection, title refresh and close. Internal heading level and current category status exposed. No native HWND accessibility bridge or focus behavior changes; no product activation.
- 334 focused host source regex/count and 32 numeric Thickness arity checks passed independent inspection. Fixture adds metadata readback; screen reader, keyboard traversal and actual Windows/CEF runtime NOT RUN. New CI pending, independent review and main merge deferred. Next keyboard focus traversal and layout usability.


### P3-05 개발용 키보드 탭 탐색 및 좁은 창 레이아웃 (미완료)

- #404 exact head `999144dc6d56433b25ef5294ba5c6cffea913511`: [Windows/core CI #921](https://github.com/tharu8813/VEIL-Project/actions/runs/46347202780) PASS and [native CI #227](https://github.com/tharu8813/VEIL-Project/actions/runs/46347202818) PASS; VM candidate skipped, independent review absent.
- Horizontal physical scroll for tab headers, wrapping toolbar, separate address row. Existing header list order and HWND pages unchanged; reject drop beyond visible viewport; selected header BringIntoView. Fullscreen hides/restores scroll viewport and address row together with old chrome. Unmodified Left/Right/Home/End only on focused current-owner tab header in active window; skip closing/foreign tabs, no global/native keyboard interception or new navigation authority.
- 345 focused host source regex/count and 33 numeric Thickness arity checks passed independent inspection. Fixture checks layout structure, keyboard target selection and fullscreen restoration, not actual focus routing or narrow-window rendering. New CI and actual Windows/CEF runtime NOT RUN; no protected profile, product activation or main merge. Next settings migration boundaries and persistence planning, no protected profile activation.


### P3-06 개발용 외형 설정 페이로드 및 버전 검증 (미완료)

- #405 exact head `ba7e99030cf95e75880c6048363ebcf476633b70`: [Windows/core CI #922](https://github.com/tharu8813/VEIL-Project/actions/runs/46348250137) PASS and [native CI #228](https://github.com/tharu8813/VEIL-Project/actions/runs/46348249988) PASS; VM candidate skipped, independent review absent.
- Prospective UTF-8 JSON v1 appearance payload only: version, compactTabs, showZoomControls. Fixed-order encoding, bounded 256 bytes, exact required fields, strict boolean types, reject unknown/duplicate fields, unsupported version, truncation, invalid JSON, trailing data. Decode returns null on failure; no automatic defaults, session mutation or migration. Reordered valid fields accepted. This is not authentication, encryption, protected storage authorization, filesystem persistence or permission to change product startup. Existing WebView2 browser-state.json, CEF session-only behavior, startupEnabled=false unchanged.
- 358 focused host source regex/count and 33 numeric Thickness arity checks passed independent inspection. Added in-memory WPF fixture for four combinations, deterministic encoding, all proper encoded prefixes, 19 malformed/foreign payloads, oversize and reordered valid object; verifies current session preferences remain unchanged. Actual C# runtime and full new CI NOT RUN; no disk writer, no protected profile, no main merge. Next synthetic persistence/migration transaction boundary; real durable adapter still gated on protected runtime and independent review.


### P3-06 개발용 외형 설정 저장·복원 트랜잭션 모델 (미완료)

- #406 exact head `b55943ec5182ddaa4a997922df9b46864102f848`: [Windows/core CI #923](https://github.com/tharu8813/VEIL-Project/actions/runs/46349297341) PASS and [native CI #229](https://github.com/tharu8813/VEIL-Project/actions/runs/46349297302) PASS; VM candidate skipped, independent review absent.
- Fixture-only synchronous in-memory store, defensive byte ownership, validated restored baseline before save, process-local revision compare-and-replace, final authority check, retire gate, no publish before acknowledged synthetic commit. Failed or stale saves leave bytes and current settings unchanged. No automatic default write over missing/malformed payload. Reentry refused. Existing session appearance unchanged; no production store, file access, durable acknowledgement, cross-process exclusion, authenticated anchor or rollback-resistance claim.
- 369 focused host source regex/count and 33 numeric Thickness arity checks passed independent inspection. Added fixture scenarios for byte-copy isolation, initial/late denial, simulated rejection/exception, reentry, stale revision, fresh reader restore, retirement before commit, missing/malformed initial bytes. Actual C# execution, new CI, protected runtime and independent review pending. No startup activation or main merge. Next scoped migration inventory and safe synthetic conversion without opening existing user data.


### P3-06 개발용 북마크·방문 기록 이전 계획 (미완료)

- #407 exact head `b1f8c52c022acfc34ad51d25eb6f0ccf50285ebd`: [Windows/core CI #924](https://github.com/tharu8813/VEIL-Project/actions/runs/46350215159) PASS and [native CI #230](https://github.com/tharu8813/VEIL-Project/actions/runs/46350215164) PASS; VM candidate skipped, independent review absent.
- Inspected existing apps/desktop/BrowserData.cs: PageEntry Title/Url/Visited/FolderId, separate BookmarkFolders, tabs/windows/selected/pinned, network/security, permissions, search, local suggestions, bookmarks bar. Only detached synthetic flat bookmark/history projections admitted here. No actual BrowserData.Load, path, native profile copy, data export, navigation, writes or live publication. All-or-nothing plan limited to 64 bookmarks/128 visits and exact authorized fixture HTTP loopback port; reject folder IDs, invalid titles/URLs, duplicate exact bookmark URLs and excess rows. Preserve repeated history visits/timestamps, no invented live CEF IDs. Detached read-only outputs; empty plan does not clear anything.
- Folder hierarchy, larger libraries, actual non-loopback URLs, open/pinned tabs/windows, search/appearance mapping, security/network/permission policies, cookies, credentials, storage/cache and download/vault data remain separate migration decisions and protected-runtime gates. Never infer permission to copy or activate; source remains unchanged. 
- 379 focused host source regex/count and 33 numeric Thickness arity checks passed independent inspection. Added synthetic fixture plan success, input mutation isolation, malformed/foreign rows, duplicate/over-limit refusal, empty plan and unchanged live lists/settings/view checks. Actual C# runtime, new CI and independent review pending; no protected profile or main merge. Next synthetic plan application boundary or packaging readiness; real migration deferred.


### P3-06 개발용 북마크·방문 기록 이전 트랜잭션 (미완료)

- #408 exact head `cb478e226be963340dc8bcd1d65c603b60ec88dd`: [Windows/core CI #925](https://github.com/tharu8813/VEIL-Project/actions/runs/46351040039) PASS and [native CI #231](https://github.com/tharu8813/VEIL-Project/actions/runs/46351039938) PASS; VM candidate skipped, independent review absent.
- Detached synthetic memory-only append transaction: one immutable snapshot reference publishes both lists and increments the revision once. Refuse empty plans, exact bookmark URL collisions (including same-title duplicates), combined capacity overflow, stale snapshot identity, reentry, revoked authority, retirement and simulated write rejection. Preserve existing entries, repeated visits and original timestamps; do not fabricate native history IDs. No replacement or deletion policy, no real profile reads/writes, no live UI publication or protected storage integration. This synchronous fixture model is not a durable, cross-process or authenticated transaction.
- Added fixture probes for successful append, stale baseline, collision, initial/late denial, exception, simulated write failure, reentry, either collection's capacity overflow, retirement during authorization, old snapshot stability, unchanged live lists/preferences/view. Added source boundary assertions and ordered smoke marker. New CI, actual C# fixture execution and independent review pending. No startup activation or main merge. Next packaging/release readiness inventory and gated protected-runtime verification; real migration and richer mapping remain deferred.


### P5-02 비서명 CEF 후보 빌드 출처·크기·라이선스 관측 (미완료)

- #409 exact head `5385ec8aa0faf24c521ac4874427501a1755250e`: [Windows/core CI #926](https://github.com/tharu8813/VEIL-Project/actions/runs/46355348095) PASS, [native CI #232](https://github.com/tharu8813/VEIL-Project/actions/runs/46355347952) PASS; VM candidate skipped, independent review absent. Compile/source checks are not C# fixture runtime evidence.
- Reuse the candidate inventory and pinned archive verification already in the build. For the isolated product-named candidate, compare every shipped non-VEIL file to a unique Release/Resources source (including renamed bootstrap), require exact core resource and en-US locale paths, record per-file SHA-256/length/source and payload byte totals. Distinguish the VEIL-built DLL. Copy the distribution LICENSE.txt outside the candidate and verify its hash; observe the already verified archive name/hash.
- New CI artifact contains only the unsigned build observation and detached license, not the product payload, installer, signed evidence or a complete SBOM. Retain for seven days; no changes to startupEnabled=false, installation or existing signature/pin gates. This ordinary build-path comparison is not retained-handle custody or an independent authenticity proof.
- Synthetic test additions: successful observation, same-length byte modification, ambiguous source, unmapped file, missing locale, missing and empty license. New Windows CI and real build observation pending; PowerShell execution unavailable in the editing environment. Full Chromium/CEF license obligation review, NOTICE and complete dependency SBOM, signing, actual package size/install/update/rollback/uninstall and security update policy still required. Next build observation CI verification and release readiness/maintenance contract; no main merge or protected VM execution.


### P5-02 CEF 후보 부분 CycloneDX SBOM 및 라이선스 증거 연결 (미완료)

- #410 exact head `c6c5891bcfa4830e115a02787e2c9f868e8cc0fe`: [Windows/core CI #927](https://github.com/tharu8813/VEIL-Project/actions/runs/46356331750) PASS, [native CI #233](https://github.com/tharu8813/VEIL-Project/actions/runs/46356331749) PASS, VM candidate skipped, independent review absent. Native job log reports 234 candidate files, 438836697 payload bytes, and six synthetic refusal cases PASS. Observation artifact 15348975211 is present for tested PR merge SHA `0419490076f00faccbba32e48b2423d6f473d00c`; artifact contents were not independently downloaded or rehashed.
- Added a separate candidate-only CycloneDX 1.5 document. Validate pinned archive name/hash, disabled scope, exact required paths, safe case-insensitive unique inventory and distribution mappings, integer sizes and totals, SHA-256 records, and actual detached license bytes/hash. Record CEF and embedded Chromium versions, per-file hashes, build commit, and explicit incomplete composition; never infer per-component license IDs or transitive dependencies. Preserve the existing WebView2 Rust/NuGet production notices and SBOM path unchanged.
- Native CI tests the model and generates a partial SBOM from the actual build observation and license, with the checked-out merge SHA verified against GITHUB_SHA. Upload alongside observation and license, not an installer. Direct pure-model inspection/execution: one valid and sixteen mutated observations passed expected outcomes; full Node test suite, external CycloneDX schema validation and new Windows CI pending.
- Complete Chromium transitive dependency/license/NOTICE review, final product SBOM integration, update policy, signed packaging and maintenance verification remain open. No protected runtime, main merge, release approval or activation. Next security update policy and prospective version/maintenance contract.


### P5-02 CEF 보안 업데이트 검토 및 pin 변경 분류 (미완료)

- #411 exact head `2a5320ca559b6d8fc52f70790733652e2d6df578`: [Windows/core CI #928](https://github.com/tharu8813/VEIL-Project/actions/runs/46357214828) PASS and [native CI #234](https://github.com/tharu8813/VEIL-Project/actions/runs/46357214831) PASS; VM candidate skipped, independent review absent. Native synthetic SBOM tests, real candidate partial SBOM generation and upload all succeeded. Observation artifact 15348649594 exists for PR merge SHA `72a86f639e67b384b4e2066cbf812a004acc2e72`; contents not independently downloaded or rehashed.
- Detached review-only pin classifier, using current candidate SBOM pin. Strict numeric CEF/Chromium versions, matching major, archive name/architecture and digest shape. Reject either version downgrade, same archive with different digest and distinct archive with same digest; hold unordered CEF git revision changes without a numeric CEF increment. Exact pin is unchanged; ordered forward versions are REVIEW_REQUIRED, never approval. No auto download, install, mutation, startup or signature/advisory assertion.
- Proposed maintenance practice (not a running monitor or an SLA): review official CEF builds, Chromium security advisories and applicable vulnerability records daily while preparing a release, immediately triage reported exploited/critical issues, block affected candidate release until evidence of remediation or a separately reviewed disposition. Record advisory URLs/IDs, affected/fixed ranges, current/proposed pin, checked time and reviewer. Unknown applicability is not a clean result. Verify the archive against independently reviewed upstream evidence; a hash from the proposed JSON is not proof of authenticity.
- A pin change must update all build, signing, runtime registration and SBOM pin consumers together, rebuild, rerun required CI and protected runtime gates, obtain independent review and regenerate signed package evidence. No fallback to an older vulnerable engine after activation; interrupted pre-activation restoration is a separate maintenance transaction. Actual upstream monitoring, vulnerability assessment, source authenticity, complete SBOM, licensing and protected release remain NOT RUN.
- Direct pure-model checks: 12 decision cases and 10 malformed proposed pins rejected as expected (22 total); Node test file additionally checks malformed current pins and actual configured pin. CI integration added; full runner/new CI pending. No main merge. Next prospective non-installing package maintenance and rollback planning model.


### P5-02 CEF 패키지 업데이트 중단 경계 및 복구 검토 모델 (미완료)

- #412 exact head `3a194b30dbb0db4f76a327e18918d2757aa15981`: [Windows/core CI #929](https://github.com/tharu8813/VEIL-Project/actions/runs/46358235250) PASS and [native CI #235](https://github.com/tharu8813/VEIL-Project/actions/runs/46358235275) PASS; VM candidate skipped, independent review absent. Native job also confirms packaging/SBOM tests and partial SBOM generation/upload passed.
- Separate pure review-only model for forward CEF pin changes; reuse pin classifier and bind ordered journal prefix to transaction identity, old/new archive identities, manifest and registration digests. Compare active, staged, previous and registration identities against exact known layouts. Require synthetic stopped broker, detached profile and exclusive maintenance observations. Missing or foreign data, journal gaps, unknown layouts and ambiguous activation hold. A single operation ahead of the journal may be considered for disabled preactivation restoration review; committed marker and matching layout permit only forward review, never automatic downgrade.
- All outcomes preserve the profile and deny actual installation, activation, automatic rollback/update and release approval. Supplied booleans and digests are observations for a synthetic model, not authenticated Windows evidence or authorization. No filesystem, registry, service, profile or existing WebView2 maintenance changes. Existing CEF preflight publication/recovery remains separate and disabled.
- Direct model execution with synthetic forward classifier: 31 expected outcomes; Node regression adds non-forward and malformed pin cases and non-mutation assertions. Full integrated Node runner and new Windows CI pending. Real journal durability, signature/custody checks, crash and power-loss tests, disabled restoration operations, uninstall and profile preservation remain unverified. Next: detached removal and recovery planning, then broader release readiness inventory; no main merge or protected VM execution.


### P5-02 CEF 후보 제거 중단 및 사용자 데이터 보존 검토 모델 (미완료)

- #413 exact head `ee9b6894494da12309e7073b8064d7621ea605c5`: [Windows/core CI #930](https://github.com/tharu8813/VEIL-Project/actions/runs/46359267126) PASS and [native CI #236](https://github.com/tharu8813/VEIL-Project/actions/runs/46359267156) PASS; VM candidate skipped, independent review absent.
- Detached removal review only for an isolated CEF candidate; reuse exact pin validation. Bind ordered journal prefix to transaction, candidate manifest, service identity, registration, profile identity and library anchor digests. Require synthetic exclusive maintenance, detached profile, no CEF process, candidate-only ownership, no conflicting transaction, untouched WebView2 and retained recovery material. Match exact disabled/stopped service, absent service, active/retained runtime boundaries. Hold unknown identities, running services, missing journal records, ambiguous marker or premature cleanup. Allow review of retained runtime cleanup only with matching committed journal and marker. Before commit, classify only known boundaries or one unrecorded operation; never reinstall automatically.
- All outputs prohibit actual install/startup/removal/automatic recovery/profile deletion and preserve profile, recovery registration and library anchor. Input claims are synthetic observations, not OS ownership or authenticated custody proof. No filesystem, registry, service, data or existing WebView2 maintenance changes.
- Direct model execution with stub exact-pin classifier: 38 expected outcomes; Node regression adds malformed pin and non-mutation assertions (39 cases), native CI integration. Full runner/new CI pending. Real removal, retained cleanup, restore, crash/power-loss, Windows identity/ownership and recovery evidence verification remain NOT RUN. Next: consolidated release-readiness inventory with explicit incomplete gates and prospective integration boundaries; no main merge or protected VM execution.


### P5-02 CEF 배포 준비 증거 통합 및 차단 상태 보고서 (미완료)

- #414 exact head `31bbc954d0f22c43cf054912022fc292455457dd`: [Windows/core CI #931](https://github.com/tharu8813/VEIL-Project/actions/runs/46360214747) PASS and [native CI #237](https://github.com/tharu8813/VEIL-Project/actions/runs/46360214697) PASS; VM candidate skipped, independent review absent. Packaging/removal contract tests and partial SBOM generation/upload succeeded.
- Add development-only readiness report by regenerating partial SBOM from actual detached license digest and unsigned build observation for the exact CI checkout SHA. Reject inconsistency rather than treating missing or modified evidence as success. Report two consistent development observations, payload size/count, and all 18 mandatory ADR-0010 Alpha criteria as NOT RUN for the CEF build; include independent review, integrated main CI, protected process admission/custody, real data migration, complete license/supply-chain review and explicit release decision as blockers. This is a conservative report, not a full gate runner or proof that historical tests never occurred. No promotion interface; decision always BLOCKED, startupEnabled/installable/releaseApproved false.
- Native CI generates `cef-release-readiness.json` beside existing unsigned observation, license and partial SBOM. The CI succeeds for consistent development evidence, not because release is allowed. Five direct report logic checks with stub SBOM regeneration passed; integrated Node tests with the real SBOM generator cover valid scope, tampering, wrong license/build SHA and input non-mutation. Full new CI pending. No actual protection, signed package or operating-system state is asserted.
- Consolidated next work: pin-consumer consistency and real integration boundaries that do not require protected VM first; then complete license/NOTICE and transitive SBOM, actual signed CEF installation/update/removal and protected migration. P0 independent review/main integration and P1/P2/P3/P4/P5 protected release checks remain open. Preserve existing WebView2 default and disabled CEF. No change to Gate A–E or ADR-0010 approval criteria.


### P5-02 CEF 버전 pin 기준 통합 및 소비자 일관성 검사 (미완료)

- #415 exact head `9e2fff8eeadee903d129e63cc0f8dcfe4d6fcbc8`: [Windows/core CI #932](https://github.com/tharu8813/VEIL-Project/actions/runs/46361175202) PASS, [native CI #238](https://github.com/tharu8813/VEIL-Project/actions/runs/46361175163) PASS; VM candidate skipped, independent review absent. Packaging contract tests, partial SBOM and blocked readiness report generation/upload succeeded. Observation artifact 15351385018 exists for PR merge SHA `eb5840a12279d4d5edd220ac0f576c970ba31de0`; contents not independently downloaded or rehashed.
- Extract the existing, unchanged CEF/Chromium/archive/SHA-256 identity to `scripts/cef-engine-pin.mjs`. SBOM retains its compatible exported pin; update and readiness logic share that identity. Keep independent literal pins in PowerShell signing/verification, standalone smoke bundle tooling and managed runtime registration parser so a mutable runtime configuration is not a new trust source. Source consistency checker validates nine explicitly enumerated consumers (six implementation/tool files, two regression fixtures, one smoke README), including the signed evidence writer and reader, archive download, bundle creation/run/check and runtime registration. Refuse missing, stale or duplicated expected literals. This is a maintained source contract, not proof of exhaustive future consumer discovery or upstream authenticity.
- Both general/core and native CI run the new test; native path filters include the new canonical pin/checker and previously unlisted checked consumers. Direct execution on nine fetched exact-base files passed; nine single-consumer digest drift mutations refused (18 checks). Full Node runner and new CI pending. No actual version update, network fetch, signature change, runtime registration change, main merge or activation.
- Next: strengthen non-installing package integration by binding the candidate build observation and partial SBOM to the prospective maintenance package identity without treating unsigned inputs as signed evidence; actual signed installation/update/removal and protected migration remain gated. Full license/NOTICE, vulnerability review, protected VM and independent review remain open.


### P5-02 비서명 후보 증거 식별자와 유지보수 검토 연결 (미완료)

- #416 exact head `6e01c74de0dd796cc0a43fe800ec1bb2dcca8b06`: [Windows/core CI #933](https://github.com/tharu8813/VEIL-Project/actions/runs/46362211249) PASS and [native CI #239](https://github.com/tharu8813/VEIL-Project/actions/runs/46362211203) PASS; VM candidate skipped, independent review absent. Native packaging/maintenance regression, partial SBOM and blocked readiness generation steps succeeded.
- Product-candidate build now records Git checkout HEAD before compilation and checks it again before observation publication; a Git checkout is required for this build option. This is not proof that working-tree bytes are clean or immutable. Observation sourceCommit must match the expected CI checkout and regenerated partial SBOM. New development identity binds exact observation, detached license and SBOM byte hashes with the engine pin and build commit; even formatting-only changes yield a different identity. Correlation is not authenticated custody, signed manifest evidence or upstream authenticity.
- Add evidence-bound review wrappers around existing update and removal models. Recompute identities from evidence bytes rather than trusting a supplied identity report; require exact matching synthetic intent manifest slots and engine pins before invoking previous journal/layout review. Mixed, malformed or stale evidence holds; no actual installation, deletion, launch, recovery or release authorization. Keep these IDs out of actual signed manifest and runtime registration trust paths. Native CI generates cef-package-identity.json beside existing development evidence; no payload/installer upload change.
- Eleven integrated JavaScript scenarios executed directly from fetched repository source with mocked Node Buffer/hash/assert/equality adapters (all expected outcomes); these are control-flow checks, not real SHA-256 or native Node tests. Added real Node test suite and CI execution, Windows build/checkout check and actual cryptographic byte hashing remain pending new CI. No main merge or protected VM.
- Next: connect the evidence-bound model to a disabled staging/maintenance rehearsal using separate synthetic data and exact ownership boundaries; do not modify existing WebView2 maintenance or authorize product activation. Complete CEF license/NOTICE and transitive SBOM, signed maintenance and real protected integration remain open.


### P5-02 격리 파일시스템 설치·업데이트·제거 연동 리허설 (미완료)

- #417 exact head `5675e5c0637137173d030ed8153f97213ca0daab`: [Windows/core CI #934](https://github.com/tharu8813/VEIL-Project/actions/runs/46363229355) PASS and [native CI #240](https://github.com/tharu8813/VEIL-Project/actions/runs/46363229341) PASS; VM candidate skipped, independent review absent. Native packaging/maintenance contract tests, readiness and candidate identity generation all succeeded; observation artifact 15350574397 exists for tested PR merge SHA `347cc60cbcaedcb1afc6ff01e9406742a352bd20`; contents not independently downloaded or rehashed.
- Test-only fresh mkdtemp fixtures, real regular-file bytes/hashes, exact file inventory, evidence identity recomputation, copy/rename staging and registration-file replacement, append-only exclusive journal record creation and commit marker, synthetic disabled service marker, profile/recovery/anchor/WebView2 byte preservation. The payload has fake executable names but contains only inert text. No caller-provided paths or production installer, registry/service APIs, protected volume, process launch or actual profile access.
- 7 preactivation update boundaries (exact or one operation ahead), restoration rehearsal using fixture-owned directory renames and registration replacement; postcommit forward-only and unrecorded marker refusal; same-length payload tamper and extra file refusal. 5 precommit removal boundaries, committed fixture cleanup, premature cleanup and anchor tamper refusal. Total 16 Node test cases. The test performs fixture operations, not a production recovery implementation; no actual process crash, power loss, journal flush/ACL durability, or OS evidence.
- Eleven direct source/syntax checks passed; actual Node filesystem execution not performed in editing environment. Native CI now runs the new tests, pending exact-head results. No main merge, protected VM, startup activation or release approval. Next: actual signed package interface boundary review, keeping real maintenance and protected operations disabled until independent custody/runtime evidence and explicit approval.


### P5-02 서명 패키지 검증 계약 및 비서명 증거 분리 (미완료)

- #418 exact head `0a7d0f0984d5a33732ec5d07ee5c6ad1a7694ae5`: [Windows/core CI #935](https://github.com/tharu8813/VEIL-Project/actions/runs/46364396408) PASS and [native CI #241](https://github.com/tharu8813/VEIL-Project/actions/runs/46364396381) PASS; VM candidate skipped, independent review absent. Native packaging/maintenance test step passed, including the 16 isolated filesystem rehearsal cases.
- Reuse existing detached signed candidate and preflight CMS verification, rather than implement a second installer. Require exact case-sensitive parsed object field sets at both manifest and per-file levels, string identity fields, bounded inventories (candidate 4–4096, preflight 12–8192), existing pinned archive, signature, thumbprint, exact file bytes and disabled flags. Unknown fields including unsigned evidence IDs and origin metadata cannot enter the signed runtime pin/staging contract. Existing writer formats, independent embedded archive pin, production chain verification and Authenticode checks unchanged.
- Extend both existing PowerShell CMS suites: positive control re-signing of original document, eight validly re-signed malformed documents per suite (extra fields, wrong field casing, non-string commit, enabled install/startup flags, unsigned identity kind, foreign file metadata and wrong file field casing). Candidate verification and runtime pin derivation must refuse; preflight verification and staging must refuse without creating a stage. Tests use ephemeral certificate and existing test-only trust/ACL/marker substitutions, not actual installed trust or OS custody.
- Eleven source assertions passed; PowerShell execution and new CI pending. Exact parsed fields do not establish raw JSON duplicate-key rejection or a retained-handle guarantee. No new real installer, activation, protected VM, main merge or release approval. Next: strict raw signed JSON parsing or independent signed proof correlation before publication, then complete licensing/SBOM and real migration/runtime integration; existing release gates remain blocked.


### P5-02 서명된 CEF JSON 원본 검증 및 중복 필드 차단 (미완료)

- #419 exact head `f84598f1aa6301821820fe3f1675870e58e1333e`: [Windows/core CI #936](https://github.com/tharu8813/VEIL-Project/actions/runs/46365512275) PASS and [native CI #242](https://github.com/tharu8813/VEIL-Project/actions/runs/46365512257) PASS; VM candidate skipped, independent review absent. Core candidate evidence and preflight package suites succeeded, including previously added re-signed malformed object checks.
- Both signed candidate and preflight readers validate the same CMS-verified bytes before PowerShell object conversion. Strict UTF-8 and a bounded C# lexical/structural validator (Windows PowerShell 5.1-compatible source) require one root object, case-insensitive unique keys per object, plain printable ASCII strings (max 240, no escape spelling), canonical nonnegative Int64 integers, booleans, arrays/objects, standard whitespace, maximum depth 4 and token budget 100000. Existing v1 writers emit only this subset; parsed exact field/type checks, signature chain, independent signer and commit/archive pins, and file inventory verification remain unchanged. No generic JSON parser replacement.
- Both existing ephemeral CMS suites re-sign 14 raw malformed or ambiguous documents each: exact/case-variant/escaped duplicate key, duplicate installable, nested duplicate bytes, escaped key, fractional/leading-zero/exponent numbers, comment, trailing comma, concatenated object, BOM and array root. Require refusal before runtime pin derivation or creation of any stage. Existing positive controls unchanged. Twelve source assertions passed; actual C# compilation, PowerShell and CI execution of this revision pending. No raw parser execution claimed in the editing environment.
- No retained-handle or installed custody guarantee, real installation, profile mutation, CEF activation, protected VM, main merge or release approval. Next: correlate the verified signed proof bytes throughout staging/publication and inspect remaining custody gaps; then complete licensing/SBOM and real migration/runtime integration. Existing WebView2 default and release gates unchanged.


- #420 exact head `391c23f3da560cb299312109bf973a4be3fa1c11`: [native CI #243](https://github.com/tharu8813/VEIL-Project/actions/runs/46366542850) PASS; [Windows/core CI #937](https://github.com/tharu8813/VEIL-Project/actions/runs/46366542836) FAIL at candidate evidence test line 125, "Raw JSON mutation did not change input." Rust job PASS; preflight suite did not reach execution. VM candidate skipped. The log did not identify the specific case. Culture-sensitive PowerShell -ceq can treat BOM as ignorable despite different bytes; the test guard was inappropriate for exact-byte mutations. Replace with ordinal comparison of lossless Base64 encodings of original and mutated UTF-8 bytes in both suites, log case names before signing, and pass the exact checked bytes to CMS signing. All 28 original cases and production validation remain intact. Exact new CI pending; no security claim or main merge.


### P5-02 서명 증거 스테이징 및 게시 연속성 강화 (미완료)

- #420 fixed exact head `d83f06823435a6442358390cfd235e43a9ea99df`: [Windows/core CI #939](https://github.com/tharu8813/VEIL-Project/actions/runs/46367571011) PASS and [native CI #245](https://github.com/tharu8813/VEIL-Project/actions/runs/46367570867) PASS; VM candidate skipped, independent review absent. Candidate evidence, preflight and candidate staging tests all passed, including the corrected raw JSON mutations.
- Candidate staging captures the original manifest and CMS digests before source verification, checks after verification, checks staged/source proof hashes before and after revalidation, compares the final source manifest with the initial manifest. Preflight staging retains all four original proof digests, checks source after initial verification and after final stage plan, compares the final plan proof hashes with the original. Publication and recovery inspection use the stage plan manifest digest rather than a fresh independent digest; normal publication compares all four proof files and revalidates binary/registration pairs after safe-state callbacks before journal/move boundaries. Existing recovery and disabled startup policies remain intact.
- Three synthetic regression scenarios substitute semantically identical JSON with different bytes and valid CMS using the same ephemeral signer: candidate stage, preflight stage, publication after copy verification. Require proof mismatch refusal, quarantine of partial stage/transaction, no live destination publication in the tested early boundary. Twelve source checks passed; actual Windows PowerShell execution and new CI pending. These are repeated snapshots, not continuous handle custody, authenticated OS state, or proof of absence of a swap-and-restore race. Actual signed/protected VM installation, independent review, main merge and activation remain NOT RUN. Next focus: complete licensing/SBOM integration and isolated data migration/runtime gaps rather than claiming product release from source checks.


### P5-02 기존 잠금 의존성 및 CEF 부분 SBOM·고지 통합 (미완료)

- #421 exact head `83f0f6097549c19f60369be213fb721091ad5ec7`: [Windows/core CI #940](https://github.com/tharu8813/VEIL-Project/actions/runs/46391256750) PASS; signed candidate/preflight/staging and existing license policy steps passed. Native workflow not triggered for this head, VM skipped, independent review absent.
- Reuse the existing locked Cargo/NuGet generator in native CI after locked restores. Combine its development SBOM with the regenerated exact-commit CEF candidate inventory and bind the seven input files by SHA-256 (base SBOM/notices, project LICENSE/NOTICE, CEF observation/license/SBOM). Preserve WebView2 SDK as a retained lock dependency; do not imply actual CEF binary linkage or complete Chromium inventory. Separate development-only CycloneDX composition incomplete and BLOCKED license-review report with unresolved obligations; upload original input evidence alongside reports. No change to ordinary signed packaging or license allowlist.
- Eleven Node regression cases added (positive deterministic output and ten invalid/mixed inputs); new CI pending. Actual locked dependency generation and full Chromium transitive/license/NOTICE review not established by this change. No signed installation, startup activation, protected VM, independent review or main merge. Next focus: isolated browser library migration integration while retaining the release licensing blockers.


### P4/P5 브라우저 공용 라이브러리 메타데이터 이전 연결 (미완료)

- #422 exact head `a8b52fd87db1871da97472d5236962b9a5eec998`: [Windows/core CI #941](https://github.com/tharu8813/VEIL-Project/actions/runs/46392444794) PASS and [native CI #246](https://github.com/tharu8813/VEIL-Project/actions/runs/46392444974) PASS; integrated development inventory and license evidence generation passed. VM candidate skipped, independent review absent.
- Move existing immutable PageEntry definition unchanged into shared source. Add detached CefLibraryMigrationProjection using actual PageEntry and BookmarkFolder records, existing hierarchy validation, bounded 64 bookmarks/128 visits/64 folders, caller URL predicate, exact duplicate bookmark refusal, repeated visits and timestamps preserved. Reject invalid/missing/cyclic/deep folder relationships, folder-bearing history and invalid metadata. WPF fixture now uses the shared projection with empty folders and its existing loopback restriction; flat fixture still refuses folder-bearing input rather than silently flattening. No profile file read/write, native history IDs, credentials, production activation, or protected authority.
- Link actual source into NetworkPolicyCheck and add positive/detachment and 15 refusal scenarios plus empty input control; compile and execute in existing CI. Local .NET execution and new CI not established. Next: folder-aware detached destination transaction and migration preview, then protected writer/session integration only under existing authority gates. Main and WebView2 behavior unchanged.


- #423 exact head `026caf62a0398d7961681f1e54db5ce94ba16f19`: [native CI #247](https://github.com/tharu8813/VEIL-Project/actions/runs/46394201275) PASS; [Windows/core CI #942](https://github.com/tharu8813/VEIL-Project/actions/runs/46394201431) FAIL in Check download retry context contract, subtest 131 of tests/security/tab-lifetime-contract.test.mjs at line 1406, obsolete private LegacyFixtureEntry regex. Rust job PASS; VM skipped. Update structural assertions to inspect the actual shared PageEntry and projection sources and both project links; preserve fixture authorization, bounds, field validation, folder hierarchy, duplicate policy, detached collections and no side effects. Three targeted source contract blocks executed against fetched exact sources using a JS assertion adapter, 40 assertions PASS; full Node/.NET/Windows CI pending. No production code or security policy changes in this correction.


- #423 corrected head `6d1829722aea731c472420063a750dd750c61577`: [native CI #249](https://github.com/tharu8813/VEIL-Project/actions/runs/46395685055) PASS; [Windows/core CI #944](https://github.com/tharu8813/VEIL-Project/actions/runs/46395685115) FAIL earlier in Compile isolated recovery owner desktop and verify refusal outside install, after successful compilation (0 errors), "VM owner refusal timed out." Rust PASS, VM skipped. The 10-second timeout log did not identify which argument case or establish the root cause of the delay. Separate the small argument and installed-path refusal from the non-inlined WPF/session body; full RequireEnvironment remains mandatory before any activation, and subsequent checks unchanged. CI uses direct process start with explicit argument tokens, 30-second bounded refusal wait, timeout tree termination and bounded root-exit confirmation, logs per-case elapsed time and requires exact exit 2 (timeouts still fail, no retries or bypass). Nineteen targeted owner source assertions passed using fetched source and JS assertion adapter; Windows execution/new CI pending. Previous migration contract correction unchanged. No protected VM or main merge.


### P4/P5 폴더 지원 공용 라이브러리 이전 트랜잭션 (미완료)

- #423 exact corrected head `349741fb9065cb6c56720d75ce0529913b178be8`: [Windows/core CI #946](https://github.com/tharu8813/VEIL-Project/actions/runs/46396954280) PASS and [native CI #251](https://github.com/tharu8813/VEIL-Project/actions/runs/46396954156) PASS; recovery owner refusal and download retry/source contract steps succeeded. VM candidate skipped, independent review absent.
- Add shared in-memory CefLibraryMigrationStore with immutable snapshot of bookmarks, history and folders. Independent incoming projection validation, combined capacity and hierarchy/duplicate validation using existing policy, no cross-source folder references, exact bookmark URL/folder ID collision refuses whole append. Repeated visits, folder IDs, ordering and timestamps retained. Owner-thread editing, reentry/stale revision refusal, authority check before and after candidate preparation, serialized retirement and final snapshot publication. No durable file writer, no protected session admission, no actual profile read/write.
- Core tests exercise detached snapshots, invalid data/authority, stale revision, cross-thread/reentrant edit, three independent capacity failures and retirement from another thread; WPF existing migration probe additionally rehearses shared folder-aware store. Thirteen targeted structural assertions passed against fetched source; actual new C# compile, core execution and WPF runtime probe remain pending (native compile alone does not execute the WPF probe). Existing flat transaction retained and no production activation or main merge.
- Next: folder-aware migration preview tied to exact source and destination snapshot, then protected writer integration subject to established authorization and durability gates.


### P4/P5 데이터 이전 미리보기 및 단일 확인 연결 (미완료)

- #424 exact head `9f06615bd5352e1a2ab7a7e177e6843d6b0baa91`: [Windows/core CI #947](https://github.com/tharu8813/VEIL-Project/actions/runs/46417052151) PASS and [native CI #252](https://github.com/tharu8813/VEIL-Project/actions/runs/46417052140) PASS; VM candidate skipped, independent review absent.
- Shared store preview returns only current revision and incoming/result counts, or explicit invalid/empty/capacity/bookmark/folder collision/unavailable status. No publication during preview. Keep detached source and destination snapshot bound to exact issued preview object; confirmation consumes it once and revalidates freshly supplied source at both append authority checkpoints, including exact timestamp offset, order, titles, URLs and folder metadata. Cancel, supersession, successful direct append and retirement clear pending evidence. Owner thread/reentry and existing atomic append rules retained.
- Core preview regressions cover statuses, counts, cancel/forgery/replay, changed source and offset, late source mutation, authority loss, stale destination and retirement. Existing WPF synthetic probe rehearses preview/cancel/confirm with independent destination. 27 targeted source assertions passed via fetched source and JS assertion adapter; actual new .NET tests and WPF runtime not executed here. No user-facing migration dialog yet, no durable writer, actual profile read/write or authenticated custody. Source rechecks are observations, not continuous external source locking.
- Next: connect a fixture-only user-facing preview dialog, then actual protected source snapshot and durable writer contract under established authority gates. No activation, main merge or release approval.

### Detached migration generation payload (development only)

- Parent #426 exact `d68b62c`: Windows/core #949 and native #254 PASS; VM #56 skipped; no independent review.
- Add deterministic binary v1 payload for the detached migration snapshot, revision, bounded ordered bookmarks/visits/folders, exact timestamp offset and folder identity. Strict UTF-8, bounded lengths/counts, exact version and EOF, existing shared URL/hierarchy validation on encode/decode. Payload is plaintext, not encryption; existing authenticated generation envelope provides integrity, encrypted volume provides confidentiality. Never decode untrusted bytes as authoritative storage.
- Core fixture confirms synthetic migration, sends payload through the existing one-shot authenticated generation commit, verifies exact anchor and decodes resulting record; checks malformed/truncated/foreign inputs, URL denial, initial authority denial, stage interruption, anchor refusal and no replay. No actual profile, broker IPC wiring, disk writer, protected authority or product startup change. New CI and real protected runtime pending.
- Next: bind confirmed migration candidate and exact destination generation to the protected writer receipt with explicit recovery-required handling; no actual installation, live profile write or main merge until existing custody/review/VM gates are met.

### Detached migration publication receipt boundary (development only)

- Parent #427 exact `d5183f6`: Windows/core #950 and native #255 PASS; VM #57 skipped; no independent review.
- Rehearse an authenticated destination baseline in private scratch storage. Bind the exact issued preview to the original destination observation, source metadata including exact timestamp offsets, and expected generation; reject stale or foreign observations. Only a trusted synchronous publisher may receive the candidate bytes and current-authority callback.
- One valid confirmation attempt consumes the approval. Clean refusal, committed, recovery-required and committed-with-recovery-required remain distinct. Reject inconsistent receipt identity/generation; treat lost recoverable receipts as recovery-required. Never expose scratch data as a committed snapshot; reopen independently authenticated storage. Clear temporary payload bytes. A confirmed irreversible commit is not downgraded solely because the session retires afterward.
- Core synthetic fixture reuses the existing authenticated generation transaction, exercises 16 approval/receipt/failure scenarios and a nonempty anchored baseline successor. New CI and actual protected runtime not run in editing environment. Receipt mapping is a trusted fixture contract, not independent authentication, broker IPC or an installed writer. No product activation, real profile mutation, or main merge.
- Next: design and test the exact broker request/receipt adapter and retained authority binding without enabling installed dispatch or live profile writes. Protected custody, independent review and disposable VM validation remain mandatory.

### Detached migration broker wire contract (development only)

- Parent #428 exact `3255815`: Windows/core #951 and native #256 PASS; VM #58 skipped; independent review absent.
- Shared fixed-width v1 request (120 bytes) and reply (45 bytes) bind nonce, store identity, exact anchor digest, expected generation/revision, candidate length and SHA-256 digest; reply binds full request digest and exact status/generation combination. Payload remains separately bounded to 2 MiB. No changes to the existing 4096-byte command parser or dispatch.
- Desktop one-shot publisher and broker-side detached commit adapter reuse the existing migration publication and authenticated generation transaction. Broker caller must supply independently retained destination/key/root/storage state, authority and semantic validation; request digest is correlation, not authentication. Missing or malformed replies after transport entry require recovery, not retry. Local instance replay prevention is not a durable cross-session request registry.
- Core synthetic tests cover 15 end-to-end outcomes, exact framing, all truncated prefixes, unknown status, oversized length, zero nonce and response mismatch. New CI and installed runtime not run in editing environment. No pipe, real profile access, authenticated transport, installed dispatch, activation or main merge.
- Next: bind request processing to retained broker ownership and a broker-owned candidate validator, then independently validate protected runtime and transport before enabling actual dispatch.

### Broker-owned anchored migration validation (development only)

- Parent #429 exact `b953f50`: Windows/core #952 and native #257 PASS; VM #59 skipped; independent review absent.
- Read only the exact latest anchored payload after complete authenticated chain observation; reject pending/suffix, malformed or missing generation, root/anchor mismatch. Return null only for authenticated genesis. Clear owned plaintext buffers, including on failed observation. Existing count-only inspection remains available.
- Link pure shared snapshot/codec sources into the broker. Under the existing retained owner coordinator and caller-held operation gate, derive revision and baseline from broker storage, never client metadata. Require candidate revision +1, exact unchanged ordered prefix including timestamp offsets and folder identities, and nonempty independently valid append. No cross-source folder references, deletions, replacements or revision jumps.
- Reuse detached wire adapter and existing generation commit. Uncertain state revokes the key and latches or retires the coordinator. Core fixture adds 15 cases including successful append, stale replay, destructive candidates, revoked owner, cancellation, tampered baseline and pending stage. New .NET CI not yet executed here.
- Still a detached rehearsal: no installed named pipe, actual owner admission, journal-backed protected writer, real profile writes, CEF activation or main merge. Next: bind actual retained owner/registration and journal-backed publication using the existing protected storage path, with installed dispatch disabled pending independent review and protected VM evidence.

### Journal-bound owned migration publication (development only)

- Parent #430 exact `0105eab`: Windows/core #953 and native #258 PASS; VM #60 skipped; independent review absent.
- Require existing, clean, exact-anchor recovery journal before reading the migration baseline. Owned migration uses the journal-bound generation transaction after broker-side candidate validation; unjournaled wire entry retained only for detached fixtures. Existing clean-refusal, committed, recovery-required and committed-with-recovery-required distinctions survive the wire receipt and owner coordinator.
- Rehearse arm-before-stage, interrupted arm/stage/publication/anchor/clean transitions, invalid or stale journal, no mutation on early refusal, key retirement and same-owner quarantine. Extend owned migration fixture from 15 to 28 scenarios and verify fresh-owner refusal for seven armed interruption cases. No automatic repair/reset or retry. New CI and actual crash/power-loss behavior remain unverified.
- Still detached: caller must retain real registration, key, root, anchor and journal writer exclusion; installed registry adapter, authenticated owner admission, actual IPC and profile writes are not connected to this migration path. Next: integrate with existing registered profile append lease under retained owner and writer custody, keeping dispatch and startup disabled until independent review and protected VM validation. No main merge.

### Registered profile migration storage bridge (development only)

- Parent #431 exact `2b6c09d`: Windows/core #954 PASS (Windows .NET/source and Rust authenticated encryption jobs); VM #61 skipped. No native workflow run observed for this C#-only head; no independent review.
- Extract the already-owner-gated bound validation routine and reuse it inside the existing registered profile/token/DPAPI root/append handle/registry journal and machine writer exclusion path. Do not acquire a second owner gate or expose key/root bytes. Migration cannot fall back to the unjournaled fixture route. Preserve committed-with-recovery receipt across cleanup failures.
- Add dormant private broker migration entry and correlated wire reply, with the same serial gate, retained owner admission, token and registered profile checks as existing append. Caller must supply a broker-owned URL policy and independently authenticated owner generation; no installed pipe handler, client-supplied authority, startup activation or dispatch. The legacy generic append entry remains dormant.
- Disposable Windows fixture exercises two journaled migration generations, refusal of destructive append, exact anchored payload readback through retained handles, interrupted journal and fresh-root refusal. Fixture uses synthetic protection and HKCU, not installed HKLM/LocalSystem or a protected VM. Existing structural contracts now assert only the dormant wrapper may reach the migration route. New CI/Windows execution pending; 19 targeted source checks passed.
- Next: implement the separately bounded authenticated transport/admission model without dispatch activation; verify actual protected Windows environment, independent reviews and continuous custody before enabling runtime or merging main. No real user profile was mutated.

- CI correction: PR #432 head `9f2d0b0`, Windows/core #955 failed local-write source analyzers (225/227 passed); Rust and earlier compile steps passed. The generic bound-commit source assertion assumed no migration branch, and installed journal acquisition was duplicated (4 sites instead of the existing bound of 3). Consolidate installed acquisition in one private shared core and assert both journaled branches explicitly. Retain the three-site limit and dormant dispatch restriction; all 27 direct protected-root source assertions in ten test blocks matched after correction. Full Windows/core rerun, including previously skipped later fixture steps, remains pending.

### Bounded migration message exchange and retained peer model (development only)

- Parent #432 exact `8c481d2`: Windows/core #958 PASS including Windows .NET/source and Rust jobs; VM #65 skipped; no independent review, no native workflow observed for this head.
- Shared connected message-mode channel adapter and one-shot client/server exchange; fixed 120-byte header before bounded allocation (2 MiB maximum), exact single-message end, strict request/payload and reply correlation, fragmented reads, separate receive/operation/delivery deadlines, temporary candidate and send buffer zeroing. Missing reply after attempted send and consumed exchange are not retry permits.
- Broker connected peer lease retains kernel process handle, exact existing owner identity/generation and primary token observation; repeated checks must remain bound to the same live process. The future trusted dispatch must check this authority under the broker gate before mutation. Client exchange requires an independently authenticated server callback; installed service lease integration and actual endpoint admission (including client impersonation/ACL) remain unimplemented.
- Add 27 portable synthetic exchange scenarios (17 receive, 10 send) including malformed/split/oversized/truncated messages, peer denial/revocation, lost response, late cancellation and repeat attempts. Add structural checks for separation and no installed listener; 12 targeted source assertions matched. New CI not run in editing environment; actual Windows pipe and protected VM evidence pending.
- Next: connect separate local endpoint, exact registered owner admission and client-side installed server verification to the dormant registered migration bridge without starting a service listener. No live dispatch, user profile writes, activation or main merge.

### Dormant local migration endpoint and service identity binding (development only)

- Parent #433 exact `e07dc77`: Windows/core #959 and native compile #259 PASS; 27 portable exchange scenarios passed; VM #66 skipped; independent review absent.
- Separate Windows local message-mode endpoint uses a fixed name, first/only instance, remote-client refusal, SYSTEM and exact registered SID data ACL (no user create-instance right), and single-open client. Client-side dormant broker-assembly adapter reuses retained SCM, service process, LocalSystem token and protected executable verification; not linked to the desktop publisher yet.
- A private, uncalled one-shot accept entry captures the authenticated owner generation and independently retained process under the existing serial gate, then receives outside that gate. Full-message impersonation checks the actual message token against the retained process/logon, and the registered commit path requires the peer callback inside the existing owner gate through mutation. The reply remains correlated and the connection is retained until client close or bounded drain. No generic command or service lifecycle caller.
- Eight disposable native Windows pipe scenarios exercise first-instance exclusion, 96 KiB single-message transfers, wrong owner/generation, split/oversized messages, revoked authority, denied server and second-message discard. They do not establish production service/ACL or desktop standard-user access. 43 targeted source assertions matched; full CI and real native fixture execution remain pending.
- Next: integrate the client into the authenticated desktop owner and bind a broker-owned URL policy/independent migration confirmation; verify standard-user service identity access and protected Windows VM before enabling any listener. No real profile writes, product activation or main merge.

### Dormant asynchronous desktop migration client (development only)

- Parent #435 exact `8dd1243`: Windows/core #961 PASS, VM #67 skipped, no native workflow for this C#-only head, independent review absent.
- Desktop links the existing installed endpoint client and retained SCM/process/token/executable verification sources in a read-only client compilation mode. Broker pipe creation, process termination/assignment, virtual-disk attachment and token duplication are excluded from this build; no broker service, protocol dispatcher or protected-profile implementation linked.
- Add async confirmation and one-shot publisher for an independently authenticated destination. Preview/source/current checks remain on the initiating owner thread until the final pre-send check; response processing is asynchronous. Before-send refusal differs from attempted-send uncertainty, exact correlated receipts survive late cancellation, temporary candidate bytes are cleared, and consumed confirmation cannot replay. The synchronous fixture path remains compatible.
- Add twelve portable confirmation scenarios (receipt statuses, pre-send owner/source changes, cancellation, missing/invalid response, transport exception, concurrency, buffer clearing). 48 existing and 18 new targeted source assertions matched; three client-mode source slices inspected for excluded methods and balanced conditionals. New .NET compilation/runtime tests not executed locally; actual standard-user service query/token/image access remains unverified in protected VM.
- The factory is dormant, not invoked by a window, startup, unlock or product dispatch. The independently authenticated destination/anchor acquisition, broker-owned URL policy and independent migration confirmation, actual standard-user service access, service lifecycle/drain and protected VM review remain gates before activation. No real profile writes or main merge.

### Independent migration approval and shared URL metadata policy (development only)

- Parent #436 exact `c736881`: Windows/core #962 PASS and CEF native #261 PASS; VM #68 skipped; independent review absent.
- Fixed metadata-only HTTP/HTTPS boundary shared by dormant desktop publication factory and broker. Reject embedded credentials, escaped authorities, control/format characters, malformed percent escapes, invalid port and non-web schemes; no network access or HTTPS exception is granted. Stricter syntax can refuse existing unusual URL metadata; no normalization, deletion or fallback.
- An independent protected 96-byte approval binds the exact store, anchor, revision, payload length/hash, live owner identity and unique authenticated unlock generation, with at most five minutes remaining validity. The final client nonce is deliberately excluded so approval can precede sending. The existing-only protected approval lease retains read handles, exact ACL and record evidence and creates a flushed create-new claim named by independently issued approval ID before opening the profile. Partial/existing claims forbid reuse, including a different client nonce. Current approval is rechecked under the existing serialized gate through journaled mutation; no automatic issuance, retry, cleanup of production claims or alternate writer.
- Added portable URL/approval cases and ten disposable Windows filesystem scenarios. 19 new approval contract assertions and 108 direct broker/desktop-factory regex checks matched (overlap between groups); .NET compile and executable fixtures pending CI. A protected approval issuer/review and authenticated destination acquisition are not implemented by this stage; the opaque unlock identifier is not exported to untrusted clients. Clock freshness is software-based, not hardware anti-rollback. Standard-user service access, real protected VM and independent review remain required.
- No UI activation, installed listener, live profile write or main merge.

### Authenticated migration baseline acquisition (development only)

- Parent #437 exact `6c6c680`: Windows/core #963 and native #262 PASS; VM #69 skipped; independent review absent.
- Add a read-only baseline reader under the retained owner/serial gate, both protected registrations, user read-access probe, protected root/key and read-only recovery journal exclusion. Require exact clean journal/anchor, bounded canonical generation inventory without pending/unanchored suffix, full authenticated chain and strict metadata payload; independently recheck journal/anchor/inventory/owner before releasing detached snapshot. No missing-data genesis synthesis. Revoke key on failure and zero temporary plaintext payload. Return only detached store ID, copied anchor and validated immutable metadata, not root key/token or file handles.
- Desktop factory binds the exact detached baseline object and its anchor to publication and publisher. No transport to deliver that baseline to desktop yet; future bounded authenticated read IPC must use separate read admission, correlation, cancellation and session binding. Approval issuance/review remains independently gated and unimplemented.
- Fifteen portable read scenarios and three actual Windows fixture read observations (genesis, committed generation 2 and armed-journal refusal). 275 targeted source regex/count assertions passed; five explicit broker token-acquisition slices and no outside acquisition verified. New .NET compilation and runtime fixtures not executed locally. Existing Windows fixture is synthetic, not protected VM evidence.
- No installed listener, real profile write, product activation or main merge.

### Detached authenticated baseline read message exchange (development only)

- Parent #438 exact `24dbe6d`: Windows/core #964 and CEF native #263 PASS; VM #70 skipped; independent review absent.
- Separate read-only request and response magic, fresh nonzero nonce, exact request digest, bounded payload length, anchor and body digest, strict genesis/non-genesis decoding and one-message boundaries. The response re-encodes validated semantic metadata rather than exposing original encrypted generation bytes. Neither digest establishes authenticity: both ends must retain independently authenticated live session authority.
- Single-use asynchronous request/respond adapters check authority and cancellation before/after reads, before/after response delivery, and before returning decoded metadata; refusal returns no snapshot. Clear temporary encoded payload, body and reply frame. Managed immutable snapshot strings cannot be guaranteed erased.
- Portable fixtures add 22 exchange scenarios and genesis/non-genesis authenticated-reader wire round trips. New Windows/.NET CI and protected VM validation remain pending.
- Next: connect a separate authenticated local read endpoint and desktop client, retain exact broker unlock generation through delivery under the appropriate custody boundary, and prove the standard-user service identity and pipe admission. Revocation can race an in-flight OS write; callback checks alone are not sufficient for installed activation. No named pipe or live dispatch is added here, no approval issuance, real profile write, activation or main merge.

### Dormant authenticated baseline local endpoint (development only)

- Parent #439 exact `3c06f07`: Windows/core #965 and CEF native #264 PASS; VM #71 skipped; independent review absent.
- Separate local first-instance message-mode read pipe, same restrictive registered SID data rights and remote denial, exact installed LocalSystem image and retained service verification. Desktop adapter requires an independently retained thread-safe owner observation; no window, startup, command or unlock invokes it.
- Retain the broker owner process and exact unlock generation, authenticate the full request's impersonation token, and enter the existing serial gate for the read and bounded response delivery. Delivery is single-use, checks live authority around encoding and the OS write, and has a five-second cancellation budget. Peer lease cannot be reused across read/write operations. Temporary frame bytes are cleared.
- Add seven disposable native read-pipe scenarios (valid, foreign generation, revoked, malformed, wrong protocol, denied server and revocation under custody), including separate pipe namespace and read/write reuse refusal. Structural contracts retain the existing five token acquisition slices and forbid product dispatch. New Windows/.NET execution is pending.
- Broker serialization orders broker-mediated lock changes against delivery; it does not make an in-flight OS write revocable, erase delivered data, or keep the root/journal lease open after snapshot acquisition. Standard-user service access and actual protected VM proof remain unverified. Next: independently issue and verify exact migration approval; then bind product owner lifetime, review and activate only after evidence. No installed listener, live profile writes, activation or main merge.
 
### Detached independent migration approval issuer (development only)

- Parent #440 exact `a731b32`: Windows/core #966 and CEF native #265 PASS; VM #72 skipped; independent review absent.
- Independent authority supplies retained owner/unlock generation, fresh authenticated destination and fresh source observations. Single-use issuer takes an owned bounded candidate, verifies exact request digest and destination anchor, requires the existing nonempty append-only policy and compares every appended bookmark, visit (including exact timestamp offset) and folder with independently observed source. Review sees the exact detached baseline, source and candidate, not counts. Reobserve both source and destination before and after review, and fail closed on revocation, cancellation, mismatch or refusal. Generate a fresh approval ID and fixed two-minute expiry only after review; clear temporary candidate bytes.
- Nineteen portable fixture scenarios include source/destination changes, same-count differences, same-instant different offset, denial, interruption and candidate mutation during review; the record binds only the original bytes. This is a detached issuer model, not an installed independent authority or protected file publisher. Callbacks must not be supplied by the requesting desktop. New CI execution remains pending.
- Next: bind independent source/reviewer identity and publish the exact approval record under protected create-new custody, then exercise the existing consumption lease. No installed approval issuance, desktop dispatch, actual profile writes, activation or main merge.

### Dormant protected migration approval publication (development only)

- Parent #441 exact `b99406f`: Windows/core #967 PASS; no new native run observed, VM #73 skipped; independent review absent.
- Broker-only dormant publisher invokes the detached issuer and retains pinned existing directories without delete sharing, verifies canonical non-reparse directory identities and restricts leaf write/ownership ACL to trusted identities. Installed adapter checks the existing LocalSystem broker identity, not an independently authenticated human reviewer. Fixture adapter is test-only.
- Stage a unique exact-ACL create-new record, flush and read back using the same validation as the consumption lease, recheck current authority and expiry, then non-replacing same-directory rename to the existing approval filename. Read back the published record. Never delete stages, claims or previous approvals, and never retry automatically; post-rename-attempt failures are explicitly uncertain. An existing approval requires separate reviewed maintenance, not automatic replacement.
- Eight new disposable Windows scenarios cover publication and existing claim consumption, existing destination, review refusal, owner revocation, cancellation, stage revocation, destination race, and unsafe directory ACL. New executable validation remains pending.
- Limits: publication uses a path-based rename in a pinned privileged directory; no claim of crash/power-loss durability, atomic external authority revocation or independent human/source authentication. Source/reviewer observations must be supplied by a separate trusted adapter and held current through publication. No installed caller, service activation, real profile writes or main merge. Next: bind an independently authenticated source and reviewer, then rehearse publication/consumption and maintenance in protected VM.

### Migration-specific signed reviewer trust (development only)

- Parent #442 exact `a041b81`: Windows/core #968 PASS; no new native run observed, VM #74 skipped; independent review absent.
- Existing-only protected migration reviewer pin at HKLM\\SOFTWARE\\VEIL.CefLibraryMigrationTrust\\Reviewer (64-bit view); separate from recovery trust namespace. Retain existing registry verification and writer lock, no provisioning or recovery-key fallback.
- Domain-separated ECDSA P-256 SHA-256 signature over the exact 96-byte approval record, canonical SPKI, independently retained pin, owner/unlock and candidate match, maximum two minutes remaining. Preserve the signed ID/expiry rather than mint a replacement. Revalidate signature and pin during issuance and publication. Installed publisher no longer accepts a boolean review callback as authority; fixture-only unsigned route remains. Consume the installed attempt even on trust-open failure.
- Sixteen portable signed review cases include foreign key/signature/domain, mismatched owner, generation and candidate, trust mutation, independent source mutation, revocation, cancellation, detached input mutation and exact signed-record preservation. New runtime validation pending.
- Limits: trusted key provisioning, actual reviewer signing workflow/human identity and independently authenticated source adapter still absent; no installed caller, no product activation, protected VM validation, actual profile writes or main merge. Next: retain independently authenticated legacy source observation and protected reviewer signing/exchange workflow.

### Retained existing legacy metadata source (development only)

- Parent #443 exact `062c367`: Windows/core #969 PASS; no new native run observed, VM #75 skipped; independent review absent.
- Actual BrowserData uses browser-state.json in registered product root. Bounded strict JSON projection admits only bookmarks, visits and folders (older missing folder collection allowed), exact timestamp offsets, ordered repeated visits and closed URL/hierarchy limits. Missing/ambiguous/malformed metadata is refused rather than synthesized; unrelated root fields are not projected.
- Existing-only file pin checks canonical path, registered protected volume, single-link non-reparse regular file, then opens exact read-only data handle under verified user impersonation without write/delete sharing. Reject pending .new save evidence; hash entire file and recheck identical bytes and authority on every observation, clearing temporary byte arrays. Profile wrapper requires exclusive lock; registered wrapper retains owner token and retires after operation. No product caller.
- Nineteen portable projection scenarios and eight synthetic Windows file-handle cases added. New .NET CI pending. Raw digest proves retained bytes, not historical authorship or cryptographic provenance; file contents and managed strings are not guaranteed erased. Source-only and destination-only wrappers cannot yet be composed under one retained review/publish lifetime. Independent signing tool/key provisioning, joint source/destination custody, protected VM and activation remain pending. No actual profile writes or main merge.

- PR #444 initial CI #970 at `5f072f1`: Rust, Debug/Release compilation, source checks and 19 portable legacy projection scenarios passed. Native fixture failed at its own final File.ReadAllBytes while a deliberately competing writer was still retained in the busy scenario. Scope the writer only to the denial assertion, require native sharing violation 32, then reopen with a fresh read-only lease after disposal and compare unchanged original bytes. No production sharing or admission rule changed. Corrected Windows execution pending.

### Joint retained migration observation (development only)

- Parent #444 corrected exact `a6b3709`: Windows/core #972 PASS, VM #78 skipped; no independent review.
- Introduce a synchronous thread-bound read-only scope binding source projection and authenticated destination anchor/payload fingerprint; observe before, during and after review, reject stale or failed observations even if a callback catches the exception. Retire escaped observers. Clear temporary encoded metadata buffers.
- Joint root adapter retains the same read-only journal writer exclusion, generation inspection, exclusive profile, existing source file and user token while both observations are refreshed. Both registrations and protected DPAPI root remain retained; key revoked on exit. No installed dispatch or write receipt through this scope.
- Eleven portable scenarios and four actual Windows source/generation handle scenarios (synthetic protection and journal) added; runtime CI pending. Full installed dual-registration/registry/owner integration and VM remain untested. Repeated full chain reads may be expensive; no performance claim. Next: construct detached exact review evidence and explicit independent signing workflow, then compose signed publication with retained joint custody and preserve irreversible receipts on late failure. No actual data writes, activation or main merge.

- PR #445 initial CI #973 at `f76c151`: Rust and .NET builds passed; source contract suite 237/239. Two old assertions expected four installed journal openings, before the new read-only joint observer. Replace both with a shared exact five-route allowlist: three explicitly read-only routes and two existing mutation routes, with negative checks for changed mode, extra writer and unlisted method. Verified exact source matches and all three negative cases independently. No product or security admission code changed; corrected full CI and runtime tests pending.

### Detached migration review material and signing helper (development only)

- Parent #445 corrected exact `297903d`: Windows/core #975 PASS, VM #81 skipped; independent review absent.
- Bounded versioned unsigned review export includes exact request, proposed approval, anchor, prior metadata (absent at genesis), independently observed source and candidate; explicit lengths and exact append/owner/unlock/expiry checks. Registered adapter derives owner from retained token and exports only after joint read-only scope and final checks. Clear discarded package and temporary arrays.
- Detached one-attempt signer accepts an externally supplied existing P-256 key and independent live pin, requires explicit review of exact metadata, repeats expiry and trust checks, signs the existing domain-separated approval record and verifies the result with existing verifier. No key provisioning or private-key export, no automatic signing, file/IPC or approval publication.
- Twenty-one portable scenarios include malformed export, owner/expiry/key mismatch, review refusal, cancellation, mutation, non-genesis exact-prefix preservation and existing signed issuer compatibility. Runtime CI pending. Material contains sensitive metadata; it is not an authenticated attestation or transport and must not be persisted/logged. Real independent review UI, authenticated delivery, trust/key provisioning, broker gate integration and signed publication still pending; do not invoke from requesting desktop. No actual profile writes or main merge.

### Independent migration review message exchange (development only)

- Parent #446 exact `b87639c`: Windows/core #976 PASS, VM #82 skipped; independent review absent.
- Separate bounded one-message review protocol: random nonce, exact header and package digest, fixed signed response bound to exact header and original approval bytes. Verify existing domain-separated ECDSA signature, owner/unlock/expiry and stable independent reviewer pin before returning. Reject malformed lengths, extra messages, changed payload, altered approval, cancellation and peer revocation; erase temporary metadata arrays.
- Thirty-five portable sender/receiver scenarios, twelve targeted source checks. Exchange requires an already authenticated confidential independent reviewer channel and trusted owner/unlock context; no real peer authentication, encryption, installed pipe, independent reviewer UI, key provisioning or approval publication implemented here. Hashes are correlation only, not authentication. Runtime CI pending. In-flight delivery cannot retract bytes or signature; no retry on the same exchange. No profile writes or main merge.

### Independent migration review native endpoint (development only)

- Parent #447 exact `5cf3401`: Windows/core #977 PASS, VM #83 skipped; independent review absent.
- Fixed distinct administrator-only local message pipe reuses existing no-remote, first-instance, exact data rights transport. Broker-side admission requires independently retained expected process and owner/unlock generation, exact installed reviewer executable path, complete hello, same kernel process and primary token, separate elevated administrator with message-token impersonation, protected executable handle. Complete signed response is impersonation-checked again; no disclosure before hello authentication. Client verifies actual SCM broker before hello and during receipt.
- Native fixture uses real pipe/process/message-token checks with test-only identity exception, not installed administrator or executable admission. Eight native scenarios and fourteen source checks added. Runtime CI pending. No reviewer launch, installed binary or key provisioning, independent trusted owner context transfer, cross-await registry trust adapter, UI, production listener or publication. Local OS isolation is not cryptographic transport encryption; privileged administrator compromise is outside this boundary. No actual user data writes or main merge.

### Independent reviewer installed trust and key adapter (development only)

- Parent #448 exact `ccc2364`: Windows/core #978 PASS, VM #84 skipped; independent review absent.
- Fresh protected migration registry reads run synchronously on their calling thread, with writer lock released before any await. A serialized session latches initial pin, reopens existing-only protected registry for each observation and retires permanently on mismatch, refusal or disposal. Reviewer-side admission requires exact installed reviewer path and separate elevated administrator. Installed sender/client now use protected trust directly rather than arbitrary callback pins; fixture injection remains test-only.
- Fixed user-scoped existing CNG Software Key Storage Provider P-256 signing-only, non-exportable key `VEIL.LibraryMigration.Reviewer.P256.v1`; no creation, import, machine-key fallback, private export or deletion in product. Explicit reviewer callback and existing signature verifier remain required. Eleven Windows fixture scenarios (disposable HKCU registry and user CNG keys), thirteen targeted source checks. New CI pending.
- No production key provisioning, reviewer launch/context handoff, executable/UI or actual installed IPC invocation. No writer mutex retained across async review; later publication must reacquire and independently revalidate source, destination, pin and owner. Observed pin changes are detected, not privileged unobserved ABA. Windows fixture results do not establish separate administrator admission. No actual user data writes or main merge.

### Authenticated independent reviewer context (development only)

- Parent #449 exact `f53717a`: Windows/core #979 PASS, VM #85 skipped; independent review absent.
- Remove owner/generation from installed reviewer entry parameters. After independently SCM-authenticated hello and server-side exact reviewer process/message-token admission, broker delivers a bounded strict UTF-8 context correlated to the exact hello nonce. Owner PID/session/SID/path/creation time and unlock generation come from retained broker custody, not command line. Context is not a bearer credential. Existing review package approval and signature remain bound to the exact context.
- Broker copies exact review material across context delivery, validates proposal before disclosure, retains pin across context and review exchange, clears temporary arrays. Installed and fixture exchange both require context; no legacy fallback. Twenty-two portable context scenarios and updated eight native IPC scenarios; thirteen targeted source assertions. CI pending.
- This is a dormant executable adapter, not a standalone installed reviewer executable, launch custody, UI, key enrollment, production listener or publication. OS-local authentication remains necessary; nonce is correlation, not transport encryption. Exact owner/unlock context supplied by trusted broker caller; later publication must revalidate independent custody. No actual profile writes or main merge.

### Standalone independent migration reviewer (development only)

- Parent #450 exact `6a0aa6c`: Windows/core #980 PASS, VM #86 skipped; independent review absent.
- Separate Windows x64 WinForms executable, asInvoker manifest, only explicit --review-migration argument. Requires exact installed path, interactive separate elevated reviewer (owner checked through existing authenticated context), retained process token, protected executable and managed DLL checks. References broker assembly through internal friend access for reuse; friend assembly is not an authorization boundary. No broker launch, elevation, key enrollment or arbitrary owner/path arguments.
- Four read-only plain-text sections (identity, existing destination, source, resulting destination) show full metadata and exact timestamps/IDs; escapes format/control characters, no web navigation. Explicit per-section confirmations and final sign click; no default approval, cancel/close/timeout refuse. Pass review cancellation token into dedicated STA dialog; signer independently checks exact expiry, key and authority after confirmation. UI can show sensitive data; not a screenshot or memory-erasure guarantee.
- Nine portable display scenarios; CI compiles standalone tool and checks three outside-install refusal cases. UI is not interactively exercised in hosted CI. No protected installation, process launch custody, key provisioning, package changes, listener activation, approval publication, profile writes or main merge. Installed file ACL and dependency protection must be established before execution.

### Independent reviewer launch custody and lifetime (development only)

- Parent #451 exact `a165e06`: Windows/core #981 PASS, CEF native #266 PASS, VM #87 skipped; independent review absent.
- Dormant one-shot installed launch orchestration validates exact proposal, retains five protected fixed reviewer startup files before invoking an internal trusted launch delegate, creates the first-instance pipe before launch, accepts only the actual returned process handle. Independently observes the primary elevated administrator before pipe admission; duplicates query/synchronize-only retained handle and rechecks exact token/owner/generation. Polls lifetime and cancels blocked pipe I/O on loss, joins watcher before disposing custody; no PID nomination, retries or automatic termination.
- Eight native lifetime scenarios with disposable child and real pipe wait, fourteen source checks. CI pending. Fixture does not establish installed independent administrator or protected launch environment. Launcher delegate is an explicit trusted integration seam, not implementation of credential acquisition or launching under a separate administrator token; it must honor cancellation and supply the actual created handle. No production listener or deployment, no proof of complete dependency integrity or unobserved token ABA, no signature publication or actual profile writes/main merge.

- CI #982 on `3a36690` failed in native reviewer lifetime fixture: `WindowsPrincipal.IsInRole` on a query-only primary token threw SecurityException (Access is denied). Replace primary-token membership checks in launch and maintenance pipe observation with bounded TokenGroups inspection of enabled, non-deny-only built-in Administrators SID; retain message impersonation, separate administrator policy, primary token snapshot rechecks and TOKEN_QUERY-only access. Standard-user group exclusion retains its original broader SID policy. Add eight group-flag cases and compare actual inherited child administrator membership to current-token membership. New native CI pending; no bypass, elevation, or production activation.

### Independent administrator launch authority (development only)

- Parent #452 exact `9c75e25`: Windows/core #986 PASS, VM #92 skipped; independent review absent.
- Require a trusted internal source process handle and separate authorization callback before reviewer startup. Verify enabled elevated administrator distinct from owner, retain the exact source process, duplicate only QUERY/DUPLICATE/ASSIGN_PRIMARY rights, verify source and duplicate snapshots, bind one-shot fixed reviewer launch to exact owner/unlock generation and source administrator SID/session/logon/elevation. Recheck authority throughout exchange and retire on mismatch. No passwords, linked-token fallback, privilege adjustment, browser-controlled handle, or production entry.
- Sixteen synthetic policy cases and three native refusal cases; thirteen source assertions added. CI pending. No positive installed separate-account token duplication/creation evidence. The native process creation delegate remains a trusted integration seam; actual authorized launch provider, protected deployment, runtime/UI validation and publication remain pending. A failed callback may have created a process; closing its handle does not prove exit, so eventual launcher must retain cleanup custody. No main merge or profile writes.

### Fixed independent reviewer process creation and verified drain (development only)

- Parent #453 exact `c13654f`: Windows/core #987 PASS, VM #93 skipped; independent review absent.
- Replace arbitrary internal launch delegate with broker-only fixed reviewer process creation using the retained independently authorized administrator primary token. Existing suspended creation and atomic kill-on-close Job/creation-time image mitigations are reused. Fixed `--review-migration`, interactive desktop, minimal SystemRoot/WINDIR environment, no inherited handles/environment, no elevation or token/desktop ACL edits. Protect five startup files before creation, validate exact created process/logon before resume and retain original creation handles on refusal.
- One-shot launch scope keeps failed creation or transferred child and file pins until verified drain. Verify signed reply while the reviewer remains live, send bounded exact transport completion marker, require natural zero exit and empty private Job before returning a signature. Failure/cancellation drains the exact child, with explicit cleanup-pending state and retry method if unconfirmed. Completion is not publication or commit. The future owning broker must retain the scope until drain is confirmed; no global pending slot/listener exists yet.
- Four new native same-user containment scenarios, thirteen portable completion cases, updated eight native IPC fixture cases. Fifty-two targeted source assertions/checks matched. New CI pending. Actual separate-account CreateProcessAsUser, interactive desktop ACL, runtime dependencies, key provisioning, authorized source acquisition and installed execution remain unverified. No product activation, approval publication, actual profile writes or main merge.

### Broker independent review session custody (development only)

- Parent #454 exact `61bfdda`: Windows/core #988 PASS, CEF native #267 PASS, VM #94 skipped; independent review absent.
- Fixed installed adapter owns one process-wide review scope before launch. Competing launch or drain fails closed; failed or exceptional completion retains the exact scope until explicit verified drain. Unique per-operation tickets reject stale and foreign completions, including repeated retries of the same scope. No previous signature is recoverable from cleanup. Native launch entry is private to prevent accidental bypass.
- Portable fixture covers idle, exclusive launch/drain, failed cleanup retention, stale/foreign tickets, verified release and parallel contention. New CI pending. This is dormant broker-side ownership, not a production listener, shutdown scheduler, trusted administrator source acquisition or approval publication. Actual separate-account execution, installer/ACL/key provisioning and installed validation remain pending. No profile writes, activation or main merge.

### Broker review lifetime revocation and cleanup integration (development only)

- Parent #455 exact `6bd040e`: Windows/core #989 PASS, VM #95 skipped; independent review absent.
- Revocation latches current review without waiting for its async operation or invoking callbacks under serial. Live watcher samples latch; atomic completion refuses revoked signatures even after successful drain. Owner revocation schedules existing bounded cleanup retries. Explicit lock/detach/unlock/stage, crash relock and service cleanup refuse while reviewer custody remains occupied; diagnostic relock also requires it empty.
- Portable revocation/stale-result tests and source contract checks added. CI pending. Service cleanup refuses rather than waiting under serial for an active reviewer; installed shutdown/SCM behavior and independent account execution remain unverified. No listener, acquisition, provisioning, approval publication, profile writes, activation or main merge.

### Serialized broker review admission and acceptance (development only)
- Parent #456 exact `ce1e213`: Windows/core #990 PASS, VM #96 skipped; independent review absent.
- Reserve exclusive reviewer custody while holding the same broker operation gate as owner revocation. Refuse cancellation or stale authority before reservation. Run interactive review and drain outside the broker gate, then reacquire without cancellation to account for custody and revalidate the exact owner before accepting the detached signature. Schedule existing bounded cleanup retry on incomplete drain.
- Private dormant broker bridge captures the exact owner process handle under the gate, samples only retained process identity off gate, and revalidates broker generation and protected volume under the gate. No caller, listener, publication or installer changes. Trusted caller still must bind proposal GUID to retained review material, obtain independently authorized administrator custody, and revalidate source, destination and trust at publication.
- Portable admission tests cover revoke-before-reserve, canceled wait, occupied refusal, revoke-after-reserve and exceptional gate release. Source contracts updated. New CI pending; no installed separate-account execution, profile writes, activation or main merge.

### Fresh reviewed migration approval publication (development only)

- Parent #456 exact `ce1e213`: Windows/core #990 PASS, VM #96 skipped; independent review absent.
- Add one-shot synchronous final publication adapter; copy exact request candidate/review/proof, compare original proposal and independently reopened baseline/source, then use existing signed issuer and protected no-replacement publisher under joint observations. No thread-bound lease crosses the independent review await. Recheck current authority, expiry and observations before publication. Preserve uncertain outcome if final observation fails after publication or publisher throws; no automatic retry or repair.
- Fifteen portable synthetic scenarios with simulated publisher; installed adapter compiles in existing projects. CI pending. Not a production launch entry, broker authority acquisition or end-to-end asynchronous review orchestration. Actual protected signed file publication, separately authenticated reviewer and service shutdown remain unverified. No user data writes, activation or main merge.


### Broker end-to-end reviewed approval orchestration (development only)

- Sibling parents #457 exact `7f7b59b`: Windows/core #991 PASS, VM #97 skipped; #458 exact `db99492`: Windows/core #992 PASS, VM #98 skipped; independent reviews absent. Branch is based on #458 and incorporates every #457 changed source/fixture file, with both roadmap/source-check sections retained. This is content integration, not a merge of either original PR.
- Private trusted broker route snapshots candidate and captures the actual authenticated generation and owner under serial, reserves one orchestration operation, exports with retained token/profile, releases gate and all thread-bound leases for interactive review, then reenters serial, revalidates generation, authority, administrator authorization and custody, and opens fresh token/profile for exact signed publication.
- Cancellation cannot strand the reservation; temporary candidate and review arrays cleared. Uncertain publication latches refusal for subsequent review and migration approval consumption during this broker lifetime. No automatic deletion, replacement, retry or repair. Restart-persistent uncertainty reconciliation is still required before activation; no new command or IPC entry, independent administrator acquisition, actual installed execution, approval file writes or user profile mutation performed. CI pending; no main merge.

- CI #994 on `2ff204f` failed only the launch-token source contract (existing five-entry whitelist did not account for the two orchestration phases). Preserve all five original acquisitions and explicitly require one export acquisition under captured owner/generation and one fresh publication acquisition after serialized reauthorization. No token acquisition in interactive bridge or raw duplication anywhere in Broker. Twenty targeted assertions and five negative mutation controls checked against fetched source; complete CI rerun pending. No product logic changed in this fix. Parallel #459 also failed its earlier five-entry contract; continue on #460, which includes the broker-lifetime publication uncertainty latch.

### Shared reviewed approval orchestration execution fixtures (development only)
- Parent #460 exact `71f5922`: Windows/core #996 PASS, VM #102 skipped; independent review absent.
- Extract actual reservation, serialization, detached-buffer lifetime and publication-uncertainty logic into shared portable orchestrator; broker retains synchronous native token/profile adapters. Require independent administrator authorization before export and publication. Transfer exported buffer before disposal; no gate held during reviewer await; uncertain result blocks migration for process lifetime.
- Add 12 simulated phase outcomes plus duplicate admission and canceled gate wait. These execute the same orchestration class used by the dormant broker, not actual Windows administrator or protected filesystem operations. Source contracts continue to restrict exactly seven token acquisitions. Full CI pending; no installed activation, actual user data writes or main merge.

### Exact administrator request connection and proposal authority (development only)
- Parent #461 exact `fd4c284`: Windows/core #998 PASS, VM #104 skipped; independent review absent.
- Separate fixed-size administrator proposal message binds the exact migration request. Authenticate actual pipe caller and retained primary token; use existing separate-account policy. One-shot admission binds exact broker owner and unlock identity/approval GUID. Live checks sample retained process and primary token without nested pipe impersonation. The dormant broker route now accepts only this connection and derives reviewer launch authority from it; retire at completion, not after review alone.
- Thirteen portable authority cases and four malformed frames; compile native adapter in binding fixture. No listener or command activation, no client-side request transport, no real separate-account launch, no user writes or main merge. Future transport must own a separate administrator-only first-instance endpoint and read one exact complete message, never reuse reviewer-child pipe. Full CI pending.

### Dedicated administrator request transport and exact receipt (development only)
- Parent #462 exact `b9547e6`: Windows/core #999 PASS, VM #105 skipped; no independent review. Separate first-instance local administrator request name uses existing protected SYSTEM/admin descriptor and exact data-only client rights; distinct from reviewer child pipe. Metadata-only 128-byte request; 41-byte publication receipt binds request digest. Verify retained service before send and after reply; lost/foreign/invalid receipt after attempted send is uncertain, no automatic retry.
- Add three portable receipt round trips and 15 negative receipt cases, plus 12 native fixture transport scenarios. No installed listener, dispatcher, candidate submission or product activation; future broker must match separately retained owner candidate, own the connection and send bounded receipt before disconnect. Full CI pending, no user writes or main merge.

### Pending owner proposal custody (development only)
- Parent #463 exact `e1477b1`: Windows/core #1000 PASS, VM #106 skipped; independent review absent. One bounded memory-only detached candidate per broker; owner submission checks exact retained generation/peer and broker URL policy. Five-minute monotonic pending admission lifetime (lazy expiry at slot access, not a timed wipe). Exact request, owner and approval generation match before administrator admission and one-shot claim. No raw candidate parameter at review entry. Active claim retains custody until exact completion, revocation immediately blocks authority and clears pending bytes; active bytes cleared when caller completes. No IPC caller or installed data mutation.
- Portable fixture covers mismatches, copy isolation, duplicate, expiry, revocation, stale completion, zeroing. Full CI pending. Future service must proactively expire idle pending data and connect separately authenticated owner submission/administrator request dispatch; no activation, actual installed tests or main merge.

### Administrator dispatch and proactive pending expiry (development only)
- Parent #464 exact `1fc9c42`: Windows/core #1001 PASS, VM #107 skipped; independent review absent. Reuse the authenticated-generation monitor's one-second serialized observation to wipe expired pending bytes even without a subsequent request (subject to gate availability). Active claims remain owned until exact completion; migration commit admission also blocks while claim is occupied, including the handoff before orchestration reservation.
- Add dormant administrator listener/one-frame dispatcher retaining the authenticated pipe connection, capturing exact owner generation under serial, invoking the existing proposal-bound review route, delivering request-bound receipt and discarding subsequent input. Unexpected dispatch exceptions latch publication uncertainty under serial; no automatic retry. No service startup caller, owner submission transport, product activation or installed writes. Portable expiry fixture and source contracts expanded; full CI pending. No main merge.

- CI correction: #1002 at `174a390` compiled Debug/Release, Rust passed; local-write source contract suite reported 258 passed / 1 failed (test 106). The preexisting monitor assertion required adjacency of exact generation check and owner refresh; update it to require the newly inserted expiry call between them rather than relaxing the guard. All four assertions in the affected test matched fetched source; four mutations (missing expiry, expiry after refresh, expiry before generation guard, missing refresh) were refused. No production changes in this correction. Full CI rerun pending.

### Owner proposal submission IPC (development only)
- Parent #465 exact `8155a8a`: Windows/core #1003 PASS, VM #109 skipped; independent review absent. Dedicated owner-only local first-instance proposal endpoint, separate request magic VEILMIP1 and request-digest-bound staging receipt VEILMPS1. Reuse bounded message framing and retained owner pipe-token checks. Broker one-shot proposal endpoint dispatches only staging, not commit or review; desktop adapter verifies installed service before/after exchange and preserves uncertain send outcome. No startup or UI caller.
- Add 18 portable proposal send/receive scenarios for exact framing, cross-domain refusal, owner/server revocation, reply loss, replay and memory clearing. Source contracts restrict dormant entry and no commit path. Full CI pending; actual installed owner/admin sequence, persistent publication reconciliation and service activation remain unverified. No main merge or user writes.
