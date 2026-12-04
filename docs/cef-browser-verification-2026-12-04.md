# CEF 개발용 브라우저 단계 2~4 검증 기록 (2026-12-04)

상태: 개발용 합성 런타임 및 패키징 계약 시험 PASS. 실제 사용자 입력·외부 사이트·실제 프록시/DoH·보호 프로필·서명 설치·독립 리뷰는 **NOT RUN**. 이 문서는 제품 활성화, 출시 준비 완료 또는 엔진 전환 승인이 아니다. 제품 기본 엔진은 계속 WebView2이며 CEF는 `startupEnabled=false` 개발 후보다.

## 수동 테스트 후속 검증

사용자는 이어서 진행한 수동 테스트에서 오류가 없었다고 보고했다. 개별 항목 결과와 성능 측정값은 별도로 전달되지 않았다. 아래 단계별 표와 NOT RUN 목록은 기준 커밋 시험 당시의 기록이다.

| 항목 | 후속 결과 |
|---|---|
| E4 페이지 찾기 | 수동 실행 모드에서 찾기 버튼과 `Ctrl+F` 경로를 활성화했다. `http://127.0.0.1:8767/`에서 UI Automation으로 찾기 버튼을 열고 일치·불일치 결과를 확인했다. 새 빌드에서 물리 단축키는 따로 재측정하지 않았다. |
| B2 마지막 탭 | 수정 전에는 빈 창이 남았다. 새 빌드에서는 마지막 탭을 닫으면 해당 창을 정상 종료한다. 마지막 창의 경우 프로세스까지 종료되는 것을 확인했다. |
| B4 첫 창 종료 | 이전 기록의 증상은 재현되지 않았다. 수정 전후 모두 첫 창의 닫기 버튼을 누른 뒤 보조 창이 남았다. 창 종료 경로는 기존 구현을 사용한다. |

후속 빌드에서 `tab-lifetime-contract.test.mjs` 114개와 `tabs-smoke.mjs`, `wpf-smoke.mjs`를 통과했다.

수동 시험 당시 시작 시간은 탭 모드에서 창 핸들 감지까지 189 ms, 브라우저 창 표시까지 585 ms였다. Working Set 합계는 시작 직후 431.1 MB, 창 표시 2초 후 435.1 MB였다. WebView2 비교는 초기 설정 화면에서 브라우저 엔진이 기동되지 않아 측정하지 못했다. 5분 후 메모리 수치는 기록에 없다.

## 기준 커밋

| 항목 | 값 |
|---|---|
| main (#500 병합) | `03131481ed2e9b09f2fccbefdddd71c50f0c63bc` (2026-12-04T07:10:47Z) |
| 런타임 runner 수정 (#501) | `4c65661b5d7ce40c86f686984076bdd5f37169b9` |
| 이 기록의 시험 대상 | `ea427396010a99b6e033cb2fc5b44b346b261461` |
| CEF archive | `cef_binary_158.0.6+g23f1736+chromium-158.0.8127.89_windows64_minimal.tar.bz2` |
| archive SHA-256 | `1DA0B9FE0E915BD41448939F944003D848F8D9E4D15C7D85D7A17CCE656B1A9A` |

`ea427396`은 `4c65661` 위에 새로고침(reload) 자동 검증만 추가한 커밋이다. `4c65661`은 stdout/stderr 리다이렉트 시 빈 `ExitCode`를 읽던 `scripts/test-cef-wpf.ps1`의 `Invoke-Bounded` 결함을 `System.Diagnostics.Process` 기반으로 고친 수정이다. 이 수정 이전에는 `cargo`가 성공해도 `vault-build` 단계가 실패로 기록될 수 있었다.

## 실행한 자동 시험 (모두 PASS)

| 시험 | 결과 | 범위 |
|---|---|---|
| `scripts/test-cef-wpf.ps1` 전체 런타임 스위트 | PASS, 8/8 단계 | 개발용 합성 런타임만 |
| `node --test` 설치/패키징 8개 파일 | 90 pass, 0 fail | pin·SBOM·라이선스·버전·manifest·identity·보안 업데이트·준비 상태 |
| `node scripts/third-party.mjs --check` | PASS, 145개 구성 요소(144 cargo, 1 nuget) | 고지/라이선스 허용 목록 |
| `node --test tests/security/network-policy-contract.test.mjs` | 8 pass | 네트워크 정책 계약 |
| `dotnet run ... NetworkPolicyCheck` | PASS | 프록시 경계·거부 계약 |

런타임 스위트 단계: `build`, `vaultBuild`, `win32`, `nestedBuild`, `nestedWin32`, `siteIsolation`, `wpf`, `tabs`.
시작/종료: 2026-12-04T07:44:29Z / 07:46:00Z. `productReleaseGates: NOT RUN`.
보존 증거: `%TEMP%\veil-cef-runtime-ea42739-164429\evidence\` (`result.json`, 단계별 stdout/stderr).

기록된 산출물 SHA-256:

| 파일 | SHA-256 |
|---|---|
| `veil-cef-smoke.exe` / `veil-cef-wpf.exe` | `CCF3AEF4802E403DCF201FD1E3905314A56792BB8231816D6DE0C89E33529FCC` |
| `veil-vault.exe` | `EDB4CE7F8A4BBB93E46996A32A170C711D4BDA930E0463B837C02A7D4DC9A211` |
| `veil-cef-smoke.dll` | `83EC714F2AD53C6E998E0324999641E8C4BB4CB8D04A65460BD5F6BABB018114` |
| `veil-cef-wpf.dll` | `2936488740BBB693B742BD142C4181A87E31D037DD8AAEAA9BCC37020B6E0405` |
| `libcef.dll` | `41555FF2EC80980F0703F2CF6DA6C92FB2271FA0CF90F092AD5464E6A842086D` |
| `Veil.Cef.WpfSmoke.dll` | `20AC9432B030EFD26B468AD08685F42C94B76C155CC5C7618D10D524DD958383` |

`win32.stderr.log`의 `external_registry_loader_win.cc:147 Missing value path for key Software\Google\Chrome\Extensions\...`는 해당 단계 PASS에 영향을 주지 않는 무해한 로그다.

## 단계 2: 주소·탐색·탭/창 종료·팝업·오류

| 항목 | 자동 확인 | 남은 검증 (NOT RUN) |
|---|---|---|
| 주소 입력 | `tests/cef/wpf-smoke.mjs`가 실제 WPF `TextBox`+`Button`으로 `/wpf-address` 이동, 완료·요청 1회 확인. `tabs-smoke`는 host 주소 입력으로 내부 route와 `/tabs-*` 이동 | 실제 키 입력·붙여넣기·한글 IME 조합, 검색어/URL 판단, 자동완성 |
| 뒤로/앞으로 | `/wpf-first`→`/wpf-second`→GoBack→GoForward, `CanGoBack`/`CanGoForward`, history 이벤트, source/title 일치. 탭 host 내부 history trail 별도 확인 | 마우스 뒤로 버튼, Alt+Left, 긴 목록·경계 |
| 새로고침 | `ea427396`에서 `/wpf-reload`(no-store) 이동 후 `Reload()` 호출, 두 번째 완료와 HTTP 요청 정확히 2회를 요구 | F5/Ctrl+R 실제 키, 강력 새로고침 UI, 로딩 중 reload |
| 중지 | 탭 host에서 유휴 상태 stop 비활성·거부만 확인. 정책에 의한 탐색 취소는 별도로 검증 | 로딩 중 Stop 버튼의 실제 사용자 취소 |
| 탭/창 종료 | 보조 창 닫기 후 stale handle 거부·기본 view 생존, 반복 닫기, 활성 탭 닫기 후 생존 view·탐색 유지, 두 번째 창 종료 시 native view drain, 잔여 프로세스 검사 | 실제 창 관리자 닫기 버튼·작업 표시줄·강제 종료·마지막 창 종료 UX |
| 팝업 | 거부된 popup 대상이 HTTP에 도달하지 않고 추가 native view가 생기지 않음, 소유 탭에만 차단 수 표시 | 실제 `window.open` 사용자 흐름, 허용 정책, 팝업 창 배치 |
| 오류 페이지 | `/wpf-error`의 404가 CEF 404/-379 오류 완료로 처리되고 크래시 없음. 탭 진단이 HTTP 실패·취소·foreign code를 구분하고 실패 탐색은 방문 기록을 만들지 않음 | 사용자에게 보이는 오류 페이지 렌더링·문구·복구 동작, DNS/TLS/오프라인 오류 |

## 단계 3: 다중 탭/창·내부 페이지·라이브러리·다운로드·입력/접근성/성능

| 항목 | 자동 확인 | 남은 검증 (NOT RUN) |
|---|---|---|
| 다중 탭/창 | 탭 생성·선택·재정렬·다른 창 이동/복귀, offscreen HWND reparent, 창 종료 drain, 예약 정리, 프로세스 격리 | 실제 다중 모니터·작업 표시줄·창 스냅, 대량 탭 장시간 안정성 |
| 내부 페이지 | 10개 `veil://` route, 접근 가능한 제목/heading, 설정 category read-only, 탭별 격리와 복귀 | 실제 키보드 탐색·스크린 리더 낭독, 좁은 창/DPI 렌더링 |
| 북마크/기록 | fixture 추가·정확한 항목 삭제·stale control 거부, 공유 목록 readback, 이전 계획/트랜잭션(flat·folder-aware), 미리보기·1회 확인 | 실제 WebView2 `BrowserData` 읽기/쓰기, 롤백, 대용량·폴더 계층 전체 |
| 사이트 데이터/로그인 | 쿠키 domain 삭제·보존, origin storage·HTTP cache 범위별 삭제, site data 조회, 합성 로그인 채우기(자동 제출 없음) | 실제 보호 프로필 지속성, 자격 증명 경로, 디스크 부족 |
| 다운로드 | 금고 왕복, 잘림·redirect·unauthorized·포화 취소, 차단 attachment filter, 병렬 keep/cancel 격리, 다운로드 파일 미생성 | 제품 다운로드 UI, 실제 디스크 부족·강제 종료·암호화 복구·내보내기 |
| 한국어 IME | 없음 | **NOT RUN**: 실제 한글 조합·후보 창·주소창/폼 입력 |
| 키보드 | 단축키 routing, 접근 가능한 이름, 탭 header 대상, 유휴 stop 거부 | **NOT RUN**: 실제 focus traversal, Tab 순서, 스크린 리더, 물리 키 반복 |
| DPI/배율 | 없음 | **NOT RUN**: 125%/150%/200%, 다중 모니터 혼합 배율, 텍스트 확대 |
| 접근성 | WPF UI Automation 이름·선택 상태·heading 수준 노출 | **NOT RUN**: Narrator/UIA client, 고대비, 키보드만으로 전체 흐름 |
| 동영상/GPU | 없음 | **NOT RUN**: 실제 video 재생, GPU 합성, airspace, 카메라/마이크/위치 권한 |
| 시작 시간/메모리 | 결정론적 scheduling probe만 존재 | **NOT RUN**: WebView2 대비 시작 시간·working set·CPU 회귀 측정 |

## 단계 4: 다운로드 오류·네트워크·이전 범위·패키징

| 항목 | 결과 | 범위 |
|---|---|---|
| 다운로드 취소/오류 | 자동 PASS | 합성 loopback fixture의 잘림·redirect 거부·unauthorized·포화 취소·병렬 격리·차단 attachment. 실제 디스크/프로세스 강제 종료는 NOT RUN |
| 프록시/DoH | **NOT RUN** | CEF host는 "Product configuration not connected" 상태이며 제품 프록시/DoH 경로가 연결되지 않았다. `NetworkPolicyCheck`는 계약·거부만 검증한다. [08-network-guard.md](08-network-guard.md)의 DoH는 WebView2 전용이고 CEF Gate D는 통과하지 않았다 |
| 북마크/기록 이전 범위 | 합성 PASS, 실제 NOT RUN | 분리된 flat/folder-aware projection과 메모리 트랜잭션만. 최대 64 bookmarks/128 visits/64 folders, loopback 제한. 실제 프로필 읽기/쓰기·롤백·암호/쿠키/스토리지/캐시 이전은 미구현 |
| 버전·서명·라이선스·SBOM | 계약 PASS, 실제 NOT RUN | pin 일관성·후보 SBOM·라이선스 연결·패키지 identity·보안 업데이트 분류·준비 상태 90 tests PASS. third-party 145개 PASS. 실제 서명 패키지·설치·업데이트·롤백·제거·완전한 Chromium transitive SBOM/법률 검토는 미완료이며 준비 상태는 BLOCKED |

## 명시적 NOT RUN 목록

- 실제 한글 IME 조합과 후보 창
- DPI 125%/150%/200%, 다중 모니터 혼합 배율
- 스크린 리더(Narrator)/UIA client, 고대비, 키보드만으로 전체 흐름
- 실제 카메라·마이크·위치 권한, 실제 video/GPU 합성
- 외부 인터넷 사이트, `beforeunload`, 실제 DNS/TLS/오프라인 오류 페이지 UX
- 실제 로딩 중 Stop 버튼 취소, 물리 F5/Ctrl+R/마우스 뒤로 버튼
- CEF 제품 프록시/DoH 및 live 전환, outage fail-closed
- 실제 WebView2 데이터 이전과 롤백, 보호 프로필 지속성
- 실제 서명 릴리스 패키지·설치·업데이트·중단 복구·제거, 완전한 라이선스/SBOM 검토
- WebView2 대비 시작 시간·메모리·CPU 측정
- 보호 오프라인 `Veil-VM-TESTER` 실행, Gate A~E, 독립 리뷰

## 판정

- 단계 2는 자동화 가능한 탐색·탭/창·팝업·오류 경로가 합성 런타임에서 PASS했지만, 실제 입력·IME·DPI·접근성·오류 UX가 NOT RUN이므로 **완료가 아니다**.
- 단계 3은 다중 탭/창·내부 페이지·라이브러리·다운로드 fixture가 PASS했고, 입력/접근성/성능/동영상 비교는 대부분 NOT RUN이다.
- 단계 4는 다운로드 오류·패키징 계약이 PASS했고, 프록시/DoH·실제 이전·서명 설치는 NOT RUN이다.
- 이 결과는 제품 CEF 활성화, 출시 준비, 보안 승인 또는 독립 검증 근거가 아니다. WebView2 기본 엔진과 `startupEnabled=false`를 유지한다.

## 재현 명령

```powershell
# CMake가 PATH에 없으면 Visual Studio 번들 경로를 앞에 둔다.
$env:PATH = "$env:ProgramFiles\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin;$env:PATH"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\test-cef-wpf.ps1 `
  -Archive "$env:TEMP\cef_binary_158.0.6+g23f1736+chromium-158.0.8127.89_windows64_minimal.tar.bz2" `
  -WorkRoot "$env:TEMP\veil-cef-runtime-verify"

node --test tests/install/cef-pin-consistency.test.mjs tests/install/cef-candidate-sbom.test.mjs `
  tests/install/cef-license-integration.test.mjs tests/install/package-version.test.mjs `
  tests/install/package-manifest.test.mjs tests/install/cef-package-identity.test.mjs `
  tests/install/cef-security-update.test.mjs tests/install/cef-release-readiness.test.mjs
node scripts/third-party.mjs --check
node --test tests/security/network-policy-contract.test.mjs
dotnet run --project tests/security/NetworkPolicyCheck/NetworkPolicyCheck.csproj -c Release
```

runner는 상승된 세션·서비스·비대화형 세션을 거부하고 단계 사이 저장소 청결을 검사한다. 실행 중 저장소 파일을 수정하지 않는다.
