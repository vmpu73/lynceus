# 변경 이력
Lynceus의 판별 변경 내용입니다. 개발 상세 기록은 배포물에 포함하지 않습니다.

## 1.0.0.0 (2026년 12월)
Lynceus 첫 정식 판입니다. 버전은 이 판부터 Major.Minor.Maintenance.Patch 네 자리로 표기합니다. 설치는 1.0.0.0 OVA를 배포합니다(설치 · 구성 가이드 2절). 이후 버전은 업데이트 번들(.lup)로 제공하며 Administration › Software Update에서 적용합니다.
새로 설치한 어플라이언스의 보안 정책 기본값은 암호 만료 90일, 유휴 세션 만료 10분, 사용자 한 명당 동시 로그인 세션 3개이며, 관리자 계정은 2단계 인증이 필수인 상태로 시작합니다.

### 주요 기능
- Home과 메뉴 정리: 로그인하면 Home이 열립니다. 장애 접수 시 증상별 시작 화면, 지금 장비를 읽고 있는 작업, 장애 대비 상태, 승인 대기 반출 요청을 한 화면에 표시합니다. 메뉴는 6개 그룹 15개 항목으로 정리했고, 관련 화면은 화면 위쪽 탭으로 전환합니다.
- Administration › Software Update: 서명된 업데이트 번들(.lup)로 패치와 업그레이드를 화면에서 적용하고, 실패하면 자동으로 되돌리며, 이전 버전으로 되돌리기를 지원합니다.
- AI 어시스턴트(미리 보기)와 음성 입력: 어플라이언스 안의 내장 실행기로 동작하며 인터넷이 필요하지 않습니다. 모델 팩과 음성 팩은 별도로 준비합니다.
- Support Bundles: NSX Manager, Edge, ESX, vCenter 지원 번들을 수집하고 Export Requests로 반출합니다.
- Device API: NSX Manager · vCenter API를 읽기(GET)만 허용해 화면에서 호출합니다.
- Diagnose › Connectivity › Connectivity Diagnosis: Path diagnosis, Traceflow, Current connections를 한 화면의 세 단계로 통합하고 흐름도로 표시합니다.
- Certificates: 어플라이언스 안에서 키와 CSR을 만들고 서명된 인증서를 가져옵니다.
- Live Logs 4칸 동시 보기, Packet Analyzer 2칸 비교, Running Tasks 개편, 자동 인벤토리 동기화(기본 꺼짐), 알림 규칙 심각도
- 재시작 뒤에는 이전 작업의 정리가 확인되지 않은 장비를 확인합니다.
- 보안, 성능, 화면 일관성 점검 결과를 반영했습니다.
- Administration › Users: 역할 카드와 권한 표, 사용자 상세와 로그인 세션, 보안 정책(암호 길이 · 만료, 잠금, 세션 시간, 유휴 만료, 사용자 한 명당 동시 로그인 세션 수), LDAP · Active Directory 외부 인증(LDAPS 또는 StartTLS, 인증서 검증 기본 켜짐, 그룹별 역할 대응, 디렉터리 장애 중에도 로컬 관리자 로그인 가능)을 제공합니다.
- Administration › Users › Groups와 Export Requests 결재 규칙: 요청자 그룹마다 승인자 그룹을 정해 팀별로 반출을 결재합니다(그룹 이름과 개수는 고객사가 정하며, 예를 들어 Compute 팀원의 요청은 Compute 팀장에게만, Network 팀원의 요청은 Network 팀장에게만 전달됩니다). Webhook 목적지를 여러 개 등록해 규칙마다 고를 수 있습니다.
- Administration › Users › Access control: 기능 16개마다 None, Read, Execute, Full 수준을 정한 역할을 만들고, 사용자나 그룹에 모든 NSX 인스턴스 또는 NSX 인스턴스 하나를 대상으로 부여합니다. 권한이 없으면 기존 역할대로 동작합니다.
- 알림 규칙마다 웹훅 목적지를 선택합니다(비우면 기본 웹훅).
- Users 화면: 사용자 표에 소속 그룹을 표시하고, 그룹 구성원은 검색해서 추가합니다.
- Diagnose › Check & Compare › Before/After Compare(작업 전후 비교): 저장 · 비교 중 장비별 진행 상황을 표시합니다. 결과 맨 위에 NSX 설정 변경(누가 · 언제 · 어디서, 변경 전 · 후 값, NSX Policy와 NSX 감사 로그 기준)을 표시하고, 장비에 나타난 변화(BGP 광고 경로, 호스트 스위치 설정 포함)와 연결합니다. 시간축에서 여러 상태를 골라 구간별로 비교하며, 추가 · 삭제는 중립 표기(없음 → 있음)로 표시합니다.
- 호스트 Performance 탭: vCenter 실시간 통계 기준 CPU Ready, Co-stop, 메모리, NUMA, 스토리지 지연 차트와 판정을 표시합니다. ESX root 로그인이 있으면 esxtop 5초 값으로 볼 수 있습니다.
- 호스트 Storage · APD/PDL 탭: 공유 스토리지의 경로 상태, 스토리지 구성도, 최근 7일 APD · PDL 이벤트, iSCSI 포트 바인딩을 진단합니다.
- 호스트 Network layout 탭: 물리 업링크, 스위치, 포트 그룹, VMkernel 어댑터 구성을 그림과 판정으로 표시합니다.
- Edge Gateways · HA 탭: Edge에서 실행되는 게이트웨이의 HA 상태와 Failover history를 표시합니다.
- Edge 장애 조치(Failover) 원인 분석과 장애 조치 감지는 다음 업데이트에서 제공할 예정입니다. 이 판에서는 화면에 표시되지 않으며 장비를 조회하지 않습니다.
- Edge 클러스터 배치도와 게이트웨이 · 세그먼트 구조도를 추가했습니다.
- 개체 탭 그림과 판정: 장비 원문만 표시하던 탭(예: Edge와 NSX Manager · Controller 연결, BFD, TEP 터널)을 그림 또는 표와 판정으로 표시합니다. 원문은 아래에 그대로 둡니다.
- 로드 밸런서 Structure 탭: 로드 밸런서 → 가상 서버 → 풀 → 멤버 → 상태 모니터 구조, 가상 서버 종류별 연결 구조(L4, L7, SSL offload, end-to-end, passthrough), 액세스 로그(켜져 있는 경우)를 표시합니다.
- Tools 메뉴: 증상에서 도구를 고르는 Tool Guide, TEP MTU Test의 경로 MTU 찾기와 역방향 시험, Drop Reasons, Edge Event Timeline, Control Plane and Clock을 추가했습니다. 모든 도구는 조회만 합니다.
- Home 환경 지도와 개체 판정 한 줄: 저장된 Health Check 결과, NSX 알람, vCenter 이벤트를 반영한 환경 지도를 표시하고, 개체 화면 맨 위에 같은 근거의 판정 한 줄을 표시합니다.
- 차트: 화면을 연 뒤 받은 값을 최대 6시간까지 보관해 전체 구간을 축소 · 이동해 볼 수 있고, 최대화와 카드 끌어 놓기 배치 · 크기 조절을 지원합니다.
- 그림과 차트의 이미지 내보내기(PNG, JPEG, SVG, 주소 · 이름 가리기 선택)를 통일했습니다. 경로 진단 흐름도는 확대 · 이동 · 최대화할 수 있습니다.

### 보안 강화
공개 취약점(CVE)과 최근 공격 유형을 점검해 조치했습니다. 조치 목록 전체는 Administration › Settings › Vulnerability fixes에, 적용된 보안 통제와 상태는 Settings › Security status에 표시됩니다.


#### 보안 정책과 접속 규칙
- 유휴 세션 만료 기본값이 10분입니다. 범위는 1~60분이며, 이전에 60분보다 길게 정했거나 0(사용 안 함)으로 두었으면 업그레이드 뒤 범위 안의 값(0이면 10분)으로 적용됩니다.
- 암호 만료(90일)와 사용자 한 명당 동시 로그인 세션 수(3개)는 끌 수 없습니다. 0으로 두었던 항목은 기본값으로 적용되며, 암호 만료는 업그레이드한 시점부터 셉니다.
- 로컬 계정 암호 규칙이 강화됩니다: 영문 대문자 · 소문자 · 숫자 · 특수문자 중 3종류 이상, 같은 문자 3번 연속과 연속 문자 · 숫자 4자 금지, 사용자 이름 포함 금지, 최근 3개 재사용 금지. 기존 암호로는 그대로 로그인되며 다음에 암호를 바꿀 때 적용됩니다.
- 어플라이언스 SSH: lynceus-ssh 그룹(ntsadmin)만 로그인할 수 있으며 root SSH 로그인은 차단됩니다. root와 ntsadmin 암호는 90일마다 바꿔야 하며, 업그레이드한 날부터 셉니다.
- 로그인 중인 LDAP · Active Directory 계정은 15분마다 다시 조회해, 디렉터리에서 비활성화 · 삭제되었거나 대응 그룹에서 빠진 계정의 세션을 종료합니다.

#### 보안 기능
- 2단계 인증(TOTP, RFC 6238): 계정 메뉴 Two-step verification에서 등록합니다. Security policy의 Two-step verification for administrators로 관리자에게 필수로 지정하며, 새로 설치한 어플라이언스는 켜진 상태로 시작합니다.
- 관리 접속 허용 주소와 감사 기록 syslog 전송(Settings › Security status).
- 콘솔 복구 명령 lynceus-recover: 웹 화면에 접속할 수 없을 때 장비 콘솔에서 관리 접속 허용 주소를 비우거나 2단계 인증 등록을 지웁니다(설치 · 구성 가이드 5-2절).
- 장비 계정 권한 검사: NSX와 vCenter를 등록할 때 계정 권한을 조회합니다. 장비를 변경할 수 있는 계정(NSX Enterprise Admin, vCenter Administrator 등)은 관리자가 화면에서 명시적으로 허용해야 등록되며, 허용한 관리자와 역할이 감사 기록과 Security status에 남습니다. 권장 계정은 NSX Auditor, vCenter Read-only입니다. NSX는 기본 제공 읽기 전용 역할(Auditor, LB Auditor, Network Operator, Security Operator)만 읽기 전용으로 보며, 그 밖의 역할(사용자 정의 역할, read_only_api_users 포함)은 등록할 때 허용 확인이 필요합니다. vCenter는 권한이 걸린 모든 개체(Datacenter, Cluster 등)를 함께 확인합니다.
- 장비 암호 키 교체: 콘솔 명령 sudo lynceus-recover rotate-key로 장비 암호를 암호화하는 키를 새 키로 바꾸고 저장된 모든 비밀을 다시 암호화합니다. 감사 기록 체인 키는 분리해 보관하므로 키를 바꿔도 감사 기록 위변조 검사가 이어집니다.
- 화면에서 입력한 ESX · Edge 로그인 보관 시간: 기본 24시간(이전 30일)이며 Security policy의 Keep ESX and Edge logins entered on screen에서 1~720시간으로 정합니다. 시간을 줄이면 이미 저장된 로그인에도 바로 적용됩니다.
- 프로세스 메모리 보호: Lynceus 서비스는 코어 덤프를 남기지 않고(LimitCORE=0), 다른 프로세스는 서비스 메모리를 읽을 수 없습니다(kernel.yama.ptrace_scope = 2).

#### 취약점 조치
- Python 구성 요소와 간접 의존 패키지를 알려진 취약점이 없는 판으로 고정했습니다(pyasn1, cryptography, urllib3 등).
- 로그인 전 연결 고갈 공격(Slowloris) 방어, Excel · CSV 내려받기 남용 · 수식 주입 방지, 웹훅의 내부 주소 호출 차단, 모델 · 음성 팩 압축 형식 제한, 내장 AI 실행기의 취약한 유휴 기능 제거를 적용했습니다.
- 장비 암호를 푸는 키를 데이터 폴더 밖으로 옮겨 데이터 백업만으로는 장비 암호를 풀 수 없게 했습니다.
- 패킷 해석기(tshark)를 Linux Landlock 격리 안에서 실행합니다(지원하는 커널에서).

### 세부 동작
- 실시간 읽기 간격 하한: Edge와 SSH로 읽는 ESX 값은 요청 간격이 더 짧아도 2초 간격으로 읽어 장비 부하를 줄입니다.
- 결과가 한도를 넘으면 잘린 사실과 한도를 화면에 표시합니다(Health Check 로드 밸런서 상태, Edge Cores, 경로 진단 BGP 이웃, 검색의 룰 통계 등).
- 장비 디스크 보호: 장비 작업과 지원 번들을 실행하는 동안 대상 장비의 파일 시스템 사용률을 읽어, 한도 이상이면 작업을 시작하지 않거나 멈춥니다.
- 차트 보기 도구: 모든 시계열 차트에 확대 · 축소 · 이동 · 최대화를 추가했습니다.
- Administration › Users에 어플라이언스 root 암호 설정을 추가했습니다(VM 콘솔 로그인 전용).
- AI 어시스턴트 첫 응답 속도를 개선하고, 모델 팩이 없을 때 경고를 표시합니다.
- 음성 입력: 말하는 동안 미리 보기, 단축키 전환, Enter로 보내기를 지원합니다.
- 장비 응답 시간 초과로 실패한 Health Check 조회 항목은 한 번 다시 실행합니다.
- 지원 번들 수집이 다른 기능과 같은 NSX API 세션을 사용합니다.
- 경로 진단 여러 단계 NAT 해석과 NAT 우회 표시, 로드 밸런서 L7 세션 표시를 개선했습니다.
- 한국어 화면 번역을 보완했습니다.
- Health Check: 게이트웨이, 게이트웨이 인터페이스, Edge 물리 포트, 로드 밸런서, 물리 NIC, VMkernel 어댑터, vNIC, VM을 점검 대상에 넣으면 소속 Edge나 호스트로 바꾸지 않고 그 개체를 점검하며, 결과를 개체별로 표시합니다. 게이트웨이 점검은 HA 상태, 인터페이스와 전달 드롭, 경로, BGP · BFD, 게이트웨이 방화벽 룰과 세션 표, NAT, 서비스, 게이트웨이가 사용하는 Edge 자원을 확인합니다. 점검할 수 없는 개체는 흐리게 표시하고 이유를 표시합니다. Edge의 열린 NSX 알람은 Edge마다 한 번만 표시합니다.
- 경로 진단: 흐름도를 하나로 통합하고 카드마다 세부 정보, 로드 밸런서 종류, SNAT와 응답 경로, Edge와 풀 멤버 호스트 사이 Geneve 터널과 TEP 주소를 표시합니다. DFW 룰 판정(방향, 프로토콜, 비활성 룰, 서비스), NSX 오버레이 세그먼트가 아닌 포트 그룹의 VM, Tier-1 사이 라우팅, IPv6 link-local, Traceflow 드롭 룰, 연결 찾기의 방향 · 상대 주소 필터를 보정했습니다.
- NSX가 준비되지 않은 호스트도 일반 ESX 호스트로 취급합니다. ESX root 로그인이 있으면 Live Logs, esxtop, 장비 명령, 터미널을 사용할 수 있으며 NSX 전용 항목만 해당 없음으로 표시합니다.
- 진행 화면은 장비 명령 원문 대신 장비 이름과 읽는 항목을 표시합니다. 원문은 Show technical details를 켠 경우에만 표시합니다.
- 막히거나 실패한 작업에 조치 방법을 표시하고, 설정으로 이동하는 단추는 해당 카드를 열어 강조합니다. 연결 · TLS · 로그인 실패 이유를 고정 문구로 번역해 표시합니다.
- 재시작 뒤 Traceflow 정리: Traceflow 대장에 남은 ID만 삭제하며, 대장이 비어 있으면 NSX Manager에 접속하지 않습니다. 1분 정리에서 Traceflow 삭제가 실패하면 1분부터 최대 1시간까지 간격을 늘려 다시 시도하고, 8번 실패하면 자동 재시도를 멈춥니다.
- 시작 확인 창: Traceflow, 패킷 캡처, 드롭 캡처, 지원 번들, ESX Live와 호스트 Performance 탭의 esxtop, NUMA 이동 측정, TEP MTU Test, Timed Collection을 시작하기 전에 대상 장비, 장비에 만들어지거나 실행되는 것, 정리 · 종료 방법, 필요한 권한(NSX 4.2 역할 표 근거)을 표시합니다. 취소하면 장비를 호출하지 않습니다. ESX Live에서는 나중에 칸에 끌어 놓거나 고른 호스트도 처음 호스트와 같은 확인 창을 거친 뒤에 esxtop을 시작합니다.
- Edge Gateways · HA 탭: NSX Manager에서 라우터별 상태를 읽지 못했거나 한 번에 읽는 한도(400개)를 넘어 읽지 않은 라우터가 있으면 Active · Standby 수를 0 대신 —(알 수 없음)과 읽지 못한 수 · 이유로 표시합니다. Edge 클러스터 배치도의 Edge 카드도 같은 기준입니다.
- L2 bridge 상태: bridge summary 응답을 알아볼 수 없으면(NSX CLI 오류 문장, 빈 응답, 표 머리 없음) Not realized 대신 읽지 못함과 이유를 표시합니다.
- 개체 Health Check의 게이트웨이 경로 점검: forwarding 표를 알아볼 수 없으면 기본 경로 없음(심각) 대신 확인하지 못함으로 표시합니다.
- 한국어 화면: 새 문구를 번역했습니다.

### 알려진 제한
- 동시 사용자는 8명 이하를 권장합니다. 12명이 동시에 사용했을 때 Medium 이하 인벤토리에서는 경로 진단 1초 · 화면 2초 이내로 응답했고, Large 인벤토리에서는 경로 진단이 약 1초, 목록 화면이 약 1.2초 걸렸습니다. 크기별 동시 접속 사용자 수 한도는 Tiny 5명 · Small 15명 · Medium 30명 · Large 60명입니다. Small 이상에서는 한도가 12명보다 크지만, 진단 크기를 올리거나 vCPU를 늘려도 응답 시간은 줄지 않습니다. 여러 사람이 같은 경로를 확인할 때는 한 사람이 경로 진단을 실행하고 결과를 공유하십시오.
- 동시에 로그인하면 일부 사용자에게 잠시 후 다시 시도하라는 응답이 나올 수 있으며, 다시 로그인하면 됩니다.
- Active/Standby 게이트웨이에서 NSX가 Active 서비스 라우터를 2개로 보고하는 경우, Observe › Objects › Object Browser에서 Edge 클러스터의 Placement diagram 버튼(한국어 화면: 배치도)으로 연 그림의 "If this Edge stops" 창(한국어 화면: 이 Edge가 멈추면)이 두 Edge를 모두 중단으로 표시할 수 있습니다. 이 경우 NSX Manager 화면에서 해당 게이트웨이의 HA 상태를 확인하십시오.
- Tier-0 아래 VRF를 거쳐 연결된 Tier-1은 "If this Edge stops" 창에서 Tier-0의 이상 상태가 판정에 반영되지 않을 수 있습니다. VRF를 거치는 Tier-1은 상위 Tier-0의 상태를 함께 확인하십시오.
- 어떤 Edge도 Active로 보고되지 않는 게이트웨이는 "If this Edge stops" 창에서 Standby 정지 판정이 영향 없음으로 표시되고 Edge 이름이 비어 있을 수 있습니다. 이 경우 판정 결과 대신 NSX Manager 화면에서 게이트웨이 상태를 확인하십시오.
- NSX가 노드 상태를 Unknown으로 보고하면, Home 환경 지도와 즐겨찾기 화면은 이를 장애로 표시하고 Placement diagram은 노드를 알 수 없음으로, "If this Edge stops" 창은 판정을 미점검으로 표시합니다. 두 화면의 표시가 다르면 NSX Manager 화면에서 노드 상태를 확인하십시오.
- Home의 오래된 결과 표시는 사용자 단말의 시계를 기준으로 계산합니다. 단말 시계가 실제 시각과 크게 다르면 표시가 어긋날 수 있으므로 단말 시계를 맞춘 뒤 사용하십시오.
- 장비 작업을 시작하기 전에 장비 디스크 보호(Administration › Settings › Device disk guard)가 장비의 디스크 사용률을 읽지 못하면 작업은 그대로 진행되고, 읽지 못한 사실은 감사 로그에만 남으며 작업 화면에는 표시되지 않습니다. 디스크 여유가 적은 장비에서 작업한 뒤에는 Administration › Audit Log에서 "Could not read the disk use of a device (disk guard)" 항목(한국어 화면: 장비 디스크 사용률을 읽지 못함(장비 디스크 보호))을 확인하십시오.
- 오류 화면의 접힌 '기술 정보'에는 읽기 전용 사용자에게도 대상 장비 주소와 요청 경로가 표시됩니다. 인증 정보와 질의 값은 가려집니다.
- Edge의 물리 포트 목록에는 캡처할 수 없는 포트도 표시될 수 있습니다. 이런 포트를 패킷 캡처 지점으로 고르면 그 지점만 'source port … not found' 오류로 실패하고 결과는 '일부 실패'로 표시됩니다. 다른 지점의 캡처 결과는 그대로 저장됩니다. 이 오류가 난 포트는 빼고 다시 캡처하십시오.
- Edge cluster and HA 탭의 Refresh every 5 s를 켜 두면 Edge에 5초마다 접속해 읽습니다. 확인이 끝나면 끄십시오.
- 응답하지 않는 장비가 있으면 일부 화면의 자동 새로 고침과 ESX 스토리지 · NUMA · 호스트 네트워크 점검이 그 장비를 다시 부르며 응답이 늦어질 수 있습니다. 장비가 연결은 받지만 응답하지 않는 상태(서비스 멈춤 · 과부하)에서는 일부 화면이 시간 초과까지 기다렸다가 다시 요청합니다. 이 경우 해당 장비의 연결과 서비스 상태를 먼저 확인하십시오.
- 일부 화면에서 장비 연결 오류가 나면 영문 원본 오류 문구가 그대로 표시될 수 있습니다. 이 경우 표시된 장비의 주소 · 네트워크 연결과 계정을 확인하십시오. 다음 업데이트에서 안내 문구로 바뀝니다.
- 앱을 다시 시작하면 SSH 호스트 키가 바뀌었다는 홈 화면 표시는 해당 장비에 다음으로 접속을 시도할 때까지 나타나지 않습니다. 변경 내역은 Administration › Audit Log의 hostkey.changed 항목에서 확인할 수 있습니다.
