# 패치 · 업그레이드 배포 절차

고객이 기능 · 결함 · 오류를 건의했을 때, 고친 판을 고객사에 전달해 적용하기까지의 절차다.
Lynceus 1.0.0.0부터 설치된 어플라이언스는 서명된 업데이트 패키지(.lup) 하나로 업그레이드한다.

## 0. 버전 체계

Lynceus 1.0.0.0부터 버전은 VMware 방식의 네 자리 `Major.Minor.Maintenance.Patch`로 표기한다. 빌드 번호(예: 20261206-1200)는 버전과 별도로 버전 뒤에 표시한다(화면: `Version 1.0.0.0 (build 20261206-1200)`).

| 자리 | 이름 | 올리는 경우 | 전달 방식 |
|---|---|---|---|
| 1 | Major | 전면 개편, 데이터 · 운영 방식의 큰 변경 | 새 OVA(필요하면 데이터 이전 절차 포함). 업데이트 패키지로는 적용할 수 없다 |
| 2 | Minor | 새 기능 · 새 화면 | .lup 업그레이드(`kind` upgrade) |
| 3 | Maintenance | 누적 결함 수정 · 작은 개선(VMware의 Update에 해당) | .lup 업그레이드(`kind` upgrade) |
| 4 | Patch | 긴급 결함 · 보안 수정 | .lup 패치(`kind` patch) |

- 자리를 올리면 그보다 뒤 자리는 0으로 돌린다(1.0.0.3 → 1.0.1.0 → 1.1.0.0).
- 첫 정식 판은 1.0.0.0이다. 고객은 1.0.0.0 OVA를 새로 설치하며, 다음 업데이트는 1.0.0.1(1.0.0.0 어플라이언스에 화면으로 적용하는 .lup)이다. 내부 시험 번호(이전 1.0.0.1 · 1.0.0.2 빌드)는 고객에게 전달하지 않는다.
- 적용 규칙(`app/verscheme.py` 한 곳에서 판단하고, 화면 사전 점검 · 루트 적용기 · SSH 업그레이드가 같은 규칙을 쓴다):
  - 패치는 같은 Major.Minor.Maintenance 안에서만 적용된다(1.0.0.1 패치는 1.0.0.x에만).
  - 업그레이드는 같은 Major 안에서만 적용된다. Major가 바뀌면 사전 점검이 거부하고 새 OVA 배포를 안내한다.
  - 다운그레이드와 같은 버전 재적용은 거부된다. 같은 버전 재설치는 사람이 SSH로 `deploy/upgrade.sh`를 직접 실행할 때만 허용된다(`--allow-same`). 화면 업데이트(사전 점검 · 루트 적용기, 적용기가 부르는 upgrade.sh 포함)는 같은 버전을 거부한다. OVA 빌드는 이 SSH 경로를 쓴다(3-3절).
  - 네 자리가 아닌 설치 버전(이전 번호 체계)은 어떤 패키지로도 올릴 수 없다. 새 OVA를 배포한다.

## 1. 수정과 판 정보

1. 코드를 고친다.
2. `VERSION`을 올린다. 0절의 표대로 긴급 수정은 넷째 자리(1.0.0.0 → 1.0.0.1), 누적 수정은 셋째 자리(1.0.0.x → 1.0.1.0), 기능 추가는 둘째 자리(1.0.x.x → 1.1.0.0)를 올린다. 첫째 자리(Major)는 새 OVA로만 전달한다.
3. `deploy/release.json`을 고친다.

| 항목 | 값 |
|---|---|
| `version` | `VERSION`과 같은 값 |
| `kind` | `patch`(넷째 자리만 바뀐 긴급 수정) 또는 `upgrade`(둘째 · 셋째 자리, 데이터베이스 구조 변경) |
| `min_from` · `max_from` | 이 패키지를 받을 수 있는 이전 판의 범위. 예: 1.0.0.1이면 `min_from` 1.0.0.0 |
| `requires_reboot` | VM 재시작이 필요하면 `true` |
| `notes_en` · `notes_ko` | 고객 화면에 보이는 릴리스 노트(영어 · 한국어) |

4. `CHANGELOG.md`에 바뀐 점을 적는다.

## 2. 검증

1. 회귀 시험을 모두 통과시킨다.
2. 출하물 검사를 통과시킨다: `python3 tests/qa/test_payload_scan.py`(인자 없이 실행하면 소스 트리의 app/ · static/ · deploy/ · README.md · CHANGELOG.md와 고객 문서 원고 docs/*.md를 검사한다). 종료 코드가 0이 아니면 출고하지 않는다.
   - 규칙: 시험 랩 주소 대역, 시험 랩 도메인, 시험 랩 장비 이름 · 빌드 원본 VM 이름(목록은 검사기 안에 있음), 개인 계정 이름, 이메일 주소(example.com 제외), 겹화살괄호 문자(U+00AB · U+00BB), vCenter 내보내기 계정(OVF).
   - 규칙에 걸리지만 랩 흔적이 아닌 것(OS 파일의 서비스 이름 · 커널 시험 주소 등)은 검사기의 허용 목록(`ALLOW`)에 이유와 함께 넣는다. 랩 이름 자체는 허용 목록에 넣지 않는다.
   - docs/img* 화면 캡처는 글자 검사가 되지 않으므로 사람이 검수한다.
   - 검사 한계: 패키지 안의 Python 휠(.whl)은 열지 않고, OVA 디스크에서는 압축 파일(.gz · .zst · .xz · .zip · .tar 등)의 안을 풀어 보지 않는다(원시 바이트만 본다). 디스크 쪽은 seal.sh 가 홈 · /root · /tmp · 앱 데이터 등의 압축 파일을 남기지 않는지 확인하고, 설치 트리는 서명된 파일 목록과 대조해 대신 막는다.
3. 랩 어플라이언스에 먼저 적용해 화면에서 확인한다. 적용 방법은 3-2절과 같다.

## 3. 패키지 만들기

1. Python 패키지(`requirements.txt`)가 바뀐 경우에만 설치 파일(wheel)을 미리 받는다. 인터넷이 없는 고객사에서도 설치되게 하기 위해서다. `--base`에는 이 패키지로 올릴 수 있는 가장 낮은 출고판(`deploy/release.json`의 `min_from`)의 `requirements.txt`를 준다. 인자 없이 실행하면 사용법만 출력하고 종료 코드 2로 끝난다.

   ```bash
   git show v1.0.0.0:requirements.txt > /tmp/req-base.txt   # 1.0.0.0 출고 태그(4절 2에서 만든다)
   bash tools/fetch_wheels.sh --base /tmp/req-base.txt
   ```

   `deploy/wheels/`에 받은 파일이 생긴다. 바뀐 패키지가 없으면 받을 것이 없다고 출력한다. `tools/sign_update.py build`는 기준판과 비교해 wheel이 빠졌으면 패키지 생성을 거부한다.
2. `bash deploy/pack.sh`를 실행한다. `dist/`에 다음 파일이 만들어진다.

| 파일 | 용도 |
|---|---|
| `lynceus-<버전>-update.lup` + `.sha256` | 화면 업데이트(Administration › Software Update). 고객사에 전달하는 기본 파일 |
| `nsx-troubleshooter-<버전>-upgrade.tgz` + `.sha256` | SSH 업그레이드(화면 업데이트를 쓸 수 없는 경우) |

- `deploy/pack.sh`는 마지막에 출하물 검사(`tests/qa/test_payload_scan.py`)로 만든 .lup(안의 payload 포함)과 tgz를 검사한다. 찾은 것이 있으면 두 파일을 `*.rejected`로 바꾸고 `.sha256`을 지운 뒤 실패로 끝난다. `*.rejected` 파일은 어떤 경우에도 전달하지 않는다.
- AI 모델 팩, 음성 팩, GPU 드라이버 팩은 패키지에 들어가지 않는다. 필요할 때만 따로 전달한다.
- 운영체제(커널 · OS 패키지)를 바꿔야 하는 변경은 패키지로 적용할 수 없다. 새 OVA를 배포한다.

### 3-1. 서명 키

- 패키지는 저장소 밖의 서명 키 `~/.lynceus-signing/ed25519.key`로 서명된다. 어플라이언스는 이 키로 서명한 패키지만 받는다.
- 이 키를 잃으면 이미 설치된 어플라이언스에 패키지를 적용할 수 없다. 키는 오프라인 매체에 따로 보관한다.
- 키 파일을 저장소 · 패키지 · 메일에 넣지 않는다.

### 3-2. 고객사 적용

- **화면(Lynceus 1.0.0.0 이상):** Administration › Software Update에서 .lup을 업로드한다. 서명 확인 → 사전 점검 → 적용 순서로 진행된다. 실패하면 자동으로 되돌리고, 적용 뒤에도 Roll back to previous version으로 이전 판으로 되돌릴 수 있다.
- **SSH(화면 업데이트를 쓸 수 없을 때):** tgz를 어플라이언스에 복사해 압축을 푼 뒤, 그 폴더에서 `sudo bash deploy/upgrade.sh`를 실행한다. 버전 경로를 먼저 확인하고(거부되면 아무것도 바꾸지 않는다), 실패하면 자동으로 되돌린다.

### 3-3. OVA(새 설치 · Major 변경)

1. 빌드 원본 VM(`LYN_SRC_VM`)을 준비한다. 이전 빌드 OVA로 배포한 VM에 이번 판을 올린 것이다. 1.0.0.0은 같은 번호의 이전 빌드(git 6356e44, 이전 1.0.0.0 OVA) 위에 올린다.
   - 같은 번호 위에 올리는 것은 화면 업데이트로는 되지 않는다(사전 점검 · 루트 적용기가 같은 버전을 거부한다). SSH 경로(`deploy/upgrade.sh`를 사람이 직접 실행, `--allow-same`)로 올린다. 다운그레이드는 이 경로에서도 거부되므로, 이전 1.0.0.2 시험 빌드로 올린 VM은 원본으로 쓸 수 없다. 이전 1.0.0.0 OVA로 새로 배포한 VM을 쓴다.
   - 패키지는 이전 빌드에 없는 Python 패키지(ldap3 · pyasn1)의 wheel을 담아야 한다. 저장소의 1.0.0.0 커밋과 비교하면 바뀐 것이 없어 sign_update.py가 빠진 wheel을 잡지 못하므로, 이전 빌드의 requirements를 기준으로 준다. `deploy/release.json`의 version · min_from · max_from이 모두 같은데 `PACK_BASE_REQ`가 없으면 pack.sh는 패키지를 만들지 않고 멈춘다.

   ```bash
   git show 6356e44:requirements.txt > /tmp/req-base.txt
   bash tools/fetch_wheels.sh --base /tmp/req-base.txt
   PACK_BASE_REQ=/tmp/req-base.txt bash deploy/pack.sh
   # 원본 VM(이전 1.0.0.0 OVA로 새로 배포, ntsadmin으로 SSH)에 dist/lynceus-1.0.0.0-update.lup 을 /tmp 로 복사한 뒤
   mkdir /tmp/lyn-build && tar -xOf /tmp/lynceus-1.0.0.0-update.lup payload.tgz | tar -xz -C /tmp/lyn-build
   sudo bash /tmp/lyn-build/nsx-troubleshooter-1.0.0.0/deploy/upgrade.sh      # Version check: Version 1.0.0.0 is already installed; installing it again
   ```

   - upgrade.sh는 화면 업데이트와 같은 단계(wheel로 Python 환경 교체, 데이터베이스 백업 뒤 스키마 1 → 2, runtime-setup.sh, 서비스 재시작 확인, 실패 시 자동 되돌리기)를 거친다. 끝나면 `Completed: 1.0.0.0`이 표시된다. `/tmp/lyn-build`와 `/tmp`의 .lup은 seal.sh가 지운다.
   - 같은 번호이므로 seal.sh의 판 확인(설치 VERSION = .lup 판)만으로는 올렸는지 알 수 없다. 이어지는 설치 트리 대조(서명된 파일 목록과 app · static · VERSION 비교)가 올리지 않은 원본을 막는다.
   - 출고 직후 기준 requirements 고정 파일을 출고 커밋 기준으로 다시 만들어 커밋한다. 다음 업데이트(1.0.0.1)는 새 1.0.0.0 OVA가 실제로 담은 Python 패키지와 비교해야 하기 때문이다. 지금의 `tests/update/base-1.0.0.0-requirements.txt`는 옛 1.0.0.0 빌드(git 6356e44)의 값이다. 출고 커밋에 태그가 없으면 `tools/sign_update.py`는 VERSION이 1.0.0.0인 가장 새 커밋을 고른다. 그 커밋이 출고 커밋과 다를 수 있으므로 고른 커밋을 경고로 출력한다.

   ```bash
   git show <출고 커밋>:requirements.txt > tests/update/base-1.0.0.0-requirements.txt
   git add tests/update/base-1.0.0.0-requirements.txt && git commit -m "base requirements of the released 1.0.0.0"
   # 다음 .lup(1.0.0.1)은 이 파일을 기준으로 만든다
   bash tools/fetch_wheels.sh --base tests/update/base-1.0.0.0-requirements.txt
   PACK_BASE_REQ=tests/update/base-1.0.0.0-requirements.txt bash deploy/pack.sh
   ```
2. `LYN_BUILD_LUP=dist/lynceus-<버전>-update.lup bash tools/devtest/ova_build.sh`를 실행한다(랩 좌표 · 계정은 lab.env에서 받는다). 원본을 네트워크를 끊은 채 복제한 뒤 `deploy/seal.sh`로 봉인하고 내보낸다. `LYN_BUILD_LUP`은 필수다. 없거나 그 버전이 저장소 `VERSION`과 다르면 시작하지 않는다. 복제본 이름(`B`)이 원본(`LYN_SRC_VM`)과 같아도 시작하지 않는다.
3. `deploy/seal.sh`는 내보내기 전에 다음을 한다. 하나라도 실패하면 VM을 끄지 않으므로 빌드가 멈춘다.
   - Lynceus 서비스를 멈추고 앱 데이터(인벤토리 · 감사 기록 · 백업), 업데이트 보관본(`previous`), AI 대화 캐시를 지운다. SQLite 파일(`app.db` · `-wal` · `-shm` · 백업 `.db`)은 행이 아니라 파일 자체를 지우고, 남은 데이터베이스 파일이 있으면 멈춘다.
   - 빌드 VM의 네트워크 구성(`/etc/netplan` 전체), cloud-init 인스턴스 자료, 로그인 안내(motd) 캐시, 로그, SSH 호스트 키를 지운다. 고정 주소 구성이 남아 있으면 멈춘다. 고객 VM의 네트워크 구성과 SSH 호스트 키는 첫 부팅 때 `nts-firstboot`가 OVF 속성으로 새로 만든다.
   - 실행 중 호스트 이름을 `nsx-troubleshooter`로 바꾸고, rsyslog · sysstat · cron을 멈추며, journald는 이번 부팅 동안만 메모리(`/run`)에 기록하게 한다. 끄는 동안의 기록에 빌드 VM 이름이 남지 않게 하기 위해서다.
   - `/root`와 `/home` 아래 모든 홈을 비우고 기본 파일(`.bashrc` · `.profile` · `.bash_logout`)만 다시 놓는다. root · ntsadmin은 잠그고 다음 로그인 때 암호를 바꾸게 한다(첫 부팅의 `nts-firstboot`가 새 배포와 똑같이 OVF 암호를 적용한다).
   - 업데이트 흔적(`previous` · `rollback-current`, spool의 .lup, work의 풀린 판, 적용기 상태 파일 · 기록 `/var/log/lynceus-update.log*`), 시간 동기화 구성(`timesyncd.conf.d/nts.conf`), 충돌 기록 · 코어 덤프를 지운다. `/var/lib/lynceus-update`에는 폴더 자신과 빈 spool · work만 남아야 한다.
   - 커널 헤더(linux-headers) 패키지를 지운다(실행에 쓰지 않고, 그 안의 시험 스크립트 예시 주소가 출하물 검사에 걸린다). 헤더 말고 다른 패키지가 함께 빠지면 멈춘다.
   - 설치된 판(`/opt/nsx-troubleshooter/VERSION`)이 `LYN_BUILD_LUP`의 판과 다르면 멈춘다. 이어서 설치된 app · static · VERSION을 그 패키지의 서명된 파일 목록과 대조한다(`tools/devtest/tree_vs_lup.py`, 화면 파일 압축본 `.gz` 포함). 다르면 멈춘다. `deploy/runtime-setup.sh`가 설치 때 만드는 파일(실행기 라이선스 사본 · `licenses.json` · `licenses.full.json`)은 RUNTIME으로 따로 출력하고 세지 않는다. 원본 소스가 없는 옛 `.pyc`는 다른 것으로 센다. `/opt/nsx-troubleshooter` 바로 아래에는 app · static · venv · VERSION · requirements.txt · installed.txt만 있어야 하고, `/opt` 아래에 업데이트 중간 사본(`*.old` · `*.new`)이 있으면 멈춘다. 같은 스크립트로 사람이 차이를 출력해 볼 수 있다.
   - 자격 증명 흔적을 확인한다(값은 찍지 않고 종류 · 경로 · 개수만): SSH 호스트 키 0개, `/etc/shadow`의 모든 계정은 잠금 표식만(root · ntsadmin의 해시도 지운다. 첫 부팅이 OVF 암호로 다시 넣고 첫 로그인 때 바꾸게 한다), 계정 백업(`/etc/shadow-` · `/var/backups/*.bak`) 없음, 홈의 `authorized_keys` · `id_*` 0개, 앱 데이터 · 업데이트 폴더의 암호 해시 · 키 파일 0개, 디스크 전체(마운트된 ext2 · ext3 · ext4 · xfs · btrfs · vfat 파일 시스템, `/boot` 포함, 파일 크기 상한 없음)의 개인 키 본문은 dpkg가 설치했고 `/var/lib/dpkg/info/*.md5sums`와 내용이 같은 패키지 파일, 그리고 같은 자리 원본 `.py`가 그 조건을 통과하고 magic · 머리의 mtime과 크기(PEP 552 hash 기반이면 source hash)가 맞으며 걸린 글자가 원본에도 있는 `.pyc`만 허용한다. `/usr/local` · venv · 패키지 목록에 없는 파일 · md5가 다른 파일의 키 본문은 허용하지 않는다.
   - 마지막에 홈 · `/root` · `/tmp` · `/var/tmp` · 앱 데이터 폴더가 비었는지, 압축 파일이 남지 않았는지, 호스트 이름 · 계정 상태가 맞는지 확인하고, 다르면 남은 이름을 로그(`/run/lynceus-seal.log`)와 VM 콘솔에 찍고 멈춘다. 결과는 `guestinfo.seal.result`에도 남긴다(성공은 `ok <버전>`). `ova_build.sh`는 이 값이 남아 있으면 OVA 이름을 붙이기 전에 저장소 버전과 맞춰 본다.
   - fstrim 뒤 파일 시스템마다(`/` · `/boot` · `/boot/efi` · 데이터 파일 시스템) 빈 공간을 0으로 채우고(`dd` → `sync` → 삭제) 스왑을 0으로 덮는다. 지운 파일의 내용이 VMDK grain으로 나가지 않게 하기 위해서다.
4. `deploy/ovf_props.py`는 OVF에서 vCenter 내보내기 주석(내보낸 계정 · 도메인)과 VM 메모를 지우고, ProductSection의 Version · FullVersion과 VM 이름(`Lynceus-<버전>`)에 저장소 버전을 쓰며, 다른 Lynceus 버전 번호가 OVF에 남았거나 OVA 파일 이름이 `Lynceus-<버전>.ova`가 아니면 멈춘다. 이어서 고친 OVF 기준으로 `.mf`를 다시 계산해 대조한 뒤 OVA로 묶는다.
5. 이어서 출하물 검사가 OVA의 OVF · `.mf` · 디스크 grain 전체를 검사한다(자격 증명 모양: 개인 키 · Linux 암호 해시 · Lynceus pbkdf2 포함, 값은 표시하지 않는다. 디스크의 랩 주소 · 개인 키 · 암호 해시 적중은 섹터를 파티션 · ext4 inode · 파일 경로까지 되짚어, 이미지 안 dpkg md5와 일치하는 패키지 파일(또는 위와 같은 조건의 `.pyc`)일 때만 허용한다. 어느 파일에도 속하지 않는 빈 블록 · 저널의 적중, 다시 읽을 수 없는 디스크, 패키지 파일 안이라도 랩 장비 주소는 FAIL이다. 허용한 자리는 경로 · 패키지 · 규칙과 함께 하나하나 출력된다)(1 GB 디스크 기준 2~3분). 찾은 것이 있으면 OVA를 `Lynceus-<버전>.ova.rejected`로 바꾸고 `.sha256`을 지운 뒤 실패로 끝난다. 이 경우 원인을 고치고 OVA를 다시 만든다. 검사가 끝나면(OVA 또는 `.rejected`가 생긴 뒤) 내보낸 `.vmdk`를 지우고, 출하물 검사의 실패 종료 코드를 그대로 돌려준다.

## 4. 공개

1. 전달할 파일(.lup · tgz · OVA)마다 출하물 검사를 다시 돌려 0건인지 확인한다: `python3 tests/qa/test_payload_scan.py dist/lynceus-<버전>-update.lup dist/nsx-troubleshooter-<버전>-upgrade.tgz [dist/Lynceus-<버전>.ova]`. 0건이 아니면 공개하지 않는다.
2. 커밋하고 태그(`v<버전>`, 예: `v1.0.0.0`)를 만든다.
3. GitHub 릴리스에 .lup · tgz와 각각의 .sha256을 첨부한다. 모델 팩과 드라이버 팩은 첨부하지 않는다.
4. 고객사에는 .lup과 .sha256을 전달하고, 적용 전에 SHA-256 값을 대조하도록 안내한다.
