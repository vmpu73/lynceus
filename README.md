# Lynceus

[English](README.en.md)

NSX · vSphere 실시간 진단 어플라이언스입니다. 장비에 에이전트를 설치하지 않고, 사용자가 화면을 열거나 기능을 실행할 때 API와 SSH로 접속합니다. 사용자 조작 없이 자동으로 접속하는 경우(관리자가 켠 자동 인벤토리 동기화, 서비스 시작 · 재시작 때의 확인과 정리, 재시작 전에 실행 중이던 Timed Collection 이어 가기, 남은 개체의 1분 정리)와 조건은 운영 · 활용 가이드 2-3절에 있습니다. Edge 장애 조치 분석은 다음 업데이트에서 제공할 예정입니다.

> 고지: Lynceus는 Broadcom 기술 지원 엔지니어가 현장 진단을 돕기 위해 제공하는 도구입니다. Broadcom 정식 제품이 아니며, Broadcom 표준 지원 프로그램이나 서비스의 지원 대상이 아닙니다. 어떠한 보증도 없이 있는 그대로(AS IS) 제공됩니다.
>
> Notice: Lynceus is a field diagnostic tool provided by Broadcom technical support engineers. It is not a Broadcom product and is not supported under any Broadcom standard support program or service. It is provided AS IS without warranty of any kind.

현재 버전은 `VERSION` 파일의 값입니다(첫 정식 판 1.0.0.0). 버전은 `Major.Minor.Maintenance.Patch` 네 자리이며, 자리별 의미와 배포 방식(새 OVA · 업그레이드 · 패치)은 [설치 · 구성 가이드](docs/설치구성가이드.md) 7절에 있습니다.

| 문서 | 내용 |
|---|---|
| [소개서](docs/소개서.md) | 확인할 수 있는 항목, 구조, 크기, 제한 사항 |
| [설치 · 구성 가이드](docs/설치구성가이드.md) | 준비, OVA 배포, NSX와 vCenter 연결, 사용자, 업그레이드 |
| [운영 · 활용 가이드](docs/운영활용가이드.md) | 장애 확인 절차, 메뉴별 사용 방법, 유의 사항 |
| [AI 어시스턴트 안내서](docs/ai-assistant.md) | 내장 AI(미리 보기), 모델 팩 준비와 업로드, 보안, 라이선스 |
| [음성 입력 안내서](docs/voice-input.md) | 음성 입력, 음성 팩 준비와 업로드, 크기와 성능 |
| [변경 이력](CHANGELOG.md) | 버전별 변경 내용 |

문서(PDF, Word, Excel)는 `tools/build_docs.py`로 생성합니다.

어플라이언스는 빌드용 Ubuntu 24.04 VM에서 `deploy/install.sh` → `deploy/seal.sh` → OVF 내보내기 → `deploy/ovf_props.py` 순서로 만들고, 업그레이드 묶음은 `deploy/pack.sh`로 만듭니다(설치 · 구성 가이드 7-1절).

AI 모델 팩과 음성 팩은 이 저장소와 릴리스에 포함하지 않습니다. 각 안내서의 4절에 따라 별도로 준비합니다.

## What to bring to the customer site

Diagnostics need only the required files. Bring the AI and voice packs only when those features will be used. The model pack, voice pack and GPU driver pack are not included in the OVA or the upgrade package; they are delivered separately, together with the model license text (LICENSE.txt). Details: Install Guide section 1-1 (반입 파일).

| File | When needed | Size | Where it is used |
|---|---|---|---|
| `Lynceus-<version>.ova` + `.sha256` | Always (new installation) | about 733 MB | vSphere Client › Deploy OVF Template |
| Install Guide, Operations Guide (PDF or Word), Checklist (xlsx) | Always | about 5 to 18 MB each; checklist about 15 KB | Installation and operation |
| AI model pack (`.zip` or `.tar` with one `.gguf`, `model.json`, `LICENSE.txt`); recommended Qwen3.5-9B GGUF Q4_K_M, Apache-2.0 | AI Assistant (runs on CPU, no GPU needed) | about 5.7 GB | Administration › Settings › AI Assistant. Deploy with a "+ AI Assistant" configuration (Small + AI Assistant = 8 vCPU / 16 GB). Model and voice packs are stored on the 80 GB OS disk, so no disk needs to be grown. Not available on Tiny |
| AI Assistant Guide (PDF) | AI Assistant | about 1 MB | Model pack preparation, settings, licenses |
| Voice pack (`ggml-small.bin`, `model.json`, `LICENSE.txt`); recommended Whisper small, MIT | Voice input | about 466 MiB | Administration › Settings › Voice input. Whisper base is faster but weaker for Korean; models ending in `.en` are English-only |
| Voice Input Guide (PDF) | Voice input | about 0.5 MB | Voice pack preparation and settings |
| GPU driver pack (`.lup`, kind `driver`) | Only with an NVIDIA GPU attached through PCI passthrough; not needed for CPU | about 454 MB | Administration › Settings › AI Assistant |
| `lynceus-<version>-update.lup` + `.sha256` | Later updates, from 1.0.0.0 on | varies by release; the size is listed in the release notes | Administration › Software Update |

Verify every file with SHA-256 after the transfer and compare the value with the `.sha256` file, `model.json` or the guide:

- Windows (Command Prompt or PowerShell): `certutil -hashfile <file> SHA256`
- Linux: `sha256sum <file>`
