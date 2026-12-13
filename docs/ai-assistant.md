# Lynceus AI 어시스턴트 안내서(미리 보기)

## 1. 개요
AI 어시스턴트는 Lynceus가 이미 가진 진단 기능을 대신 실행하고 그 결과를 쉬운 말로 설명하는 기능입니다. 모델은 어떤 읽기 전용 점검을 실행할지 고르고 결과를 요약할 뿐이며, 숫자와 판정은 Lynceus 기능이 만든 값을 그대로 사용합니다.

> **미리 보기(Preview) 기능입니다.** CPU만 있는 어플라이언스에서는 답변에 1~3분이 걸릴 수 있습니다(Answers can take 1–3 minutes on CPU-only appliances). 화면의 답변 창 제목, Settings 타일, About 창에 Preview 표시가 붙습니다. 답변은 조치 전에 근거 화면에서 확인합니다.

### 1-1. 하는 일
- 현재 화면의 맥락(화면, 선택한 개체, 조회 기간)과 함께 질문에 답합니다.
- 결과 화면(현황 점검, 통신 진단의 경로 진단, 패킷 캡처 지점 비교, 전후 비교, Edge 코어)의 결과를 설명합니다.
- 증상별 정해진 점검 순서(경로 → 경로상 장비 상태 → 최근 변경 → Edge 코어)를 실행하고 요약합니다.
- 수집한 근거로 Broadcom Support에 보낼 영문 SR 요약을 작성하고, 파일로 저장해 반출 요청 초안에 담습니다.
- 자연어 요청을 Wireshark 표시 필터로 바꾸고, tshark로 검사한 필터만 제안합니다.
- 패킷 캡처의 TCP 흐름(핸드셰이크, 재전송, RST, TLS 경고, HTTP 상태 코드)을 숫자와 함께 설명합니다.
- 답변마다 근거(호출한 기능, 인자, 시각)를 표시하고, 근거를 누르면 같은 자료를 보여 주는 Lynceus 화면으로 이동합니다.

### 1-2. 하지 않는 일
- 장비나 설정을 변경하지 않습니다. 모델에 제공하는 도구는 모두 읽기 전용입니다.
- 패킷 캡처를 시작하지 않습니다. 캡처가 도움이 되면 캡처 지점을 채운 Packet Capture 화면을 여는 단추만 제안하며, 시작은 사용자가 Start capture를 선택해야 합니다.
- Device Commands, Terminal, 설정 저장 기능을 호출하지 않습니다.
- 반출 요청을 보내지 않습니다. SR 요약은 Files에 저장되고 반출 요청 초안에 담길 뿐이며, 승인과 전송은 기존 Export Requests 절차를 따릅니다.
- 패킷 내용(페이로드 바이트)이나 전체 패킷 덤프를 모델에 보내지 않습니다.
- 어플라이언스 밖으로 자료를 보내지 않습니다(내장 AI 사용 시).

화면의 모든 답변에는 "Lynceus 자료로 AI가 작성한 내용입니다. 조치 전에 확인하십시오." 안내가 표시됩니다.

## 2. 구성 방식
| 방식 | 설명 | 권장 |
|---|---|---|
| 내장 AI(기본) | Lynceus VM 안에서 llama.cpp llama-server(MIT 라이선스)가 실행됩니다. 실행 파일은 OVA에 포함되며 모델은 포함되지 않습니다. 관리자가 모델 팩(.gguf)을 화면에서 업로드합니다. 인터넷 연결이 필요 없습니다. | 기본 |
| 외부 AI 서버(고급) | 고객이 이미 운영하는 OpenAI 호환 서버(VCF Private AI Services, NVIDIA NIM, vLLM, Ollama 등)에 연결합니다. GPU 서버가 있는 경우 빠르고 큰 모델을 쓸 수 있습니다. 기본 꺼짐입니다. | 선택 |

### 2-1. 내장 AI 동작
- 실행기는 systemd 서비스 lynceus-llm.service로 127.0.0.1:8081에서만 동작합니다. 외부에서 접속할 수 없습니다.
- 낮은 우선순위(Nice=10, CPUWeight=20)로 실행되어 진단 작업이 먼저 처리됩니다. 메모리 한도는 AI 예약분(10 GB)과 같습니다: MemoryHigh=9G, MemoryMax=10G. CPU는 예약분(8 vCPU)을 최소로 보장하는 값이며 상한이 아닙니다. 실행기는 VM vCPU 수에서 2를 뺀 수(최대 16)의 스레드로 실행되고, 진단 작업이 CPU를 쓰는 동안에는 낮은 우선순위 때문에 진단 작업이 먼저 처리됩니다(CPUQuota=1600%). 모델이 답 전에 생각하는 단계(thinking)는 CPU에서 질문마다 10~20초를 더하므로 끕니다(--reasoning-budget 0).
- 스레드 수는 실행기를 시작할 때마다 VM의 vCPU 수에서 정합니다: vCPU − 2, 최대 16, 최소 1. VM 크기를 바꾸어도 다시 설정할 필요가 없습니다.
- Qwen3.5-9B Q4_K_M 모델은 가중치 파일이 5.68 GB(측정)이고, 8192 토큰 문맥에서 약 7.5 GB를 사용합니다(계산값: 가중치 5.7 + KV 캐시 0.3 + 연산 버퍼 0.5 + 프롬프트 캐시 최대 1 GB). 가중치가 약 7 GB보다 큰 모델은 이 예약분(MemoryHigh 9 GB)에 들어가지 않습니다(계산값).
- 10분 동안 요청이 없으면 llama-server가 모델을 메모리에서 내립니다(--sleep-idle-seconds 600). 내린 뒤 사용량은 약 80 MB입니다(Qwen2.5-7B 측정값, Qwen3.5-9B는 OVA 시험에서 측정 예정). 다음 요청 때 모델을 다시 불러옵니다.
- 내장 AI의 요청당 제한 시간은 600초입니다(CPU 기준). 외부 AI 서버는 설정의 Timeout 값을 사용합니다.
- AI 어시스턴트를 켜고 모델 팩이 있으면 첫 질문 때 실행기를 시작합니다. 시작하는 동안 답변 창에 "모델 불러오는 중… 약 xx초"가 표시됩니다.
- 설정한 시간(기본 10분) 동안 질문이 없으면 실행기를 멈추고, 다음 질문 때 다시 시작합니다.
- Lynceus 서비스 계정(nts)은 polkit 규칙으로 lynceus-llm.service의 시작과 중지만 허용됩니다(재시작은 사용하지 않으므로 허용하지 않습니다).
- 실행기는 nts가 아닌 전용 시스템 사용자 lynceus-llm으로 실행됩니다. 올린 모델 파일을 해석하는 프로세스이므로, Lynceus 데이터 폴더(/var/lib/nsx-troubleshooter, 저장된 장비 암호를 여는 secret.key와 app.db 포함)는 실행기에서 보이지 않습니다(InaccessiblePaths, 폴더 권한 0700).
- 모델은 /var/lib/lynceus-models에 저장합니다. 폴더는 소유자 nts, 그룹 lynceus-llm, 권한 2750이며 모델 파일(current.gguf)만 그룹 읽기(0640)입니다. 실행기는 이 폴더를 읽기 전용으로만 봅니다.
- NVIDIA GPU를 PCI passthrough로 연결한 VM은 Settings › AI Assistant › Compute device(Auto 기본)에 따라 GPU 실행기(lynceus-llm-gpu.service)를 사용합니다. GPU를 사용할 수 없으면 CPU로 실행하고 이유를 표시합니다(11절).
- 실행기 격리 설정: ProtectSystem=strict, ProtectHome, PrivateTmp, PrivateDevices, NoNewPrivileges, 빈 CapabilityBoundingSet, SystemCallFilter=@system-service, RestrictAddressFamilies(AF_INET · AF_INET6 · AF_UNIX), IPAddressAllow=localhost와 IPAddressDeny=any, MemoryMax, CPUQuota. 실행기가 쓸 수 있는 곳은 앞부분 저장본 폴더 /var/cache/lynceus-llm(CacheDirectory, 소유자 lynceus-llm)뿐입니다.

### 2-2. 응답 속도(내장 AI, CPU)
CPU 실행기는 답을 쓰기 전에 질문 앞부분(시스템 안내문, 도구 정의, 답 형식 약 400~2,000 토큰)과 Lynceus가 읽은 데이터를 먼저 읽습니다. 첫 글자까지의 시간은 대부분 이 읽기 시간입니다. 다음과 같이 동작합니다.

- 앞부분 저장본: 실행기가 준비되면 자주 쓰는 앞부분 6개(답변 언어별)를 미리 읽고 /var/cache/lynceus-llm에 저장합니다(앞부분 하나 30~65 MB, 언어 하나 약 0.3 GB, 최신 24개만 유지). 실행기가 멈췄다가 다시 시작되거나 메모리 캐시에서 밀려나도 질문 직전에 저장본을 되살리므로 앞부분을 다시 읽지 않습니다(되살리기 약 5 ms, 측정). 모델이나 Lynceus 판이 바뀌어 앞부분이 달라지면 처음 한 번 다시 읽어 새로 저장합니다.
- 자기소개 · 할 수 있는 일 질문(예: "너는 누구야", "who are you")은 도구 없이 짧게 답합니다. 이전에는 도구 13개의 정의(약 1,450 토큰)를 모두 읽은 뒤 답했습니다.
- 답변 창은 읽는 동안 "질문과 데이터를 읽는 중… 36% (512 / 1415) · 약 13초 남음"처럼 진행률과 남은 시간 어림을 표시합니다. 남은 시간은 이 실행기에서 지난번에 잰 읽기 속도로 계산합니다. 외부 AI 서버에는 이 진행 요청을 보내지 않습니다.

측정 조건(아래 표): 비교용 모델 Qwen2.5-7B-Instruct Q4_K_M, llama.cpp b12977, 어플라이언스와 같은 인자(-c 8192, -np 1, --cache-ram 1024, 4스레드), GPU 끄기(-ngl 0), 2026-12-06. 측정에 사용한 CPU는 일반적인 어플라이언스 CPU보다 빠르므로 절대값 대신 새로 읽은 토큰 수와 개선 전 · 후 비율을 봅니다. 시간 열은 모델이 질문을 읽기 시작해 첫 글자를 쓸 때까지이며, 장비 조회 시간과 모델 불러오기 시간은 뺐습니다.

| 경우 | 개선 전: 새로 읽은 토큰 / 시간 | 개선 후: 새로 읽은 토큰 / 시간 |
|---|---|---|
| 실행기 재시작 직후 첫 질문 "edge-a CPU 사용률 알려줘" | 1,390 / 20.5초 | 386 / 6.0초(앞부분 1,041 토큰 되살림) |
| 실행기 재시작 직후 첫 질문 "What is the CPU usage of edge-a?" | 1,223 / 17.7초 | 317 / 4.8초 |
| "너는 누구야" | 1,451 / 22.4초 | 26 / 0.5초 |
| 앞부분을 미리 읽어 둔 뒤 "edge-a CPU 사용률 알려줘" | 209 / 3.3초 | 209 / 3.3초(변화 없음) |

- 같은 조건의 읽기 속도는 초당 약 68 토큰, 쓰기 속도는 초당 약 25~31 토큰입니다. 현재 권장 모델 Qwen3.5-9B Q4_K_M은 같은 PC · 같은 인자(thinking 끔)에서 읽기 초당 약 60 토큰, 쓰기 초당 약 23~24 토큰으로 약 10% 느립니다(2026-12-09 측정). 앞부분 저장본의 효과(새로 읽는 토큰 수)는 모델과 관계없이 같습니다. 시험용 어플라이언스(AVX2가 없는 CPU, 4스레드)에서 잰 값은 읽기 초당 약 9 토큰, 쓰기 초당 약 4 토큰입니다. 같은 토큰 수를 이 속도에 적용하면 재시작 직후 첫 질문의 읽기 시간은 약 2분 30초에서 약 25~45초로, "너는 누구야"는 약 2분 40초에서 약 3초로 줄어드는 것으로 계산됩니다. 이 값은 계산값이며 어플라이언스에서 직접 측정한 값이 아닙니다. 답 쓰기(한국어 답 약 140 토큰, 약 35초)와 모델 불러오기(약 40초)는 그대로입니다.
- 스레드 수: 같은 PC에서 4스레드 대비 8스레드는 읽기 1.9배, 쓰기 1.5배였고, 12스레드는 효율 코어가 섞여 쓰기가 0.5배로 느려졌습니다. 맥의 12스레드 결과는 효율 코어 때문이며, 코어가 모두 같은 서버 CPU에는 해당하지 않습니다. 어플라이언스는 VM vCPU 수에서 2를 뺀 수(최대 16)의 스레드를 사용하므로, VM에 vCPU를 더 할당하면 AI도 더 빨라집니다. 16스레드 이상에서는 메모리 대역폭이 속도를 정하므로 더 늘리지 않습니다(서버 CPU 실측 예정, 추정).
- 실행기를 처음 설치한 뒤 첫 질문은 저장본이 아직 없어 이전과 같이 앞부분을 모두 읽습니다. AI 창을 열면 실행기를 시작하고 질문을 쓰는 동안 저장본을 만듭니다.

## 3. 크기와 AI 예약분
내장 AI는 진단 기능과 별도로 CPU와 메모리가 필요합니다. 크기별 vCPU · 메모리에 AI 예약분(8 vCPU, 10 GB)을 더합니다. CPU 예약분 8 vCPU는 응답 속도를 기준으로 정했습니다(같은 PC에서 8스레드는 4스레드보다 질문 읽기 약 1.9배, 답 쓰기 약 1.5배 빠름, 측정). 메모리 예약분은 권장 모델 Qwen3.5-9B Q4_K_M(가중치 약 5.7 GB)에 문맥 캐시 · 계산 버퍼 · 앞부분 캐시(최대 1 GB)를 더한 약 7.5 GB(계산값)와 1 GB 이상의 여유로 정했습니다.

| 항목(월드 1개 기준) | Tiny | Small (기본) | Medium | Large | X-Large |
|---|---|---|---|---|---|
| vCPU / 메모리 | 2 / 4 GB | 4 / 8 GB | 8 / 16 GB | 16 / 32 GB | 24 / 48 GB |
| AI 어시스턴트 사용 시 vCPU / 메모리 | 사용 불가 | 12 / 18 GB | 16 / 26 GB | 24 / 42 GB | 32 / 58 GB |

- AI 예약분은 붙인 월드 수와 관계없는 고정분입니다. 월드 2개와 3개의 값은 설치 · 구성 가이드 1-3절 표의 값에 8 vCPU, 10 GB를 더합니다(예: Medium · 월드 2개 + AI Assistant는 24 vCPU, 41 GB).
- 모델 팩(교체할 때 잠시 두 벌)과 음성 팩은 OS 디스크(80 GB)에 저장하며, OS 디스크에는 이를 위한 50 GB가 들어 있습니다. 데이터 디스크는 늘리지 않습니다. 모델 팩을 올린 뒤에도 2 GB 이상이 남아야 하며, 모자라면 업로드를 거부합니다.

- AI 어시스턴트를 켜고 모델이 설치되어 있으면 크기 판정 전에 예약분을 뺍니다. AI를 위해 늘린 CPU · 메모리가 진단 크기와 한도를 올리지 않습니다.
- OVA 배포 마법사에서 Small, Medium, Large, X-Large의 월드 1 · 2 · 3개 구성마다 + AI Assistant 구성을 고를 수 있습니다. 이 구성으로 배포한 VM은 모델을 업로드하기 전에도 기본 크기로 판정합니다.
- Tiny에서는 사용할 수 없습니다. 자원이 부족하면 AI 어시스턴트를 켤 때 "Add 8 vCPU and 10 GB to this VM"처럼 더해야 할 양을 정확히 알려 주고 거부합니다.
- 진단 크기가 바뀌는 경우(예: 12 vCPU 18 GB의 Medium에서 AI를 켜면 Small) 설정 창에 바뀌는 크기와 유지하는 데 필요한 자원이 표시됩니다.

## 4. 모델 팩
모델 팩은 Lynceus와 별도로 제공합니다. OVA와 업데이트 번들에는 모델 파일이 들어 있지 않습니다. 아래 4-2절에 따라 고객이 직접 준비하거나 별도로 전달받은 모델 팩을 업로드합니다. 모델 팩을 다른 사람에게 전달할 때는 모델 라이선스 원문(LICENSE.txt)을 함께 전달합니다(9절).
고객사에 반입하는 전체 파일(OVA, 문서, 모델 팩, 음성 팩, GPU 드라이버 팩)과 크기, 확인 방법은 설치 · 구성 가이드 1장의 반입 파일 표를 참고합니다.

### 4-1. 권장 모델
| 모델 | 라이선스 | 파일(양자화) | 파일 크기 | 메모리 사용 | 비고 |
|---|---|---|---|---|---|
| Qwen3.5-9B | Apache-2.0 | Q4_K_M GGUF | 5.68 GB(측정) | 약 7.5 GB(문맥 8K, 계산) | 권장 모델. 시험 질문 8개에서 첫 점검 도구를 모두 알맞게 골랐고 한국어 질문에 한국어로 답했습니다(2026-12-09 측정). 응답 속도는 2-2절 |
| Qwen2.5-7B-Instruct | Apache-2.0 | Q4_K_M GGUF | 4.68 GB(측정) | 약 5.3 GB(문맥 8K, 측정) | 대안. 같은 시험에서 한국어 질문 6개 중 4개에 영어로 답했습니다 |
| Mistral-7B-Instruct-v0.3 | Apache-2.0 | Q4_K_M GGUF | 약 4.4 GB(추정) | 약 6 GB(추정) | 대안 |

- 칸마다 근거를 표시했습니다. 측정은 실제 파일 · 실행에서 잰 값, 계산은 가중치와 문맥 캐시 · 버퍼 크기를 더한 값, 추정은 공개 자료에서 어림한 값입니다. 고객 VM의 속도는 설정 창의 Test 결과(초당 토큰 수)로 확인합니다.
- 위 모델 외의 모델은 라이선스 조건이 모델마다 다릅니다. 예를 들어 같은 Qwen2.5 계열이라도 일부 크기는 다른 라이선스를 사용합니다. 다른 모델을 사용하려면 고객이 모델 카드의 라이선스 원문을 확인한 뒤 사용합니다.
- 3B 이하 소형 모델은 도구 선택 오류가 많을 수 있으므로 7B 이상을 권장합니다.

### 4-2. 모델 팩 구성
모델 팩은 인터넷이 되는 PC에서 준비해 air-gap 환경으로 옮깁니다. 모델 팩은 아래 세 파일을 .zip 또는 .tar 하나로 묶은 것입니다.

| 파일 | 내용 |
|---|---|
| Qwen3.5-9B-Q4_K_M.gguf | 모델 파일 하나(8 GB 이하) |
| model.json | 모델 정보: name, version, license, source_url, sha256 |
| LICENSE.txt | 모델 라이선스 원문. 모델 저장소의 LICENSE 파일을 그대로 넣습니다 |

model.json 예는 다음과 같습니다. sha256은 .gguf 파일의 SHA-256이며, 업로드할 때 계산한 값과 다르면 설치하지 않습니다.
```
{
  "name": "Qwen3.5-9B",
  "version": "Q4_K_M",
  "license": "Apache-2.0",
  "source_url": "https://huggingface.co/unsloth/Qwen3.5-9B-GGUF",
  "sha256": "<.gguf 파일의 SHA-256 64자리>"
}
```

준비 절차는 다음과 같습니다.

1. Hugging Face의 unsloth/Qwen3.5-9B-GGUF 저장소에서 Qwen3.5-9B-Q4_K_M.gguf(파일 하나, 5,680,522,464바이트)를 다운로드하고, Qwen/Qwen3.5-9B 저장소에서 LICENSE를 다운로드합니다. Qwen 팀은 이 모델의 GGUF 파일을 직접 배포하지 않으며, unsloth 저장소는 Qwen 공식 가중치를 GGUF로 변환한 것으로 같은 Apache-2.0 라이선스를 표시합니다. 공식 가중치에서 직접 변환하려면 llama.cpp의 convert_hf_to_gguf.py와 llama-quantize(Q4_K_M)를 사용합니다.
2. 파일의 SHA-256을 계산해 model.json의 sha256에 적습니다. unsloth에서 받은 파일은 03b74727a860a56338e042c4420bb3f04b2fec5734175f4cb9fa853daf52b7e8 입니다(Hugging Face 파일 정보의 SHA256 값과 같은지 확인합니다).
```
Windows: Get-FileHash .\Qwen3.5-9B-Q4_K_M.gguf -Algorithm SHA256
Linux:   sha256sum Qwen3.5-9B-Q4_K_M.gguf
```
3. LICENSE 파일을 LICENSE.txt로 저장하고, 세 파일을 하나로 묶습니다.
```
Windows: tar -cf qwen3.5-9b-pack.tar Qwen3.5-9B-Q4_K_M.gguf model.json LICENSE.txt
Linux:   tar -cf qwen3.5-9b-pack.tar Qwen3.5-9B-Q4_K_M.gguf model.json LICENSE.txt
```
4. 묶은 파일을 승인된 매체나 파일 전송 경로로 작업자 PC에 옮깁니다.

.gguf 파일 하나만 업로드할 수도 있습니다. 이 경우 라이선스 파일이 없다는 경고가 표시되며, 모델 이름과 라이선스는 GGUF 머리에 기록된 값을 사용합니다.

### 4-3. 업로드 검사
- 관리자만 업로드할 수 있으며, 업로드는 감사 로그(ai.model.upload)에 이름, 크기, SHA-256, 라이선스, 출처, 라이선스 파일 포함 여부와 함께 기록됩니다.
- .zip 또는 .tar 모델 팩은 .gguf 파일이 정확히 하나여야 합니다. model.json과 LICENSE.txt를 읽고, .gguf는 조각마다 꺼내면서 SHA-256을 계산합니다.
- 파일은 조각마다 디스크에 쓰면서 SHA-256을 계산합니다. 8 GB를 넘거나, 업로드 뒤 남는 디스크가 2 GB보다 적으면 거부합니다.
- GGUF 머리를 읽어 형식을 확인하고, 모델 이름과 라이선스(general.license)를 표시합니다. 모델을 실행해서 확인하지 않습니다.
- 모델 팩 문서의 SHA-256을 입력하면 계산한 값과 비교하고, 다르면 저장하지 않습니다.
- 라이선스 파일이 없으면 설정 창에 경고를 표시합니다.
- 설치 뒤 Settings › AI Assistant 타일과 About 창에 "설치된 모델: 이름 · 라이선스 · 출처"가 표시되고, 라이선스 원문 단추로 LICENSE.txt를 볼 수 있습니다.

## 5. 설정
### 5-1. 내장 AI 켜기
1. Administration › Settings에서 **AI Assistant** 타일을 선택합니다.

![AI Assistant 설정 창](img200/ai-settings.png)

2. 이 VM 행에서 vCPU, 메모리, 진단 크기, AI 예약분을 확인합니다. 자원이 부족하면 표시된 양만큼 VM에 더한 뒤 다시 엽니다.
3. **Upload model pack**을 선택하고 .gguf 파일을 고릅니다. 모델 팩 문서의 SHA-256을 **Expected SHA-256**에 입력하면 일치 여부를 확인합니다.
4. 업로드가 끝나면 모델 팩, 라이선스, SHA-256이 표시됩니다.
5. **Turn on the AI assistant**를 켜고 **Save**를 선택합니다.
6. **Test**를 선택합니다. 실행기 시작, 도구 호출, 스트리밍 답변이 모두 정상이고 초당 토큰 수가 표시되면 사용할 수 있습니다.

### 5-2. 고급 설정
**Advanced**를 펼치면 다음을 설정할 수 있습니다.

| 항목 | 기본값 | 설명 |
|---|---|---|
| Use an external AI server instead | 꺼짐 | 외부 OpenAI 호환 서버 사용 |
| Address, Model, API key | 없음 | 외부 서버 주소(보통 /v1로 끝남), 모델 이름, API 키(암호화 저장, 다시 표시하지 않음). 저장된 키는 저장된 주소로만 전송합니다. 주소(scheme · 호스트 · 포트)를 바꾸거나 인증서 검증을 끄면 키를 다시 입력해야 합니다 |
| Allow plain HTTP (isolated test network only) | 꺼짐 | 꺼져 있으면 http:// 주소는 이 어플라이언스(127.0.0.1, localhost)만 허용합니다. http://에서는 API 키, 질문, 진단 결과가 암호화되지 않고 전송되므로 격리된 시험 환경에서만 켭니다 |
| Use the proxy | 꺼짐 | Settings › Proxy의 프록시 경유 |
| Verify the TLS certificate | 켜짐 | 시스템 저장소와 Certificates › Trusted CA certificates로 검증 |
| Who can use it | Operator 이상 | Viewer 이상, Operator 이상, 관리자만 |
| Answer language | 화면 언어와 같게 | 영어 또는 한국어로 고정 가능. SR 요약은 항상 영어 |
| Stop the built-in AI after idle | 10분 | 질문이 없을 때 내장 실행기를 중지하기까지의 시간 |
| Max tokens, Temperature, Timeout | 1200, 0.2, 120초 | 답변 길이, 자료 충실도, 제한 시간(외부 AI 서버). 내장 AI는 600초 |
| Max tool calls per question | 6 | 질문 하나가 실행할 수 있는 읽기 전용 점검 수 |

### 5-3. 외부 AI 서버 연결 예
고객이 운영하는 서버가 OpenAI 호환 /v1/chat/completions와 도구 호출(tools)을 지원해야 합니다.

- 고객 엔드포인트(VCF Private AI Services, NVIDIA NIM 등): 서버 관리자에게 주소(/v1까지), 모델 이름, API 키를 발급받아 입력합니다.
- 별도 VM의 Ollama(MIT 라이선스):
```
ollama pull qwen2.5:7b-instruct      # 인터넷이 되는 곳에서 미리 다운로드합니다
OLLAMA_HOST=0.0.0.0:11434 ollama serve
# Lynceus Address: http://<VM IP>:11434/v1   Model: qwen2.5:7b-instruct
# (http:// 이므로 Advanced의 Allow plain HTTP (isolated test network only)를 켜야 합니다. 운영 환경에서는 HTTPS 역방향 프록시를 앞에 둡니다)
```
- 별도 VM의 llama.cpp llama-server(MIT 라이선스). 도구 호출에는 --jinja가 필요합니다.
```
llama-server -m Qwen3.5-9B-Q4_K_M.gguf --host 0.0.0.0 --port 8081 --jinja --reasoning-budget 0 -c 8192 --api-key <키>
# Lynceus Address: http://<VM IP>:8081/v1   Model: 아무 이름   API key: <키>
# (http:// 이므로 Allow plain HTTP (isolated test network only)가 필요하고 키가 평문으로 전송됩니다. 운영 환경에서는 --ssl-key-file · --ssl-cert-file로 HTTPS를 사용합니다)
```
- vLLM(Apache-2.0 라이선스)은 도구 호출을 위해 --enable-auto-tool-choice와 --tool-call-parser 옵션으로 시작합니다.

외부 서버를 사용하면 질문과 읽기 전용 진단 결과가 그 서버로 전송됩니다. 고객 내부망의 서버만 사용합니다.

## 6. 사용 방법
상단 바의 **AI** 표시가 붙은 **AI Assistant**(한국어 화면: AI 어시스턴트) 단추를 선택하면 오른쪽에 답변 창이 열립니다. 창 위에는 현재 화면의 맥락(예: 맥락: 통신 진단 · 10.0.1.10 → 10.0.2.20)이 표시되며 ×로 제거할 수 있습니다. 답변 아래에는 실행한 점검 단계, 근거 목록, Lynceus에서 할 다음 단계 단추, 복사와 다운로드 단추가 표시됩니다.

### 6-1. 질문
화면마다 추천 질문이 표시됩니다. 직접 입력하려면 질문을 적고 Enter를 누릅니다.

![AI Assistant 창](img200/ai-drawer.png)

| 예 | 실행되는 점검 |
|---|---|
| 10.0.1.10에서 10.0.2.20로 통신이 안 되는 이유는 무엇입니까? | 통신 진단(경로 진단), 필요하면 경로상 장비 현황 점검 |
| edge-a 상태를 점검해 주십시오 | edge-a 현황 점검 |
| 최근 2시간 동안 무엇이 변경되었습니까? | 변경 및 알람 |
| 10.1.1.5와 443 포트로 통신하는 VM은 무엇입니까? | 통신 진단의 현재 연결(포트 443). 자연어 검색으로 바로 실행됩니다 |
| 이 환경의 NSX와 ESX 버전은 무엇입니까? | 제품 버전 조회 |

답변은 요약 → 확인된 사항(근거 번호) → 추정 원인(사실과 추론 구분) → 다음 단계 순서로 작성됩니다. 근거 번호 [E1]을 누르면 해당 Lynceus 화면으로 이동합니다.

답변을 기다리는 동안 진행 단계(자료를 읽는 중 · 답변을 작성하는 중)와 경과 시간이 표시됩니다.

#### 답변 검증
CPU용 소형 모델은 숫자를 잘못 읽거나 지어내는 일이 있습니다(시각을 기간으로 읽음, "A 중 B"의 순서를 뒤바꿈, 없는 근거 번호 인용, 근거에 없는 기준값 작성). Lynceus는 두 단계로 이를 막습니다.

1. **미리 계산한 값 제공**: 모델이 계산하지 않고 그대로 옮기도록, Lynceus가 사람이 읽는 값을 만들어 자료에 넣습니다. 시각은 현지 시각 문자열과 "18분 전", 기간은 "1일 2시간", 사용량은 "512 GB 중 363 GB 사용(71%)"과 영문 "used 363 GB of 512 GB (71%)", 판정 기준은 Lynceus 현황 점검 기준값을 그대로 넣습니다.
2. **답변 사후 검사**: 표시하기 전에 답변의 모든 숫자, 시각, 근거 번호를 모델에 준 Lynceus 자료와 대조합니다.
   - 없는 근거 번호는 제거하고 답변 위에 알립니다.
   - 자료에서 찾지 못한 숫자와 시각은 **검증 안 됨(unverified)**으로 강조 표시하고, 답변 위에 "N values could not be verified against Lynceus data"를 표시합니다. 천 단위 구분 기호, %, 단위 환산(KB · MB · GB, 초 · 분 · 시간)과 반올림은 같은 값으로 인정합니다.
   - 일부가 전체보다 큰 "A 중 B" 표현은 순서가 뒤바뀐 것으로 표시합니다.
   - 질문 기록과 다운로드에도 검사한 답변이 저장됩니다.

### 6-2. 결과 설명(Explain)
현황 점검 결과, 통신 진단의 경로 진단 결과, 패킷 캡처의 지점 비교, 전후 비교 결과, Edge 코어 화면의 머리에 있는 **Explain with AI**(한국어 화면: AI로 설명) 단추를 선택합니다. 화면의 결과를 그대로 근거 E1로 사용하며, 중요한 자료가 빠졌으면 결과 종류에 맞는 점검만 최대 2개 더 실행합니다(예: 현황 점검 결과는 현황 점검과 변경 및 알람, Edge 코어는 Edge 코어와 현황 점검). 전체 점검 목록은 질문과 증상 조사에서만 사용합니다. 모델에 주는 지시문과 점검 목록은 같은 종류의 요청마다 동일하게 유지되어 내장 AI가 앞부분 처리 결과를 다시 사용합니다.

결과 설명과 SR 요약은 어플라이언스에서 백그라운드 작업으로 실행됩니다. 답변 창을 닫아도 계속 진행되며, 끝나면 알림이 표시되고 **Open**을 선택해 결과를 확인합니다. 화면을 새로 고친 경우 답변 창을 다시 열면 진행 중이던 작업을 이어서 표시합니다.

### 6-3. 증상 조사(Investigate)
증상을 고르고 값을 입력한 뒤 **Investigate**를 선택합니다.

| 증상 | 정해진 점검 순서 |
|---|---|
| A에서 B로 느림 | 경로 진단 → 경로상 Edge · 호스트 현황 점검(코어, 메모리, BFD, NIC 드롭) → 변경 및 알람 → Edge 코어 |
| A에서 B로 연결 안 됨 | 경로 진단 → 현황 점검(노드, BFD, BGP, LB, TEP, DFW) → 변경 및 알람 → 현재 연결(세션) |
| A에서 B로 패킷 손실 | 경로 진단 → 현황 점검(코어, 메모리, 드롭, DFW) → 변경 및 알람 → Edge 코어 |
| Edge 과부하 | Edge 코어 → 현황 점검 → 변경 및 알람 |
| 장애 직전 변경 사항 | 변경 및 알람 → 저장 상태 목록 |

정해진 점검을 먼저 실행하고, 모델은 결과를 요약하며 필요할 때만 최대 2개의 점검을 더 실행합니다.

### 6-4. SR 요약
1. 질문, 증상 조사, 결과 설명으로 근거를 모읍니다.
2. **SR 요약** 탭에서 포함할 근거를 고르고, 고객이 알린 증상과 시각을 메모에 적습니다.
3. **Write SR summary**를 선택합니다. 문제, 환경 버전, 시간순 경과(UTC), 근거 목록, 배제한 원인, 남은 질문이 영문으로 작성됩니다.
4. 내용을 검토한 뒤 **Add to export request**를 선택하면 요약이 Files에 텍스트 파일로 저장되고, 그 파일이 선택된 새 반출 요청 창이 열립니다. SR 번호와 사유를 입력해 요청하며, 기존 승인 절차를 거쳐야 전송됩니다.

### 6-5. 패킷 분석
- **필터 요청**: Packet Analyzer의 필터 입력란 아래 **Ask AI for a filter**(AI에게 필터 요청) 입력란에 원하는 패킷을 말로 적고 **Suggest filter**를 선택합니다. 예: "10.1.1.5로 가는 TLS 핸드셰이크 실패만", "web-a의 재전송", "BGP notification". Lynceus는 제안된 필터를 tshark로 검사하고, 틀리면 tshark 오류를 붙여 한 번 다시 요청합니다. 검사를 통과한 필터만 표시하며, **Apply**를 선택하면 필터 입력란에 들어갑니다. 맞는 Lynceus 진단 필터(239개)가 있으면 그 이름도 표시합니다. 요청에 VM이나 장비 이름이 있으면 인벤토리의 IP를 사용합니다.
- **흐름 설명**: 패킷 목록에서 TCP 패킷을 오른쪽 클릭하고 **이 흐름 설명(AI)**을 선택합니다. 패킷 캡처 화면의 지점 비교에서 **Explain with AI**를 선택해도 같은 분석이 함께 실행됩니다. Lynceus가 tshark로 계산한 사실(핸드셰이크 시간, 재전송, 중복 ACK, zero window, RST와 보낸 쪽, FIN 순서, RTT, TLS 경고 코드, HTTP 상태 코드, 여러 지점 캡처의 지점별 존재 여부)만 모델에 보내며, 패킷 내용은 보내지 않습니다.
- 패킷 기능은 Packet Analyzer와 같이 Operator 이상만 사용할 수 있습니다.

## 7. 보안과 감사
| 항목 | 내용 |
|---|---|
| 권한 | 기본 Operator 이상(설정 가능). 도구는 사용자의 세션으로 기존 Lynceus API를 호출하므로 화면과 같은 권한 검사가 적용됩니다 |
| 읽기 전용 | 캡처 시작, 장비 명령, 터미널, 설정 저장 도구가 없습니다. 모델이 없는 기능을 요청하면 거부하고 답변 아래에 표시합니다 |
| 프롬프트 주입 방어 | 막는 힘은 감지가 아니라 강제에서 나옵니다. ① 도구는 읽기 전용 허용 목록뿐입니다. ② 모델이 준 ID(기록 · 캡처 · 저장 상태 · 개체)는 엄격한 정규식으로 검사한 뒤 경로 조각 하나로만 인코딩합니다. ③ 도구가 부르는 API 경로는 정해진 모양만 허용하며, ../ · %2e%2e · 인코딩된 / · 절대 URL은 거부합니다. 그래서 모델이 장비 글에 완전히 속아도 쓰기나 다른 API 호출은 할 수 없습니다. ④ 장비 로그, 알람 설명, 패킷 문자열은 JSON 데이터로 데이터 구역(lynceus_data)에 넣고, 데이터 안의 < · > · 구역 이름은 JSON 이스케이프하며, 구역 표지에는 질문마다 새로 만든 nonce를 붙여 데이터가 표지를 흉내 낼 수 없습니다. 시스템 지시는 이 데이터가 신뢰할 수 없는 자료임을 명시합니다. ⑤ 지시문처럼 보이는 글은 정규화(NFKC, 폭 없는 문자 제거) 뒤 감지해 감사 로그(flagged)와 답변 아래에 표시만 하며, 글을 지우지는 않습니다 |
| 크기 제한 | 도구 결과는 목록을 줄이고 건수를 남겨 결과당 약 6,000자 이내로 전달합니다 |
| 사용 제한 | 사용자당 시간당 30건, 사용자당 동시에 1건, 어플라이언스 전체 동시에 2건 |
| 감사 로그 | 질문마다 ai.ask(사용자, 모드, 호출한 도구와 인자, 답변 길이, 소요 시간, 거부한 도구, 지시문처럼 보이는 글 건수 flagged). 필터 요청은 ai.filter, 설정 변경은 ai.settings(allow_http 포함), 연결 시험은 ai.test(키: typed · saved · none), 모델 업로드 · 제거는 ai.model.upload · ai.model.remove |
| 질문 · 답변 전문 | 별도 표에 저장하며 관리자만 설정 창의 Questions and answers에서 열람합니다. 감사 로그 보관 기간이 지나면 삭제합니다 |
| 비밀 정보 | 외부 서버 API 키는 다른 장비 암호와 같은 방식으로 암호화 저장하며 화면에는 끝 4자리만 표시합니다. Test connection은 화면에 입력한 키가 있으면 그 키로 시험하고, 입력하지 않았으면 저장된 키를 저장된 주소에만 보냅니다(다른 주소를 시험할 때는 키 없이 보내고 그 사실을 결과에 표시합니다) |
| 실행기 격리 | 내장 실행기는 전용 사용자 lynceus-llm으로 실행되며 Lynceus 데이터 폴더(app.db, secret.key)를 볼 수 없습니다(2-1절) |
| 자료 반출 | 내장 AI는 127.0.0.1에서만 동작하며 자료가 어플라이언스 밖으로 나가지 않습니다 |

## 8. 문제 해결
| 표시 | 원인과 조치 |
|---|---|
| 모델 불러오는 중… 이후 실패 | 메모리 부족 또는 손상된 파일일 수 있습니다. 이 VM 행의 메모리를 확인하고, 모델 팩의 SHA-256을 다시 확인합니다 |
| The AI runtime is not installed | 실행기가 설치되지 않았습니다. Lynceus OVA에는 실행기가 포함되어 있으므로, 이 표시가 나오면 화면 문구를 제품 전달 담당자에게 전달해 조치를 받습니다 |
| 도구 호출을 지원하지 않는 모델 | Lynceus가 정해진 점검을 직접 실행하고 모델은 요약만 합니다. 도구 호출을 지원하는 모델(예: Qwen3.5-9B)을 사용하면 질문에 맞는 점검을 모델이 고릅니다 |
| 제한 시간 초과 | 최대 토큰을 줄이거나 제한 시간을 늘립니다. 내장 AI는 요청당 600초이며 초당 토큰 수가 VM CPU에 따라 달라집니다(AVX2가 없는 CPU에서 측정: 입력 약 9토큰/초, 출력 약 4토큰/초) |
| N values could not be verified against Lynceus data | 답변의 일부 숫자를 Lynceus 자료에서 찾지 못했습니다. 강조 표시된 값을 근거 화면에서 확인합니다 |
| 외부 서버 연결 실패 | 주소, 방화벽, 프록시, 인증서를 확인하고 Test로 단계별 결과를 확인합니다 |
| 한도에 도달했습니다 | 사용자당 시간당 30건 제한입니다. 표시된 시각 이후 다시 시도합니다 |

## 9. 라이선스
이 문서는 법률 자문이 아닙니다. 고객 환경의 사용 조건은 각 구성 요소의 라이선스 원문으로 확인합니다.

| 구성 요소 | 라이선스 | 포함 여부 | 비고 |
|---|---|---|---|
| llama.cpp llama-server(릴리스 b12977 기준) | MIT | AI 실행기를 설치한 경우 OVA와 업데이트 번들에 포함 | 저작권 표시와 허가 문구(Copyright (c) 2023-2026 The ggml authors)를 About › Open source / third-party licenses에 원문으로 제공합니다 |
| libgomp(GNU OpenMP 런타임, Ubuntu 24.04 libgomp1) | GPL-3.0-or-later WITH GCC-exception-3.1 | AI 또는 음성 실행기를 설치한 경우. OVA는 Ubuntu 패키지 libgomp1을 사용 | llama-server와 whisper-server의 CPU 백엔드가 사용하는 런타임 라이브러리입니다. GCC Runtime Library Exception 3.1이 적용됩니다. 저작권 원문은 About › Open source / third-party licenses의 libgomp 줄(/static/vendor/libgomp/copyright)에서 엽니다. |
| Qwen3.5-9B(권장 모델, GGUF 변환본 unsloth/Qwen3.5-9B-GGUF) | Apache-2.0 | OVA에 포함하지 않음. 고객이 모델 팩으로 가져옴 | 재배포하거나 다른 사람에게 제공할 때는 라이선스 원문을 함께 제공하고, 저작권 · 출처 표시를 유지하며, 변경한 파일에는 변경 사실을 표시합니다. 원 저작물에 NOTICE 파일이 있으면 그 내용을 함께 제공합니다 |
| Mistral-7B-Instruct-v0.3(대안 모델) | Apache-2.0 | OVA에 포함하지 않음 | 위와 같습니다 |

- 권장 모델 외의 모델은 라이선스 조건이 모델마다 다릅니다(예: 사용 제한, 표기 의무, 사용자 수 조건). 다른 모델을 사용하려면 고객이 모델 카드의 라이선스 원문을 확인한 뒤 사용합니다.
- 모델 팩에는 LICENSE.txt를 반드시 넣습니다. Lynceus는 모델 팩의 라이선스 원문을 About 창에서 볼 수 있게 보관합니다.
- AI 어시스턴트가 만든 답변 블록에는 작은 AI 표시와 "AI-generated from Lynceus data. Verify before acting."(Lynceus 자료로 AI가 작성한 내용입니다. 조치 전에 확인하십시오.) 안내가 붙습니다.

## 10. 포함된 구성 요소
Lynceus OVA에는 AI 실행기(llama.cpp llama-server, MIT 라이선스)와 실행에 필요한 라이브러리가 /opt/lynceus-llm에 설치되어 있으며, 전용 사용자 lynceus-llm, 모델 폴더 /var/lib/lynceus-models, systemd unit, polkit 규칙이 함께 구성되어 있습니다. 인터넷 연결이 필요하지 않습니다. 모델은 포함되지 않으므로 4절에 따라 모델 팩을 업로드합니다. 라이선스 원문은 About › Open source / third-party licenses에서 확인합니다(9절).

## 11. GPU 사용(NVIDIA GPU PCI passthrough)
VM에 NVIDIA GPU를 PCI passthrough(DirectPath I/O)로 연결하면 내장 AI가 모델 전체를 GPU 메모리에 적재해 실행합니다. vGPU(NVIDIA AI Enterprise 프로파일)는 대상이 아닙니다. GPU가 없거나 사용할 수 없으면 지금과 같이 CPU로 실행하며, 화면에 그 이유를 표시합니다. GPU 설정은 모두 OVA 배포 뒤의 작업입니다(배포 마법사에는 GPU 항목이 없습니다).

### 11-1. 동작 방식
- **Settings › AI Assistant › Compute device**에서 **Auto**(기본), **CPU**, **GPU** 중 하나를 고릅니다.
  - **Auto**: 아래 확인 항목을 모두 통과하면 GPU, 하나라도 통과하지 못하면 CPU를 사용합니다.
  - **CPU**: GPU가 있어도 CPU만 사용합니다. GPU 지원이 추가되기 전과 같은 실행 방식입니다.
  - **GPU**: GPU를 사용합니다. 확인 항목을 통과하지 못하면 이유를 표시하고 CPU로 실행합니다. AI 어시스턴트가 멈춘 상태로 남지 않습니다.
- 확인 항목(위에서부터 처음 실패한 항목이 이유로 표시됩니다)

| 항목 | 확인 내용 | 실패 시 표시 |
|---|---|---|
| NVIDIA GPU on this VM | PCI vendor 10de, 표시 장치(class 03xx)가 VM에 있는지 | No NVIDIA GPU (PCI vendor 10de) on this VM |
| NVIDIA driver installed | 지금 커널용 NVIDIA 드라이버가 설치되었는지 | NVIDIA driver not installed / 다른 커널용으로 설치됨 |
| NVIDIA driver loaded | nvidia 커널 모듈이 로드되었는지(nouveau가 GPU를 쓰고 있지 않은지) | NVIDIA driver not loaded |
| Vulkan runtime | libvulkan.so.1과 NVIDIA Vulkan ICD가 있는지 | Vulkan runtime missing |
| GPU runtime | llama.cpp Vulkan 빌드(/opt/lynceus-llm-gpu)가 설치되었는지 | GPU runtime not installed |
| GPU reachable | nvidia-smi가 GPU 이름 · 메모리 · 드라이버 버전을 읽는지 | nvidia-smi cannot reach the GPU |
| Vulkan device | llama.cpp가 Vulkan GPU 장치를 인식하는지(llvmpipe 같은 소프트웨어 장치는 제외) | llama.cpp sees no Vulkan GPU |
| GPU memory | GPU 여유 메모리가 모델 파일 크기 + 1.5 GB(8192 토큰 컨텍스트, 계산 버퍼, 드라이버) 이상인지 | GPU memory too small |
| Last GPU start | 마지막 GPU 시작이 성공했는지 | The GPU runtime failed to start |

- GPU로 시작한 실행기가 모델을 불러오지 못하면(드라이버 오류, GPU 메모리 부족 등) Lynceus가 곧바로 CPU 실행기를 시작합니다. 답변 창에 "The GPU could not load the model. Loading it on the CPU…"가 표시되고, 감사 로그에 ai.gpu.fallback이 남습니다. 이후 **Re-check**를 선택할 때까지 Auto도 CPU를 사용합니다.
- GPU 실행기는 별도 systemd 서비스 lynceus-llm-gpu.service입니다. CPU 실행기(lynceus-llm.service)와 같은 주소(127.0.0.1:8081), 같은 모델 폴더, 같은 전용 사용자 lynceus-llm을 사용하며 두 서비스는 동시에 실행되지 않습니다(Conflicts=). 격리 설정은 CPU 실행기와 같고, 장치 접근만 GPU 장치(/dev/nvidia*, /dev/dri)로 허용합니다(DevicePolicy=closed와 DeviceAllow). CPU 실행기는 지금처럼 PrivateDevices=yes로 장치에 접근하지 않습니다.
- GPU 실행 옵션: -ngl 999(모든 레이어를 GPU에), --device VulkanN(확인에서 고른 장치), --no-mmap, CPU 스레드는 vCPU − 2, 최대 2입니다. 컨텍스트(-c 8192)와 슬롯(-np 1)은 CPU와 같고, 프롬프트 캐시는 512 MiB입니다.
- Lynceus 서비스는 장치 접근 권한이 없습니다(PrivateDevices=yes). nvidia-smi와 Vulkan 장치 목록은 GPU 장치만 허용한 단발성 서비스 lynceus-gpu-probe.service(사용자 lynceus-llm, 네트워크 없음)가 읽어 /run/lynceus-gpu/에 남기고, Lynceus는 그 결과만 읽습니다. NVIDIA PCI 장치 · 드라이버 · GPU 실행기 중 하나라도 없으면 이 서비스는 시작하지 않습니다.
- 모든 설정 변경은 감사 로그에 남습니다: ai.settings(compute 값 포함), ai.compute(이전 값 → 새 값), ai.gpu.recheck, ai.gpu.driver.upload · install.request · remove.request · step · result.

### 11-2. 크기(GPU 모드)
GPU 모드에서는 모델이 GPU 메모리에 있으므로 AI 예약분이 작습니다. 크기 판정에서 빼는 양만 바뀌고, AI 어시스턴트를 켤 수 있는 조건은 CPU 예약분(8 vCPU, 10 GB) 그대로입니다. GPU를 쓸 수 없으면 언제든 CPU로 돌아가야 하기 때문입니다.

| 항목 | CPU 모드(기본) | GPU 모드 |
|---|---|---|
| 크기 판정에서 빼는 AI 예약분 | 8 vCPU, 10 GB | 2 vCPU, 4 GB |
| 실행기 자원 한도 | 스레드 vCPU − 2(최대 16, 낮은 우선순위), MemoryHigh=9G, MemoryMax=10G | CPUQuota=200%, MemoryHigh=3G, MemoryMax=4G(호스트 메모리) |
| AI 어시스턴트를 켜는 최소 VM | 12 vCPU, 18 GB | 12 vCPU, 18 GB(CPU 대체 실행용) |
| GPU 메모리 | 사용하지 않음 | 모델 파일 크기 + 1.5 GB 이상의 여유. Qwen3.5-9B Q4_K_M(약 5.7 GB)은 7.2 GB 이상, 16 GB 이상 GPU 권장 |

| VM 할당 | 진단 크기(CPU 모드) | 진단 크기(GPU 모드) |
|---|---|---|
| 12 vCPU, 18 GB(Small + AI Assistant) | Small | Small |
| 12 vCPU, 20 GB | Small | Medium |
| 16 vCPU, 26 GB(Medium + AI Assistant) | Medium | Medium |
| 24 vCPU, 42 GB(Large + AI Assistant) | Large | Large |

- GPU에서 CPU로 돌아가면 예약분이 CPU 모드로 바뀌고 진단 크기를 바로 다시 판정합니다(위 표에서 12 vCPU, 20 GB는 Medium에서 Small로 바뀝니다). 진행 중인 작업은 중단하지 않습니다.
- PCI passthrough VM은 vSphere에서 메모리 전체를 예약해야 합니다(11-3절). VM 메모리 전체가 호스트에서 항상 확보됩니다.
- GPU 사용 시 속도는 측정되지 않았습니다. GPU를 연결한 뒤 **Test**의 초당 토큰 수로 확인합니다.
- 권장 모델 Qwen3.5-9B의 GPU 모드(모든 층 GPU 적재, 호스트 메모리 한도 4 GB)는 실제 GPU에서 측정하지 않았습니다. 호스트 메모리에는 토큰 임베딩 표와 버퍼만 남는다는 계산에 따른 값이며, 실측 전까지는 이 한도를 확인 필요 항목으로 봅니다. GPU 실행기가 시작되지 않으면 Lynceus는 CPU 실행기로 자동 전환합니다.

### 11-3. vSphere 준비(VM 전원을 끈 상태)
1. ESX 호스트 BIOS에서 IOMMU(Intel VT-d 또는 AMD-Vi)를 사용으로 설정합니다.
2. vSphere Client에서 호스트를 선택하고 **Configure › Hardware › PCI Devices**에서 NVIDIA GPU를 선택한 뒤 **Toggle Passthrough**를 선택합니다. 화면에 재부팅 안내가 나오면 호스트를 다시 시작합니다.
3. Lynceus VM을 종료하고 **ACTIONS › Edit Settings**를 엽니다.
   - **Memory**: **Reserve all guest memory (All locked)**를 선택합니다. 메모리를 모두 예약하지 않으면 PCI passthrough VM은 전원을 켤 수 없습니다.
   - **ADD NEW DEVICE › PCI Device**에서 NVIDIA GPU(DirectPath IO)를 추가합니다. 같은 모델 GPU가 여러 호스트에 있으면 Dynamic DirectPath I/O(하드웨어 레이블)를 사용할 수 있습니다.
4. GPU 메모리가 16 GB 이상인 GPU(BAR가 큰 GPU)는 **VM Options › Advanced › Edit Configuration**에 다음 값을 추가합니다. 값은 VM에 연결한 모든 GPU 메모리 합을 다음 2의 거듭제곱으로 올린 값을 사용합니다(예: 24 GB GPU 1개는 32, 48 GB GPU 2개는 128). 정확한 값은 GPU 공급사 문서와 Broadcom KB 2142307(VMDirectPath I/O 요구 사항)로 확인합니다.
```
pciPassthru.use64bitMMIO = TRUE
pciPassthru.64bitMMIOSizeGB = 32
```
5. 펌웨어: 큰 BAR GPU는 EFI 펌웨어를 권장합니다. Lynceus OVA는 BIOS 펌웨어로 배포되며, 디스크에는 EFI 시스템 파티션도 들어 있습니다. EFI로 바꾸면 Ubuntu 클라우드 이미지 구조상 그대로 부팅될 것으로 예상하지만 검증되지 않았습니다. 바꾸기 전에 VM 스냅샷을 만들고, 부팅되지 않으면 스냅샷으로 되돌린 뒤 BIOS로 사용합니다. 16 GB 미만 GPU는 BIOS 그대로 사용할 수 있습니다.
6. VM 하드웨어 버전: OVA는 vmx-14(ESXi 6.7 이상)입니다. GPU 공급사 · Broadcom 호환성 가이드에서 해당 GPU의 최소 하드웨어 버전을 확인하고, 필요하면 **ACTIONS › Compatibility › Upgrade VM Compatibility**로 업그레이드합니다.
7. VM 전원을 켜기(Power On)를 실행합니다.

제약 사항(PCI passthrough의 일반적인 제약)
- vMotion으로 이동할 수 없고, DRS가 실행 중인 VM을 다른 호스트로 이동하지 않습니다. 호스트 유지 보수 전에는 VM을 종료합니다.
- vSphere HA는 같은 GPU를 사용할 수 있는 호스트가 있어야 VM을 다시 시작할 수 있습니다(Dynamic DirectPath I/O 사용 시). 그런 호스트가 없으면 VM은 시작되지 않습니다. GPU 없이 시작해야 하면 PCI 장치를 VM에서 제거하고 메모리 예약을 해제합니다. Lynceus는 CPU로 동작합니다.
- 메모리를 포함한 스냅샷, 일시 중단(Suspend), Fault Tolerance는 사용할 수 없습니다.

### 11-4. Lynceus에서 사용하기
1. Administration › Settings에서 **AI Assistant** 타일을 엽니다. **Compute device** 아래 상태에 "Using CPU: NVIDIA driver not installed…"가 표시됩니다(GPU가 VM에 연결된 경우).
2. **Upload GPU driver pack**을 선택하고 lynceus-gpu-driver-<버전>-<커널>.lup 파일을 선택합니다. Lynceus가 서명(Lynceus 릴리스 키)과 모든 파일의 체크섬을 확인한 뒤 사전 확인 결과(패키지 종류, 커널, NVIDIA GPU, 드라이버 설치기)를 표시합니다. 하나라도 실패하면 **Install driver**를 선택할 수 없습니다.
3. **Install driver**를 선택하고 확인 창에서 **Install**을 선택합니다. 설치 단계와 설치 로그가 화면에 표시됩니다. 설치는 root 적용기(lynceus-update.service, Software Update와 같은 서비스)가 실행하며, 적용기는 root 전용 폴더에서 팩의 서명과 체크섬을 다시 확인한 뒤 Lynceus 릴리스에 들어 있는 deploy/nvidia-driver-install.sh로 설치합니다. 웹 애플리케이션은 root 권한을 갖지 않습니다.
4. 결과가 "driver loaded"이면 바로 사용할 수 있습니다. "restart the VM"이 표시되면(nouveau 드라이버가 GPU를 쓰고 있던 경우) VM을 다시 시작합니다.
5. **Re-check**를 선택합니다. 상태가 "Using GPU: <GPU 이름>, <GPU 메모리>"로 바뀌는지 확인합니다.
6. **Test**를 선택합니다. 실행기 시작, 도구 호출, 스트리밍 답변이 정상이고 실행기 행에 GPU가 표시되는지 확인합니다.

### 11-5. 확인 방법
- 화면: **Compute device** 상태의 In use now(GPU), GPU, GPU memory, NVIDIA driver, Vulkan device (llama.cpp) 행과 **GPU checks** 목록.
- SSH(ntsadmin)에서 확인하는 경우
```
nvidia-smi
systemctl status lynceus-llm-gpu.service
sudo journalctl -u lynceus-llm-gpu.service -n 50      # "Vulkan0: NVIDIA ..." 와 "offloaded N/N layers to GPU" 줄을 확인합니다
cat /var/lib/lynceus-gpu/driver.json                  # 설치한 드라이버 팩 기록
```

### 11-6. GPU 드라이버 팩
| 항목 | 내용 |
|---|---|
| 형식 | 서명된 Lynceus 패키지(.lup, 종류 driver). Administration › Software Update에 올리면 거부하고 이 화면을 안내합니다 |
| 내용 | Ubuntu 24.04 저장소(noble-updates/restricted)의 NVIDIA 서버 드라이버 패키지: 미리 빌드되고 Canonical이 서명한 커널 모듈(linux-modules-nvidia-<계열>-<커널>, linux-signatures-nvidia), nvidia-utils(nvidia-smi), nvidia-compute-utils(nvidia-persistenced), libnvidia-gl(Vulkan ICD), libvulkan1, 그리고 OVA에 없는 의존 패키지. DKMS, X 서버, 커널 소스는 넣지 않습니다 |
| 기준 판 | 580-server 계열 580.196.07, 커널 6.8.0-147-generic, 패키지 35개, 약 454 MB |
| 커널 | 팩은 커널 하나에만 맞습니다. OS 업데이트로 커널이 바뀌면 설치를 거부하고, 이미 설치한 드라이버는 "다른 커널용으로 설치됨"으로 표시합니다. 새 커널용 팩을 만들어 다시 설치합니다 |
| Secure Boot | 켜져 있으면 Canonical 서명 모듈 패키지가 팩에 있어야 설치합니다(Ubuntu shim이 신뢰하는 서명) |
| 제거 | **Remove GPU driver**: 팩이 새로 넣은 패키지와 nouveau 차단 설정만 제거합니다. 팩 전에 있던 패키지는 그대로 둡니다. 이후 AI 어시스턴트는 CPU를 사용합니다 |
| 실패 시 | 사전 확인에서 멈추면 아무것도 바꾸지 않습니다. 설치 중 실패하면 이번에 넣은 패키지와 설정을 되돌립니다 |
| 기록 | /var/log/lynceus-gpu-driver.log, /var/lib/lynceus-gpu/driver.json, 감사 로그 ai.gpu.driver.* |

### 11-7. 문제 해결
| 표시 | 원인과 조치 |
|---|---|
| No NVIDIA GPU (PCI vendor 10de) on this VM | VM에 GPU가 연결되지 않았습니다. 11-3절의 PCI Device 추가를 확인합니다 |
| NVIDIA driver not installed | GPU 드라이버 팩을 설치합니다(11-4절) |
| 다른 커널용으로 설치됨 | OS 업데이트로 커널이 바뀌었습니다. 지금 커널용 드라이버 팩을 만들어 설치합니다 |
| NVIDIA driver not loaded: the nouveau driver holds the GPU | VM을 다시 시작합니다(드라이버 팩이 nouveau를 차단했습니다) |
| NVIDIA driver not loaded | Secure Boot 사용 중 서명 거부, 메모리 예약 누락, 64-bit MMIO 설정 누락일 수 있습니다. `sudo dmesg \| grep -i nvidia`로 원인을 확인합니다 |
| Vulkan runtime missing | 드라이버 팩 설치가 끝나지 않았습니다. 설치 결과와 /var/log/lynceus-gpu-driver.log를 확인합니다 |
| GPU runtime not installed | Lynceus OVA에는 GPU 실행기(/opt/lynceus-llm-gpu)가 포함되어 있으므로 정상 설치에서는 나타나지 않습니다. 이 문구가 보이면 화면의 내용을 제품 전달 담당자에게 전달해 조치를 받습니다 |
| GPU memory too small | 더 작은 모델 팩을 사용하거나 GPU 메모리가 큰 GPU를 사용합니다. 그동안 CPU로 실행합니다 |
| The GPU runtime failed to start | `sudo journalctl -u lynceus-llm-gpu.service -n 80`으로 원인을 확인하고 조치한 뒤 **Re-check**를 선택합니다 |
