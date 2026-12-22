# Lynceus

[한국어](README.md)

Lynceus is a real-time diagnostic appliance for NSX and vSphere. It installs no agent on the devices. It connects through the API and SSH when a user opens a screen or runs a function. The cases in which it connects without a user action (automatic inventory synchronization turned on by an administrator, checks and cleanup when the service starts or restarts, continuation of a Timed Collection that was running before a restart, and the one-minute cleanup of leftover objects) and their conditions are described in section 2-3 of the Operations Guide. Edge failover analysis is planned for the next update.

> Notice: Lynceus is a field diagnostic tool provided by Broadcom technical support engineers. It is not a Broadcom product and is not supported under any Broadcom standard support program or service. It is provided AS IS without warranty of any kind.

The current version is the value in the `VERSION` file (first official release 1.0.0.0). A version has four parts, `Major.Minor.Maintenance.Patch`. The meaning of each part and the delivery method (new OVA, upgrade, patch) are described in section 7 of the [Install Guide](docs/설치구성가이드.md).

| Document | Content |
|---|---|
| [Introduction](docs/소개서.md) | What can be checked, architecture, sizing, limitations |
| [Install Guide](docs/설치구성가이드.md) | Preparation, OVA deployment, NSX and vCenter connection, users, upgrade |
| [Operations Guide](docs/운영활용가이드.md) | Troubleshooting procedure, how to use each menu, notes |
| [AI Assistant Guide](docs/ai-assistant.md) | Built-in AI (Preview), model pack preparation and upload, security, licenses |
| [Voice Input Guide](docs/voice-input.md) | Voice input, voice pack preparation and upload, size and performance |
| [Change log](CHANGELOG.md) | Changes by version |

The documents in this repository are written in Korean. The PDF guides are attached to each [release](https://github.com/vmpu73/lynceus/releases).

The documents (PDF, Word, Excel) are generated with `tools/build_docs.py`.

The appliance is built on an Ubuntu 24.04 build VM in the order `deploy/install.sh`, `deploy/seal.sh`, OVF export, `deploy/ovf_props.py`. The upgrade package is built with `deploy/pack.sh` (Install Guide section 7-1).

The AI model pack and the voice pack are not included in this repository or in the releases. Prepare them separately as described in section 4 of each guide.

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
