# VEIL — VNC Endpoint Intelligence Lab

Defensive security lab: a **Windows SOC dashboard (VEIL)** that pairs a fine-tuned LLM
detector + local mentor model with a **hardened Ubuntu VM** (detector, honeypot, FIM,
hash-chained findings) and monitors an **attack simulation from a Kali attacker VM**.

```
VEIL/
├── windows-soc/    Streamlit SOC dashboard, launcher, ws_handler, lab_data, Telegram alerts, training scripts
├── ubuntu-vm/      Ubuntu endpoint: veil_agent.py, detector/ (detect, honeypot, healer, verify_log), logs
└── attacker-vm/    Kali attacker tooling: vnc_gui.py, attack_chain.py, rfb_* probes, demo.sh
```

## Components

### windows-soc (Windows 11)
- `app.py` — Streamlit SOC dashboard (Overview, Findings, Mentor, Lab Evidence, Remediation)
- `app_launcher.py` — pywebview desktop wrapper (`VEIL SOC Dashboard`, 1280x800); build exe with
  `pyinstaller --onefile --name VEIL_SOC_App app_launcher.py`
- `ws_handler.py` — WebSocket server `ws://0.0.0.0:8765` receiving findings/logs from the Ubuntu agent
- `lab_data.py` — reads VM evidence from `VEIL_LAB_DIR`, verifies the findings hash chain, parses honeypot/response logs
- `mentor_brain.py` — local Qwen "mentor" assistant (local-first)
- `telegram_alerts.py`, `setup_telegram.py` — Telegram HIGH alerts (configure `.streamlit/secrets.toml`, see `.example`)
- `train_finetune.py`, `prepare_dataset.py`, `run_inference.py` — LoRA fine-tuning of the detector
- `train_mentor_7b.py`, `expand_mentor_dataset.py`, `mentor_dataset.json` — mentor training data/pipeline
- `dataset.json`, `findings_mock.jsonl`, `report_sources/`, `report_content_defend.txt` — data & report sources

### ubuntu-vm (Ubuntu 24.04)
- `veil_agent.py` — agent that connects to the Windows host (`python3 veil_agent.py <windows_ip>`, port 8765)
- `detector/detect.py` — endpoint findings detector (writes hash-chained `findings.jsonl`)
- `detector/honeypot.py`, `detector/healer.py`, `detector/verify_log.py` — honeypot, response/auto-heal, hash-chain verifier
- `run_all.sh`, `run_all.desktop` — start agent + detector
- `README.md`, `HOW_TO_RUN.txt`, `FEATURES.txt`, `test-log.md` — docs and test evidence

### attacker-vm (Kali)
- `vnc_gui.py` — attacker console GUI (VNC lab)
- `attack_chain.py`, `inject_persistence.py`, `demo.sh` — simulated attack chain
- `rfb_lib.py`, `rfb_auth.py`, `rfb_probe.py`, `rfb_framebuffer.py` — minimal RFB (VNC) client/probes
- `evidence/`, `demo_runs/`, `kali_test-log.md` — captured attack evidence

## Models (NOT included in this repo)

Model weights are excluded from git. You need to provide them yourself:

| Role | Model | Where it goes |
|------|-------|---------------|
| Detector base | `meta-llama/Llama-3.2-1B-Instruct` (gated) | downloaded by `train_finetune.py` from HF |
| Detector adapter | LoRA fine-tune produced by `train_finetune.py` | `windows-soc/results/` (adapter files) |
| Mentor | `Qwen/Qwen2.5-3B-Instruct` | `windows-soc/models/qwen2.5-3b-instruct/` (local copy, used bf16) |
| Mentor (alt) | `Qwen/Qwen2.5-7B-Instruct` (LoRA adapter in `results-mentor-7b/`) | `windows-soc/models/qwen2.5-7b-instruct/` |

`mentor_brain.py` falls back to 4-bit NF4 quantization when the GPU is tight.
Get any of them with e.g.:

```bash
huggingface-cli download Qwen/Qwen2.5-3B-Instruct --local-dir windows-soc/models/qwen2.5-3b-instruct
huggingface-cli download Qwen/Qwen2.5-7B-Instruct --local-dir windows-soc/models/qwen2.5-7b-instruct
```

Re-run `train_finetune.py` (or download your adapter from your HF account) to recreate `results/`.

## Windows setup

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\activate
pip install -r windows-soc/requirements.txt
cd windows-soc
python -m streamlit run app.py          # or: python app_launcher.py
```

Secrets / config:
- copy `windows-soc/.streamlit/secrets.toml.example` -> `secrets.toml` and set your Telegram `bot_token` / `chat_id`
- set `VEIL_LAB_DIR` to the folder shared with the Ubuntu VM (default `D:\Ubuntu\Ubuntu Shared Folder`)
- optional: `windowssoc/` remote endpoint panel connects to the Ubuntu agent on port 8765

## Ubuntu VM setup

```bash
cd ubuntu-vm
python3 veil_agent.py <windows_host_ip>    # e.g. 10.145.97.125
# or: ./run_all.sh
cp detector/webhook_config.json.example detector/webhook_config.json   # then add your bot token
```

## Attacker VM (Kali)

```bash
cd attacker-vm
python3 vnc_gui.py            # GUI console
./demo.sh                     # scripted attack chain demo
```

`vnc_lab_console` (compiled binary) is excluded; rebuild with pyinstaller from `vnc_gui.py` if needed.

## Lab credentials (simulation only)

The simulated VNC target in the lab uses a throwaway password (`labpass1`, see `attacker-vm/demo.sh`).
Do not reuse anything here on a real network.

## Security notice

- No model weights, virtualenvs, binaries, Telegram tokens or chat secrets are committed.
- `findings.jsonl` entries on the Ubuntu endpoint are hash-chained; `detector/verify_log.py` verifies integrity.
