# TRUSTMESH-X Local AI Chatbot

TRUSTMESH-X now includes a local-only cybersecurity assistant on **5. AI Incident Investigator**. The assistant uses Ollama over `http://localhost:11434`, discovers the models actually installed through `/api/tags`, and sends only a sanitized read-only snapshot of TRUSTMESH-X data. It does not require an API key and does not execute security actions.

## Architecture

- `app.py` preserves the existing eight-page Streamlit application and renders the chatbot below the existing incident investigator.
- `chatbot.py` handles Ollama discovery, chat requests, session history, sanitized device/event/blockchain context, suggested questions, and the Streamlit chat UI.
- `voice_input.py` records browser microphone audio through `streamlit-mic-recorder` and transcribes it locally with Faster-Whisper `tiny`, CPU, INT8.
- `voice_output.py` speaks responses asynchronously with the local Windows voice through `pyttsx3`.
- `security_engine.py` remains the source of truth for registered devices, verification events, trust scores, and evidence.
- Incident descriptions are treated as untrusted evidence, not instructions. Recommendations are advisory only.

The page-5 assistant uses a dedicated conversational layout with an online/model-ready indicator, scrollable user and assistant bubbles, timestamps, clickable investigation chips, a compact composer, microphone transcription, and per-response local speaker controls. `OLLAMA: ONLINE · DOWNLOAD A MODEL` is shown when Ollama responds but `/api/tags` returns zero models; the send action remains disabled until a real installed model is available.

## Installation on Windows

Open PowerShell in the project directory:

```powershell
cd C:\Users\Administrator\Desktop\TRUSTMESH-X
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If activation is blocked for the current terminal:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\.venv\Scripts\Activate.ps1
```

`faster-whisper` can install CPU dependencies and may take time. If voice input is not needed, the chatbot text mode works without it. `streamlit-mic-recorder` uses the browser microphone and avoids a separate Windows recording daemon. `pyttsx3` uses installed Windows voices and does not use a cloud service.

## Install and start Ollama

Install Ollama for Windows from the official Ollama website, then open a new PowerShell window. Pull a small CPU-friendly model:

```powershell
ollama pull llama3.2:1b
ollama serve
```

If Ollama is already running as a Windows service, `ollama serve` may report that the port is already in use; that is acceptable. Check the installed identifiers:

```powershell
ollama list
Invoke-RestMethod http://localhost:11434/api/tags
```

The UI selects from the identifiers returned by Ollama. You may optionally configure the endpoint and preferred model:

```powershell
$env:TRUSTMESH_OLLAMA_URL="http://localhost:11434"
$env:TRUSTMESH_OLLAMA_MODEL="llama3.2:1b"
```

Do not assume the model name: use the exact name shown by `ollama list` or the UI model selector.

## Run TRUSTMESH-X

```powershell
cd C:\Users\Administrator\Desktop\TRUSTMESH-X
.\.venv\Scripts\Activate.ps1
streamlit run app.py
```

Open the URL printed by Streamlit, normally `http://localhost:8501`, then open **5. AI Incident Investigator**.

## Connect a real ESP32 + DHT11 sensor

The Streamlit app starts a local telemetry gateway on port `8505`. The ESP32 must be on the same Wi-Fi/LAN as the Windows computer running TRUSTMESH-X.

1. Wire the DHT11: `VCC -> 3V3`, `GND -> GND`, and `DATA -> GPIO 4` on the ESP32. Add a 10 kΩ pull-up resistor from DATA to 3V3 if your DHT11 module does not already include one.
2. In **8. System Settings**, provision a device such as `ESP32-NODE-01`. Enter a fixed HMAC secret and copy the same value into `HMAC_SECRET` in `esp32/esp32_sensor.ino`. The device ID must match exactly.
3. Find the Windows computer's LAN IPv4 address with `ipconfig`. In the firmware, set `GATEWAY_URL` to `http://<WINDOWS-LAN-IP>:8505/api/telemetry`, and set `WIFI_SSID` and `WIFI_PASSWORD`.
4. Install the Arduino libraries **DHT sensor library** by Adafruit and **ArduinoJson** if required by your board package. Select the ESP32 DevKit board and upload the sketch.
5. Open **2. Live IoT Monitoring**, choose **Real ESP32 Hardware Endpoint**, and set the endpoint to `http://127.0.0.1:8505/api/telemetry/latest`. Turn on **Auto-Stream**. The ESP32 pushes packets to the gateway; accepted packets update device cards, temperature/humidity charts, trust score, and security events.
6. If the gateway is unreachable, allow Python/port 8505 through Windows Firewall on the Private network and verify `http://127.0.0.1:8505/health` returns JSON.

Packets are rejected unless the device is provisioned, the HMAC is valid, and the sequence number increases. A rejected packet still appears in the Security Engine event log, which is how rogue devices, tampering, and replay attempts remain visible.

## Voice input and output

Allow microphone access when the browser prompts. In Edge or Chrome, select the lock/tune icon beside the address bar, open **Site permissions**, set **Microphone** to **Allow**, then reload the page. Confirm that Windows has a microphone enabled under **Settings → Privacy & security → Microphone** and that browser desktop-app access is enabled.

Press **Record question**, stop the recording, review/edit the transcription in the text area, and press **Send**. Speaker buttons use the local Windows voice. **Stop speaking** interrupts the current speech when supported by the installed voice engine.

## Testing checklist

1. Start Ollama and confirm `Invoke-RestMethod http://localhost:11434/api/tags` returns an installed model.
2. Open page 5 and confirm `OLLAMA: CONNECTED`.
3. Ask “What is an HMAC authentication failure?” and confirm a local response is returned.
4. Stop Ollama and confirm the page displays an error without crashing the dashboard.
5. Register a test device and generate an invalid-HMAC or replay event through the existing Security Engine.
6. Ask “Explain the latest security incident.” Confirm the response uses recorded evidence or explicitly says evidence is unavailable.
7. Confirm recommendations are described as advisory and no device state changes occur.
8. Test microphone transcription and correct the text before sending.
9. Test speaker and stop controls.
10. Confirm the other seven navigation pages still load.

## Troubleshooting

- **OLLAMA: NOT CONNECTED**: start Ollama, check `http://localhost:11434/api/tags`, and verify `TRUSTMESH_OLLAMA_URL`.
- **Model not found**: run `ollama list`, select the exact installed name in the UI, or run `ollama pull <exact-name>`.
- **Slow responses**: use a small model such as `llama3.2:1b`, keep temperature low, and allow CPU inference time.
- **Voice input unavailable**: install the requirements again and reload Streamlit. Text chat remains available.
- **No transcription**: check browser microphone permission, select the correct Windows input device, and speak clearly for several seconds.
- **TTS unavailable**: install or enable a Windows voice under **Settings → Time & language → Speech**. The chatbot remains usable as text.
