"""Optional local microphone input for TRUSTMESH-X."""
from __future__ import annotations
import os, tempfile
from typing import Any, Optional


def dependency_status() -> str:
    try:
        import faster_whisper  # noqa: F401
        from streamlit_mic_recorder import mic_recorder  # noqa: F401
        return "ready"
    except ImportError:
        return "optional dependencies missing"


def transcribe_audio(audio_bytes: bytes, model_size: Optional[str] = None) -> str:
    if not audio_bytes:
        raise ValueError("The microphone recording is empty.")
    try:
        from faster_whisper import WhisperModel
    except ImportError as exc:
        raise RuntimeError("Install faster-whisper to enable local voice input.") from exc
    size = model_size or os.getenv("TRUSTMESH_WHISPER_MODEL", "tiny")
    path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".wav") as tmp:
            tmp.write(audio_bytes); path = tmp.name
        model = WhisperModel(size, device="cpu", compute_type="int8")
        segments, _ = model.transcribe(path, beam_size=1, vad_filter=True)
        text = " ".join(segment.text.strip() for segment in segments).strip()
        if not text:
            raise RuntimeError("No speech was recognized in the recording.")
        return text
    except Exception as exc:
        if isinstance(exc, RuntimeError):
            raise
        raise RuntimeError(f"Local transcription failed: {type(exc).__name__}.") from exc
    finally:
        if path:
            try: os.unlink(path)
            except OSError: pass


def render_voice_input(st: Any) -> Optional[str]:
    try:
        from streamlit_mic_recorder import mic_recorder
    except ImportError:
        st.caption("Voice input unavailable until streamlit-mic-recorder and faster-whisper are installed.")
        return None
    audio = mic_recorder(start_prompt="🎙 Record question", stop_prompt="⏹ Stop recording", key="trustmesh_mic")
    if audio and audio.get("bytes"):
        try:
            with st.spinner("Transcribing locally with Faster-Whisper tiny..."):
                text = transcribe_audio(audio["bytes"])
            st.success("Voice transcription ready. You can edit it before sending.")
            return text
        except Exception as exc:
            st.error(f"Voice input failed: {exc}")
    return None
