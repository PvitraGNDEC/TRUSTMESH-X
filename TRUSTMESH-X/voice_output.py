"""Optional non-blocking Windows TTS for TRUSTMESH-X."""
from __future__ import annotations
import threading
from typing import Optional

_engine = None
_thread: Optional[threading.Thread] = None
_stop = threading.Event()


def voice_available() -> bool:
    try:
        import pyttsx3  # noqa: F401
        return True
    except ImportError:
        return False


def stop_speaking() -> None:
    global _engine
    _stop.set()
    try:
        if _engine is not None:
            _engine.stop()
    except Exception:
        pass


def speak_async(text: str) -> bool:
    global _engine, _thread
    if not text or not voice_available():
        return False
    stop_speaking(); _stop.clear()
    def worker() -> None:
        global _engine
        try:
            import pyttsx3
            _engine = pyttsx3.init()
            _engine.setProperty("rate", 175)
            _engine.say(text)
            if not _stop.is_set(): _engine.runAndWait()
        except Exception:
            pass
        finally:
            _engine = None
    _thread = threading.Thread(target=worker, daemon=True)
    _thread.start()
    return True
