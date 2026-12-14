"""
TRUSTMESH-X Sensor Simulator & Attack Lab
-----------------------------------------
Generates realistic ESP32 + DHT11 telemetry streams in DEMO MODE,
supports optional real ESP32 HTTP gateway polling, and executes live
cryptographic attack simulations directly through the SecurityEngine.
"""

from __future__ import annotations

import copy
import random
import time
from typing import Any, Dict, List, Optional, Tuple

import requests

from security_engine import SecurityEngine


def seed_initial_telemetry(engine: SecurityEngine, ticks: int = 8) -> None:
    """
    Populate initial telemetry & verified events using the actual SecurityEngine
    so charts render with real verified session data on startup.
    """
    if engine.telemetry_history:
        return

    for _ in range(ticks):
        for dev_id, dev in list(engine.devices.items()):
            if not dev.enabled:
                continue
            temp = round(max(12.0, min(42.0, dev.temperature + random.uniform(-0.4, 0.4))), 2)
            hum = round(max(20.0, min(85.0, dev.humidity + random.uniform(-1.0, 1.0))), 2)
            payload = {
                "device_id": dev_id,
                "sequence": dev.last_sequence + 1,
                "temperature": temp,
                "humidity": hum,
                "timestamp": int(time.time()),
            }
            sig = engine.sign_message(payload)
            engine.verify_message(payload, sig, source="DEMO_SENSOR")


def step_live_telemetry(
    engine: SecurityEngine,
    mode: str = "DEMO",
    esp32_endpoint: str = "http://192.168.1.50/telemetry",
) -> Tuple[bool, str]:
    """
    Ingest one telemetry cycle across active devices.
    Returns (success, status_message).
    """
    if mode == "REAL_ESP32":
        try:
            resp = requests.get(esp32_endpoint, timeout=1.5)
            resp.raise_for_status()
            data = resp.json()
            if data.get("reading") is not None:
                return True, "Gateway online: latest ESP32 packet is already visible in the live dashboard."
            sig = str(data.get("hmac", ""))
            payload = {
                "device_id": data.get("device_id", ""),
                "sequence": data.get("sequence", -1),
                "temperature": data.get("temperature", 0.0),
                "humidity": data.get("humidity", 0.0),
                "timestamp": data.get("timestamp", int(time.time())),
            }
            result = engine.verify_message(payload, sig, source="REAL_ESP32")
            return True, f"ESP32 packet processed: {result.status}"
        except Exception as exc:
            return False, f"ESP32 hardware unreachable ({type(exc).__name__}). Switch to DEMO MODE or verify device IP."

    # DEMO MODE: realistic DHT11 drift per active device
    processed = 0
    for dev_id, dev in list(engine.devices.items()):
        if not dev.enabled:
            continue
        temp = round(max(12.0, min(42.0, dev.temperature + random.uniform(-0.55, 0.55))), 2)
        hum = round(max(20.0, min(85.0, dev.humidity + random.uniform(-1.2, 1.2))), 2)
        payload = {
            "device_id": dev_id,
            "sequence": dev.last_sequence + 1,
            "temperature": temp,
            "humidity": hum,
            "timestamp": int(time.time()),
        }
        sig = engine.sign_message(payload)
        engine.verify_message(payload, sig, source="DEMO_SENSOR")
        processed += 1

    return True, f"DEMO MODE: Verified {processed} simulated ESP32+DHT11 packets."


ATTACK_TYPES: List[str] = [
    "Normal IoT Communication",
    "Replay Attack",
    "Message Tampering",
    "Invalid HMAC Signature",
    "Unknown Device Connection",
    "Duplicate Message",
    "Sequence Number Manipulation",
]


def run_attack_simulation(
    engine: SecurityEngine,
    attack_type: str,
    target_device_id: str,
) -> Dict[str, Any]:
    """
    Execute a live What-If cybersecurity scenario against the SecurityEngine.
    Every scenario builds real payloads, computes real HMACs, and invokes
    engine.verify_message() so trust scores and security logs update authentically.
    """
    dev = engine.devices.get(target_device_id)
    base_temp = dev.temperature if dev else 24.5
    base_hum = dev.humidity if dev else 48.0
    next_seq = (dev.last_sequence + 1) if dev else 1
    now_ts = int(time.time())

    original_payload: Dict[str, Any] = {
        "device_id": target_device_id,
        "sequence": next_seq,
        "temperature": round(base_temp + random.uniform(-0.3, 0.3), 2),
        "humidity": round(base_hum + random.uniform(-0.8, 0.8), 2),
        "timestamp": now_ts,
    }
    original_sig = engine.sign_message(original_payload)

    transmitted_payload = copy.deepcopy(original_payload)
    transmitted_sig = original_sig
    tamper_context: Optional[str] = None

    if attack_type == "Normal IoT Communication":
        result = engine.verify_message(
            transmitted_payload, transmitted_sig, source="SIMULATION_LAB"
        )

    elif attack_type == "Replay Attack":
        # First, accept a legitimate packet so sequence advances; then replay an older captured packet
        stale_seq = max(1, (dev.last_sequence - 2) if dev else 1)
        transmitted_payload["sequence"] = stale_seq
        transmitted_sig = engine.sign_message(transmitted_payload)
        result = engine.verify_message(
            transmitted_payload, transmitted_sig, source="SIMULATION_LAB"
        )

    elif attack_type == "Message Tampering":
        # Attacker intercepts a validly signed packet and alters temperature in transit
        transmitted_payload["temperature"] = 94.8
        transmitted_payload["humidity"] = 12.0
        tamper_context = "tamper"
        result = engine.verify_message(
            transmitted_payload,
            transmitted_sig,
            source="SIMULATION_LAB",
            tamper_context=tamper_context,
        )

    elif attack_type == "Invalid HMAC Signature":
        # Attacker sends a forged / corrupted HMAC signature
        transmitted_sig = "deadbeef" * 8
        result = engine.verify_message(
            transmitted_payload, transmitted_sig, source="SIMULATION_LAB"
        )

    elif attack_type == "Unknown Device Connection":
        rogue_id = f"ROGUE-ESP32-{random.randint(70, 99)}"
        original_payload["device_id"] = rogue_id
        transmitted_payload["device_id"] = rogue_id
        transmitted_sig = engine.sign_message(transmitted_payload)
        result = engine.verify_message(
            transmitted_payload, transmitted_sig, source="SIMULATION_LAB"
        )

    elif attack_type == "Duplicate Message":
        # Send exact same signed packet twice: first accepted, second rejected as duplicate
        engine.verify_message(
            original_payload, original_sig, source="SIMULATION_LAB"
        )
        result = engine.verify_message(
            transmitted_payload, transmitted_sig, source="SIMULATION_LAB"
        )

    elif attack_type == "Sequence Number Manipulation":
        # Attacker injects a huge forward sequence jump to desynchronize gateway window
        transmitted_payload["sequence"] = next_seq + 2500
        transmitted_sig = engine.sign_message(transmitted_payload)
        result = engine.verify_message(
            transmitted_payload, transmitted_sig, source="SIMULATION_LAB"
        )

    else:
        result = engine.verify_message(
            transmitted_payload, transmitted_sig, source="SIMULATION_LAB"
        )

    return {
        "attack_type": attack_type,
        "original_message": {**original_payload, "hmac_preview": f"{original_sig[:16]}..."},
        "modified_or_replayed_message": {
            **transmitted_payload,
            "hmac_preview": f"{transmitted_sig[:16]}...",
        },
        "hmac_result": "VALID" if result.hmac_valid else "INVALID",
        "sequence_result": "VALID" if result.seq_valid else "INVALID",
        "gateway_decision": result.gateway_decision,
        "status": result.status,
        "severity": result.severity,
        "trust_before": result.trust_before,
        "trust_after": result.trust_after,
        "event": result.event,
    }
