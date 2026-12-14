"""
TRUSTMESH-X Blockchain Audit Trail
----------------------------------
Integrates with Ganache / EVM networks via Web3.py and TrustMeshAudit.sol.
Falls back gracefully to a clearly labeled DEMO MODE when no local blockchain
node or deployed contract is available. Never presents simulated local ledger
entries as real on-chain transaction hashes.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

try:
    from web3 import Web3
    WEB3_AVAILABLE = True
except ImportError:
    Web3 = None  # type: ignore
    WEB3_AVAILABLE = False


# Minimal ABI matching contracts/TrustMeshAudit.sol
TRUSTMESH_AUDIT_ABI = [
    {
        "inputs": [
            {"internalType": "bytes32", "name": "_eventHash", "type": "bytes32"},
            {"internalType": "string", "name": "_deviceId", "type": "string"},
            {"internalType": "string", "name": "_eventType", "type": "string"},
            {"internalType": "string", "name": "_severity", "type": "string"},
        ],
        "name": "recordEvent",
        "outputs": [{"internalType": "uint256", "name": "", "type": "uint256"}],
        "stateMutability": "nonpayable",
        "type": "function",
    },
    {
        "inputs": [],
        "name": "getEventCount",
        "outputs": [{"internalType": "uint256", "name": "", "type": "uint256"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "bytes32", "name": "_eventHash", "type": "bytes32"}],
        "name": "verifyEventHash",
        "outputs": [
            {"internalType": "bool", "name": "exists", "type": "bool"},
            {"internalType": "uint256", "name": "index", "type": "uint256"},
            {"internalType": "uint256", "name": "timestamp", "type": "uint256"},
        ],
        "stateMutability": "view",
        "type": "function",
    },
]


class BlockchainAuditManager:
    """Manages on-chain Ganache/Web3.py audit logging with safe DEMO MODE fallback."""

    def __init__(
        self,
        rpc_url: str = "http://127.0.0.1:7545",
        contract_address: str = "",
    ) -> None:
        self.rpc_url = rpc_url
        self.contract_address = contract_address.strip()
        self.web3: Optional[Any] = None
        self.contract: Optional[Any] = None
        self.connected: bool = False
        self.mode: str = "NOT CONNECTED"
        self.connection_note: str = "Ganache RPC not connected (Demo Mode active)."
        self.ledger: List[Dict[str, Any]] = []
        self.latest_tx_hash: Optional[str] = None
        self.latest_audit_timestamp: Optional[str] = None

        self.refresh_connection(self.rpc_url, self.contract_address)

    def refresh_connection(self, rpc_url: str, contract_address: str = "") -> bool:
        """Attempt to connect to Ganache / EVM RPC without raising on failure."""
        self.rpc_url = rpc_url.strip()
        self.contract_address = contract_address.strip()
        self.connected = False
        self.contract = None

        if not WEB3_AVAILABLE:
            self.mode = "NOT CONNECTED"
            self.connection_note = "web3.py package not installed; running in DEMO MODE."
            return False

        try:
            provider = Web3.HTTPProvider(self.rpc_url, request_kwargs={"timeout": 1.5})
            w3 = Web3(provider)
            if not w3.is_connected():
                self.mode = "DEMO MODE"
                self.connection_note = f"No EVM/Ganache node reachable at {self.rpc_url}."
                return False

            self.web3 = w3
            if self.contract_address and w3.is_address(self.contract_address):
                checksum = w3.to_checksum_address(self.contract_address)
                self.contract = w3.eth.contract(address=checksum, abi=TRUSTMESH_AUDIT_ABI)
                self.connected = True
                self.mode = "LIVE BLOCKCHAIN"
                self.connection_note = f"Connected to EVM node ({self.rpc_url}) & TrustMeshAudit contract."
                return True

            self.mode = "NOT CONNECTED"
            self.connection_note = (
                f"RPC reachable at {self.rpc_url}, but no valid TrustMeshAudit contract address configured."
            )
            return False
        except Exception as exc:
            self.mode = "NOT CONNECTED"
            self.connection_note = f"RPC check failed ({type(exc).__name__}); DEMO MODE active."
            return False

    def record_security_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Anchor a security event's SHA-256 digest on-chain if connected,
        otherwise store in the local DEMO ledger without fabricating tx hashes.
        """
        event_id = str(event.get("event_id", ""))
        event_hash_hex = str(event.get("event_hash", ""))
        device_id = str(event.get("device_id", "UNKNOWN"))
        event_type = str(event.get("event_type", "Security Event"))
        severity = str(event.get("severity", "Medium"))
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        # Deduplicate by event_id
        for existing in self.ledger:
            if existing["event_id"] == event_id:
                return existing

        if self.connected and self.web3 is not None and self.contract is not None:
            try:
                accounts = self.web3.eth.accounts
                if not accounts:
                    raise RuntimeError("No unlocked accounts on RPC node")
                hash_bytes = bytes.fromhex(event_hash_hex)
                tx_hash = self.contract.functions.recordEvent(
                    hash_bytes, device_id, event_type, severity
                ).transact({"from": accounts[0]})
                receipt = self.web3.eth.wait_for_transaction_receipt(tx_hash, timeout=5)
                tx_hex = receipt.transactionHash.hex()
                record = {
                    "event_id": event_id,
                    "device_id": device_id,
                    "event_type": event_type,
                    "severity": severity,
                    "event_hash": event_hash_hex,
                    "timestamp": now_iso,
                    "tx_hash": tx_hex,
                    "on_chain": True,
                    "verification_status": "Verified On-Chain",
                }
                self.ledger.insert(0, record)
                self.latest_tx_hash = tx_hex
                self.latest_audit_timestamp = now_iso
                return record
            except Exception as exc:
                # Fall back cleanly without crashing
                self.connection_note = f"On-chain write fallback ({type(exc).__name__}); recorded in Demo Ledger."

        record = {
            "event_id": event_id,
            "device_id": device_id,
            "event_type": event_type,
            "severity": severity,
            "event_hash": event_hash_hex,
            "timestamp": now_iso,
            "tx_hash": "N/A (Demo Mode - Local Ledger)",
            "on_chain": False,
            "verification_status": "Simulated (Off-Chain Demo)",
        }
        self.ledger.insert(0, record)
        self.latest_audit_timestamp = now_iso
        return record

    def verify_hash(self, event_hash_hex: str) -> Dict[str, Any]:
        """Verify whether an event hash is recorded on-chain or in the demo ledger."""
        clean_hash = event_hash_hex.strip().lower().removeprefix("0x")
        if self.connected and self.web3 is not None and self.contract is not None:
            try:
                hash_bytes = bytes.fromhex(clean_hash)
                exists, idx, ts = self.contract.functions.verifyEventHash(hash_bytes).call()
                return {
                    "found": bool(exists),
                    "source": "On-Chain Smart Contract",
                    "index": int(idx) if exists else None,
                    "timestamp": int(ts) if exists else None,
                }
            except Exception:
                pass

        for idx, rec in enumerate(self.ledger):
            if rec["event_hash"].lower() == clean_hash:
                return {
                    "found": True,
                    "source": "Demo Mode Local Ledger (Off-Chain)",
                    "index": idx,
                    "timestamp": rec["timestamp"],
                }
        return {"found": False, "source": self.mode, "index": None, "timestamp": None}

    def get_status_summary(self) -> Dict[str, Any]:
        return {
            "connected": self.connected,
            "mode": self.mode,
            "rpc_url": self.rpc_url,
            "contract_address": self.contract_address if self.contract_address else "Not Configured (Demo Mode)",
            "latest_tx_hash": self.latest_tx_hash or "N/A (No On-Chain Tx Yet)",
            "recorded_events": len(self.ledger),
            "latest_audit_timestamp": self.latest_audit_timestamp or "No events anchored yet",
            "verification_status": "On-Chain Active" if self.connected else "DEMO MODE (Off-Chain Hash Verification)",
            "connection_note": self.connection_note,
        }
