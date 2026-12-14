"""TRUSTMESH-X security engine.

The engine is empty by default: only explicitly registered devices are physical
(or explicitly simulated) devices. Registry, verification events and telemetry
are persisted in SQLite. Secrets remain in memory and are never persisted.
"""
from __future__ import annotations
import hashlib, hmac, json, os, re, sqlite3, uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from Crypto.Hash import HMAC, SHA256

STATUS_AUTHENTICATED = "AUTHENTICATED"
STATUS_REJECTED = "REJECTED"
STATUS_REPLAY = "REPLAY DETECTED"
STATUS_TAMPERING = "TAMPERING DETECTED"
STATUS_UNKNOWN = "UNKNOWN DEVICE"
SEVERITY_CRITICAL = "Critical"
SEVERITY_HIGH = "High"
SEVERITY_MEDIUM = "Medium"
SEVERITY_LOW = "Low"
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")

@dataclass
class DeviceRecord:
    device_id: str; name: str; location: str; sensor_type: str = "ESP32 + DHT11"
    connection_status: str = "OFFLINE"; trust_score: float = 0.0; last_sequence: int = 0
    last_seen: str = ""; temperature: Optional[float] = None; humidity: Optional[float] = None
    total_messages: int = 0; blocked_messages: int = 0; enabled: bool = True
    source: str = "HARDWARE"
    def to_dict(self): return asdict(self)

@dataclass
class VerificationResult:
    status: str; severity: str; hmac_valid: bool; seq_valid: bool
    gateway_decision: str; trust_before: float; trust_after: float; event: Dict[str, Any]

class SecurityEngine:
    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = db_path or os.getenv("TRUSTMESH_DB_PATH", os.path.join(os.path.dirname(__file__), "trustmesh.db"))
        self._device_secrets: Dict[str, bytes] = {}
        self.devices: Dict[str, DeviceRecord] = {}; self.events: List[Dict[str, Any]] = []
        self.telemetry_history: List[Dict[str, Any]] = []; self.blocked_count = 0; self.authenticated_count = 0
        self.monitoring_enabled = True; self.trust_warning_threshold = 70.0; self.trust_critical_threshold = 40.0
        self.max_sequence_gap = 50; self.temp_min_c = -10.0; self.temp_max_c = 65.0
        self.humidity_min_pct = 5.0; self.humidity_max_pct = 98.0
        self._init_db(); self._load_state()

    def _connect(self):
        con = sqlite3.connect(self.db_path); con.row_factory = sqlite3.Row; return con
    def _init_db(self):
        with self._connect() as c:
            c.executescript('''CREATE TABLE IF NOT EXISTS devices(
              device_id TEXT PRIMARY KEY,name TEXT NOT NULL,location TEXT NOT NULL,sensor_type TEXT,
              connection_status TEXT,trust_score REAL,last_sequence INTEGER,last_seen TEXT,temperature REAL,
              humidity REAL,total_messages INTEGER,blocked_messages INTEGER,enabled INTEGER,source TEXT);
              CREATE TABLE IF NOT EXISTS security_events(event_id TEXT PRIMARY KEY,timestamp TEXT,device_id TEXT,
              event_type TEXT,status TEXT,severity TEXT,hmac_valid INTEGER,seq_valid INTEGER,sequence_number INTEGER,
              trust_before REAL,trust_after REAL,details TEXT,source TEXT,event_hash TEXT,payload_summary TEXT);
              CREATE TABLE IF NOT EXISTS message_verifications(id INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT,
              verified_at TEXT,device_id TEXT,authenticated INTEGER,status TEXT,source TEXT);
              CREATE TABLE IF NOT EXISTS investigations(investigation_id TEXT PRIMARY KEY,event_id TEXT,created_at TEXT,
              engine TEXT,report_json TEXT); CREATE TABLE IF NOT EXISTS ai_analysis_history(id INTEGER PRIMARY KEY AUTOINCREMENT,
              event_id TEXT,created_at TEXT,model TEXT,request_json TEXT,response_json TEXT,success INTEGER);''')
    def _load_state(self):
        with self._connect() as c:
            for r in c.execute('SELECT * FROM devices'):
                d = DeviceRecord(**dict(r)); d.enabled = bool(d.enabled); self.devices[d.device_id] = d
                env_name = 'TRUSTMESH_HMAC_' + re.sub(r'[^A-Z0-9_]', '_', d.device_id.upper())
                configured = os.getenv(env_name, '').strip()
                if configured:
                    self._device_secrets[d.device_id] = configured.encode('utf-8')
            rows = c.execute('SELECT * FROM security_events ORDER BY timestamp DESC LIMIT 500').fetchall()
            for r in rows:
                e = dict(r); e['hmac_valid']=bool(e['hmac_valid']); e['seq_valid']=bool(e['seq_valid']); e['payload_summary']=json.loads(e.pop('payload_summary') or '{}'); self.events.append(e)
                if e['status'] == STATUS_AUTHENTICATED:
                    p = e['payload_summary']
                    self.telemetry_history.append({'timestamp': e['timestamp'], 'device_id': e['device_id'], 'temperature': p.get('temperature'), 'humidity': p.get('humidity'), 'sequence': p.get('sequence'), 'trust_score': e['trust_after'], 'source': e['source']})
            self.telemetry_history = list(reversed(self.telemetry_history[-400:]))
            self.blocked_count = sum(1 for e in self.events if e['status'] != STATUS_AUTHENTICATED)
            self.authenticated_count = sum(1 for e in self.events if e['hmac_valid'] and e['status'] == STATUS_AUTHENTICATED)
    @staticmethod
    def _utc_now_iso(): return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    @staticmethod
    def canonicalize_payload(payload): return f"{payload.get('device_id','')}|{int(payload.get('sequence',0))}|{float(payload.get('temperature',0.0)):.2f}|{float(payload.get('humidity',0.0)):.2f}|{payload.get('timestamp','')}"
    def _compute_hmac(self, device_id, msg): return HMAC.new(self._device_secrets[device_id], msg.encode(), digestmod=SHA256).hexdigest().lower()
    def sign_message(self, payload):
        did = str(payload.get('device_id','')); canonical = self.canonicalize_payload(payload)
        key = self._device_secrets.get(did, SHA256.new(f"ROGUE::{did}".encode()).digest())
        return HMAC.new(key, canonical.encode(), digestmod=SHA256).hexdigest().lower()
    def get_hmac_config_status(self): return {'algorithm':'HMAC-SHA256','key_bits':256,'configured_devices':len(self._device_secrets),'constant_time_compare':True,'key_exposure_policy':'LOCKED (Secrets Isolated in Engine Memory)','status':'ACTIVE & HEALTHY'}
    def register_device(self, device_id, name, location, source='HARDWARE', hmac_secret=None):
        did = str(device_id).strip().upper()
        if not did or did in self.devices: return False
        env_name = 'TRUSTMESH_HMAC_' + re.sub(r'[^A-Z0-9_]', '_', did)
        configured = str(hmac_secret or os.getenv(env_name, '')).strip()
        self._device_secrets[did] = configured.encode('utf-8') if configured else os.urandom(32)
        self.devices[did] = DeviceRecord(did, name.strip() or did, location.strip() or 'Unassigned', source=source)
        self._save_device(self.devices[did]); return True
    def _save_device(self,d):
        with self._connect() as c: c.execute('''INSERT OR REPLACE INTO devices VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)''', (d.device_id,d.name,d.location,d.sensor_type,d.connection_status,d.trust_score,d.last_sequence,d.last_seen,d.temperature,d.humidity,d.total_messages,d.blocked_messages,int(d.enabled),d.source))
    def set_device_enabled(self, device_id, enabled):
        if device_id in self.devices: self.devices[device_id].enabled=enabled; self.devices[device_id].connection_status='OFFLINE' if not enabled else 'OFFLINE'; self._save_device(self.devices[device_id])
    def _event_hash(self, body): return SHA256.new(json.dumps(body,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    def _record_event(self, device_id,event_type,status,severity,hmac_valid,seq_valid,sequence_number,trust_before,trust_after,details,payload,source):
        core={'event_id':f'EVT-{uuid.uuid4().hex[:8].upper()}','timestamp':self._utc_now_iso(),'device_id':device_id,'event_type':event_type,'status':status,'severity':severity,'hmac_valid':hmac_valid,'seq_valid':seq_valid,'sequence_number':sequence_number,'trust_before':round(trust_before,2),'trust_after':round(trust_after,2),'details':details,'source':source}
        e={**core,'event_hash':self._event_hash(core),'payload_summary':{k:payload.get(k) for k in ('device_id','sequence','temperature','humidity','timestamp')}}
        self.events.insert(0,e); self.events=self.events[:500]
        with self._connect() as c:
            c.execute('INSERT INTO security_events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',(*[e[k] for k in ('event_id','timestamp','device_id','event_type','status','severity')],int(hmac_valid),int(seq_valid),sequence_number,trust_before,trust_after,details,source,e['event_hash'],json.dumps(e['payload_summary'])))
            c.execute('INSERT INTO message_verifications(verified_at,device_id,authenticated,status,source,event_id) VALUES(?,?,?,?,?,?)',(e['timestamp'],device_id,int(hmac_valid and status==STATUS_AUTHENTICATED),status,source,e['event_id']))
        return e
    def _finish(self,d): self._save_device(d)
    def verify_message(self,payload,signature,source='LIVE',tamper_context=None):
        did=str(payload.get('device_id','')).strip(); seq=int(payload.get('sequence',-1)); temp=float(payload.get('temperature',0)); hum=float(payload.get('humidity',0)); sig=str(signature or '').strip().lower()
        if did not in self.devices or did not in self._device_secrets:
            self.blocked_count+=1; e=self._record_event(did or 'UNKNOWN','Unauthorized Device Attempt',STATUS_UNKNOWN,SEVERITY_HIGH,False,False,seq,0,0,f"Rejected packet from unregistered device '{did or 'EMPTY'}'.",payload,source); return VerificationResult(STATUS_UNKNOWN,SEVERITY_HIGH,False,False,'BLOCKED (Unregistered Device)',0,0,e)
        d=self.devices[did]; d.total_messages+=1; before=d.trust_score; expected=self._compute_hmac(did,self.canonicalize_payload(payload)); hv=bool(_HEX64_RE.match(sig)) and hmac.compare_digest(expected,sig); sv=seq>d.last_sequence and seq-d.last_sequence<=self.max_sequence_gap
        if not hv:
            d.blocked_messages+=1; self.blocked_count+=1; status=STATUS_TAMPERING if tamper_context=='tamper' or (bool(_HEX64_RE.match(sig)) and seq>d.last_sequence) else STATUS_REJECTED; sev=SEVERITY_CRITICAL if status==STATUS_TAMPERING else SEVERITY_HIGH; d.trust_score=max(0,round(d.trust_score-(20 if status==STATUS_TAMPERING else 15),2)); d.connection_status='DEGRADED' if d.trust_score>=self.trust_critical_threshold else 'CRITICAL'; self._finish(d); e=self._record_event(did,'Message Tampering Detected' if status==STATUS_TAMPERING else 'Invalid HMAC Signature',status,sev,False,sv,seq,before,d.trust_score,'HMAC-SHA256 verification failed; signature or payload is not authentic.',payload,source); return VerificationResult(status,sev,False,sv,f'BLOCKED ({status})',before,d.trust_score,e)
        if seq<=d.last_sequence:
            d.blocked_messages+=1; self.blocked_count+=1; d.trust_score=max(0,round(d.trust_score-12,2)); self._finish(d); e=self._record_event(did,'Replay Attack Detected' if seq<d.last_sequence else 'Duplicate Sequence Number',STATUS_REPLAY,SEVERITY_HIGH,True,False,seq,before,d.trust_score,f'Received stale sequence {seq}; last accepted={d.last_sequence}.',payload,source); return VerificationResult(STATUS_REPLAY,SEVERITY_HIGH,True,False,'BLOCKED (Replay / Stale Sequence)',before,d.trust_score,e)
        if not sv:
            d.blocked_messages+=1; self.blocked_count+=1; d.trust_score=max(0,round(d.trust_score-10,2)); self._finish(d); e=self._record_event(did,'Sequence Number Manipulation',STATUS_REJECTED,SEVERITY_MEDIUM,True,False,seq,before,d.trust_score,f'Anomalous sequence {seq}; expected {d.last_sequence+1}..{d.last_sequence+self.max_sequence_gap}.',payload,source); return VerificationResult(STATUS_REJECTED,SEVERITY_MEDIUM,True,False,'BLOCKED (Sequence Anomaly)',before,d.trust_score,e)
        d.last_sequence=seq; d.last_seen=self._utc_now_iso(); d.temperature=round(temp,2); d.humidity=round(hum,2); d.trust_score=min(100,round(d.trust_score+0.5,2)); d.connection_status='ONLINE'; self.authenticated_count+=1; self._finish(d)
        anomalous=not(self.temp_min_c<=temp<=self.temp_max_c and self.humidity_min_pct<=hum<=self.humidity_max_pct); sev=SEVERITY_MEDIUM if anomalous else SEVERITY_LOW; et='Suspicious Communication Pattern' if anomalous else 'Authenticated Telemetry'; e=self._record_event(did,et,STATUS_AUTHENTICATED,sev,True,True,seq,before,d.trust_score,('Authenticated telemetry outside configured sensor bounds.' if anomalous else 'Valid HMAC-SHA256 and monotonic sequence.'),payload,source); self.telemetry_history.append({'timestamp':datetime.now(timezone.utc),'device_id':did,'temperature':temp,'humidity':hum,'sequence':seq,'trust_score':d.trust_score,'source':source}); self.telemetry_history=self.telemetry_history[-400:]; return VerificationResult(STATUS_AUTHENTICATED,sev,True,True,'ALLOWED WITH ANOMALY FLAG' if anomalous else 'ACCEPTED',before,d.trust_score,e)
    def get_metrics_summary(self):
        ds=list(self.devices.values()); active=sum(1 for d in ds if d.connection_status=='ONLINE' and d.enabled); trusts=[d.trust_score for d in ds if d.total_messages>0]; avg=round(sum(trusts)/len(trusts),1) if trusts else None; incidents=sum(1 for e in self.events if e['status']!=STATUS_AUTHENTICATED)
        return {'total_devices':len(ds),'active_devices':active,'threats_detected':incidents,'blocked_messages':self.blocked_count,'avg_trust_score':avg,'system_status':'N/A' if not ds else ('CRITICAL' if any(e['severity']==SEVERITY_CRITICAL for e in self.events[:10]) else 'SECURE')}
