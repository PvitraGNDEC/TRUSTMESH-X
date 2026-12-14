"""Evidence-based incident investigation for TRUSTMESH-X.

Rule analysis is always available. Optional AI analysis uses the local Ollama
runtime only and receives sanitized evidence through chatbot.py. No cloud API
or API key is required. Original security events are never modified.
"""
from __future__ import annotations
import json, os, sqlite3
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from security_engine import STATUS_AUTHENTICATED, STATUS_REJECTED, STATUS_REPLAY, STATUS_TAMPERING, STATUS_UNKNOWN

@dataclass
class InvestigationReport:
    event_id: str; device_id: str; detection_timestamp: str; incident_category: str; severity: str
    analysis_engine: str; evidence_collected: List[str] = field(default_factory=list)
    possible_causes: List[Dict[str, Any]] = field(default_factory=list); missing_evidence: List[str] = field(default_factory=list)
    confidence_level: str = "UNKNOWN"; confidence_explanation: str = ""
    recommended_diagnostic_tests: List[str] = field(default_factory=list); recommended_mitigation: List[str] = field(default_factory=list)
    confirmed_detection: bool = False; ai_report: Optional[Dict[str, Any]] = None
    @property
    def what_happened(self): return self.evidence_collected[0] if self.evidence_collected else "INSUFFICIENT EVIDENCE"
    @property
    def affected_device(self): return self.device_id
    @property
    def possible_cause(self): return "; ".join(c.get('cause','') for c in self.possible_causes) or "INSUFFICIENT EVIDENCE"
    @property
    def threat_severity(self): return self.severity
    @property
    def confidence(self): return self.confidence_level
    @property
    def recommended_steps(self): return self.recommended_diagnostic_tests
    @property
    def suggested_mitigation(self): return self.recommended_mitigation

class RuleBasedInvestigator:
    ENGINE_LABEL='RULE-BASED ANALYSIS (LOCAL)'
    def __init__(self, db_path=None): self.db_path=db_path or os.getenv('TRUSTMESH_DB_PATH',os.path.join(os.path.dirname(__file__),'trustmesh.db'))
    def analyze(self,event,recent_device_events=None):
        status=event.get('status',''); et=event.get('event_type',''); did=str(event.get('device_id','UNKNOWN')); sev=event.get('severity','N/A'); ts=event.get('timestamp','N/A'); h=event.get('hmac_valid'); q=event.get('seq_valid')
        evidence=[f"Event {event.get('event_id','N/A')} was recorded at {ts}.",f"Source: {event.get('source','UNKNOWN')}; original details: {event.get('details','N/A')}.",f"Observed HMAC result: {'VALID' if h is True else 'INVALID' if h is False else 'NOT RECORDED'}.",f"Observed sequence result: {'VALID' if q is True else 'INVALID' if q is False else 'NOT RECORDED'}."]
        missing=[]; causes=[]; tests=[]; mitig=[]; confirmed=status!=STATUS_AUTHENTICATED
        if status==STATUS_TAMPERING:
            category='MESSAGE TAMPERING'; confidence='HIGH'; explanation='Confirmed by a recorded HMAC mismatch; this proves integrity failure, not the physical cause.'; causes=[{'cause':'Message tampering or corruption in transit','supporting_evidence':['Recorded HMAC mismatch'],'evidence_against':[]},{'cause':'Key mismatch or malformed gateway input','supporting_evidence':[],'evidence_against':[]}]; missing=['Raw packet capture','Gateway/network path logs','Device key/configuration comparison']; tests=['Capture and compare raw packet bytes','Check gateway and Wi-Fi integrity logs','Verify device provisioning without exposing secrets']; mitig=['Keep packet blocked','Review/quarantine the source','Rotate credentials only after human approval']
        elif status==STATUS_REPLAY:
            category='REPLAY / DUPLICATE PACKET'; confidence='HIGH'; explanation='Confirmed by valid authentication plus stale sequence; whether capture or reboot caused it remains unresolved.'; causes=[{'cause':'Captured packet replay','supporting_evidence':['Valid HMAC','Stale sequence'],'evidence_against':[]},{'cause':'Device reboot/reset','supporting_evidence':[],'evidence_against':[]}]; missing=['Device boot/watchdog logs','Packet capture/source timing']; tests=['Inspect ESP32 reset reason and persistent sequence storage','Compare ingress timestamps and source addresses']; mitig=['Continue rejecting stale packets','Human-review sequence persistence remediation']
        elif status==STATUS_UNKNOWN:
            category='UNKNOWN DEVICE COMMUNICATION'; confidence='HIGH'; explanation='Confirmed because the identifier was absent from the authorized registry; intent is unknown.'; causes=[{'cause':'Unauthorized or rogue device','supporting_evidence':['Registry rejection'],'evidence_against':[]},{'cause':'Provisioning/configuration error','supporting_evidence':[],'evidence_against':[]}]; missing=['DHCP/MAC identity','Provisioning records']; tests=['Correlate source IP/MAC with DHCP and onboarding records']; mitig=['Keep allowlist enforcement','Do not approve automatically']
        elif et=='Sequence Number Manipulation' or (status==STATUS_REJECTED and q is False and h is True):
            category='SEQUENCE NUMBER MANIPULATION'; confidence='MEDIUM'; explanation='Sequence anomaly is confirmed; malicious intent versus packet loss/desynchronization is not proven.'; causes=[{'cause':'Counter manipulation','supporting_evidence':['Valid HMAC with out-of-window sequence'],'evidence_against':[]},{'cause':'Packet loss or device desynchronization','supporting_evidence':[],'evidence_against':[]}]; missing=['Adjacent sequence history','RSSI/packet-loss metrics','Device reboot logs']; tests=['Review sequence timeline and network loss metrics','Inspect reset reason']; mitig=['Reject out-of-window packets','Human-review secure resynchronization']
        elif status==STATUS_REJECTED:
            category='INVALID HMAC AUTHENTICATION'; confidence='HIGH'; explanation='Confirmed cryptographic rejection; spoofing and configuration error cannot be distinguished from this event alone.'; causes=[{'cause':'Forged/spoofed message','supporting_evidence':['Invalid HMAC'],'evidence_against':[]},{'cause':'Device/gateway key mismatch','supporting_evidence':[],'evidence_against':[]}]; missing=['Provisioning version','Source network identity']; tests=['Verify provisioning metadata','Review source traffic']; mitig=['Block the message','Human-approve any reprovisioning/quarantine']
        elif sev=='Medium' or et=='Suspicious Communication Pattern':
            category='UNUSUAL SENSOR COMMUNICATION'; confidence='MEDIUM'; explanation='Authenticated but outside configured bounds; an environmental or sensor fault is not proven.'; causes=[{'cause':'Environmental anomaly','supporting_evidence':['Authenticated out-of-range telemetry'],'evidence_against':[]},{'cause':'Sensor fault or compromise','supporting_evidence':[],'evidence_against':[]}]; missing=['Independent sensor reading','Calibration and physical inspection']; tests=['Correlate with neighboring sensor','Inspect/calibrate sensor']; mitig=['Keep evidence immutable','Human-review any device action']
        else:
            category='NO CONFIRMED INCIDENT'; confidence='HIGH' if status==STATUS_AUTHENTICATED else 'LOW'; explanation='The event record does not establish an incident.'; causes=[{'cause':'Normal authenticated communication','supporting_evidence':['Recorded authenticated status'],'evidence_against':[]}]; tests=['Continue monitoring']; mitig=['None']
        if not evidence or not event.get('event_id'): missing.append('Complete event identity/evidence record')
        if missing and not confirmed: confidence='INSUFFICIENT EVIDENCE'
        report=InvestigationReport(str(event.get('event_id','N/A')),did,ts,category,sev,self.ENGINE_LABEL,evidence,causes,missing,confidence,explanation,tests,mitig,confirmed)
        try:
            with sqlite3.connect(self.db_path) as c: c.execute('INSERT OR REPLACE INTO investigations VALUES(?,?,?,?,?)',(f"INV-{report.event_id}",report.event_id,datetime.now(timezone.utc).isoformat(),report.analysis_engine,json.dumps(asdict(report))))
        except Exception: pass
        return report

class LocalOllamaInvestigator:
    """Optional local AI layer. It never changes engine state or source events."""
    ENGINE_LABEL='OLLAMA LOCAL AI ANALYSIS'
    def __init__(self, db_path=None): self.db_path=db_path or os.getenv('TRUSTMESH_DB_PATH',os.path.join(os.path.dirname(__file__),'trustmesh.db'))
    def status(self):
        from chatbot import connection_status
        return connection_status()
    @property
    def configured(self):
        result=self.status()
        return bool(result.get('connected') and result.get('models'))
    def analyze(self,event,rule_report,engine,blockchain,recent_device_events=None):
        from chatbot import ask_ollama
        status=self.status(); models=status.get('models',[])
        if not models: return None
        model=os.getenv('TRUSTMESH_OLLAMA_MODEL','')
        if model not in models: model=models[0]
        question=("Analyze this one recorded security event using only the supplied TRUSTMESH-X evidence. "
                  "Return a concise advisory report. State confirmed detection separately from suspected causes. "
                  "Do not invent missing evidence. Event ID: " + str(event.get('event_id','N/A')))
        text=ask_ollama(question, [], engine, blockchain, model, rule_report, timeout=120)
        result={'provider':'Ollama local','model':model,'report_text':text}
        try:
            with sqlite3.connect(self.db_path) as c: c.execute('INSERT INTO ai_analysis_history(event_id,created_at,model,request_json,response_json,success) VALUES(?,?,?,?,?,1)',(event.get('event_id'),datetime.now(timezone.utc).isoformat(),model,json.dumps({'event_id':event.get('event_id')}),json.dumps(result)))
        except Exception: pass
        return result

class Investigator:
    def __init__(self): self.rule=RuleBasedInvestigator(); self.local=LocalOllamaInvestigator()
    @property
    def ai_configured(self): return self.local.configured
    def analyze(self,event,recent_device_events=None): return self.rule.analyze(event,recent_device_events)
    def analyze_with_local_model(self,event,engine,blockchain,recent_device_events=None):
        report=self.rule.analyze(event,recent_device_events)
        result=self.local.analyze(event,report,engine,blockchain,recent_device_events)
        if result: report.analysis_engine=self.local.ENGINE_LABEL; report.ai_report=result
        return report
    def local_status(self): return self.local.status()

def get_investigator(): return Investigator()
