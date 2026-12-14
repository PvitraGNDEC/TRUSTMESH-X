"""
TRUSTMESH-X — Intelligent IoT Security, Trust & Threat Intelligence Platform
---------------------------------------------------------------------------
Main Streamlit application. Separates presentation from cryptographic/security
logic (security_engine.py), simulation (simulator.py), incident analysis
(investigator.py), and blockchain audit logging (blockchain.py).
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from blockchain import BlockchainAuditManager
from chatbot import render_chatbot
from gateway import start_gateway
from investigator import get_investigator
from security_engine import (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    STATUS_AUTHENTICATED,
    STATUS_REJECTED,
    STATUS_REPLAY,
    STATUS_TAMPERING,
    STATUS_UNKNOWN,
    SecurityEngine,
)
from simulator import ATTACK_TYPES, run_attack_simulation, step_live_telemetry

# ---------------------------------------------------------------------------
# Page Configuration
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="TRUSTMESH-X | IoT Security & Trust Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Cybersecurity Theme CSS
# ---------------------------------------------------------------------------
CYBER_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');

:root {
    --bg-primary: #050a14;
    --bg-card: #0b1324;
    --bg-card-elevated: #0f1a30;
    --border-subtle: rgba(0, 229, 255, 0.16);
    --border-glow: rgba(0, 229, 255, 0.45);
    --neon-cyan: #00e5ff;
    --neon-green: #00ff9d;
    --neon-blue: #2979ff;
    --sev-critical: #ff3b5c;
    --sev-high: #ff9100;
    --sev-medium: #ffd600;
    --sev-low: #2979ff;
    --text-main: #e6f1ff;
    --text-muted: #8fa4c4;
}

html, body, [class*="css"] {
    font-family: 'Space Grotesk', sans-serif;
    background-color: var(--bg-primary);
    color: var(--text-main);
}

code, pre, .mono {
    font-family: 'JetBrains Mono', monospace !important;
}

/* Main Header Banner */
.tm-header {
    background: linear-gradient(135deg, rgba(11,19,36,0.96) 0%, rgba(15,28,54,0.92) 60%, rgba(0,229,255,0.08) 100%);
    border: 1px solid var(--border-subtle);
    border-left: 4px solid var(--neon-cyan);
    border-radius: 14px;
    padding: 1.15rem 1.5rem;
    margin-bottom: 1.25rem;
    box-shadow: 0 8px 32px rgba(0, 0, 0, 0.45), 0 0 24px rgba(0, 229, 255, 0.06);
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 1rem;
}

.tm-title {
    font-size: 1.85rem;
    font-weight: 700;
    letter-spacing: 0.08em;
    background: linear-gradient(90deg, #00e5ff 0%, #2979ff 55%, #00ff9d 100%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    margin: 0;
    line-height: 1.15;
}

.tm-subtitle {
    color: var(--text-muted);
    font-size: 0.92rem;
    margin-top: 0.25rem;
}

/* Metric Cards */
.tm-card {
    background: linear-gradient(160deg, var(--bg-card) 0%, var(--bg-card-elevated) 100%);
    border: 1px solid var(--border-subtle);
    border-radius: 12px;
    padding: 1rem 1.15rem;
    box-shadow: 0 6px 20px rgba(0, 0, 0, 0.35);
    transition: border-color 0.2s ease, transform 0.2s ease;
    height: 100%;
}

.tm-card:hover {
    border-color: var(--border-glow);
}

.tm-card-label {
    font-size: 0.76rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--text-muted);
    margin-bottom: 0.35rem;
}

.tm-card-value {
    font-size: 1.65rem;
    font-weight: 700;
    color: var(--text-main);
    line-height: 1.2;
}

.tm-card-sub {
    font-size: 0.78rem;
    margin-top: 0.35rem;
    color: var(--neon-cyan);
}

/* Badges */
.badge {
    display: inline-block;
    padding: 0.22rem 0.65rem;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 600;
    letter-spacing: 0.05em;
    font-family: 'JetBrains Mono', monospace;
}
.badge-demo {
    background: rgba(255, 214, 0, 0.14);
    color: #ffd600;
    border: 1px solid rgba(255, 214, 0, 0.45);
}
.badge-live {
    background: rgba(0, 255, 157, 0.14);
    color: #00ff9d;
    border: 1px solid rgba(0, 255, 157, 0.45);
}
.badge-critical {
    background: rgba(255, 59, 92, 0.16);
    color: #ff3b5c;
    border: 1px solid rgba(255, 59, 92, 0.5);
}
.badge-high {
    background: rgba(255, 145, 0, 0.16);
    color: #ff9100;
    border: 1px solid rgba(255, 145, 0, 0.5);
}
.badge-medium {
    background: rgba(255, 214, 0, 0.14);
    color: #ffd600;
    border: 1px solid rgba(255, 214, 0, 0.45);
}
.badge-low {
    background: rgba(41, 121, 255, 0.16);
    color: #6ea8ff;
    border: 1px solid rgba(41, 121, 255, 0.5);
}

/* Section Headers */
.tm-section-title {
    font-size: 1.15rem;
    font-weight: 600;
    color: #e6f1ff;
    border-bottom: 1px solid rgba(0, 229, 255, 0.18);
    padding-bottom: 0.4rem;
    margin: 0.75rem 0 0.9rem 0;
}

/* Sidebar polish */
section[data-testid="stSidebar"] {
    background-color: #070d1b;
    border-right: 1px solid rgba(0, 229, 255, 0.14);
}
</style>
"""
st.markdown(CYBER_CSS, unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# Session State Initialization
# ---------------------------------------------------------------------------
if "engine" not in st.session_state:
    st.session_state.engine = SecurityEngine()

if "blockchain" not in st.session_state:
    st.session_state.blockchain = BlockchainAuditManager()

if "investigator" not in st.session_state:
    st.session_state.investigator = get_investigator()

if "demo_mode" not in st.session_state:
    st.session_state.demo_mode = False

if "refresh_interval" not in st.session_state:
    st.session_state.refresh_interval = 3

if "esp32_endpoint" not in st.session_state:
    st.session_state.esp32_endpoint = "http://127.0.0.1:8505/api/telemetry/latest"

if "last_sim_result" not in st.session_state:
    st.session_state.last_sim_result = None

if "auto_stream" not in st.session_state:
    st.session_state.auto_stream = False

engine: SecurityEngine = st.session_state.engine
blockchain: BlockchainAuditManager = st.session_state.blockchain
investigator = st.session_state.investigator
if "gateway_server" not in st.session_state:
    st.session_state.gateway_server, st.session_state.gateway_status = start_gateway(engine)


# ---------------------------------------------------------------------------
# Helper Functions
# ---------------------------------------------------------------------------
SEVERITY_COLORS = {
    SEVERITY_CRITICAL: "#ff3b5c",
    SEVERITY_HIGH: "#ff9100",
    SEVERITY_MEDIUM: "#ffd600",
    SEVERITY_LOW: "#2979ff",
}


def severity_badge(sev: str) -> str:
    cls = {
        SEVERITY_CRITICAL: "badge-critical",
        SEVERITY_HIGH: "badge-high",
        SEVERITY_MEDIUM: "badge-medium",
        SEVERITY_LOW: "badge-low",
    }.get(sev, "badge-low")
    return f'<span class="badge {cls}">{sev.upper()}</span>'


def render_metric_card(label: str, value: Any, sub: str = "", accent: str = "#00e5ff") -> None:
    st.markdown(
        f"""
        <div class="tm-card">
            <div class="tm-card-label">{label}</div>
            <div class="tm-card-value" style="color:{accent};">{value}</div>
            <div class="tm-card-sub">{sub}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def style_plotly(fig: go.Figure, height: int = 310) -> go.Figure:
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(11,19,36,0.65)",
        plot_bgcolor="rgba(5,10,20,0.45)",
        height=height,
        margin=dict(l=16, r=16, t=36, b=16),
        font=dict(family="Space Grotesk, sans-serif", color="#dbeafe", size=12),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
    )
    fig.update_xaxes(gridcolor="rgba(143,164,196,0.12)", zeroline=False)
    fig.update_yaxes(gridcolor="rgba(143,164,196,0.12)", zeroline=False)
    return fig


# ---------------------------------------------------------------------------
# Sidebar Navigation
# ---------------------------------------------------------------------------
NAV_ITEMS = [
    "1. Overview Dashboard",
    "2. Live IoT Monitoring",
    "3. Security Engine",
    "4. Threat Detection",
    "5. AI Incident Investigator",
    "6. What-If Simulation Lab",
    "7. Blockchain Audit Trail",
    "8. System Settings",
]

with st.sidebar:
    st.markdown(
        """
        <div style="padding:0.4rem 0 0.8rem 0; border-bottom:1px solid rgba(0,229,255,0.18); margin-bottom:0.8rem;">
            <div style="font-size:1.25rem; font-weight:700; letter-spacing:0.1em; color:#00e5ff;">🛡️ TRUSTMESH-X</div>
            <div style="font-size:0.75rem; color:#8fa4c4;">IoT Security Operations Center</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    selected_page = st.radio("NAVIGATION", NAV_ITEMS, label_visibility="collapsed")

    st.markdown("---")
    mode_badge = (
        '<span class="badge badge-demo">DEMO MODE (SIMULATED)</span>'
        if st.session_state.demo_mode
        else '<span class="badge badge-live">LIVE HARDWARE MODE</span>'
    )
    bc_badge = (
        '<span class="badge badge-live">CHAIN CONNECTED</span>'
        if blockchain.connected
        else '<span class="badge badge-demo">NOT CONNECTED</span>'
    )
    st.markdown(f"**Sensor Feed:**<br>{mode_badge}", unsafe_allow_html=True)
    st.markdown(f"**Audit Ledger:**<br>{bc_badge}", unsafe_allow_html=True)
    st.markdown("---")
    if st.button("⚡ Poll Telemetry Cycle", use_container_width=True):
        mode = "DEMO" if st.session_state.demo_mode else "REAL_ESP32"
        ok, msg = step_live_telemetry(engine, mode=mode, esp32_endpoint=st.session_state.esp32_endpoint)
        if ok:
            st.toast(msg, icon="✅")
        else:
            st.toast(msg, icon="⚠️")


# ---------------------------------------------------------------------------
# Top Banner
# ---------------------------------------------------------------------------
summary = engine.get_metrics_summary()
sys_status = summary["system_status"]
status_color = (
    "#00ff9d" if sys_status == "SECURE" else ("#ffd600" if sys_status == "ELEVATED" else "#ff3b5c")
)

st.markdown(
    f"""
    <div class="tm-header">
        <div>
            <h1 class="tm-title">TRUSTMESH-X</h1>
            <div class="tm-subtitle">Intelligent IoT Security, Trust &amp; Threat Intelligence Platform</div>
        </div>
        <div style="text-align:right;">
            <div style="font-size:0.74rem; color:#8fa4c4; text-transform:uppercase; letter-spacing:0.08em;">Gateway Posture</div>
            <div style="font-size:1.15rem; font-weight:700; color:{status_color}; font-family:'JetBrains Mono', monospace;">
                ● {sys_status}
            </div>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)


# ===========================================================================
# 1. OVERVIEW DASHBOARD
# ===========================================================================
if selected_page == "1. Overview Dashboard":
    c1, c2, c3, c4, c5, c6 = st.columns(6)
    with c1:
        render_metric_card("Total Connected Devices", summary["total_devices"], "Provisioned ESP32 Nodes", "#00e5ff")
    with c2:
        render_metric_card("Active Devices", summary["active_devices"], "Online & Verified", "#00ff9d")
    with c3:
        render_metric_card("Security Threats Detected", summary["threats_detected"], "Session Anomalies", "#ff9100")
    with c4:
        render_metric_card("Blocked Malicious Messages", summary["blocked_messages"], "HMAC / Replay / Rogue", "#ff3b5c")
    with c5:
        render_metric_card("Avg Device Trust Score", f"{summary['avg_trust_score']}%" if summary['avg_trust_score'] is not None else "N/A", "Calculated from recorded verification results", "#2979ff")
    with c6:
        render_metric_card("System Security Status", sys_status, "Real-Time Posture", status_color)

    st.markdown("<div style='height:0.9rem;'></div>", unsafe_allow_html=True)

    # Network Health Indicator Bar
    health_pct = summary["avg_trust_score"] if summary["avg_trust_score"] is not None else "N/A"
    mon_label = "ACTIVE" if engine.monitoring_enabled else "PAUSED"
    st.markdown(
        f"""
        <div class="tm-card" style="padding:0.8rem 1.2rem; margin-bottom:1rem;">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                <div>
                    <span style="color:#8fa4c4; font-size:0.82rem;">NETWORK HEALTH INDICATOR:</span>
                    <strong style="color:{status_color}; margin-left:0.4rem;">{health_pct}{"%" if health_pct != "N/A" else ""} Operational Integrity</strong>
                    <span style="color:#8fa4c4; font-size:0.8rem; margin-left:1rem;">| Security Engine: <strong style="color:#00ff9d;">{mon_label}</strong></span>
                    <span style="color:#8fa4c4; font-size:0.8rem; margin-left:1rem;">| Verified Packets: <strong style="color:#00e5ff;">{engine.authenticated_count}</strong></span>
                </div>
                <div>{mode_badge}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    df_tel = pd.DataFrame(engine.telemetry_history)
    col_left, col_right = st.columns(2)

    with col_left:
        st.markdown('<div class="tm-section-title">🌡️ Live Temperature Telemetry (°C)</div>', unsafe_allow_html=True)
        if not df_tel.empty:
            fig_temp = px.line(
                df_tel,
                x="timestamp",
                y="temperature",
                color="device_id",
                markers=True,
                color_discrete_sequence=["#00e5ff", "#00ff9d", "#2979ff", "#ffd600"],
            )
            fig_temp.update_layout(xaxis_title="", yaxis_title="Temp (°C)")
            st.plotly_chart(style_plotly(fig_temp), use_container_width=True)
        else:
            st.info("No verified temperature telemetry yet.")

    with col_right:
        st.markdown('<div class="tm-section-title">💧 Live Humidity Telemetry (%)</div>', unsafe_allow_html=True)
        if not df_tel.empty:
            fig_hum = px.line(
                df_tel,
                x="timestamp",
                y="humidity",
                color="device_id",
                markers=True,
                color_discrete_sequence=["#2979ff", "#00e5ff", "#00ff9d", "#ff9100"],
            )
            fig_hum.update_layout(xaxis_title="", yaxis_title="Humidity (%)")
            st.plotly_chart(style_plotly(fig_hum), use_container_width=True)
        else:
            st.info("No verified humidity telemetry yet.")

    col_a, col_b = st.columns([1.15, 0.85])
    with col_a:
        st.markdown('<div class="tm-section-title">📈 Security Events Timeline</div>', unsafe_allow_html=True)
        df_evt = pd.DataFrame(engine.events)
        if not df_evt.empty:
            timeline_df = df_evt.head(60).copy()
            timeline_df["count"] = 1
            fig_tl = px.bar(
                timeline_df,
                x="timestamp",
                y="count",
                color="severity",
                hover_data=["device_id", "event_type", "status"],
                color_discrete_map=SEVERITY_COLORS,
            )
            fig_tl.update_layout(xaxis_title="Event Timestamp", yaxis_title="Events", bargap=0.25)
            st.plotly_chart(style_plotly(fig_tl, height=300), use_container_width=True)
        else:
            st.info("No security events logged yet.")

    with col_b:
        st.markdown('<div class="tm-section-title">🛡️ Device Trust Score Distribution</div>', unsafe_allow_html=True)
        df_dev = pd.DataFrame([d.to_dict() for d in engine.devices.values()])
        if not df_dev.empty:
            colors = [
                "#00ff9d" if s >= engine.trust_warning_threshold else ("#ffd600" if s >= engine.trust_critical_threshold else "#ff3b5c")
                for s in df_dev["trust_score"]
            ]
            fig_trust = go.Figure(
                go.Bar(
                    x=df_dev["device_id"],
                    y=df_dev["trust_score"],
                    marker_color=colors,
                    text=df_dev["trust_score"].apply(lambda v: f"{v:.1f}%"),
                    textposition="outside",
                )
            )
            fig_trust.update_layout(yaxis=dict(range=[0, 112], title="Trust Score (%)"))
            st.plotly_chart(style_plotly(fig_trust, height=300), use_container_width=True)

    st.markdown('<div class="tm-section-title">🚨 Recent Security Alerts</div>', unsafe_allow_html=True)
    alerts = [e for e in engine.events if e["status"] != STATUS_AUTHENTICATED or e["severity"] != SEVERITY_LOW][:8]
    if alerts:
        for alert in alerts:
            st.markdown(
                f"""
                <div class="tm-card" style="padding:0.75rem 1rem; margin-bottom:0.55rem;">
                    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                        <div>
                            {severity_badge(alert["severity"])}
                            <strong style="margin-left:0.5rem; color:#e6f1ff;">{alert["event_type"]}</strong>
                            <span style="color:#00e5ff; font-family:'JetBrains Mono', monospace; margin-left:0.5rem;">[{alert["device_id"]}]</span>
                        </div>
                        <span style="color:#8fa4c4; font-size:0.78rem; font-family:'JetBrains Mono', monospace;">{alert["timestamp"]}</span>
                    </div>
                    <div style="color:#b7c7df; font-size:0.86rem; margin-top:0.35rem;">{alert["details"]}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
    else:
        st.success("No active security alerts. All IoT nodes are operating normally.")


# ===========================================================================
# 2. LIVE IOT MONITORING
# ===========================================================================
elif selected_page == "2. Live IoT Monitoring":
    st.markdown('<div class="tm-section-title">📡 Live ESP32 &amp; DHT11 Sensor Monitoring</div>', unsafe_allow_html=True)

    ctrl1, ctrl2, ctrl3 = st.columns([1.2, 1.5, 1.0])
    with ctrl1:
        source_choice = st.radio(
            "Telemetry Data Source",
            ["Simulated Sensor Data (DEMO MODE)", "Real ESP32 Hardware Endpoint"],
            index=0 if st.session_state.demo_mode else 1,
            horizontal=False,
        )
        st.session_state.demo_mode = source_choice.startswith("Simulated")

    with ctrl2:
        st.session_state.esp32_endpoint = st.text_input(
            "Real ESP32 HTTP Endpoint",
            value=st.session_state.esp32_endpoint,
            disabled=st.session_state.demo_mode,
        )
        if st.session_state.demo_mode:
            st.warning("DEMO MODE ACTIVE — Physical ESP32 hardware is not connected; generating cryptographically signed DHT11 telemetry.", icon="🧪")

    with ctrl3:
        st.write("")
        if st.button("🔄 Fetch / Step Live Reading", type="primary", use_container_width=True):
            mode = "DEMO" if st.session_state.demo_mode else "REAL_ESP32"
            ok, msg = step_live_telemetry(engine, mode=mode, esp32_endpoint=st.session_state.esp32_endpoint)
            if ok:
                st.success(msg)
            else:
                st.error(msg)
        st.session_state.auto_stream = st.toggle(
            f"Auto-Stream ({st.session_state.refresh_interval}s)",
            value=st.session_state.auto_stream,
        )

    # Device Cards
    if not engine.devices:
        st.info("NO PHYSICAL DEVICES CONNECTED. Register an ESP32 in System Settings or switch to DEMO MODE; no hardware data is being fabricated.")
    dev_cols = st.columns(min(4, max(1, len(engine.devices))))
    for idx, dev in enumerate(engine.devices.values()):
        with dev_cols[idx % len(dev_cols)]:
            t_color = "#00ff9d" if dev.trust_score >= 70 else ("#ffd600" if dev.trust_score >= 40 else "#ff3b5c")
            st.markdown(
                f"""
                <div class="tm-card" style="margin-bottom:0.8rem;">
                    <div style="display:flex; justify-content:space-between; align-items:center;">
                        <strong style="color:#00e5ff; font-family:'JetBrains Mono', monospace;">{dev.device_id}</strong>
                        <span class="badge {'badge-live' if dev.connection_status == 'ONLINE' else 'badge-critical'}">{dev.connection_status}</span>
                    </div>
                    <div style="color:#8fa4c4; font-size:0.78rem; margin:0.25rem 0 0.7rem 0;">{dev.name} • {dev.location}</div>
                    <div style="display:grid; grid-template-columns:1fr 1fr; gap:0.5rem;">
                        <div><span style="color:#8fa4c4; font-size:0.72rem;">TEMP</span><br><strong style="font-size:1.15rem;">{f'{dev.temperature:.1f} °C' if dev.temperature is not None else 'N/A'}</strong></div>
                        <div><span style="color:#8fa4c4; font-size:0.72rem;">HUMIDITY</span><br><strong style="font-size:1.15rem;">{f'{dev.humidity:.1f} %' if dev.humidity is not None else 'N/A'}</strong></div>
                        <div><span style="color:#8fa4c4; font-size:0.72rem;">SEQ #</span><br><strong class="mono">{dev.last_sequence}</strong></div>
                        <div><span style="color:#8fa4c4; font-size:0.72rem;">TRUST</span><br><strong style="color:{t_color};">{dev.trust_score:.1f}%</strong></div>
                    </div>
                    <div style="color:#8fa4c4; font-size:0.72rem; margin-top:0.65rem; font-family:'JetBrains Mono', monospace;">
                        Last Comm: {dev.last_seen}
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    df_tel = pd.DataFrame(engine.telemetry_history)
    if not df_tel.empty:
        c_left, c_right = st.columns(2)
        with c_left:
            fig_t = px.area(
                df_tel, x="timestamp", y="temperature", color="device_id",
                title="Real-Time Temperature Stream (°C)",
                color_discrete_sequence=["#00e5ff", "#00ff9d", "#2979ff", "#ffd600"],
            )
            st.plotly_chart(style_plotly(fig_t, height=320), use_container_width=True)
        with c_right:
            fig_h = px.area(
                df_tel, x="timestamp", y="humidity", color="device_id",
                title="Real-Time Humidity Stream (%)",
                color_discrete_sequence=["#2979ff", "#00e5ff", "#00ff9d", "#ff9100"],
            )
            st.plotly_chart(style_plotly(fig_h, height=320), use_container_width=True)

    if st.session_state.auto_stream:
        time.sleep(st.session_state.refresh_interval)
        mode = "DEMO" if st.session_state.demo_mode else "REAL_ESP32"
        step_live_telemetry(engine, mode=mode, esp32_endpoint=st.session_state.esp32_endpoint)
        st.rerun()


# ===========================================================================
# 3. SECURITY ENGINE
# ===========================================================================
elif selected_page == "3. Security Engine":
    st.markdown('<div class="tm-section-title">🔐 Cryptographic Security Engine &amp; Verification</div>', unsafe_allow_html=True)

    hmac_meta = engine.get_hmac_config_status()
    m1, m2, m3, m4 = st.columns(4)
    with m1:
        render_metric_card("Authentication", hmac_meta["algorithm"], f"{hmac_meta['key_bits']}-bit Keying", "#00e5ff")
    with m2:
        render_metric_card("Key Isolation", "LOCKED", "Secrets Never Exposed", "#00ff9d")
    with m3:
        render_metric_card("Authenticated", engine.authenticated_count, "Verified Packets", "#2979ff")
    with m4:
        render_metric_card("Blocked Packets", engine.blocked_count, "Rejected / Replay / Tamper", "#ff3b5c")

    st.markdown(
        """
        <div class="tm-card" style="margin:0.8rem 0;">
            <strong>Supported Gateway Verification Statuses:</strong>&nbsp;&nbsp;
            <span class="badge badge-live">AUTHENTICATED</span>
            <span class="badge badge-high">REJECTED</span>
            <span class="badge badge-high">REPLAY DETECTED</span>
            <span class="badge badge-critical">TAMPERING DETECTED</span>
            <span class="badge badge-medium">UNKNOWN DEVICE</span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown('<div class="tm-section-title">🧪 Interactive Message Verification Panel</div>', unsafe_allow_html=True)
    with st.form("verify_message_form"):
        fc1, fc2, fc3 = st.columns(3)
        device_choices = list(engine.devices.keys()) + ["ROGUE-ESP32-999 (Unknown)"]
        with fc1:
            sel_dev = st.selectbox("Device ID", device_choices)
            clean_dev_id = "ROGUE-ESP32-999" if sel_dev.startswith("ROGUE") else sel_dev
            default_seq = (engine.devices[clean_dev_id].last_sequence + 1) if clean_dev_id in engine.devices else 1
            seq_input = st.number_input("Sequence Number", min_value=-10, value=int(default_seq), step=1)
        with fc2:
            temp_input = st.number_input("Temperature (°C)", value=24.8, step=0.5)
            hum_input = st.number_input("Humidity (%)", value=49.0, step=1.0)
        with fc3:
            sig_mode = st.selectbox(
                "HMAC Signature Mode",
                [
                    "Auto-Sign with Device Key (Valid)",
                    "Tamper Payload After Signing",
                    "Invalid / Forged HMAC Signature",
                    "Custom Hex Signature",
                ],
            )
            custom_sig = st.text_input("Custom Signature (only if Custom selected)", value="0" * 64)

        submitted = st.form_submit_button("🔍 Verify IoT Message", type="primary")

    if submitted:
        payload = {
            "device_id": clean_dev_id,
            "sequence": int(seq_input),
            "temperature": float(temp_input),
            "humidity": float(hum_input),
            "timestamp": int(time.time()),
        }
        tamper_hint = None
        if sig_mode == "Auto-Sign with Device Key (Valid)":
            sig = engine.sign_message(payload)
        elif sig_mode == "Tamper Payload After Signing":
            sig = engine.sign_message(payload)
            payload["temperature"] = round(float(temp_input) + 42.5, 2)
            tamper_hint = "tamper"
        elif sig_mode == "Invalid / Forged HMAC Signature":
            sig = "badc0ffe" * 8
        else:
            sig = custom_sig.strip()

        res = engine.verify_message(payload, sig, source="SECURITY_ENGINE_TEST", tamper_context=tamper_hint)
        r_col1, r_col2 = st.columns(2)
        with r_col1:
            st.markdown(
                f"""
                <div class="tm-card">
                    <div class="tm-card-label">Verification Outcome</div>
                    <div style="font-size:1.35rem; font-weight:700; color:#00e5ff;">{res.status}</div>
                    <p style="margin-top:0.5rem; color:#b7c7df;">
                        <strong>Gateway Decision:</strong> {res.gateway_decision}<br>
                        <strong>HMAC-SHA256:</strong> {'✅ VALID' if res.hmac_valid else '❌ INVALID'}<br>
                        <strong>Sequence Check:</strong> {'✅ VALID' if res.seq_valid else '❌ INVALID'}<br>
                        <strong>Trust Score:</strong> {res.trust_before} → <strong>{res.trust_after}</strong>
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with r_col2:
            st.json({"verified_payload": payload, "hmac_digest_preview": f"{sig[:16]}... (secret hidden)", "event_id": res.event["event_id"]})

    st.markdown('<div class="tm-section-title">📜 Security Engine Event Log</div>', unsafe_allow_html=True)
    if engine.events:
        df_log = pd.DataFrame(engine.events)[
            ["timestamp", "event_id", "device_id", "status", "severity", "hmac_valid", "seq_valid", "sequence_number", "trust_after"]
        ]
        st.dataframe(df_log.head(25), use_container_width=True, hide_index=True)


# ===========================================================================
# 4. THREAT DETECTION
# ===========================================================================
elif selected_page == "4. Threat Detection":
    st.markdown('<div class="tm-section-title">⚠️ Threat Detection &amp; Alert Triage</div>', unsafe_allow_html=True)

    threat_events = [e for e in engine.events if e["status"] != STATUS_AUTHENTICATED or e["severity"] != SEVERITY_LOW]
    crit_cnt = sum(1 for e in threat_events if e["severity"] == SEVERITY_CRITICAL)
    high_cnt = sum(1 for e in threat_events if e["severity"] == SEVERITY_HIGH)
    med_cnt = sum(1 for e in threat_events if e["severity"] == SEVERITY_MEDIUM)
    low_cnt = sum(1 for e in engine.events if e["severity"] == SEVERITY_LOW)

    s1, s2, s3, s4 = st.columns(4)
    with s1:
        render_metric_card("Critical Alerts", crit_cnt, "Tampering / Severe", "#ff3b5c")
    with s2:
        render_metric_card("High Alerts", high_cnt, "Replay / Unknown / Bad HMAC", "#ff9100")
    with s3:
        render_metric_card("Medium Alerts", med_cnt, "Sequence / Pattern Anomaly", "#ffd600")
    with s4:
        render_metric_card("Low / Normal", low_cnt, "Authenticated Baseline", "#2979ff")

    f1, f2, f3 = st.columns([2, 1, 1])
    with f1:
        search_q = st.text_input("Search Security Events (Device ID, Event Type, Event ID, Details)", "")
    with f2:
        sev_filter = st.multiselect("Severity", [SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW], default=[SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW])
    with f3:
        status_filter = st.multiselect(
            "Status",
            [STATUS_TAMPERING, STATUS_REPLAY, STATUS_REJECTED, STATUS_UNKNOWN, STATUS_AUTHENTICATED],
            default=[STATUS_TAMPERING, STATUS_REPLAY, STATUS_REJECTED, STATUS_UNKNOWN, STATUS_AUTHENTICATED],
        )

    filtered = []
    q_lower = search_q.strip().lower()
    for e in engine.events:
        if e["severity"] not in sev_filter or e["status"] not in status_filter:
            continue
        if q_lower:
            haystack = f"{e['event_id']} {e['device_id']} {e['event_type']} {e['status']} {e['details']}".lower()
            if q_lower not in haystack:
                continue
        filtered.append(e)

    if filtered:
        df_filtered = pd.DataFrame(filtered)[
            ["event_id", "timestamp", "device_id", "event_type", "status", "severity", "sequence_number", "trust_after"]
        ]
        st.dataframe(df_filtered, use_container_width=True, hide_index=True)

        st.markdown('<div class="tm-section-title">🔎 Event Details Inspector</div>', unsafe_allow_html=True)
        selected_id = st.selectbox("Select Event ID to Inspect", [e["event_id"] for e in filtered])
        chosen = next(e for e in filtered if e["event_id"] == selected_id)
        st.markdown(
            f"""
            <div class="tm-card">
                {severity_badge(chosen["severity"])}
                <strong style="margin-left:0.6rem; font-size:1.05rem;">{chosen["event_type"]}</strong>
                <span style="color:#8fa4c4; margin-left:0.6rem;">({chosen["event_id"]})</span>
                <p style="margin-top:0.6rem; color:#dbeafe;">{chosen["details"]}</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.json(chosen)
    else:
        st.info("No security events match the current search/filter criteria.")


# ===========================================================================
# 5. AI INCIDENT INVESTIGATOR
# ===========================================================================
elif selected_page == "5. AI Incident Investigator":
    st.markdown('<div class="tm-section-title">ðŸ§  AI Incident Investigator</div>', unsafe_allow_html=True)
    ai_label = "CONFIGURED" if investigator.ai_configured else "NOT CONFIGURED"
    a1, a2, a3 = st.columns(3)
    with a1: render_metric_card("LOCAL AI STATUS", ai_label, "Ollama local runtime", "#00ff9d" if investigator.ai_configured else "#ffd600")
    with a2: render_metric_card("Actual Incidents", sum(1 for e in engine.events if e["status"] != STATUS_AUTHENTICATED), "Recorded security events", "#00e5ff")
    with a3: render_metric_card("Critical Incidents", sum(1 for e in engine.events if e["severity"] == SEVERITY_CRITICAL), "Recorded severity", "#ff3b5c")
    if not investigator.ai_configured: st.info("RULE-BASED ANALYSIS is operational. OLLAMA LOCAL AI ANALYSIS is unavailable until Ollama is running with an installed model; no AI report is fabricated.")
    if not engine.events:
        st.warning("No recorded security events are available. Generate a real verification event or a clearly labelled simulation event first.")
    else:
        q = st.text_input("Search incidents", "")
        severities = st.multiselect("Severity filter", [SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW], default=[SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW])
        candidates = [e for e in engine.events if e["severity"] in severities and (not q or q.lower() in json.dumps(e).lower())]
        if candidates:
            options = [f"{e['event_id']} | {e['severity']} | {e['device_id']} â€” {e['event_type']}" for e in candidates]
            chosen_label = st.selectbox("Select recorded incident", options)
            chosen_id = chosen_label.split(" | ")[0]; target_event = next(e for e in candidates if e["event_id"] == chosen_id)
            report = investigator.analyze(target_event, engine.events)
            if st.button("ANALYZE SELECTED INCIDENT WITH LOCAL AI", type="primary", disabled=not investigator.ai_configured):
                report = investigator.analyze_with_local_model(target_event, engine, blockchain, engine.events); st.session_state.last_investigation = report
            report = st.session_state.get("last_investigation", report)
            top1, top2, top3 = st.columns(3)
            with top1: render_metric_card("Incident", report.incident_category, f"{report.event_id} / {report.device_id}", "#00e5ff")
            with top2: render_metric_card("Severity", report.severity, report.analysis_engine, SEVERITY_COLORS.get(report.severity, "#2979ff"))
            with top3: render_metric_card("Confidence", report.confidence_level, report.confidence_explanation, "#00ff9d")
            st.markdown("**Detection timestamp:** " + report.detection_timestamp)
            st.markdown("**Confirmed detection:** " + ("YES" if report.confirmed_detection else "NO"))
            st.markdown("### Actual evidence collected")
            for item in report.evidence_collected: st.markdown(f"- {item}")
            st.markdown("### Possible root causes (suspected, not confirmed)")
            for cause in report.possible_causes: st.markdown(f"**{cause.get('cause','N/A')}**\\n\\nSupporting: {', '.join(cause.get('supporting_evidence',[])) or 'None recorded'}\\n\\nAgainst: {', '.join(cause.get('evidence_against',[])) or 'None recorded'}")
            st.markdown("### Missing evidence")
            st.warning("INSUFFICIENT EVIDENCE: " + "; ".join(report.missing_evidence) if report.missing_evidence else "No additional missing evidence recorded.")
            c1,c2=st.columns(2)
            with c1:
                st.markdown("### Recommended diagnostic tests")
                for x in report.recommended_diagnostic_tests: st.markdown(f"- {x}")
            with c2:
                st.markdown("### Recommended mitigation (human approval required)")
                for x in report.recommended_mitigation: st.markdown(f"- {x}")
            if report.ai_report: st.json(report.ai_report)
            export = pd.DataFrame([{"incident_id":report.event_id,"device_id":report.device_id,"timestamp":report.detection_timestamp,"category":report.incident_category,"severity":report.severity,"analysis_engine":report.analysis_engine,"confidence":report.confidence_level,"evidence":" | ".join(report.evidence_collected),"missing_evidence":" | ".join(report.missing_evidence),"recommended_tests":" | ".join(report.recommended_diagnostic_tests)}])
            st.download_button("EXPORT INCIDENT REPORT", export.to_csv(index=False), file_name=f"{report.event_id}_investigation.csv", mime="text/csv")
        else: st.info("No incidents match the current filters.")

    render_chatbot(st, engine, blockchain, investigator)

# ===========================================================================
# 6. WHAT-IF SIMULATION LAB
# ===========================================================================
elif selected_page == "6. What-If Simulation Lab":
    st.markdown('<div class="tm-section-title">🧬 What-If Cybersecurity Simulation Lab</div>', unsafe_allow_html=True)
    st.caption("All simulations construct real IoT payloads and invoke the live TRUSTMESH-X SecurityEngine.")

    sc1, sc2, sc3 = st.columns([1.4, 1.1, 0.9])
    with sc1:
        attack_choice = st.selectbox("Select Attack / Communication Scenario", ATTACK_TYPES)
    with sc2:
        target_dev = st.selectbox("Target Registered Device", list(engine.devices.keys())) if engine.devices else None
    with sc3:
        st.write("")
        st.write("")
        run_btn = st.button("🚀 RUN SIMULATION", type="primary", use_container_width=True)

    if run_btn:
        if not target_dev:
            st.error("No registered device. Register a device before running a simulation.")
        else:
            st.session_state.last_sim_result = run_attack_simulation(engine, attack_choice, target_dev)

    sim_res = st.session_state.last_sim_result
    if sim_res:
        m1, m2, m3, m4 = st.columns(4)
        with m1:
            render_metric_card("Attack Type", sim_res["status"], sim_res["attack_type"], "#00e5ff")
        with m2:
            render_metric_card("HMAC Verification", sim_res["hmac_result"], "PyCryptodome SHA256", "#00ff9d" if sim_res["hmac_result"] == "VALID" else "#ff3b5c")
        with m3:
            render_metric_card("Sequence Check", sim_res["sequence_result"], "Monotonic Window", "#00ff9d" if sim_res["sequence_result"] == "VALID" else "#ff9100")
        with m4:
            render_metric_card("Trust Score", f"{sim_res['trust_before']} → {sim_res['trust_after']}", sim_res["gateway_decision"], "#2979ff")

        p1, p2 = st.columns(2)
        with p1:
            st.markdown("**Original Signed Message**")
            st.json(sim_res["original_message"])
        with p2:
            st.markdown("**Transmitted (Modified / Replayed) Message**")
            st.json(sim_res["modified_or_replayed_message"])

        st.markdown("**Security Event Generated**")
        st.json(sim_res["event"])

    st.markdown('<div class="tm-section-title">📋 Live Simulation &amp; Gateway Event Log</div>', unsafe_allow_html=True)
    if engine.events:
        df_sim_log = pd.DataFrame(engine.events[:15])[
            ["timestamp", "event_id", "source", "device_id", "event_type", "status", "severity", "trust_after"]
        ]
        st.dataframe(df_sim_log, use_container_width=True, hide_index=True)


# ===========================================================================
# 7. BLOCKCHAIN AUDIT TRAIL
# ===========================================================================
elif selected_page == "7. Blockchain Audit Trail":
    st.markdown('<div class="tm-section-title">⛓️ Blockchain Audit Trail (Ganache / Solidity / Web3.py)</div>', unsafe_allow_html=True)

    bc_status = blockchain.get_status_summary()
    if not bc_status["connected"]:
        st.warning(
            f"**DEMO MODE** — {bc_status['connection_note']} "
            "Simulated off-chain ledger entries are clearly marked and never presented as real on-chain transaction hashes.",
            icon="🧪",
        )

    b1, b2, b3 = st.columns(3)
    with b1:
        render_metric_card("Blockchain Status", bc_status["mode"], "Web3.py Provider", "#00ff9d" if bc_status["connected"] else "#ffd600")
    with b2:
        render_metric_card("Recorded Security Events", bc_status["recorded_events"], "Anchored Digests", "#00e5ff")
    with b3:
        render_metric_card("Latest Audit Timestamp", bc_status["latest_audit_timestamp"], bc_status["verification_status"], "#2979ff")

    st.markdown(
        f"""
        <div class="tm-card" style="margin:0.8rem 0;">
            <div><strong>Smart Contract Address:</strong> <span class="mono" style="color:#00e5ff;">{bc_status["contract_address"]}</span></div>
            <div style="margin-top:0.35rem;"><strong>Latest Transaction Hash:</strong> <span class="mono" style="color:#00ff9d;">{bc_status["latest_tx_hash"]}</span></div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    cfg1, cfg2, cfg3 = st.columns([1.4, 1.4, 1.0])
    with cfg1:
        rpc_in = st.text_input("Ganache / EVM RPC URL", value=blockchain.rpc_url)
    with cfg2:
        contract_in = st.text_input("TrustMeshAudit.sol Contract Address", value=blockchain.contract_address, placeholder="0x...")
    with cfg3:
        st.write("")
        st.write("")
        if st.button("🔌 Connect / Refresh Node", use_container_width=True):
            blockchain.refresh_connection(rpc_in, contract_in)
            st.rerun()

    ac1, ac2 = st.columns([1, 2])
    with ac1:
        if st.button("📌 Anchor Recent Security Events", type="primary", use_container_width=True):
            count = 0
            for evt in engine.events[:10]:
                blockchain.record_security_event(evt)
                count += 1
            st.success(f"Processed {count} event(s) into {blockchain.mode} audit trail.")
            st.rerun()
    with ac2:
        verify_input = st.text_input("Verify Event SHA-256 Hash", placeholder="Paste 64-char event_hash from Security Events...")
        if verify_input:
            vres = blockchain.verify_hash(verify_input)
            if vres["found"]:
                st.success(f"Hash Verified ({vres['source']}) — Index: {vres['index']}, Timestamp: {vres['timestamp']}")
            else:
                st.error(f"Hash not found in {vres['source']}.")

    if blockchain.ledger:
        st.markdown('<div class="tm-section-title">📑 Audit Ledger Records</div>', unsafe_allow_html=True)
        st.dataframe(pd.DataFrame(blockchain.ledger), use_container_width=True, hide_index=True)


# ===========================================================================
# 8. SYSTEM SETTINGS
# ===========================================================================
elif selected_page == "8. System Settings":
    st.markdown('<div class="tm-section-title">⚙️ System Settings &amp; Security Configuration</div>', unsafe_allow_html=True)

    col_s1, col_s2 = st.columns(2)
    with col_s1:
        st.markdown("**Operational Controls**")
        st.session_state.demo_mode = st.toggle("Demo Mode (Simulated ESP32 + DHT11)", value=st.session_state.demo_mode)
        st.session_state.refresh_interval = st.slider("Sensor Refresh Interval (seconds)", 1, 15, int(st.session_state.refresh_interval))
        engine.monitoring_enabled = st.toggle("Security Monitoring Active", value=engine.monitoring_enabled)

        st.markdown("**Threshold Configuration**")
        engine.trust_warning_threshold = st.slider("Trust Warning Threshold", 40.0, 90.0, float(engine.trust_warning_threshold), 1.0)
        engine.trust_critical_threshold = st.slider("Trust Critical / Quarantine Threshold", 10.0, 60.0, float(engine.trust_critical_threshold), 1.0)
        engine.max_sequence_gap = st.number_input("Max Allowed Sequence Gap", min_value=5, max_value=500, value=int(engine.max_sequence_gap))

    with col_s2:
        st.markdown("**HMAC Configuration Status (Secrets Protected)**")
        st.json(engine.get_hmac_config_status())
        st.markdown("**Local Hardware Gateway**")
        if st.session_state.gateway_server:
            st.success("Listening on http://0.0.0.0:8505/api/telemetry")
            st.caption("Set the ESP32 GATEWAY_URL to this computer's LAN IP, for example http://192.168.1.100:8505/api/telemetry")
        else:
            st.error(f"Gateway unavailable: {st.session_state.gateway_status}")

        st.markdown("**Register New ESP32 Node**")
        with st.form("register_device_form"):
            new_id = st.text_input("New Device ID", placeholder="ESP32-NODE-05")
            new_name = st.text_input("Device Name", placeholder="HVAC Duct Sensor")
            new_loc = st.text_input("Location", placeholder="Floor 2 - Wing C")
            new_secret = st.text_input("Device HMAC Secret (copy into firmware)", type="password", help="Use at least 16 random characters. The same value must be placed in HMAC_SECRET in esp32_sensor.ino.")
            if st.form_submit_button("➕ Provision Device with 256-bit Key"):
                if engine.register_device(new_id, new_name, new_loc, hmac_secret=new_secret or None):
                    st.success(f"Provisioned {new_id.strip().upper()} with isolated 256-bit HMAC key.")
                    if not new_secret:
                        st.warning("No manual secret was supplied; this in-memory key will not survive an app restart. For physical hardware, reprovision with a fixed secret.")
                    st.rerun()
                else:
                    st.error("Device ID is invalid or already exists.")

    st.markdown('<div class="tm-section-title">🖥️ Registered IoT Device Configuration</div>', unsafe_allow_html=True)
    for dev in engine.devices.values():
        dc1, dc2, dc3, dc4 = st.columns([1.2, 1.5, 1.0, 1.0])
        with dc1:
            st.markdown(f"**{dev.device_id}** (`{dev.sensor_type}`)")
        with dc2:
            st.caption(f"{dev.name} — {dev.location}")
        with dc3:
            st.caption(f"Trust: {dev.trust_score:.1f}% | Seq: {dev.last_sequence}")
        with dc4:
            toggled = st.toggle("Enabled", value=dev.enabled, key=f"enable_{dev.device_id}")
            if toggled != dev.enabled:
                engine.set_device_enabled(dev.device_id, toggled)
                st.rerun()
