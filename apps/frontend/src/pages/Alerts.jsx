import React, { useEffect, useState, useCallback } from "react";
import { getAlerts } from "../api/admin";
import { 
  AlertTriangle, 
  RefreshCw, 
  ChevronDown, 
  ChevronUp, 
  Filter, 
  ShieldCheck, 
  Shield 
} from "lucide-react";

const SEV_COLOR = { LOW: "#10b981", MEDIUM: "#f59e0b", HIGH: "#ef4444", CRITICAL: "#dc2626" };
const SEV_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

function Badge({ label, color }) {
  const c = color || "#64748b";
  return (
    <span style={{ 
      fontSize: 10, padding: "3px 10px", borderRadius: 6, 
      background: c + "10", color: c, fontWeight: 700,
      border: `1px solid ${c}20`, textTransform: "uppercase", letterSpacing: "0.025em"
    }}>
      {label}
    </span>
  );
}

export default function Alerts() {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [expanded, setExpanded] = useState(null);
  const [filter, setFilter] = useState("ALL");
  const [search, setSearch] = useState("");

  const load = useCallback(() => {
    setLoading(true);
    getAlerts(200)
      .then((r) => {
        const data = Array.isArray(r.data) ? r.data : [];
        data.sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
        setAlerts(data);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  const filtered = alerts.filter((a) => {
    if (filter !== "ALL" && a.severity !== filter) return false;
    if (search && !JSON.stringify(a).toLowerCase().includes(search.toLowerCase())) return false;
    return true;
  });

  const counts = alerts.reduce((acc, a) => {
    acc[a.severity] = (acc[a.severity] || 0) + 1;
    return acc;
  }, {});

  return (
    <div style={{ animation: "fadeIn 0.5s ease-out" }}>
      <style>{`
        @keyframes fadeIn { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }
        .alert-item:hover { background: rgba(30, 41, 59, 0.3); }
      `}</style>

      {/* Header Section */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", marginBottom: 32 }}>
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8 }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: "#ef4444", textTransform: "uppercase", letterSpacing: "0.1em" }}>Threat Intelligence</span>
            <div style={{ width: 40, height: 1, background: "#1e293b" }}></div>
          </div>
          <h1 style={{ fontSize: 28, fontWeight: 800, color: "#f8fafc", margin: 0, letterSpacing: "-0.02em" }}>
            Security <span style={{ color: "#ef4444" }}>Alerts</span>
          </h1>
          <p style={{ color: "#64748b", fontSize: 15, marginTop: 8, fontWeight: 500 }}>
            {alerts.length} total signals · {counts.CRITICAL || 0} critical threats requiring immediate action
          </p>
        </div>
        
        <button
          onClick={load}
          style={{ 
            display: "flex", alignItems: "center", gap: 8, padding: "10px 18px", 
            background: "rgba(30, 41, 59, 0.5)", border: "1px solid #1e293b", borderRadius: 10, color: "#94a3b8", 
            fontSize: 14, fontWeight: 600, cursor: "pointer", transition: "all 0.2s"
          }}
        >
          <RefreshCw size={16} /> Refresh Feed
        </button>
      </div>

      {/* Severity filter cards */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 16, marginBottom: 32 }}>
        {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((sev) => (
          <div
            key={sev}
            onClick={() => setFilter(filter === sev ? "ALL" : sev)}
            style={{
              padding: "20px", borderRadius: 16, cursor: "pointer",
              background: filter === sev ? SEV_COLOR[sev] + "10" : "rgba(30, 41, 59, 0.4)",
              border: `1px solid ${filter === sev ? SEV_COLOR[sev] + "60" : "#1e293b"}`,
              transition: "all 0.2s cubic-bezier(0.4, 0, 0.2, 1)",
              position: "relative", overflow: "hidden"
            }}
          >
            <div style={{ position: "absolute", top: 0, right: 0, width: 60, height: 60, background: `radial-gradient(circle at top right, ${SEV_COLOR[sev]}10, transparent 70%)` }}></div>
            <div style={{ fontSize: 28, fontWeight: 800, color: SEV_COLOR[sev], marginBottom: 4 }}>{counts[sev] || 0}</div>
            <div style={{ fontSize: 12, color: "#64748b", fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.05em" }}>{sev}</div>
          </div>
        ))}
      </div>

      {/* Search & Global Filter */}
      <div style={{ background: "rgba(30, 41, 59, 0.4)", backdropFilter: "blur(8px)", borderRadius: 16, border: "1px solid #1e293b", padding: "16px", marginBottom: 24, display: "flex", gap: 16, alignItems: "center", flexWrap: "wrap" }}>
        <div style={{ position: "relative", flex: 1, minWidth: 300 }}>
          <Filter size={16} color="#475569" style={{ position: "absolute", left: 14, top: "50%", transform: "translateY(-50%)" }} />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by event type, IP, user ID or details..."
            style={{ width: "100%", padding: "12px 16px 12px 42px", background: "#0f172a", border: "1px solid #1e293b", borderRadius: 10, color: "#f8fafc", fontSize: 14 }}
          />
        </div>
        <div style={{ display: "flex", background: "#0f172a", padding: 4, borderRadius: 10, border: "1px solid #1e293b" }}>
          {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => (
            <button
              key={s}
              onClick={() => setFilter(s)}
              style={{
                padding: "8px 16px", borderRadius: 8, border: "none", cursor: "pointer", fontSize: 12, fontWeight: 700,
                background: filter === s ? (s === "ALL" ? "#3b82f6" : SEV_COLOR[s]) : "transparent",
                color: filter === s ? "#fff" : "#64748b",
                transition: "all 0.2s"
              }}
            >
              {s}
            </button>
          ))}
        </div>
      </div>

      {/* Alert Feed */}
      <div style={{ background: "#0f172a", borderRadius: 16, border: "1px solid #1e293b", overflow: "hidden", boxShadow: "0 4px 20px rgba(0,0,0,0.2)" }}>
        {loading ? (
          <div style={{ padding: 80, textAlign: "center" }}>
            <RefreshCw size={32} color="#3b82f6" className="animate-spin" style={{ marginBottom: 16, opacity: 0.5 }} />
            <div style={{ color: "#64748b", fontSize: 15, fontWeight: 500 }}>Synchronizing threat intelligence feed...</div>
          </div>
        ) : filtered.length === 0 ? (
          <div style={{ padding: 80, textAlign: "center" }}>
            <ShieldCheck size={48} color="#10b981" style={{ marginBottom: 16, opacity: 0.3 }} />
            <div style={{ color: "#64748b", fontSize: 15, fontWeight: 500 }}>
              {alerts.length === 0 ? "Operational status normal. No active threats." : "No signals match the applied filters."}
            </div>
          </div>
        ) : (
          filtered.map((a, i) => {
            const isOpen = expanded === (a.id || i);
            const severityColor = SEV_COLOR[a.severity] || "#f59e0b";
            return (
              <div key={a.id || i} className="alert-item" style={{ borderTop: i > 0 ? "1px solid #1e293b" : "none", transition: "all 0.2s" }}>
                <div
                  onClick={() => setExpanded(isOpen ? null : (a.id || i))}
                  style={{ padding: "20px 24px", display: "flex", gap: 20, alignItems: "flex-start", cursor: "pointer" }}
                >
                  <div style={{ 
                    width: 40, height: 40, borderRadius: 10, background: severityColor + "15", 
                    display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0,
                    border: `1px solid ${severityColor}30`, marginTop: 2
                  }}>
                    <AlertTriangle size={20} color={severityColor} />
                  </div>
                  
                  <div style={{ flex: 1 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 6 }}>
                      <span style={{ fontSize: 16, fontWeight: 700, color: "#f8fafc", letterSpacing: "-0.01em" }}>{a.type || "SECURITY_ANOMALY"}</span>
                      <Badge label={a.severity} color={severityColor} />
                      {a.score_delta > 0 && (
                        <div style={{ fontSize: 11, fontWeight: 800, color: "#ef4444", background: "rgba(239, 68, 68, 0.1)", padding: "2px 8px", borderRadius: 4, border: "1px solid rgba(239, 68, 68, 0.2)" }}>
                          +{a.score_delta} RISK
                        </div>
                      )}
                    </div>
                    
                    <div style={{ fontSize: 14, color: "#94a3b8", fontWeight: 500, lineHeight: 1.5 }}>{a.details || a.message || "Anomalous activity detected in secure perimeter."}</div>
                    
                    <div style={{ fontSize: 12, color: "#475569", marginTop: 12, display: "flex", alignItems: "center", gap: 16, fontWeight: 600 }}>
                      <span style={{ display: "flex", alignItems: "center", gap: 6 }}>
                        <RefreshCw size={12} /> {a.created_at ? new Date(a.created_at).toLocaleString() : "Real-time"}
                      </span>
                      {a.user_id && (
                        <span style={{ display: "flex", alignItems: "center", gap: 6 }}>
                          <Shield size={12} /> User: <code style={{ color: "#3b82f6" }}>{a.user_id.slice(0, 8)}</code>
                        </span>
                      )}
                    </div>
                  </div>
                  
                  <div style={{ color: "#475569", flexShrink: 0, padding: 8, borderRadius: 8, background: isOpen ? "rgba(30, 41, 59, 0.5)" : "transparent" }}>
                    {isOpen ? <ChevronUp size={18} /> : <ChevronDown size={18} />}
                  </div>
                </div>

                {/* Expanded Forensics */}
                {isOpen && (
                  <div style={{ padding: "0 24px 24px 84px" }}>
                    <div style={{ background: "#0b1120", borderRadius: 12, border: "1px solid #1e293b", padding: 20, boxShadow: "inset 0 2px 4px rgba(0,0,0,0.2)" }}>
                      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: 16 }}>
                        {[
                          { label: "Internal Trace ID", value: a.id },
                          { label: "Incident Actor", value: a.user_id },
                          { label: "Trigger Event", value: a.event },
                          { label: "Risk Magnitude", value: `+${a.score_delta || 0} index points`, color: "#ef4444" },
                          { label: "Source Vector", value: a.ip || "System Internal" },
                          { label: "Automated Action", value: a.recommended_action || "Log & Observe", color: "#3b82f6" }
                        ].map((detail) => (
                          <div key={detail.label}>
                            <div style={{ fontSize: 10, color: "#475569", fontWeight: 800, textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: 4 }}>{detail.label}</div>
                            <div style={{ fontSize: 13, color: detail.color || "#e2e8f0", fontWeight: 600, fontFamily: "monospace" }}>{detail.value || "N/A"}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
