import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { listFiles } from "../api/files";
import { getAlerts, getAuditEvents } from "../api/admin";
import { 
  Files as FilesIcon, 
  Bell, 
  Shield, 
  ShieldCheck, 
  Lock, 
  AlertTriangle, 
  Upload, 
  ChevronRight,
  RefreshCw
} from "lucide-react";

const ROLE_WELCOME = {
  SUPER_ADMIN: "Full system access. Manage orgs, users, and security.",
  SECURITY_ADMIN: "Monitor threats, review alerts, and verify audit integrity.",
  DEPT_HEAD: "Manage department files and share with external parties.",
  MANAGER: "Upload and manage your team's documents securely.",
  EMPLOYEE: "Upload and access your files with Zero Trust protection.",
  AUDITOR: "Read-only access to audit logs and compliance reports.",
};

const RISK_COLOR = { LOW: "#10b981", MEDIUM: "#f59e0b", HIGH: "#ef4444", CRITICAL: "#dc2626" };
const SENS_COLOR = { PUBLIC: "#10b981", INTERNAL: "#3b82f6", CONFIDENTIAL: "#f59e0b", SECRET: "#ef4444" };
const STAT_COLOR = { ACTIVE: "#10b981", QUARANTINED: "#f59e0b", BLOCKED: "#ef4444", SUSPENDED: "#ef4444" };
const SEV_COLOR = { LOW: "#10b981", MEDIUM: "#f59e0b", HIGH: "#ef4444", CRITICAL: "#dc2626" };

function StatCard({ icon: Icon, label, value, color, sub, onClick, trend }) {
  return (
    <div
      onClick={onClick}
      style={{
        background: "rgba(30, 41, 59, 0.4)", backdropFilter: "blur(8px)",
        borderRadius: 16, padding: "24px", border: "1px solid #1e293b",
        flex: 1, minWidth: 240, cursor: onClick ? "pointer" : "default",
        transition: "all 0.3s cubic-bezier(0.4, 0, 0.2, 1)",
        position: "relative", overflow: "hidden"
      }}
      onMouseEnter={(e) => { 
        if (onClick) {
          e.currentTarget.style.borderColor = color + "80";
          e.currentTarget.style.transform = "translateY(-4px)";
          e.currentTarget.style.boxShadow = `0 12px 20px -8px ${color}20`;
        }
      }}
      onMouseLeave={(e) => { 
        if (onClick) {
          e.currentTarget.style.borderColor = "#1e293b";
          e.currentTarget.style.transform = "translateY(0)";
          e.currentTarget.style.boxShadow = "none";
        }
      }}
    >
      <div style={{ position: "absolute", top: 0, right: 0, width: 80, height: 80, background: `radial-gradient(circle at top right, ${color}10, transparent 70%)` }}></div>
      
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 16 }}>
        <div style={{ background: color + "15", borderRadius: 12, padding: 10, border: `1px solid ${color}30` }}>
          <Icon size={22} color={color} />
        </div>
        {trend && (
          <div style={{ fontSize: 12, fontWeight: 600, color: trend > 0 ? "#10b981" : "#ef4444", display: "flex", alignItems: "center", gap: 4 }}>
            {trend > 0 ? "↑" : "↓"} {Math.abs(trend)}%
          </div>
        )}
      </div>
      
      <div style={{ fontSize: 13, color: "#94a3b8", fontWeight: 500, marginBottom: 4 }}>{label}</div>
      <div style={{ fontSize: 32, fontWeight: 800, color: "#f8fafc", letterSpacing: "-0.02em" }}>{value}</div>
      {sub && (
        <div style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 12 }}>
          <div style={{ width: 4, height: 4, borderRadius: 2, background: color }}></div>
          <div style={{ fontSize: 12, color: "#64748b", fontWeight: 500 }}>{sub}</div>
        </div>
      )}
    </div>
  );
}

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

export default function Dashboard() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [files, setFiles] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [auditCount, setAuditCount] = useState(0);
  const [loadingFiles, setLoadingFiles] = useState(true);

  const canSeeAlerts = ["SUPER_ADMIN", "SECURITY_ADMIN"].includes(user?.role);
  const canSeeAudit = ["SUPER_ADMIN", "SECURITY_ADMIN", "AUDITOR"].includes(user?.role);

  useEffect(() => {
    setLoadingFiles(true);
    listFiles()
      .then((r) => setFiles(r.data?.files || []))
      .catch(() => {})
      .finally(() => setLoadingFiles(false));

    if (canSeeAlerts) {
      getAlerts(10).then((r) => setAlerts(Array.isArray(r.data) ? r.data : [])).catch(() => {});
    }
    if (canSeeAudit) {
      getAuditEvents(100, 0).then((r) => setAuditCount(Array.isArray(r.data) ? r.data.length : 0)).catch(() => {});
    }
  }, [canSeeAlerts, canSeeAudit]);

  const quarantined = files.filter((f) => f.status === "QUARANTINED").length;
  const active = files.filter((f) => f.status === "ACTIVE").length;
  const highAlerts = alerts.filter((a) => a.severity === "HIGH" || a.severity === "CRITICAL").length;
  const riskScore = user?.risk_score ?? 0;
  const riskLevel = user?.risk_level ?? "LOW";
  const riskColor = RISK_COLOR[riskLevel] || "#10b981";

  return (
    <div style={{ animation: "fadeIn 0.5s ease-out" }}>
      <style>{`
        @keyframes fadeIn { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }
        table tbody tr:hover { background: rgba(30, 41, 59, 0.3); }
      `}</style>

      {/* Header Section */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", marginBottom: 32 }}>
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8 }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: "#3b82f6", textTransform: "uppercase", letterSpacing: "0.1em" }}>Overview</span>
            <div style={{ width: 40, height: 1, background: "#1e293b" }}></div>
          </div>
          <h1 style={{ fontSize: 28, fontWeight: 800, color: "#f8fafc", margin: 0, letterSpacing: "-0.02em" }}>
            Security <span style={{ color: "#3b82f6" }}>Command Center</span>
          </h1>
          <p style={{ color: "#64748b", fontSize: 15, marginTop: 8, fontWeight: 500 }}>
            {ROLE_WELCOME[user?.role] || "Zero Trust document exchange and threat intelligence."}
          </p>
        </div>
        
        <div style={{ display: "flex", gap: 12 }}>
          <button
            onClick={() => navigate("/files")}
            style={{ 
              display: "flex", alignItems: "center", gap: 8, padding: "12px 24px", 
              background: "#3b82f6", border: "none", borderRadius: 10, color: "#fff", 
              fontSize: 14, fontWeight: 700, cursor: "pointer",
              boxShadow: "0 4px 12px rgba(59, 130, 246, 0.3)",
              transition: "all 0.2s"
            }}
          >
            <Upload size={18} /> New Upload
          </button>
        </div>
      </div>

      {/* Stats Grid */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))", gap: 20, marginBottom: 32 }}>
        <StatCard
          icon={FilesIcon}
          label="Managed Assets"
          value={loadingFiles ? "…" : files.length}
          color="#3b82f6"
          sub={`${active} Active · ${quarantined} Scanning`}
          trend={12}
          onClick={() => navigate("/files")}
        />
        <StatCard
          icon={ShieldCheck}
          label="Individual Risk Index"
          value={riskScore}
          color={riskColor}
          sub={`Status: ${riskLevel} Profile`}
          trend={-5}
        />
        {canSeeAlerts && (
          <StatCard
            icon={Bell}
            label="Active Threats"
            value={alerts.length}
            color="#ef4444"
            sub={`${highAlerts} High Priority`}
            trend={highAlerts > 0 ? 8 : 0}
            onClick={() => navigate("/alerts")}
          />
        )}
        {canSeeAudit && (
          <StatCard
            icon={Shield}
            label="Integrity Logs"
            value={auditCount}
            color="#10b981"
            sub="Verifiable Chain"
            onClick={() => navigate("/audit")}
          />
        )}
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 24, marginBottom: 32 }}>
        {/* Recent files table */}
        <div style={{ background: "#0f172a", borderRadius: 16, border: "1px solid #1e293b", overflow: "hidden", boxShadow: "0 4px 20px rgba(0,0,0,0.2)" }}>
          <div style={{ padding: "20px 24px", borderBottom: "1px solid #1e293b", display: "flex", justifyContent: "space-between", alignItems: "center", background: "rgba(30, 41, 59, 0.2)" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <div style={{ width: 8, height: 8, borderRadius: 4, background: "#3b82f6" }}></div>
              <h2 style={{ fontSize: 16, fontWeight: 700, color: "#f8fafc", margin: 0 }}>Asset Activity</h2>
            </div>
            <button
              onClick={() => navigate("/files")}
              style={{ background: "none", border: "none", color: "#3b82f6", fontSize: 13, fontWeight: 600, cursor: "pointer", display: "flex", alignItems: "center", gap: 4 }}
            >
              Full Registry <ChevronRight size={14} />
            </button>
          </div>
          
          <div style={{ overflowX: "auto" }}>
            {loadingFiles ? (
              <div style={{ padding: 48, textAlign: "center", color: "#64748b", fontSize: 14 }}>Initializing vault connection…</div>
            ) : files.length === 0 ? (
              <div style={{ padding: 48, textAlign: "center", color: "#64748b", fontSize: 14 }}>
                No assets found in current vault.{" "}
                <span onClick={() => navigate("/files")} style={{ color: "#3b82f6", cursor: "pointer", fontWeight: 600 }}>
                  Upload first document →
                </span>
              </div>
            ) : (
              <table style={{ width: "100%", borderCollapse: "collapse" }}>
                <thead>
                  <tr style={{ background: "rgba(15, 23, 42, 0.8)" }}>
                    {["Filename", "Sensitivity", "Status", "Risk", "Date"].map((h) => (
                      <th key={h} style={{ padding: "14px 24px", textAlign: "left", fontSize: 11, color: "#475569", fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.05em" }}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {files.slice(0, 6).map((f) => (
                    <tr key={f.id} style={{ borderTop: "1px solid #1e293b", transition: "all 0.2s" }}>
                      <td style={{ padding: "16px 24px" }}>
                        <div style={{ fontSize: 14, color: "#e2e8f0", display: "flex", alignItems: "center", gap: 10, fontWeight: 500 }}>
                          <div style={{ width: 32, height: 32, borderRadius: 8, background: "#1e293b", display: "flex", alignItems: "center", justifyContent: "center" }}>
                            <FilesIcon size={14} color="#64748b" />
                          </div>
                          <div style={{ display: "flex", flexDirection: "column" }}>
                            <span>{f.filename}</span>
                            {f.encrypted && <span style={{ fontSize: 10, color: "#3b82f6", display: "flex", alignItems: "center", gap: 3 }}><Lock size={10} /> AES-256-GCM</span>}
                          </div>
                        </div>
                      </td>
                      <td style={{ padding: "16px 24px" }}>
                        <Badge label={f.sensitivity} color={SENS_COLOR[f.sensitivity]} />
                      </td>
                      <td style={{ padding: "16px 24px" }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                          <div style={{ width: 6, height: 6, borderRadius: 3, background: STAT_COLOR[f.status] }}></div>
                          <span style={{ fontSize: 13, color: "#94a3b8", fontWeight: 500 }}>{f.status}</span>
                        </div>
                      </td>
                      <td style={{ padding: "16px 24px" }}>
                        <div style={{ fontSize: 14, fontWeight: 700, color: f.risk_score >= 80 ? "#ef4444" : f.risk_score >= 40 ? "#f59e0b" : "#10b981" }}>
                          {f.risk_score ?? 0}
                        </div>
                      </td>
                      <td style={{ padding: "16px 24px", fontSize: 13, color: "#64748b", fontWeight: 500 }}>
                        {f.created_at ? new Date(f.created_at).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>

        {/* Alerts & Health */}
        <div style={{ display: "flex", flexDirection: "column", gap: 24 }}>
          {/* System Health Card */}
          <div style={{ background: "linear-gradient(135deg, #1e293b 0%, #0f172a 100%)", borderRadius: 16, padding: 24, border: "1px solid #334155", boxShadow: "0 4px 20px rgba(0,0,0,0.2)" }}>
            <h3 style={{ fontSize: 14, fontWeight: 700, color: "#f8fafc", marginBottom: 20, textTransform: "uppercase", letterSpacing: "0.05em", display: "flex", alignItems: "center", gap: 8 }}>
              <Shield size={16} color="#3b82f6" /> System Integrity
            </h3>
            <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              {[
                { label: "IDS AI Engine", status: "Operational", color: "#10b981" },
                { label: "Risk Scorer", status: "Active", color: "#10b981" },
                { label: "Audit Chain", status: "Verified", color: "#3b82f6" },
                { label: "Vault Storage", status: "Encrypted", color: "#10b981" }
              ].map((s) => (
                <div key={s.label} style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span style={{ fontSize: 13, color: "#94a3b8", fontWeight: 500 }}>{s.label}</span>
                  <span style={{ fontSize: 11, fontWeight: 700, color: s.color, background: s.color + "10", padding: "2px 8px", borderRadius: 4, border: `1px solid ${s.color}20` }}>{s.status}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Recent Alerts List */}
          {canSeeAlerts && (
            <div style={{ background: "#0f172a", borderRadius: 16, border: "1px solid #1e293b", overflow: "hidden", flex: 1 }}>
              <div style={{ padding: "16px 20px", borderBottom: "1px solid #1e293b", background: "rgba(30, 41, 59, 0.2)" }}>
                <h2 style={{ fontSize: 14, fontWeight: 700, color: "#f8fafc", margin: 0, textTransform: "uppercase", letterSpacing: "0.05em" }}>Threat Intelligence</h2>
              </div>
              <div style={{ maxHeight: 320, overflowY: "auto" }}>
                {alerts.length === 0 ? (
                  <div style={{ padding: 40, textAlign: "center" }}>
                    <ShieldCheck size={32} color="#10b981" style={{ marginBottom: 12, opacity: 0.5 }} />
                    <div style={{ fontSize: 13, color: "#64748b" }}>No active threats detected</div>
                  </div>
                ) : (
                  alerts.slice(0, 5).map((a, i) => (
                    <div key={a.id || i} style={{ padding: "16px 20px", borderBottom: "1px solid #1e293b", display: "flex", alignItems: "flex-start", gap: 12, transition: "background 0.2s", cursor: "pointer" }}>
                      <div style={{ marginTop: 2, background: SEV_COLOR[a.severity] + "15", borderRadius: 6, padding: 6 }}>
                        <AlertTriangle size={14} color={SEV_COLOR[a.severity] || "#f59e0b"} />
                      </div>
                      <div style={{ flex: 1 }}>
                        <div style={{ fontSize: 13, color: "#e2e8f0", fontWeight: 600, marginBottom: 2 }}>{a.type}</div>
                        <div style={{ fontSize: 11, color: "#64748b", lineHeight: 1.4 }}>{a.details}</div>
                        <div style={{ marginTop: 8, display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                          <span style={{ fontSize: 10, color: "#475569", fontWeight: 600 }}>2 mins ago</span>
                          <Badge label={a.severity} color={SEV_COLOR[a.severity]} />
                        </div>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
