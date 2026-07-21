import React from "react";
import { Shield, ShieldCheck, AlertTriangle } from "lucide-react";
import { SEV_COLOR, Badge, timeAgo } from "./shared";
import styles from "./styles.module.css";

export default function DashboardSidePanel({ alerts, canSeeAlerts }) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 24 }}>
      <div style={{
        background: "linear-gradient(135deg, #1e293b 0%, #0f172a 100%)", borderRadius: 16,
        padding: 24, border: "1px solid #334155", boxShadow: "0 4px 20px rgba(0,0,0,0.2)"
      }}>
        <h3 style={{ fontSize: 14, fontWeight: 700, color: "#f8fafc", marginBottom: 20, textTransform: "uppercase", letterSpacing: "0.05em", display: "flex", alignItems: "center", gap: 8 }}>
          <Shield size={16} color="#3b82f6" /> System Integrity
        </h3>
        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          {[
            { label: "IDS AI Engine", status: "Operational", color: "#10b981" },
            { label: "Risk Scorer", status: "Active", color: "#10b981" },
            { label: "Audit Chain", status: "Verified", color: "#3b82f6" },
            { label: "Vault Storage", status: "Encrypted", color: "#10b981" },
          ].map((s) => (
            <div key={s.label} style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span style={{ fontSize: 13, color: "#94a3b8", fontWeight: 500 }}>{s.label}</span>
              <span style={{ fontSize: 11, fontWeight: 700, color: s.color, background: s.color + "10", padding: "2px 8px", borderRadius: 4, border: `1px solid ${s.color}20` }}>{s.status}</span>
            </div>
          ))}
        </div>
      </div>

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
                      <span style={{ fontSize: 10, color: "#475569", fontWeight: 600 }}>{timeAgo(a.created_at)}</span>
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
  );
}
