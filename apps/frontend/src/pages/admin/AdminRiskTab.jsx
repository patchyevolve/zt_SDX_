import React from "react";
import { RefreshCw } from "lucide-react";
import styles from "./styles.module.css";
import { RISK_COLOR, Badge } from "./shared";

export default function AdminRiskTab({ riskProfiles, listLoading, onViewRisk, onSync }) {
  return (
    <div className={styles.tableWrap}>
      <div style={{ padding: "20px 24px", borderBottom: "1px solid #1e293b", display: "flex", justifyContent: "space-between", alignItems: "center", background: "rgba(30, 41, 59, 0.2)" }}>
        <h2 style={{ fontSize: 16, fontWeight: 700, color: "#f8fafc", margin: 0 }}>Behavioral Risk Index ({riskProfiles.length})</h2>
        <button onClick={onSync} style={{ background: "none", border: "1px solid #1e293b", borderRadius: 10, color: "#94a3b8", padding: "8px 16px", cursor: "pointer", fontSize: 13, display: "flex", alignItems: "center", gap: 8, fontWeight: 600 }}>
          <RefreshCw size={14} /> Refresh Index
        </button>
      </div>
      <div style={{ overflowX: "auto" }}>
        {listLoading ? <div className={styles.loading}>Analyzing behavioral telemetry...</div> :
          riskProfiles.length === 0 ? (
            <div className={styles.loading}>Risk engine initializing. No active profiles detected.</div>
          ) : (
            <table className={styles.table}>
              <thead>
                <tr style={{ background: "rgba(15, 23, 42, 0.8)" }}>
                  {["Identity ID", "Magnitude Score", "Threat Level", "System Recommendation", "Events Scored", "Actions"].map((h) => (
                    <th key={h} className={styles.th}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {riskProfiles.map((p, i) => (
                  <tr key={i} className={styles.tr}>
                    <td style={{ padding: "16px 24px", fontSize: 13, color: "#94a3b8", fontFamily: "monospace" }}>{p.user_id?.slice(0, 24)}...</td>
                    <td className={styles.td}>
                      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                        <div style={{ width: 80, height: 6, background: "#1e293b", borderRadius: 99, overflow: "hidden" }}>
                          <div style={{ width: `${Math.min(p.risk_score, 100)}%`, height: "100%", background: RISK_COLOR[p.risk_level] || "#64748b", borderRadius: 99 }} />
                        </div>
                        <span style={{ fontSize: 14, fontWeight: 800, color: RISK_COLOR[p.risk_level] || "#64748b" }}>{Math.round(p.risk_score)}</span>
                      </div>
                    </td>
                    <td className={styles.td}><Badge label={p.risk_level} color={RISK_COLOR[p.risk_level]} /></td>
                    <td className={styles.td}>
                      <Badge label={p.recommended_action}
                        color={{ ALLOW: "#10b981", LOG: "#3b82f6", MFA_REQUIRED: "#f59e0b", DENY: "#ef4444" }[p.recommended_action] || "#64748b"} />
                    </td>
                    <td style={{ padding: "16px 24px", fontSize: 14, color: "#f8fafc", fontWeight: 800 }}>{p.score_count}</td>
                    <td className={styles.td}>
                      <button onClick={() => onViewRisk(p.user_id)} style={{ background: "rgba(59, 130, 246, 0.1)", border: "1px solid rgba(59, 130, 246, 0.2)", borderRadius: 8, padding: "6px 12px", cursor: "pointer", color: "#3b82f6", fontSize: 11, fontWeight: 700 }}>Details</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
      </div>
    </div>
  );
}
