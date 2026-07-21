import React from "react";
import { RefreshCw } from "lucide-react";
import styles from "./styles.module.css";
import { ROLE_COLOR, STATUS_COLOR, RISK_COLOR, Badge } from "./shared";

export default function AdminAccountsTab({ accounts, riskProfiles, listLoading, onViewRisk, onSync }) {
  const profileByUser = {};
  (riskProfiles || []).forEach((p) => { profileByUser[p.user_id] = p; });

  return (
    <div className={styles.tableWrap}>
      <div style={{ padding: "20px 24px", borderBottom: "1px solid #1e293b", display: "flex", justifyContent: "space-between", alignItems: "center", background: "rgba(30, 41, 59, 0.2)" }}>
        <h2 style={{ fontSize: 16, fontWeight: 700, color: "#f8fafc", margin: 0 }}>Identity Registry ({accounts.length})</h2>
        <button onClick={onSync} style={{ background: "none", border: "1px solid #1e293b", borderRadius: 10, color: "#94a3b8", padding: "8px 16px", cursor: "pointer", fontSize: 13, display: "flex", alignItems: "center", gap: 8, fontWeight: 600 }}>
          <RefreshCw size={14} /> Sync Identities
        </button>
      </div>
      <div style={{ overflowX: "auto" }}>
        {listLoading ? <div className={styles.loading}>Establishing identity provider connection...</div> :
          accounts.length === 0 ? <div className={styles.loading}>No active identities found in this tenant.</div> : (
            <table className={styles.table}>
              <thead>
                <tr style={{ background: "rgba(15, 23, 42, 0.8)" }}>
                  {["Email Identity", "Access Role", "Department", "Status", "Live Risk", "Clearance", "Actions"].map((h) => (
                    <th key={h} className={styles.th}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {accounts.map((a) => {
                  const prof = profileByUser[a.id];
                  const riskScore = prof?.risk_score ?? a.risk_score ?? 0;
                  const riskLevel = prof?.risk_level || "LOW";
                  return (
                    <tr key={a.id} className={styles.tr}>
                      <td className={styles.td}>
                        <div style={{ fontSize: 14, color: "#f8fafc", fontWeight: 600 }}>{a.email}</div>
                        <div style={{ fontSize: 11, color: "#475569", marginTop: 2, fontFamily: "monospace" }}>{a.id.slice(0, 18)}...</div>
                      </td>
                      <td className={styles.td}><Badge label={a.role} color={ROLE_COLOR[a.role]} /></td>
                      <td style={{ padding: "16px 24px", fontSize: 13, color: "#94a3b8", fontWeight: 500 }}>{a.department || "General"}</td>
                      <td className={styles.td}><Badge label={a.status} color={STATUS_COLOR[a.status]} /></td>
                      <td className={styles.td}>
                        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                          <div style={{ width: 60, height: 4, background: "#1e293b", borderRadius: 99, overflow: "hidden" }}>
                            <div style={{ width: `${Math.min(riskScore, 100)}%`, height: "100%", background: (riskScore || 0) >= 60 ? "#ef4444" : (riskScore || 0) >= 30 ? "#f59e0b" : "#10b981", borderRadius: 99 }} />
                          </div>
                          <span style={{ fontSize: 14, fontWeight: 800, color: (riskScore || 0) >= 60 ? "#ef4444" : (riskScore || 0) >= 30 ? "#f59e0b" : "#10b981" }}>{riskScore}</span>
                        </div>
                      </td>
                      <td style={{ padding: "16px 24px", fontSize: 13, color: "#64748b", fontWeight: 700 }}>{a.clearance_level}</td>
                      <td className={styles.td}>
                        <button onClick={() => onViewRisk(a.id)} style={{ background: "rgba(59, 130, 246, 0.1)", border: "1px solid rgba(59, 130, 246, 0.2)", borderRadius: 8, padding: "6px 12px", cursor: "pointer", color: "#3b82f6", fontSize: 11, fontWeight: 700 }}
                          onMouseEnter={(e) => e.currentTarget.style.background = "rgba(59, 130, 246, 0.2)"}
                          onMouseLeave={(e) => e.currentTarget.style.background = "rgba(59, 130, 246, 0.1)"}>
                          Profile
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
      </div>
    </div>
  );
}
