import React from "react";
import { RefreshCw } from "lucide-react";
import styles from "./styles.module.css";
import { Badge } from "./shared";

export default function AdminSharesTab({ shares, listLoading, onRevokeShare, onSync }) {
  return (
    <div className={styles.tableWrap}>
      <div style={{ padding: "20px 24px", borderBottom: "1px solid #1e293b", display: "flex", justifyContent: "space-between", alignItems: "center", background: "rgba(30, 41, 59, 0.2)" }}>
        <h2 style={{ fontSize: 16, fontWeight: 700, color: "#f8fafc", margin: 0 }}>Active Perimeter Shares ({shares.length})</h2>
        <button onClick={onSync} style={{ background: "none", border: "1px solid #1e293b", borderRadius: 10, color: "#94a3b8", padding: "8px 16px", cursor: "pointer", fontSize: 13, display: "flex", alignItems: "center", gap: 8, fontWeight: 600 }}>
          <RefreshCw size={14} /> Sync Shares
        </button>
      </div>
      <div style={{ overflowX: "auto" }}>
        {listLoading ? <div className={styles.loading}>Fetching external access vectors...</div> :
          shares.length === 0 ? <div className={styles.loading}>No active data shares in this organization.</div> : (
            <table className={styles.table}>
              <thead>
                <tr style={{ background: "rgba(15, 23, 42, 0.8)" }}>
                  {["Recipient Identity", "Status", "Quota Left", "Watermark", "Expiry Vector", "Created", "Actions"].map((h) => (
                    <th key={h} className={styles.th}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {shares.map((s) => {
                  const expired = s.expiry && new Date(s.expiry) < new Date();
                  const statusColor = { ACTIVE: "#10b981", EXHAUSTED: "#f59e0b", EXPIRED: "#ef4444", REVOKED: "#ef4444" }[s.status] || "#64748b";
                  const canRevoke = s.status === "ACTIVE" && !expired;
                  return (
                    <tr key={s.id} className={styles.tr}>
                      <td className={styles.td}>
                        <div style={{ fontSize: 14, color: "#f8fafc", fontWeight: 600 }}>{s.recipient || "Public Access"}</div>
                        <div style={{ fontSize: 11, color: "#475569", marginTop: 2, fontFamily: "monospace" }}>{s.id.slice(0, 18)}...</div>
                      </td>
                      <td className={styles.td}><Badge label={expired ? "EXPIRED" : s.status} color={expired ? "#ef4444" : statusColor} /></td>
                      <td style={{ padding: "16px 24px", fontSize: 14, color: "#f8fafc", fontWeight: 800 }}>{s.downloads_left}</td>
                      <td className={styles.td}>
                        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                          <div style={{ width: 6, height: 6, borderRadius: 3, background: s.watermark ? "#10b981" : "#334155" }}></div>
                          <span style={{ fontSize: 12, fontWeight: 700, color: s.watermark ? "#10b981" : "#475569" }}>{s.watermark ? "ENABLED" : "DISABLED"}</span>
                        </div>
                      </td>
                      <td style={{ padding: "16px 24px", fontSize: 13, color: expired ? "#ef4444" : "#64748b", fontWeight: 500 }}>
                        {s.expiry ? new Date(s.expiry).toLocaleString() : "Permanent"}
                      </td>
                      <td style={{ padding: "16px 24px", fontSize: 13, color: "#64748b", fontWeight: 500 }}>
                        {s.created_at ? new Date(s.created_at).toLocaleDateString() : "—"}
                      </td>
                      <td className={styles.td}>
                        {canRevoke && (
                          <button onClick={() => onRevokeShare(s.id)} style={{ background: "rgba(239, 68, 68, 0.1)", border: "1px solid rgba(239, 68, 68, 0.2)", borderRadius: 8, padding: "6px 12px", cursor: "pointer", color: "#f87171", fontSize: 11, fontWeight: 700 }}
                            onMouseEnter={(e) => e.currentTarget.style.background = "rgba(239, 68, 68, 0.2)"}
                            onMouseLeave={(e) => e.currentTarget.style.background = "rgba(239, 68, 68, 0.1)"}>
                            Revoke
                          </button>
                        )}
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
