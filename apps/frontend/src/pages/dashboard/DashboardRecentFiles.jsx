import React from "react";
import { Files as FilesIcon, Lock, ChevronRight } from "lucide-react";
import styles from "./styles.module.css";
import { SENS_COLOR, STAT_COLOR, Badge } from "./shared";

export default function DashboardRecentFiles({ files, loadingFiles, onNavigate }) {
  return (
    <div className={styles.recentSection}>
      <div className={styles.recentSectionTitle}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <h2>Asset Activity</h2>
          <button onClick={() => onNavigate("/files")} style={{ display: "flex", alignItems: "center", gap: 6, background: "none", border: "none", color: "#3b82f6", fontSize: 13, fontWeight: 600, cursor: "pointer" }}>
            Full Registry <ChevronRight size={14} />
          </button>
        </div>
        <p>Recently modified assets in your protected vault</p>
      </div>
      {loadingFiles ? (
        <div className={styles.loadingWrap}>
          <div className={styles.loadingText}>Initializing vault connection…</div>
        </div>
      ) : files.length === 0 ? (
        <div className={styles.emptyWrap}>
          <div className={styles.emptyDivider} />
          <div className={styles.emptyText}>No assets found in current vault.</div>
        </div>
      ) : (
        <div style={{ overflowX: "auto" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", borderStyle: "hidden" }}>
            <thead>
              <tr style={{ background: "rgba(15, 23, 42, 0.8)" }}>
                {["Filename", "Sensitivity", "Status", "Risk", "Date"].map((h) => (
                  <th key={h} style={{ padding: "12px 24px", fontSize: 10, fontWeight: 800, color: "#475569", textTransform: "uppercase", letterSpacing: "0.05em", textAlign: "left" }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {files.slice(0, 6).map((f) => (
                <tr key={f.id} style={{ borderTop: "1px solid #1e293b", transition: "background 0.15s" }}>
                  <td style={{ padding: "14px 24px" }}>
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
                  <td style={{ padding: "14px 24px" }}><Badge label={f.sensitivity} color={SENS_COLOR[f.sensitivity]} /></td>
                  <td style={{ padding: "14px 24px" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                      <div style={{ width: 6, height: 6, borderRadius: 3, background: STAT_COLOR[f.status] }} />
                      <span style={{ fontSize: 13, color: "#94a3b8", fontWeight: 500 }}>{f.status}</span>
                    </div>
                  </td>
                  <td style={{ padding: "14px 24px" }}>
                    <div style={{ fontSize: 14, fontWeight: 700, color: f.risk_score >= 80 ? "#ef4444" : f.risk_score >= 40 ? "#f59e0b" : "#10b981" }}>
                      {f.risk_score ?? 0}
                    </div>
                  </td>
                  <td style={{ padding: "14px 24px", fontSize: 13, color: "#64748b", fontWeight: 500 }}>
                    {f.created_at ? new Date(f.created_at).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
