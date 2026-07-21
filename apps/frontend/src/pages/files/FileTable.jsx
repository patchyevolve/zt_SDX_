import React from "react";
import { AlertCircle, Files as FilesIcon, Lock, Download, Share2, Trash2, RefreshCw } from "lucide-react";
import styles from "./styles.module.css";
import { STAT_COLOR, SENS_COLOR, Badge, IconBtn, formatSize } from "./shared";

export default function FileTable({ files, loading, loadError, isScanning, onRetry, onDownload, onOpenShare, onDelete }) {
  if (loading) return <div className={styles.tableWrap}><div className={styles.loading}>Establishing secure connection to asset vault...</div></div>;
  if (loadError) return (
    <div className={styles.tableWrap}>
      <div style={{ padding: 64, textAlign: "center" }}>
        <AlertCircle size={48} color="#ef4444" style={{ marginBottom: 16, opacity: 0.5 }} />
        <div style={{ color: "#fca5a5", fontSize: 15, fontWeight: 500, marginBottom: 12 }}>{loadError}</div>
        <button onClick={onRetry} style={{ padding: "8px 20px", background: "#1d3a5f", border: "1px solid #3b82f6", borderRadius: 8, color: "#93c5fd", fontSize: 13, cursor: "pointer" }}>Retry</button>
      </div>
    </div>
  );
  if (files.length === 0) return <div className={styles.tableWrap}><div className={styles.empty}>No files registered in this organization.</div></div>;

  return (
    <div className={styles.tableWrap}>
      <div style={{ overflowX: "auto" }}>
        <table className={styles.table}>
          <thead>
            <tr style={{ background: "rgba(15, 23, 42, 0.8)" }}>
              {["Document Name", "Sensitivity", "Owner / Org", "Status", "Size", "Risk", "Actions"].map((h) => (
                <th key={h} className={styles.th}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {files.map((f) => (
              <tr key={f.id} className={styles.tr}>
                <td className={styles.td}>
                  <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                    <div style={{ width: 36, height: 36, borderRadius: 10, background: "#1e293b", display: "flex", alignItems: "center", justifyContent: "center" }}>
                      <FilesIcon size={16} color="#3b82f6" />
                    </div>
                    <div style={{ display: "flex", flexDirection: "column" }}>
                      <span style={{ fontSize: 14, color: "#f8fafc", fontWeight: 600 }}>{f.filename}</span>
                      {f.encrypted && <span style={{ fontSize: 10, color: "#3b82f6", display: "flex", alignItems: "center", gap: 3, fontWeight: 700, marginTop: 2 }}><Lock size={10} /> AES-256-GCM SECURED</span>}
                    </div>
                  </div>
                </td>
                <td className={styles.td}><Badge label={f.sensitivity} color={SENS_COLOR[f.sensitivity]} /></td>
                <td className={styles.td}>
                  <div style={{ fontSize: 13, color: "#e2e8f0", fontWeight: 500 }}>{f.owner_id?.split("-")[0] || "Vault Admin"}</div>
                  <div style={{ fontSize: 11, color: "#475569", marginTop: 2 }}>{f.org_id?.split("-")[0] || "Core Infra"}</div>
                </td>
                <td className={styles.td}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <div style={{ width: 8, height: 8, borderRadius: 4, background: STAT_COLOR[f.status], boxShadow: `0 0 10px ${STAT_COLOR[f.status]}40` }} />
                    <span style={{ fontSize: 13, color: "#94a3b8", fontWeight: 500 }}>{f.status}</span>
                  </div>
                </td>
                <td style={{ ...{ padding: "16px 24px" }, fontSize: 13, color: "#64748b", fontWeight: 500 }}>{formatSize(f.size)}</td>
                <td className={styles.td}>
                  <div style={{ fontSize: 14, fontWeight: 800, color: f.risk_score >= 80 ? "#ef4444" : f.risk_score >= 40 ? "#f59e0b" : "#10b981" }}>
                    {f.risk_score ?? 0}
                  </div>
                </td>
                <td className={styles.td}>
                  <div style={{ display: "flex", gap: 8 }}>
                    <IconBtn icon={Download} color="#3b82f6" title="Secure Download" onClick={() => onDownload(f.id, f.filename)} disabled={f.status === "QUARANTINED"} />
                    <IconBtn icon={Share2} color="#8b5cf6" title="Generate Share" onClick={() => onOpenShare(f)} disabled={f.status === "QUARANTINED"} />
                    <IconBtn icon={Trash2} color="#ef4444" title="Revoke & Delete" onClick={() => onDelete(f)} />
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
