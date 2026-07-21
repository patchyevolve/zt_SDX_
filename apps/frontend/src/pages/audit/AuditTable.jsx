import React from "react";
import styles from "./styles.module.css";
import { ACTION_COLOR, Badge } from "./shared";

function EventRow({ e, i, isOpen, onToggle }) {
  return (
    <>
      <tr onClick={onToggle} className={styles.tr} style={{ background: isOpen ? "rgba(30, 41, 59, 0.2)" : "transparent" }}>
        <td className={styles.td}><Badge label={e.action} color={ACTION_COLOR[e.action]} /></td>
        <td className={styles.td} style={{ fontSize: 13, color: "#e2e8f0", fontWeight: 600, fontFamily: "monospace" }}>
          {e.actor === "anonymous" ? <span style={{ color: "#475569" }}>ANONYMOUS</span> : e.actor?.slice(0, 12) + "..."}
        </td>
        <td className={styles.td} style={{ fontSize: 13, color: "#94a3b8", fontFamily: "monospace" }}>{e.resource?.slice(0, 12)}...</td>
        <td className={styles.td} style={{ fontSize: 13, color: "#64748b", fontWeight: 500 }}>{e.ip}</td>
        <td className={styles.td}>
          <div style={{ fontSize: 11, color: "#475569", fontFamily: "monospace", display: "flex", alignItems: "center", gap: 6 }}>
            <code style={{ background: "rgba(30, 41, 59, 0.5)", padding: "2px 6px", borderRadius: 4 }}>{e.hash?.slice(0, 12)}...</code>
          </div>
        </td>
        <td className={styles.td} style={{ fontSize: 12, color: "#64748b", fontWeight: 500 }}>
          {e.created_at ? new Date(e.created_at).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : "—"}
        </td>
      </tr>
      {isOpen && (
        <tr className={styles.expandedRow}>
          <td colSpan={6} style={{ padding: "0 24px 24px 24px" }}>
            <div className={styles.expandedContent}>
              <div className={styles.detailGrid}>
                {[
                  { label: "Global Event ID", value: e.id },
                  { label: "Execution Result", value: e.result, color: e.result === "ALLOWED" ? "#10b981" : e.result === "MFA_REQUIRED" ? "#f59e0b" : "#ef4444" },
                  { label: "Full Actor Identity", value: e.actor },
                  { label: "Target Resource Path", value: e.resource },
                  { label: "Source Vector (IP)", value: e.ip },
                  { label: "SHA-256 Hash Block", value: e.hash },
                ].map((detail) => (
                  <div key={detail.label}>
                    <div className={styles.detailLabel}>{detail.label}</div>
                    <div className={styles.detailValue} style={{ color: detail.color || "#e2e8f0" }}>{detail.value || "N/A"}</div>
                  </div>
                ))}
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

export default function AuditTable({ events, loading, expanded, onToggleExpand, children }) {
  if (loading) return <div className={styles.loading}>Decrypting audit chain nodes...</div>;
  if (events.length === 0) return <div className={styles.empty}>No matching records found in the audit chain.</div>;

  return (
    <div className={styles.tableWrap}>
      <table className={styles.table}>
        <thead>
          <tr style={{ background: "rgba(15, 23, 42, 0.8)" }}>
            {["Action Vector", "Actor", "Resource ID", "Source IP", "Cryptographic Hash", "Timestamp"].map((h) => (
              <th key={h} className={styles.th}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {events.map((e, i) => (
            <EventRow key={e.id || i} e={e} i={i} isOpen={expanded === (e.id || i)} onToggle={() => onToggleExpand(expanded === (e.id || i) ? null : (e.id || i))} />
          ))}
        </tbody>
      </table>
      {children}
    </div>
  );
}
