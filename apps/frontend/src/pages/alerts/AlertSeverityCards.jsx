import React from "react";
import styles from "./styles.module.css";
import { SEV_COLOR } from "./shared";

export default function AlertSeverityCards({ counts, filter, onFilterChange }) {
  return (
    <div className={styles.sevGrid}>
      {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((sev) => {
        const active = filter === sev;
        return (
          <div key={sev} onClick={() => onFilterChange(active ? "ALL" : sev)}
            style={{
              padding: "20px", borderRadius: 16, cursor: "pointer",
              background: active ? SEV_COLOR[sev] + "10" : "rgba(30, 41, 59, 0.4)",
              border: `1px solid ${active ? SEV_COLOR[sev] + "60" : "#1e293b"}`,
              transition: "all 0.2s cubic-bezier(0.4, 0, 0.2, 1)",
              position: "relative", overflow: "hidden"
            }}>
            <div style={{ position: "absolute", top: 0, right: 0, width: 60, height: 60, background: `radial-gradient(circle at top right, ${SEV_COLOR[sev]}10, transparent 70%)` }} />
            <div style={{ fontSize: 28, fontWeight: 800, color: SEV_COLOR[sev], marginBottom: 4 }}>{counts[sev] || 0}</div>
            <div style={{ fontSize: 12, color: "#64748b", fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.05em" }}>{sev}</div>
          </div>
        );
      })}
    </div>
  );
}
