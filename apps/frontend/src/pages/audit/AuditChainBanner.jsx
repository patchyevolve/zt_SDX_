import React from "react";
import { Shield, CheckCircle, XCircle } from "lucide-react";
import styles from "./styles.module.css";

export default function AuditChainBanner({ chain }) {
  if (!chain) return null;
  const valid = chain.valid;
  return (
    <div style={{
      background: valid ? "rgba(16, 185, 129, 0.05)" : "rgba(239, 68, 68, 0.05)",
      border: `1px solid ${valid ? "#10b98140" : "#ef444440"}`,
      borderRadius: 16, padding: "20px 24px", marginBottom: 32,
      display: "flex", alignItems: "center", gap: 20,
      boxShadow: valid ? "0 0 20px rgba(16, 185, 129, 0.1)" : "0 0 20px rgba(239, 68, 68, 0.1)",
      position: "relative", overflow: "hidden"
    }}>
      <div style={{ position: "absolute", top: 0, right: 0, width: 100, height: "100%", background: `linear-gradient(90deg, transparent, ${valid ? "#10b98105" : "#ef444405"})` }} />
      <div style={{ width: 48, height: 48, borderRadius: 12, background: valid ? "#10b981" : "#ef4444", display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0, boxShadow: `0 0 15px ${valid ? "#10b98140" : "#ef444440"}` }}>
        {valid ? <Shield size={24} color="#fff" /> : <XCircle size={24} color="#fff" />}
      </div>
      <div style={{ flex: 1 }}>
        <div style={{ fontSize: 16, fontWeight: 800, color: valid ? "#10b981" : "#ef4444", display: "flex", alignItems: "center", gap: 8 }}>
          {valid ? "FORENSIC INTEGRITY VERIFIED" : "CRITICAL: AUDIT CHAIN COMPROMISED"}
          {valid && <CheckCircle size={16} />}
        </div>
        <div style={{ fontSize: 13, color: "#64748b", marginTop: 4, fontWeight: 500, display: "flex", gap: 16 }}>
          <span>Sequence: <code style={{ color: "#94a3b8" }}>{chain.first_hash?.slice(0, 8)}</code> ... <code style={{ color: "#94a3b8" }}>{chain.last_hash?.slice(0, 8)}</code></span>
          <span>·</span>
          <span>Total Nodes: <span style={{ color: "#e2e8f0", fontWeight: 700 }}>{chain.total_logs}</span></span>
        </div>
        {chain.error && <div style={{ fontSize: 12, color: "#ef4444", marginTop: 8, fontWeight: 600 }}>Error Details: {chain.error}</div>}
      </div>
      <div style={{ textAlign: "right", display: "flex", flexDirection: "column", gap: 4 }}>
        <span style={{ fontSize: 10, fontWeight: 800, color: "#475569", textTransform: "uppercase", letterSpacing: "0.05em" }}>Last Verification</span>
        <span style={{ fontSize: 12, fontWeight: 700, color: "#94a3b8" }}>{new Date().toLocaleTimeString()}</span>
      </div>
    </div>
  );
}
