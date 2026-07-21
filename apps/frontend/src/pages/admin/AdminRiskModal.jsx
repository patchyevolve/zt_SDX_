import React from "react";
import { ShieldAlert, X } from "lucide-react";
import styles from "./styles.module.css";
import { RISK_COLOR, Badge } from "./shared";

export default function AdminRiskModal({ riskDetail, riskDetailLoading, onClose }) {
  if (!riskDetail) return null;
  return (
    <div className={styles.modalOverlay}>
      <div className={styles.modalCard}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 24 }}>
          <h3 style={{ fontSize: 18, fontWeight: 800, color: "#f8fafc", margin: 0, display: "flex", alignItems: "center", gap: 10 }}>
            <ShieldAlert size={20} color="#f59e0b" /> Forensic Risk Profile
          </h3>
          <button onClick={onClose} style={{ background: "rgba(30, 41, 59, 0.5)", border: "none", color: "#64748b", cursor: "pointer", width: 32, height: 32, borderRadius: 16, display: "flex", alignItems: "center", justifyContent: "center" }}>
            <X size={18} />
          </button>
        </div>

        {riskDetailLoading ? (
          <div style={{ padding: 48, textAlign: "center", color: "#64748b" }}>Analyzing profile vectors...</div>
        ) : riskDetail.error ? (
          <div style={{ color: "#ef4444", fontSize: 14, padding: 20, background: "rgba(239, 68, 68, 0.1)", borderRadius: 12, border: "1px solid rgba(239, 68, 68, 0.2)" }}>{riskDetail.error}</div>
        ) : (
          <>
            <div style={{ marginBottom: 24 }}>
              <div className={styles.microLabel} style={{ marginBottom: 6 }}>Identity Principal</div>
              <code style={{ fontSize: 13, color: "#3b82f6", background: "rgba(59, 130, 246, 0.05)", padding: "4px 8px", borderRadius: 6, display: "block" }}>{riskDetail.user_id}</code>
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 20, marginBottom: 24 }}>
              <div className={styles.modalCardSub}>
                <div style={{ fontSize: 36, fontWeight: 800, color: RISK_COLOR[riskDetail.risk_level] || "#64748b", letterSpacing: "-0.02em" }}>
                  {Math.round(riskDetail.risk_score || 0)}
                </div>
                <div style={{ fontSize: 11, color: "#475569", fontWeight: 700, textTransform: "uppercase", marginTop: 4 }}>Risk Index</div>
              </div>
              <div className={styles.modalCardSub}>
                <div style={{ fontSize: 16, fontWeight: 800, color: RISK_COLOR[riskDetail.risk_level] || "#64748b", textTransform: "uppercase", letterSpacing: "0.05em", marginTop: 12 }}>
                  {riskDetail.risk_level || "UNCERTAIN"}
                </div>
                <div style={{ fontSize: 11, color: "#475569", fontWeight: 700, textTransform: "uppercase", marginTop: 8 }}>Threat Level</div>
              </div>
            </div>

            <div style={{ background: "#0b1120", borderRadius: 16, padding: 20, marginBottom: 24, border: "1px solid #1e293b" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
                <span style={{ fontSize: 13, color: "#94a3b8", fontWeight: 600 }}>Policy Decision</span>
                <Badge label={riskDetail.recommended_action}
                  color={{ ALLOW: "#10b981", LOG: "#3b82f6", MFA_REQUIRED: "#f59e0b", DENY: "#ef4444" }[riskDetail.recommended_action] || "#64748b"} />
              </div>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span style={{ fontSize: 13, color: "#94a3b8", fontWeight: 600 }}>Telemetry Events</span>
                <span style={{ fontSize: 14, color: "#f8fafc", fontWeight: 800 }}>{riskDetail.score_count || 0}</span>
              </div>
            </div>

            <div style={{ marginBottom: 8 }}>
              <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11, color: "#475569", fontWeight: 700, textTransform: "uppercase", marginBottom: 8 }}>
                <span>Trust Gradient</span>
                <span>{Math.round(riskDetail.risk_score || 0)}/100</span>
              </div>
              <div style={{ width: "100%", height: 10, background: "#0b1120", borderRadius: 99, overflow: "hidden", border: "1px solid #1e293b" }}>
                <div style={{ width: `${Math.min(riskDetail.risk_score || 0, 100)}%`, height: "100%", background: `linear-gradient(90deg, #10b981, ${RISK_COLOR[riskDetail.risk_level] || "#64748b"})`, borderRadius: 99, transition: "width 1s cubic-bezier(0.4, 0, 0.2, 1)" }} />
              </div>
            </div>
          </>
        )}

        <button onClick={onClose}
          style={{ width: "100%", marginTop: 32, padding: "14px", background: "#3b82f6", border: "none", borderRadius: 12, color: "#fff", fontWeight: 800, fontSize: 14, cursor: "pointer", boxShadow: "0 4px 12px rgba(59, 130, 246, 0.3)", transition: "all 0.2s" }}
          onMouseEnter={(e) => e.currentTarget.style.transform = "translateY(-2px)"}
          onMouseLeave={(e) => e.currentTarget.style.transform = "translateY(0)"}>
          Close Profile
        </button>
      </div>
    </div>
  );
}
