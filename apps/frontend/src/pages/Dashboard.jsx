import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { listFiles } from "../api/files";
import { getAlerts, getAuditEvents } from "../api/admin";
import { Upload } from "lucide-react";
import styles from "./dashboard/styles.module.css";
import { ROLE_WELCOME, RISK_COLOR } from "./dashboard/shared";
import DashboardStats from "./dashboard/DashboardStats";
import DashboardRecentFiles from "./dashboard/DashboardRecentFiles";
import DashboardSidePanel from "./dashboard/DashboardSidePanel";

export default function Dashboard() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [files, setFiles] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [auditCount, setAuditCount] = useState(0);
  const [loadingFiles, setLoadingFiles] = useState(true);

  const canSeeAlerts = ["SUPER_ADMIN", "SECURITY_ADMIN"].includes(user?.role);
  const canSeeAudit = ["SUPER_ADMIN", "SECURITY_ADMIN", "AUDITOR"].includes(user?.role);

  useEffect(() => {
    let cancelled = false;
    setLoadingFiles(true);
    listFiles().then((r) => { if (!cancelled) setFiles(r.data?.files || []); }).catch(() => {}).finally(() => { if (!cancelled) setLoadingFiles(false); });
    if (canSeeAlerts) getAlerts(10).then((r) => { if (!cancelled) setAlerts(Array.isArray(r.data) ? r.data : []); }).catch(() => {});
    if (canSeeAudit) getAuditEvents(100, 0).then((r) => { if (!cancelled) setAuditCount(Array.isArray(r.data) ? r.data.length : 0); }).catch(() => {});
    return () => { cancelled = true; };
  }, [canSeeAlerts, canSeeAudit]);

  const riskScore = user?.risk_score ?? 0;
  const riskLevel = user?.risk_level ?? "LOW";
  const riskColor = RISK_COLOR[riskLevel] || "#10b981";

  return (
    <div className={styles.page}>
      <div className={styles.headerRow}>
        <div>
          <div className={styles.labelRow}>
            <span className={styles.vaultLabel}>Overview</span>
            <div className={styles.vaultDot} />
          </div>
          <h1 className={styles.h1}>Security <span className={styles.h1Accent}>Command Center</span></h1>
          <p className={styles.greeting}>{ROLE_WELCOME[user?.role] || "Zero Trust document exchange and threat intelligence."}</p>
        </div>
        <div style={{ display: "flex", gap: 12 }}>
          <button onClick={() => navigate("/files")} style={{
            display: "flex", alignItems: "center", gap: 8, padding: "12px 24px",
            background: "#3b82f6", border: "none", borderRadius: 10, color: "#fff",
            fontSize: 14, fontWeight: 700, cursor: "pointer",
            boxShadow: "0 4px 12px rgba(59, 130, 246, 0.3)"
          }}>
            <Upload size={18} /> New Upload
          </button>
        </div>
      </div>

      <DashboardStats loadingFiles={loadingFiles} files={files} alerts={alerts} auditCount={auditCount}
        riskScore={riskScore} riskLevel={riskLevel} riskColor={riskColor}
        canSeeAlerts={canSeeAlerts} canSeeAudit={canSeeAudit} onNavigate={navigate} />

      <div className={styles.contentGrid}>
        <DashboardRecentFiles files={files} loadingFiles={loadingFiles} onNavigate={navigate} />
        <DashboardSidePanel alerts={alerts} canSeeAlerts={canSeeAlerts} />
      </div>
    </div>
  );
}
