import React from "react";
import { Files as FilesIcon, Bell, ShieldCheck, Shield } from "lucide-react";
import styles from "./styles.module.css";
import { StatCard } from "./shared";

export default function DashboardStats({ loadingFiles, files, alerts, auditCount, riskScore, riskLevel, riskColor, canSeeAlerts, canSeeAudit, onNavigate }) {
  const quarantined = files.filter((f) => f.status === "QUARANTINED").length;
  const active = files.filter((f) => f.status === "ACTIVE").length;
  const highAlerts = alerts.filter((a) => a.severity === "HIGH" || a.severity === "CRITICAL").length;

  return (
    <div className={styles.statsGrid}>
      <StatCard icon={FilesIcon} label="Managed Assets" value={loadingFiles ? "…" : files.length} color="#3b82f6" sub={`${active} Active · ${quarantined} Scanning`} trend={12} onClick={() => onNavigate("/files")} />
      <StatCard icon={ShieldCheck} label="Individual Risk Index" value={riskScore} color={riskColor} sub={`Status: ${riskLevel} Profile`} trend={-5} />
      {canSeeAlerts && <StatCard icon={Bell} label="Active Threats" value={alerts.length} color="#ef4444" sub={`${highAlerts} High Priority`} trend={highAlerts > 0 ? 8 : 0} onClick={() => onNavigate("/alerts")} />}
      {canSeeAudit && <StatCard icon={Shield} label="Integrity Logs" value={auditCount} color="#10b981" sub="Verifiable Chain" onClick={() => onNavigate("/audit")} />}
    </div>
  );
}
