import React from "react";

export const ROLE_WELCOME = {
  SUPER_ADMIN: "Full system access. Manage orgs, users, and security.",
  SECURITY_ADMIN: "Monitor threats, review alerts, and verify audit integrity.",
  DEPT_HEAD: "Manage department files and share with external parties.",
  MANAGER: "Upload and manage your team's documents securely.",
  EMPLOYEE: "Upload and access your files with Zero Trust protection.",
  AUDITOR: "Read-only access to audit logs and compliance reports.",
};

export const RISK_COLOR = { LOW: "#10b981", MEDIUM: "#f59e0b", HIGH: "#ef4444", CRITICAL: "#dc2626" };
export const SENS_COLOR = { PUBLIC: "#10b981", INTERNAL: "#3b82f6", CONFIDENTIAL: "#f59e0b", SECRET: "#ef4444" };
export const STAT_COLOR = { ACTIVE: "#10b981", SCANNING: "#3b82f6", CLEAN: "#10b981", QUARANTINED: "#f59e0b", BLOCKED: "#ef4444", SUSPENDED: "#ef4444" };
export const SEV_COLOR = { LOW: "#10b981", MEDIUM: "#f59e0b", HIGH: "#ef4444", CRITICAL: "#dc2626" };

export function Badge({ label, color }) {
  const c = color || "#64748b";
  return (
    <span style={{
      fontSize: 10, padding: "3px 10px", borderRadius: 6,
      background: c + "10", color: c, fontWeight: 700,
      border: `1px solid ${c}20`, textTransform: "uppercase", letterSpacing: "0.025em"
    }}>
      {label}
    </span>
  );
}

export function StatCard({ icon: Icon, label, value, color, sub, onClick, trend }) {
  return (
    <div onClick={onClick}
      style={{
        background: "rgba(30, 41, 59, 0.4)", backdropFilter: "blur(8px)",
        borderRadius: 16, padding: "24px", border: "1px solid #1e293b",
        flex: 1, minWidth: 240, cursor: onClick ? "pointer" : "default",
        transition: "all 0.3s cubic-bezier(0.4, 0, 0.2, 1)",
        position: "relative", overflow: "hidden"
      }}
      onMouseEnter={(e) => {
        if (onClick) {
          e.currentTarget.style.borderColor = color + "80";
          e.currentTarget.style.transform = "translateY(-4px)";
          e.currentTarget.style.boxShadow = `0 12px 20px -8px ${color}20`;
        }
      }}
      onMouseLeave={(e) => {
        if (onClick) {
          e.currentTarget.style.borderColor = "#1e293b";
          e.currentTarget.style.transform = "translateY(0)";
          e.currentTarget.style.boxShadow = "none";
        }
      }}
    >
      <div style={{ position: "absolute", top: 0, right: 0, width: 80, height: 80, background: `radial-gradient(circle at top right, ${color}10, transparent 70%)` }} />
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 16 }}>
        <div style={{ background: color + "15", borderRadius: 12, padding: 10, border: `1px solid ${color}30` }}>
          <Icon size={22} color={color} />
        </div>
        {trend !== undefined && (
          <div style={{ fontSize: 12, fontWeight: 600, color: trend > 0 ? "#10b981" : "#ef4444", display: "flex", alignItems: "center", gap: 4 }}>
            {trend > 0 ? "↑" : "↓"} {Math.abs(trend)}%
          </div>
        )}
      </div>
      <div style={{ fontSize: 13, color: "#94a3b8", fontWeight: 500, marginBottom: 4 }}>{label}</div>
      <div style={{ fontSize: 32, fontWeight: 800, color: "#f8fafc", letterSpacing: "-0.02em" }}>{value}</div>
      {sub && (
        <div style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 12 }}>
          <div style={{ width: 4, height: 4, borderRadius: 2, background: color }} />
          <div style={{ fontSize: 12, color: "#64748b", fontWeight: 500 }}>{sub}</div>
        </div>
      )}
    </div>
  );
}

export function timeAgo(date) {
  const diff = Date.now() - new Date(date).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins} min ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  return new Date(date).toLocaleDateString();
}
