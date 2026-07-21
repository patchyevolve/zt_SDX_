import React, { useState } from "react";
import { Copy, Check } from "lucide-react";

export const ROLES = ["SUPER_ADMIN", "SECURITY_ADMIN", "DEPT_HEAD", "MANAGER", "EMPLOYEE", "AUDITOR"];
export const ROLE_COLOR = { SUPER_ADMIN: "#f59e0b", SECURITY_ADMIN: "#ef4444", DEPT_HEAD: "#8b5cf6", MANAGER: "#3b82f6", EMPLOYEE: "#10b981", AUDITOR: "#6366f1" };
export const RISK_COLOR = { LOW: "#10b981", MEDIUM: "#f59e0b", HIGH: "#ef4444", CRITICAL: "#dc2626" };
export const STATUS_COLOR = { ACTIVE: "#10b981", PENDING_ACTIVATION: "#f59e0b", SUSPENDED: "#ef4444" };

export function CopyBtn({ text }) {
  const [ok, setOk] = useState(false);
  return (
    <button onClick={() => { navigator.clipboard.writeText(text); setOk(true); setTimeout(() => setOk(false), 2000); }}
      style={{ background: ok ? "#10b98115" : "#1e293b", border: `1px solid ${ok ? "#10b98140" : "#334155"}`, borderRadius: 8, padding: "4px 12px", cursor: "pointer", color: ok ? "#10b981" : "#94a3b8", fontSize: 12, display: "flex", alignItems: "center", gap: 6, fontWeight: 600 }}>
      {ok ? <Check size={12} /> : <Copy size={12} />}{ok ? "Copied" : "Copy Code"}
    </button>
  );
}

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

export function AdminCard({ title, icon: Icon, children, color = "#3b82f6" }) {
  return (
    <div style={{ background: "rgba(30, 41, 59, 0.4)", backdropFilter: "blur(8px)", borderRadius: 16, border: "1px solid #1e293b", padding: 24, flex: 1, minWidth: 360 }}>
      <h3 style={{ fontSize: 14, fontWeight: 700, color: "#f8fafc", marginBottom: 20, textTransform: "uppercase", letterSpacing: "0.05em", display: "flex", alignItems: "center", gap: 8 }}>
        <Icon size={16} color={color} /> {title}
      </h3>
      {children}
    </div>
  );
}
