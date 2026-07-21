import React from "react";

export const SENSITIVITIES = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET"];
export const SENS_COLOR = { PUBLIC: "#10b981", INTERNAL: "#3b82f6", CONFIDENTIAL: "#f59e0b", SECRET: "#ef4444" };
export const STAT_COLOR = { ACTIVE: "#10b981", SCANNING: "#3b82f6", CLEAN: "#10b981", QUARANTINED: "#f59e0b", BLOCKED: "#ef4444", SUSPENDED: "#ef4444" };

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

export function IconBtn({ icon: Icon, color, title, onClick, disabled }) {
  return (
    <button onClick={onClick} title={title} disabled={disabled}
      style={{
        background: disabled ? "transparent" : color + "10",
        border: `1px solid ${disabled ? "transparent" : color + "20"}`,
        borderRadius: 8, padding: "8px",
        color: disabled ? "#475569" : color,
        cursor: disabled ? "not-allowed" : "pointer",
        display: "flex", alignItems: "center", justifyContent: "center",
        opacity: disabled ? 0.3 : 1,
        transition: "all 0.2s"
      }}
      onMouseEnter={(e) => { if (!disabled) { e.currentTarget.style.background = color + "20"; e.currentTarget.style.transform = "translateY(-2px)"; } }}
      onMouseLeave={(e) => { if (!disabled) { e.currentTarget.style.background = color + "10"; e.currentTarget.style.transform = "translateY(0)"; } }}
    >
      <Icon size={16} />
    </button>
  );
}

export function formatSize(bytes) {
  if (!bytes) return "—";
  if (bytes < 1024) return bytes + " B";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
  return (bytes / (1024 * 1024)).toFixed(1) + " MB";
}
