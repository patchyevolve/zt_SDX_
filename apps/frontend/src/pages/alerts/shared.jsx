import React from "react";

export const SEV_COLOR = { LOW: "#10b981", MEDIUM: "#f59e0b", HIGH: "#ef4444", CRITICAL: "#dc2626" };
export const SEV_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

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
