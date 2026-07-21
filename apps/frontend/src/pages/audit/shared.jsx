import React from "react";

export const ACTION_COLOR = {
  FILE_UPLOAD: "#3b82f6",
  FILE_DOWNLOAD: "#10b981",
  FILE_DELETE: "#ef4444",
  SHARE_CREATED: "#8b5cf6",
  SHARE_DOWNLOAD: "#6366f1",
  SCAN_COMPLETE: "#f59e0b",
  RISK_SCORED: "#f97316",
};

export const PAGE_SIZE = 25;
export const ACTION_TYPES = ["ALL", "FILE_UPLOAD", "FILE_DOWNLOAD", "FILE_DELETE", "SHARE_CREATED", "SHARE_DOWNLOAD", "SCAN_COMPLETE", "RISK_SCORED"];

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
