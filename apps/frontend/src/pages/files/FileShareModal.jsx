import React from "react";
import { X, Copy, Check, Eye, EyeOff } from "lucide-react";
import styles from "./styles.module.css";

export default function FileShareModal({
  file, shareEmail, shareHours, shareMax, shareWatermark,
  shareResult, shareLoading, shareError,
  showShareSecrets, copied, copiedLink,
  onEmailChange, onHoursChange, onMaxChange, onWatermarkChange,
  onGenerate, onClose,
  onToggleSecrets, onCopyToken, onCopyLink,
}) {
  if (!file) return null;

  const shareLink = shareResult?.share_token
    ? `${window.location.origin}/api/shares/${shareResult.share_token}`
    : "";

  return (
    <div className={styles.modalOverlay}>
      <div className={styles.modalCard}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 20 }}>
          <h3 style={{ fontSize: 16, fontWeight: 700, color: "#f1f5f9", margin: 0 }}>Share "{file.filename}"</h3>
          <button onClick={onClose} style={{ background: "none", border: "none", color: "#64748b", cursor: "pointer", padding: 0 }}><X size={18} /></button>
        </div>

        {shareError && <div style={{ background: "#450a0a", border: "1px solid #ef4444", borderRadius: 8, padding: "10px 14px", color: "#fca5a5", fontSize: 13, marginBottom: 16 }}>{shareError}</div>}

        {!shareResult ? (
          <>
            <div style={{ marginBottom: 14 }}>
              <label style={{ fontSize: 13, color: "#94a3b8", display: "block", marginBottom: 6 }}>Recipient Email *</label>
              <input type="email" value={shareEmail} onChange={(e) => onEmailChange(e.target.value)} placeholder="vendor@company.com" style={{ width: "100%", padding: "8px 12px", background: "#0f172a", border: "1px solid #334155", borderRadius: 8, color: "#f1f5f9", fontSize: 13, boxSizing: "border-box" }} />
            </div>
            <div style={{ display: "flex", gap: 12, marginBottom: 14 }}>
              <div style={{ flex: 1 }}>
                <label style={{ fontSize: 13, color: "#94a3b8", display: "block", marginBottom: 6 }}>Expiry (hours)</label>
                <input type="number" value={shareHours} onChange={(e) => onHoursChange(Math.max(1, Math.min(720, +e.target.value)))} min={1} max={720} style={{ width: "100%", padding: "8px 12px", background: "#0f172a", border: "1px solid #334155", borderRadius: 8, color: "#f1f5f9", fontSize: 13, boxSizing: "border-box" }} />
              </div>
              <div style={{ flex: 1 }}>
                <label style={{ fontSize: 13, color: "#94a3b8", display: "block", marginBottom: 6 }}>Max Downloads</label>
                <input type="number" value={shareMax} onChange={(e) => onMaxChange(Math.max(1, Math.min(100, +e.target.value)))} min={1} max={100} style={{ width: "100%", padding: "8px 12px", background: "#0f172a", border: "1px solid #334155", borderRadius: 8, color: "#f1f5f9", fontSize: 13, boxSizing: "border-box" }} />
              </div>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 20 }}>
              <input type="checkbox" id="watermark" checked={shareWatermark} onChange={(e) => onWatermarkChange(e.target.checked)} style={{ width: 16, height: 16, cursor: "pointer" }} />
              <label htmlFor="watermark" style={{ fontSize: 13, color: "#94a3b8", cursor: "pointer" }}>Inject watermark on download</label>
            </div>
            <div style={{ display: "flex", gap: 10 }}>
              <button onClick={onGenerate} disabled={shareLoading}
                style={{ flex: 1, padding: "10px", background: shareLoading ? "#1d3a5f" : "#3b82f6", border: "none", borderRadius: 8, color: "#fff", fontWeight: 600, cursor: shareLoading ? "not-allowed" : "pointer" }}>
                {shareLoading ? "Generating…" : "Generate Share Link"}
              </button>
              <button onClick={onClose} style={{ flex: 1, padding: "10px", background: "none", border: "1px solid #334155", borderRadius: 8, color: "#94a3b8", cursor: "pointer" }}>Cancel</button>
            </div>
          </>
        ) : (
          <>
            <div style={{ background: "#0f2a1a", border: "1px solid #16a34a", borderRadius: 8, padding: 16, marginBottom: 16 }}>
              <div style={{ fontSize: 13, color: "#86efac", marginBottom: 8, fontWeight: 600 }}>✓ Share link created successfully</div>
              <div style={{ fontSize: 12, color: "#4ade80", marginBottom: 12 }}>
                Recipient: <strong>{shareResult.recipient}</strong> · Expires: {new Date(shareResult.expiry).toLocaleString()}
              </div>

              <div style={{ fontSize: 11, color: "#64748b", marginBottom: 6 }}>Share Token (for API use):</div>
              <div style={{ display: "flex", alignItems: "center", gap: 8, background: "#0a1a0a", borderRadius: 6, padding: "8px 10px", marginBottom: 12 }}>
                <code style={{ fontSize: 11, color: "#4ade80", wordBreak: "break-all", flex: 1 }}>
                  {showShareSecrets ? shareResult.share_token : "••••••••••••••••"}
                </code>
                <button onClick={onToggleSecrets} style={{ background: "#1d3a5f", border: "1px solid #3b82f6", borderRadius: 6, padding: "4px 10px", cursor: "pointer", color: "#93c5fd", fontSize: 11, display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                  {showShareSecrets ? <EyeOff size={11} /> : <Eye size={11} />} {showShareSecrets ? "Hide" : "Show"}
                </button>
                <button onClick={onCopyToken} style={{ background: copied ? "#16a34a22" : "#1d3a5f", border: `1px solid ${copied ? "#16a34a" : "#3b82f6"}`, borderRadius: 6, padding: "4px 10px", cursor: "pointer", color: copied ? "#86efac" : "#93c5fd", fontSize: 11, display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                  {copied ? <Check size={11} /> : <Copy size={11} />} {copied ? "Copied!" : "Copy"}
                </button>
              </div>

              <div style={{ fontSize: 11, color: "#64748b", marginBottom: 6 }}>Direct Download URL:</div>
              <div style={{ display: "flex", alignItems: "center", gap: 8, background: "#0a1a0a", borderRadius: 6, padding: "8px 10px" }}>
                <code style={{ fontSize: 10, color: "#4ade80", wordBreak: "break-all", flex: 1 }}>
                  {showShareSecrets ? shareLink : "••••••••••••••••••••••••••••••••"}
                </code>
                <button onClick={onToggleSecrets} style={{ background: "#1d3a5f", border: "1px solid #3b82f6", borderRadius: 6, padding: "4px 10px", cursor: "pointer", color: "#93c5fd", fontSize: 11, display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                  {showShareSecrets ? <EyeOff size={11} /> : <Eye size={11} />} {showShareSecrets ? "Hide" : "Show"}
                </button>
                <button onClick={onCopyLink} style={{ background: copiedLink ? "#16a34a22" : "#1d3a5f", border: `1px solid ${copiedLink ? "#16a34a" : "#3b82f6"}`, borderRadius: 6, padding: "4px 10px", cursor: "pointer", color: copiedLink ? "#86efac" : "#93c5fd", fontSize: 11, display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                  {copiedLink ? <Check size={11} /> : <Copy size={11} />} {copiedLink ? "Copied!" : "Copy"}
                </button>
              </div>
            </div>

            <div style={{ fontSize: 12, color: "#64748b", marginBottom: 16 }}>
              Max downloads: <strong style={{ color: "#94a3b8" }}>{shareResult.max_downloads}</strong> ·
              Watermark: <strong style={{ color: shareResult.watermark ? "#10b981" : "#64748b" }}>{shareResult.watermark ? "On" : "Off"}</strong>
            </div>

            <div style={{ padding: "10px 14px", background: "#1d3a5f22", borderRadius: 6, border: "1px solid #1d3a5f", fontSize: 12, color: "#93c5fd", marginBottom: 16 }}>
              Share the token or URL with <strong>{shareResult.recipient}</strong>. They can download without authentication via:
              <code style={{ display: "block", marginTop: 4, color: "#7dd3fc", fontSize: 11 }}>GET /api/shares/{"{token}"}</code>
            </div>

            <button onClick={onClose} style={{ width: "100%", padding: "10px", background: "#3b82f6", border: "none", borderRadius: 8, color: "#fff", fontWeight: 600, cursor: "pointer" }}>Done</button>
          </>
        )}
      </div>
    </div>
  );
}
