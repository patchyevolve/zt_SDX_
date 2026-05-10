import React, { useEffect, useState, useRef, useCallback } from "react";
import { listFiles, uploadFile, deleteFile, createShare, downloadFile } from "../api/files";
import { Upload, Download, Trash2, Share2, RefreshCw, Lock, Copy, Check, X, AlertCircle, Files as FilesIcon } from "lucide-react";

const SENSITIVITIES = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET"];
const SENS_COLOR = { PUBLIC: "#10b981", INTERNAL: "#3b82f6", CONFIDENTIAL: "#f59e0b", SECRET: "#ef4444" };
const STAT_COLOR = { ACTIVE: "#10b981", SCANNING: "#3b82f6", QUARANTINED: "#f59e0b", BLOCKED: "#ef4444", SUSPENDED: "#ef4444" };

function Badge({ label, color }) {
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

function IconBtn({ icon: Icon, color, title, onClick, disabled }) {
  return (
    <button
      onClick={onClick}
      title={title}
      disabled={disabled}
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

function formatSize(bytes) {
  if (!bytes) return "—";
  if (bytes < 1024) return bytes + " B";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
  return (bytes / (1024 * 1024)).toFixed(1) + " MB";
}

export default function Files() {
  const [files, setFiles] = useState([]);
  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState("");
  const [sensitivity, setSensitivity] = useState("INTERNAL");
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  // Share modal
  const [shareModal, setShareModal] = useState(null);
  const [shareEmail, setShareEmail] = useState("");
  const [shareHours, setShareHours] = useState(24);
  const [shareMax, setShareMax] = useState(1);
  const [shareWatermark, setShareWatermark] = useState(true);
  const [shareResult, setShareResult] = useState(null);
  const [shareLoading, setShareLoading] = useState(false);
  const [shareError, setShareError] = useState("");
  const [copied, setCopied] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);

  // Delete confirm
  const [deleteConfirm, setDeleteConfirm] = useState(null); // file object

  const fileRef = useRef();
  const autoRefreshRef = useRef(null);

  const load = useCallback(() => {
    setLoading(true);
    listFiles()
      .then((r) => setFiles(r.data?.files || []))
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  // Auto-refresh every 10s if any file is SCANNING
  useEffect(() => {
    const isScanning = files.some((f) => f.status === "SCANNING");
    if (isScanning) {
      autoRefreshRef.current = setInterval(() => {
        listFiles()
          .then((r) => setFiles(r.data?.files || []))
          .catch(() => {});
      }, 5000); // Faster refresh while scanning
    } else {
      clearInterval(autoRefreshRef.current);
    }
    return () => clearInterval(autoRefreshRef.current);
  }, [files]);

  // ── Upload ──────────────────────────────────────────────────────────────────
  const handleUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true);
    setError("");
    setSuccess("");
    setUploadProgress(`Uploading "${file.name}"…`);
    try {
      const r = await uploadFile(file, sensitivity);
      const uploaded = r.data?.file;
      setSuccess(
        `"${file.name}" uploaded successfully. DLP scan queued — status will change to ACTIVE in a few seconds.`
      );
      load();
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(typeof detail === "object" ? JSON.stringify(detail) : detail || "Upload failed");
    } finally {
      setUploading(false);
      setUploadProgress("");
      if (fileRef.current) fileRef.current.value = "";
    }
  };

  // ── Download ────────────────────────────────────────────────────────────────
  const handleDownload = async (id, filename) => {
    setError("");
    setSuccess("");
    try {
      const r = await downloadFile(id);
      // Use Content-Disposition filename if available
      const disposition = r.headers["content-disposition"];
      let dlName = filename;
      if (disposition) {
        const match = disposition.match(/filename[^;=\n]*=((['"]).*?\2|[^;\n]*)/);
        if (match) dlName = match[1].replace(/['"]/g, "");
      }
      const blob = new Blob([r.data], { type: r.headers["content-type"] || "application/octet-stream" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = dlName;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      setSuccess(`"${dlName}" downloaded.`);
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(typeof detail === "object" ? JSON.stringify(detail) : detail || "Download failed");
    }
  };

  // ── Delete ──────────────────────────────────────────────────────────────────
  const handleDelete = async (file) => {
    setDeleteConfirm(null);
    setError("");
    setSuccess("");
    try {
      await deleteFile(file.id);
      setSuccess(`"${file.filename}" deleted.`);
      load();
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(typeof detail === "object" ? JSON.stringify(detail) : detail || "Delete failed");
    }
  };

  // ── Share ───────────────────────────────────────────────────────────────────
  const openShare = (file) => {
    setShareModal(file);
    setShareResult(null);
    setShareEmail("");
    setShareHours(24);
    setShareMax(1);
    setShareWatermark(true);
    setCopied(false);
    setCopiedLink(false);
    setShareError("");
  };

  const handleShare = async () => {
    if (!shareEmail) { setShareError("Recipient email is required"); return; }
    setShareLoading(true);
    setShareError("");
    try {
      const r = await createShare(shareModal.id, shareEmail, shareHours, shareMax, shareWatermark);
      setShareResult(r.data);
    } catch (err) {
      const detail = err.response?.data?.detail;
      setShareError(typeof detail === "object" ? JSON.stringify(detail) : detail || "Share failed");
    } finally {
      setShareLoading(false);
    }
  };

  const copyToken = () => {
    if (shareResult?.share_token) {
      navigator.clipboard.writeText(shareResult.share_token);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  const shareLink = shareResult?.share_token
    ? `${window.location.origin}/api/shares/${shareResult.share_token}`
    : "";

  const copyShareLink = () => {
    navigator.clipboard.writeText(shareLink);
    setCopiedLink(true);
    setTimeout(() => setCopiedLink(false), 2000);
  };

  const isScanning = files.some((f) => f.status === "SCANNING");

  return (
    <div style={{ animation: "fadeIn 0.5s ease-out" }}>
      <style>{`
        @keyframes fadeIn { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }
        table tbody tr:hover { background: rgba(30, 41, 59, 0.3); }
      `}</style>

      {/* Header Section */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", marginBottom: 32 }}>
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8 }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: "#3b82f6", textTransform: "uppercase", letterSpacing: "0.1em" }}>Secure Vault</span>
            <div style={{ width: 40, height: 1, background: "#1e293b" }}></div>
          </div>
          <h1 style={{ fontSize: 28, fontWeight: 800, color: "#f8fafc", margin: 0, letterSpacing: "-0.02em" }}>
            Asset <span style={{ color: "#3b82f6" }}>Registry</span>
          </h1>
          {isScanning && (
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 12, fontSize: 13, color: "#3b82f6", background: "rgba(59, 130, 246, 0.1)", padding: "6px 12px", borderRadius: 8, width: "fit-content" }}>
              <RefreshCw size={14} className="animate-spin" />
              <span>{files.filter((f) => f.status === "SCANNING").length} file(s) under inspection — refreshing...</span>
            </div>
          )}
        </div>
        
        <button
          onClick={load}
          style={{ 
            display: "flex", alignItems: "center", gap: 8, padding: "10px 18px", 
            background: "rgba(30, 41, 59, 0.5)", border: "1px solid #1e293b", borderRadius: 10, color: "#94a3b8", 
            fontSize: 14, fontWeight: 600, cursor: "pointer", transition: "all 0.2s"
          }}
          onMouseEnter={(e) => { e.currentTarget.style.borderColor = "#3b82f6"; e.currentTarget.style.color = "#f8fafc"; }}
          onMouseLeave={(e) => { e.currentTarget.style.borderColor = "#1e293b"; e.currentTarget.style.color = "#94a3b8"; }}
        >
          <RefreshCw size={16} /> Force Sync
        </button>
      </div>

      {/* Upload Panel */}
      <div style={{ background: "rgba(30, 41, 59, 0.4)", backdropFilter: "blur(8px)", borderRadius: 16, border: "1px solid #1e293b", padding: 24, marginBottom: 32 }}>
        <div style={{ display: "flex", gap: 24, alignItems: "center", flexWrap: "wrap" }}>
          <div style={{ flex: 1, minWidth: 200 }}>
            <h3 style={{ fontSize: 14, fontWeight: 700, color: "#f8fafc", marginBottom: 8 }}>Sensitivity Level</h3>
            <div style={{ display: "flex", gap: 8 }}>
              {SENSITIVITIES.map((s) => (
                <button
                  key={s}
                  onClick={() => setSensitivity(s)}
                  style={{
                    flex: 1, padding: "8px 12px", borderRadius: 8, fontSize: 11, fontWeight: 700,
                    background: sensitivity === s ? SENS_COLOR[s] + "20" : "transparent",
                    color: sensitivity === s ? SENS_COLOR[s] : "#64748b",
                    border: `1px solid ${sensitivity === s ? SENS_COLOR[s] + "40" : "#1e293b"}`,
                    transition: "all 0.2s", cursor: "pointer", textTransform: "uppercase"
                  }}
                >
                  {s}
                </button>
              ))}
            </div>
          </div>

          <div style={{ width: 1, height: 48, background: "#1e293b" }}></div>

          <div style={{ flex: 2, minWidth: 300 }}>
            <h3 style={{ fontSize: 14, fontWeight: 700, color: "#f8fafc", marginBottom: 8 }}>Secure Upload</h3>
            <div style={{ display: "flex", gap: 12 }}>
              <label style={{
                flex: 1, display: "flex", alignItems: "center", justifyContent: "center", gap: 10,
                padding: "12px 24px", background: uploading ? "rgba(59, 130, 246, 0.2)" : "#3b82f6",
                borderRadius: 10, color: "#fff", fontSize: 14, fontWeight: 700,
                cursor: uploading ? "not-allowed" : "pointer", boxShadow: "0 4px 12px rgba(59, 130, 246, 0.3)",
                transition: "all 0.2s"
              }}>
                <Upload size={18} />
                {uploading ? "Encrypting & Streaming..." : "Select Document"}
                <input type="file" ref={fileRef} onChange={handleUpload} disabled={uploading} style={{ display: "none" }} />
              </label>
            </div>
          </div>
        </div>
      </div>

      {/* Messaging */}
      {error && (
        <div style={{ background: "rgba(239, 68, 68, 0.1)", border: "1px solid rgba(239, 68, 68, 0.2)", padding: "12px 16px", borderRadius: 10, color: "#f87171", fontSize: 14, marginBottom: 24, display: "flex", alignItems: "center", gap: 10 }}>
          <AlertCircle size={18} /> {error}
        </div>
      )}
      {success && (
        <div style={{ background: "rgba(16, 185, 129, 0.1)", border: "1px solid rgba(16, 185, 129, 0.2)", padding: "12px 16px", borderRadius: 10, color: "#34d399", fontSize: 14, marginBottom: 24, display: "flex", alignItems: "center", gap: 10 }}>
          <Check size={18} /> {success}
        </div>
      )}

      {/* Main Table */}
      <div style={{ background: "#0f172a", borderRadius: 16, border: "1px solid #1e293b", overflow: "hidden", boxShadow: "0 4px 20px rgba(0,0,0,0.2)" }}>
        <div style={{ overflowX: "auto" }}>
          {loading ? (
            <div style={{ padding: 64, textAlign: "center", color: "#64748b", fontSize: 15 }}>Establishing secure connection to asset vault...</div>
          ) : files.length === 0 ? (
            <div style={{ padding: 64, textAlign: "center", color: "#64748b", fontSize: 15 }}>No files registered in this organization.</div>
          ) : (
            <table style={{ width: "100%", borderCollapse: "collapse" }}>
              <thead>
                <tr style={{ background: "rgba(15, 23, 42, 0.8)" }}>
                  {["Document Name", "Sensitivity", "Owner / Org", "Status", "Size", "Risk", "Actions"].map((h) => (
                    <th key={h} style={{ padding: "16px 24px", textAlign: "left", fontSize: 11, color: "#475569", fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.05em" }}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {files.map((f) => (
                  <tr key={f.id} style={{ borderTop: "1px solid #1e293b", transition: "all 0.2s" }}>
                    <td style={{ padding: "16px 24px" }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                        <div style={{ width: 36, height: 36, borderRadius: 10, background: "#1e293b", display: "flex", alignItems: "center", justifyContent: "center" }}>
                          <FilesIcon size={16} color="#3b82f6" />
                        </div>
                        <div style={{ display: "flex", flexDirection: "column" }}>
                          <span style={{ fontSize: 14, color: "#f8fafc", fontWeight: 600 }}>{f.filename}</span>
                          {f.encrypted && <span style={{ fontSize: 10, color: "#3b82f6", display: "flex", alignItems: "center", gap: 3, fontWeight: 700, marginTop: 2 }}><Lock size={10} /> AES-256-GCM SECURED</span>}
                        </div>
                      </div>
                    </td>
                    <td style={{ padding: "16px 24px" }}>
                      <Badge label={f.sensitivity} color={SENS_COLOR[f.sensitivity]} />
                    </td>
                    <td style={{ padding: "16px 24px" }}>
                      <div style={{ fontSize: 13, color: "#e2e8f0", fontWeight: 500 }}>{f.owner_id?.split("-")[0] || "Vault Admin"}</div>
                      <div style={{ fontSize: 11, color: "#475569", marginTop: 2 }}>{f.org_id?.split("-")[0] || "Core Infra"}</div>
                    </td>
                    <td style={{ padding: "16px 24px" }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                        <div style={{ width: 8, height: 8, borderRadius: 4, background: STAT_COLOR[f.status], boxShadow: `0 0 10px ${STAT_COLOR[f.status]}40` }}></div>
                        <span style={{ fontSize: 13, color: "#94a3b8", fontWeight: 500 }}>{f.status}</span>
                      </div>
                    </td>
                    <td style={{ padding: "16px 24px", fontSize: 13, color: "#64748b", fontWeight: 500 }}>{formatSize(f.size)}</td>
                    <td style={{ padding: "16px 24px" }}>
                      <div style={{ fontSize: 14, fontWeight: 800, color: f.risk_score >= 80 ? "#ef4444" : f.risk_score >= 40 ? "#f59e0b" : "#10b981" }}>
                        {f.risk_score ?? 0}
                      </div>
                    </td>
                    <td style={{ padding: "16px 24px" }}>
                      <div style={{ display: "flex", gap: 8 }}>
                        <IconBtn icon={Download} color="#3b82f6" title="Secure Download" onClick={() => handleDownload(f.id, f.filename)} disabled={f.status === "QUARANTINED"} />
                        <IconBtn icon={Share2} color="#8b5cf6" title="Generate Share" onClick={() => openShare(f)} disabled={f.status === "QUARANTINED"} />
                        <IconBtn icon={Trash2} color="#ef4444" title="Revoke & Delete" onClick={() => setDeleteConfirm(f)} />
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Delete confirm dialog */}
      {deleteConfirm && (
        <div style={{ position: "fixed", inset: 0, background: "#00000099", display: "flex", alignItems: "center", justifyContent: "center", zIndex: 100, padding: 16 }}>
          <div style={{ background: "#1e293b", borderRadius: 16, padding: 28, width: "100%", maxWidth: 400, border: "1px solid #334155" }}>
            <h3 style={{ fontSize: 16, fontWeight: 700, color: "#f1f5f9", marginTop: 0, marginBottom: 12 }}>Delete File</h3>
            <p style={{ fontSize: 14, color: "#94a3b8", marginBottom: 24 }}>
              Are you sure you want to delete <strong style={{ color: "#f1f5f9" }}>"{deleteConfirm.filename}"</strong>? This cannot be undone.
            </p>
            <div style={{ display: "flex", gap: 10 }}>
              <button
                onClick={() => handleDelete(deleteConfirm)}
                style={{ flex: 1, padding: "10px", background: "#ef4444", border: "none", borderRadius: 8, color: "#fff", fontWeight: 600, cursor: "pointer" }}
              >
                Delete
              </button>
              <button
                onClick={() => setDeleteConfirm(null)}
                style={{ flex: 1, padding: "10px", background: "none", border: "1px solid #334155", borderRadius: 8, color: "#94a3b8", cursor: "pointer" }}
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Share modal */}
      {shareModal && (
        <div style={{ position: "fixed", inset: 0, background: "#00000099", display: "flex", alignItems: "center", justifyContent: "center", zIndex: 100, padding: 16 }}>
          <div style={{ background: "#1e293b", borderRadius: 16, padding: 28, width: "100%", maxWidth: 480, border: "1px solid #334155" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 20 }}>
              <h3 style={{ fontSize: 16, fontWeight: 700, color: "#f1f5f9", margin: 0 }}>
                Share "{shareModal.filename}"
              </h3>
              <button onClick={() => setShareModal(null)} style={{ background: "none", border: "none", color: "#64748b", cursor: "pointer", padding: 0 }}>
                <X size={18} />
              </button>
            </div>

            {shareError && (
              <div style={{ background: "#450a0a", border: "1px solid #ef4444", borderRadius: 8, padding: "10px 14px", color: "#fca5a5", fontSize: 13, marginBottom: 16 }}>
                {shareError}
              </div>
            )}

            {!shareResult ? (
              <>
                <div style={{ marginBottom: 14 }}>
                  <label style={{ fontSize: 13, color: "#94a3b8", display: "block", marginBottom: 6 }}>Recipient Email *</label>
                  <input
                    type="email"
                    value={shareEmail}
                    onChange={(e) => setShareEmail(e.target.value)}
                    placeholder="vendor@company.com"
                    style={{ width: "100%", padding: "8px 12px", background: "#0f172a", border: "1px solid #334155", borderRadius: 8, color: "#f1f5f9", fontSize: 13, boxSizing: "border-box" }}
                  />
                </div>
                <div style={{ display: "flex", gap: 12, marginBottom: 14 }}>
                  <div style={{ flex: 1 }}>
                    <label style={{ fontSize: 13, color: "#94a3b8", display: "block", marginBottom: 6 }}>Expiry (hours)</label>
                    <input
                      type="number"
                      value={shareHours}
                      onChange={(e) => setShareHours(Math.max(1, Math.min(720, +e.target.value)))}
                      min={1} max={720}
                      style={{ width: "100%", padding: "8px 12px", background: "#0f172a", border: "1px solid #334155", borderRadius: 8, color: "#f1f5f9", fontSize: 13, boxSizing: "border-box" }}
                    />
                  </div>
                  <div style={{ flex: 1 }}>
                    <label style={{ fontSize: 13, color: "#94a3b8", display: "block", marginBottom: 6 }}>Max Downloads</label>
                    <input
                      type="number"
                      value={shareMax}
                      onChange={(e) => setShareMax(Math.max(1, Math.min(100, +e.target.value)))}
                      min={1} max={100}
                      style={{ width: "100%", padding: "8px 12px", background: "#0f172a", border: "1px solid #334155", borderRadius: 8, color: "#f1f5f9", fontSize: 13, boxSizing: "border-box" }}
                    />
                  </div>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 20 }}>
                  <input
                    type="checkbox"
                    id="watermark"
                    checked={shareWatermark}
                    onChange={(e) => setShareWatermark(e.target.checked)}
                    style={{ width: 16, height: 16, cursor: "pointer" }}
                  />
                  <label htmlFor="watermark" style={{ fontSize: 13, color: "#94a3b8", cursor: "pointer" }}>
                    Inject watermark on download
                  </label>
                </div>
                <div style={{ display: "flex", gap: 10 }}>
                  <button
                    onClick={handleShare}
                    disabled={shareLoading}
                    style={{ flex: 1, padding: "10px", background: shareLoading ? "#1d3a5f" : "#3b82f6", border: "none", borderRadius: 8, color: "#fff", fontWeight: 600, cursor: shareLoading ? "not-allowed" : "pointer" }}
                  >
                    {shareLoading ? "Generating…" : "Generate Share Link"}
                  </button>
                  <button
                    onClick={() => setShareModal(null)}
                    style={{ flex: 1, padding: "10px", background: "none", border: "1px solid #334155", borderRadius: 8, color: "#94a3b8", cursor: "pointer" }}
                  >
                    Cancel
                  </button>
                </div>
              </>
            ) : (
              <>
                <div style={{ background: "#0f2a1a", border: "1px solid #16a34a", borderRadius: 8, padding: 16, marginBottom: 16 }}>
                  <div style={{ fontSize: 13, color: "#86efac", marginBottom: 8, fontWeight: 600 }}>✓ Share link created successfully</div>
                  <div style={{ fontSize: 12, color: "#4ade80", marginBottom: 12 }}>
                    Recipient: <strong>{shareResult.recipient}</strong> · Expires: {new Date(shareResult.expiry).toLocaleString()}
                  </div>

                  {/* Share token */}
                  <div style={{ fontSize: 11, color: "#64748b", marginBottom: 6 }}>Share Token (for API use):</div>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, background: "#0a1a0a", borderRadius: 6, padding: "8px 10px", marginBottom: 12 }}>
                    <code style={{ fontSize: 11, color: "#4ade80", wordBreak: "break-all", flex: 1 }}>{shareResult.share_token}</code>
                    <button
                      onClick={copyToken}
                      style={{ background: copied ? "#16a34a22" : "#1d3a5f", border: `1px solid ${copied ? "#16a34a" : "#3b82f6"}`, borderRadius: 6, padding: "4px 10px", cursor: "pointer", color: copied ? "#86efac" : "#93c5fd", fontSize: 11, display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}
                    >
                      {copied ? <Check size={11} /> : <Copy size={11} />} {copied ? "Copied!" : "Copy"}
                    </button>
                  </div>

                  {/* Full download link */}
                  <div style={{ fontSize: 11, color: "#64748b", marginBottom: 6 }}>Direct Download URL:</div>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, background: "#0a1a0a", borderRadius: 6, padding: "8px 10px" }}>
                    <code style={{ fontSize: 10, color: "#4ade80", wordBreak: "break-all", flex: 1 }}>{shareLink}</code>
                    <button
                      onClick={copyShareLink}
                      style={{ background: copiedLink ? "#16a34a22" : "#1d3a5f", border: `1px solid ${copiedLink ? "#16a34a" : "#3b82f6"}`, borderRadius: 6, padding: "4px 10px", cursor: "pointer", color: copiedLink ? "#86efac" : "#93c5fd", fontSize: 11, display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}
                    >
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

                <button
                  onClick={() => setShareModal(null)}
                  style={{ width: "100%", padding: "10px", background: "#3b82f6", border: "none", borderRadius: 8, color: "#fff", fontWeight: 600, cursor: "pointer" }}
                >
                  Done
                </button>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
