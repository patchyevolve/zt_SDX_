import React, { useEffect, useState, useCallback } from "react";
import { listFiles, uploadFile, deleteFile, createShare, downloadFile } from "../api/files";
import { RefreshCw, AlertCircle, Check } from "lucide-react";
import styles from "./files/styles.module.css";
import FileUploadPanel from "./files/FileUploadPanel";
import FileTable from "./files/FileTable";
import FileDeleteModal from "./files/FileDeleteModal";
import FileShareModal from "./files/FileShareModal";

export default function Files() {
  const [files, setFiles] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [sensitivity, setSensitivity] = useState("INTERNAL");
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const [shareModal, setShareModal] = useState(null);
  const [shareEmail, setShareEmail] = useState("");
  const [shareHours, setShareHours] = useState(24);
  const [shareMax, setShareMax] = useState(1);
  const [shareWatermark, setShareWatermark] = useState(true);
  const [shareResult, setShareResult] = useState(null);
  const [shareLoading, setShareLoading] = useState(false);
  const [shareError, setShareError] = useState("");
  const [showShareSecrets, setShowShareSecrets] = useState(false);
  const [copied, setCopied] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);

  const [isScanning, setIsScanning] = useState(false);
  const [deleteConfirm, setDeleteConfirm] = useState(null);

  const load = useCallback(() => {
    setLoadError(null);
    const id = setTimeout(() => setLoading(true), 250);
    listFiles()
      .then((r) => { clearTimeout(id); setFiles(r.data?.files || []); })
      .catch((err) => { clearTimeout(id); const detail = err.response?.data?.detail; setLoadError(typeof detail === "string" ? detail : "Failed to load files"); })
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  useEffect(() => { setIsScanning(files.some((f) => f.status === "SCANNING")); }, [files]);

  useEffect(() => {
    if (!isScanning) return;
    const id = setInterval(() => { listFiles().then((r) => setFiles(r.data?.files || [])).catch(() => {}); }, 5000);
    return () => clearInterval(id);
  }, [isScanning]);

  const handleUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true); setError(""); setSuccess("");
    try {
      await uploadFile(file, sensitivity);
      setSuccess(`"${file.name}" uploaded successfully. DLP scan queued — status will change to ACTIVE in a few seconds.`);
      load();
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(typeof detail === "object" ? JSON.stringify(detail) : detail || "Upload failed");
    } finally {
      setUploading(false);
    }
  };

  const handleDownload = async (id, filename) => {
    setError(""); setSuccess("");
    try {
      const r = await downloadFile(id);
      const disposition = r.headers["content-disposition"];
      let dlName = filename;
      if (disposition) {
        const match = disposition.match(/filename[^;=\n]*=((['"]).*?\2|[^;\n]*)/);
        if (match) dlName = match[1].replace(/['"]/g, "");
      }
      const blob = new Blob([r.data], { type: r.headers["content-type"] || "application/octet-stream" });
      const url = URL.createObjectURL(blob);
      try {
        const a = document.createElement("a");
        a.href = url; a.download = dlName;
        document.body.appendChild(a); a.click(); document.body.removeChild(a);
      } finally { URL.revokeObjectURL(url); }
      setSuccess(`"${dlName}" downloaded.`);
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(typeof detail === "object" ? JSON.stringify(detail) : detail || "Download failed");
    }
  };

  const handleDelete = async (file) => {
    setDeleteConfirm(null); setError(""); setSuccess("");
    try {
      await deleteFile(file.id);
      setSuccess(`"${file.filename}" deleted.`); load();
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(typeof detail === "object" ? JSON.stringify(detail) : detail || "Delete failed");
    }
  };

  const openShare = (file) => {
    setShareModal(file); setShareResult(null); setShareEmail("");
    setShareHours(24); setShareMax(1); setShareWatermark(true);
    setCopied(false); setCopiedLink(false); setShareError("");
  };

  const handleShare = async () => {
    if (!shareEmail) { setShareError("Recipient email is required"); return; }
    setShareLoading(true); setShareError("");
    try {
      const r = await createShare(shareModal.id, shareEmail, shareHours, shareMax, shareWatermark);
      setShareResult(r.data);
    } catch (err) {
      const detail = err.response?.data?.detail;
      setShareError(typeof detail === "object" ? JSON.stringify(detail) : detail || "Share failed");
    } finally { setShareLoading(false); }
  };

  return (
    <div className={styles.page}>
      <div className={styles.headerRow}>
        <div>
          <div className={styles.labelRow}>
            <span className={styles.vaultLabel}>Secure Vault</span>
            <div className={styles.vaultDot} />
          </div>
          <h1 className={styles.h1}>Asset <span className={styles.h1Accent}>Registry</span></h1>
          {isScanning && (
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 12, fontSize: 13, color: "#3b82f6", background: "rgba(59, 130, 246, 0.1)", padding: "6px 12px", borderRadius: 8, width: "fit-content" }}>
              <RefreshCw size={14} className="animate-spin" />
              <span>{files.filter((f) => f.status === "SCANNING").length} file(s) under inspection — refreshing...</span>
            </div>
          )}
        </div>
        <button onClick={load}
          style={{ display: "flex", alignItems: "center", gap: 8, padding: "10px 18px", background: "rgba(30, 41, 59, 0.5)", border: "1px solid #1e293b", borderRadius: 10, color: "#94a3b8", fontSize: 14, fontWeight: 600, cursor: "pointer" }}
          onMouseEnter={(e) => { e.currentTarget.style.borderColor = "#3b82f6"; e.currentTarget.style.color = "#f8fafc"; }}
          onMouseLeave={(e) => { e.currentTarget.style.borderColor = "#1e293b"; e.currentTarget.style.color = "#94a3b8"; }}>
          <RefreshCw size={16} /> Force Sync
        </button>
      </div>

      <FileUploadPanel sensitivity={sensitivity} uploading={uploading} onSensitivityChange={setSensitivity} onUpload={handleUpload} />

      {error && <div style={{ background: "rgba(239, 68, 68, 0.1)", border: "1px solid rgba(239, 68, 68, 0.2)", padding: "12px 16px", borderRadius: 10, color: "#f87171", fontSize: 14, marginBottom: 24, display: "flex", alignItems: "center", gap: 10 }}><AlertCircle size={18} /> {error}</div>}
      {success && <div style={{ background: "rgba(16, 185, 129, 0.1)", border: "1px solid rgba(16, 185, 129, 0.2)", padding: "12px 16px", borderRadius: 10, color: "#34d399", fontSize: 14, marginBottom: 24, display: "flex", alignItems: "center", gap: 10 }}><Check size={18} /> {success}</div>}

      <FileTable files={files} loading={loading} loadError={loadError} isScanning={isScanning}
        onRetry={load} onDownload={handleDownload} onOpenShare={openShare} onDelete={setDeleteConfirm} />

      <FileDeleteModal file={deleteConfirm} onConfirm={handleDelete} onCancel={() => setDeleteConfirm(null)} />

      <FileShareModal
        file={shareModal}
        shareEmail={shareEmail} shareHours={shareHours} shareMax={shareMax}
        shareWatermark={shareWatermark} shareResult={shareResult}
        shareLoading={shareLoading} shareError={shareError}
        showShareSecrets={showShareSecrets} copied={copied} copiedLink={copiedLink}
        onEmailChange={setShareEmail} onHoursChange={setShareHours} onMaxChange={setShareMax}
        onWatermarkChange={setShareWatermark} onGenerate={handleShare} onClose={() => setShareModal(null)}
        onToggleSecrets={() => setShowShareSecrets((p) => !p)}
        onCopyToken={() => { navigator.clipboard.writeText(shareResult?.share_token || ""); setCopied(true); setTimeout(() => setCopied(false), 2000); }}
        onCopyLink={() => { const link = shareResult?.share_token ? `${window.location.origin}/api/shares/${shareResult.share_token}` : ""; navigator.clipboard.writeText(link); setCopiedLink(true); setTimeout(() => setCopiedLink(false), 2000); }}
      />
    </div>
  );
}
