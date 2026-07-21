import React from "react";
import styles from "./styles.module.css";

export default function FileDeleteModal({ file, onConfirm, onCancel }) {
  if (!file) return null;
  return (
    <div className={styles.modalOverlay}>
      <div className={styles.modalCard}>
        <h3 style={{ fontSize: 16, fontWeight: 700, color: "#f1f5f9", marginTop: 0, marginBottom: 12 }}>Delete File</h3>
        <p style={{ fontSize: 14, color: "#94a3b8", marginBottom: 24 }}>
          Are you sure you want to delete <strong style={{ color: "#f1f5f9" }}>"{file.filename}"</strong>? This cannot be undone.
        </p>
        <div style={{ display: "flex", gap: 10 }}>
          <button onClick={() => onConfirm(file)} style={{ flex: 1, padding: "10px", background: "#ef4444", border: "none", borderRadius: 8, color: "#fff", fontWeight: 600, cursor: "pointer" }}>Delete</button>
          <button onClick={onCancel} style={{ flex: 1, padding: "10px", background: "none", border: "1px solid #334155", borderRadius: 8, color: "#94a3b8", cursor: "pointer" }}>Cancel</button>
        </div>
      </div>
    </div>
  );
}
