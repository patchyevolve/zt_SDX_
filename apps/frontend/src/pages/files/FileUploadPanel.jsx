import React from "react";
import { Upload } from "lucide-react";
import styles from "./styles.module.css";
import { SENSITIVITIES, SENS_COLOR } from "./shared";

export default function FileUploadPanel({ sensitivity, uploading, onSensitivityChange, onUpload }) {
  const fileRef = React.useRef();
  return (
    <div style={{ background: "rgba(30, 41, 59, 0.4)", backdropFilter: "blur(8px)", borderRadius: 16, border: "1px solid #1e293b", padding: 24, marginBottom: 32 }}>
      <div style={{ display: "flex", gap: 24, alignItems: "center", flexWrap: "wrap" }}>
        <div style={{ flex: 1, minWidth: 200 }}>
          <h3 style={{ fontSize: 14, fontWeight: 700, color: "#f8fafc", marginBottom: 8 }}>Sensitivity Level</h3>
          <div style={{ display: "flex", gap: 8 }}>
            {SENSITIVITIES.map((s) => (
              <button key={s} onClick={() => onSensitivityChange(s)}
                style={{
                  flex: 1, padding: "8px 12px", borderRadius: 8, fontSize: 11, fontWeight: 700,
                  background: sensitivity === s ? SENS_COLOR[s] + "20" : "transparent",
                  color: sensitivity === s ? SENS_COLOR[s] : "#64748b",
                  border: `1px solid ${sensitivity === s ? SENS_COLOR[s] + "40" : "#1e293b"}`,
                  transition: "all 0.2s", cursor: "pointer", textTransform: "uppercase"
                }}>
                {s}
              </button>
            ))}
          </div>
        </div>
        <div style={{ width: 1, height: 48, background: "#1e293b" }} />
        <div style={{ flex: 2, minWidth: 300 }}>
          <h3 style={{ fontSize: 14, fontWeight: 700, color: "#f8fafc", marginBottom: 8 }}>Secure Upload</h3>
          <div style={{ display: "flex", gap: 12 }}>
            <label style={{
              flex: 1, display: "flex", alignItems: "center", justifyContent: "center", gap: 10,
              padding: "12px 24px", borderRadius: 10, color: "#fff", fontSize: 14, fontWeight: 700,
              cursor: uploading ? "not-allowed" : "pointer",
              background: uploading ? "rgba(59, 130, 246, 0.2)" : "#3b82f6",
              boxShadow: "0 4px 12px rgba(59, 130, 246, 0.3)"
            }}>
              <Upload size={18} />
              {uploading ? "Encrypting & Streaming..." : "Select Document"}
              <input type="file" ref={fileRef} onChange={onUpload} disabled={uploading} style={{ display: "none" }} />
            </label>
          </div>
        </div>
      </div>
    </div>
  );
}
