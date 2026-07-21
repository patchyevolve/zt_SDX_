import React from "react";
import { Users, Clock } from "lucide-react";
import styles from "./styles.module.css";
import { ROLES, ROLE_COLOR, Badge, AdminCard, CopyBtn } from "./shared";

export default function AdminProvisionTab({
  myOrg, provEmail, provRole, provDept, provLoading, provError, provHistory,
  onProvision, setProvEmail, setProvRole, setProvDept,
}) {
  return (
    <div className={styles.flexRow}>
      <AdminCard title="Provision Employee" icon={Users}>
        {myOrg && <p style={{ fontSize: 13, color: "#64748b", marginBottom: 20, fontWeight: 500 }}>Onboarding to: <strong style={{ color: "#3b82f6" }}>{myOrg.name}</strong></p>}
        {!myOrg && <p style={{ fontSize: 13, color: "#ef4444", marginBottom: 20, fontWeight: 600 }}>⚠ Initialize an organization first.</p>}
        <form onSubmit={onProvision} style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          <div>
            <label className={styles.label}>Email Address</label>
            <input type="email" value={provEmail} onChange={(e) => setProvEmail(e.target.value)} placeholder="employee@company.com" required className={styles.input} />
          </div>
          <div>
            <label className={styles.label}>Department</label>
            <input value={provDept} onChange={(e) => setProvDept(e.target.value)} placeholder="Engineering" required className={styles.input} />
          </div>
          <div>
            <label className={styles.label}>Assigned Role</label>
            <select value={provRole} onChange={(e) => setProvRole(e.target.value)}
              style={{ width: "100%", padding: "12px 16px", background: "#0f172a", border: "1px solid #1e293b", borderRadius: 10, color: "#f8fafc", fontSize: 14, cursor: "pointer" }}>
              {ROLES.map((r) => <option key={r}>{r}</option>)}
            </select>
          </div>
          <button type="submit" disabled={provLoading || !myOrg}
            style={{ width: "100%", marginTop: 8, padding: "12px", background: (provLoading || !myOrg) ? "rgba(30, 41, 59, 0.5)" : "#3b82f6", border: "none", borderRadius: 10, color: "#fff", fontWeight: 700, fontSize: 14, cursor: (provLoading || !myOrg) ? "not-allowed" : "pointer", boxShadow: !myOrg ? "none" : "0 4px 12px rgba(59, 130, 246, 0.3)" }}>
            {provLoading ? "Encrypting Identity..." : "Generate Activation Code"}
          </button>
          {provError && <div style={{ marginTop: 10, fontSize: 13, color: "#ef4444", fontWeight: 600 }}>{provError}</div>}
        </form>
      </AdminCard>

      <div style={{ flex: 1.5, minWidth: 400 }}>
        <h3 style={{ fontSize: 14, fontWeight: 700, color: "#f8fafc", marginBottom: 8, textTransform: "uppercase", letterSpacing: "0.05em" }}>Recent Activations</h3>
        <p style={{ fontSize: 12, color: "#64748b", marginBottom: 20, fontWeight: 500 }}>Secure tokens are only visible during this active session.</p>

        {provHistory.length === 0 ? (
          <div style={{ background: "rgba(30, 41, 59, 0.2)", borderRadius: 16, border: "1px solid #1e293b", padding: 48, textAlign: "center", color: "#475569" }}>
            <Users size={48} style={{ opacity: 0.1, marginBottom: 16 }} />
            <div style={{ fontSize: 14, fontWeight: 500 }}>No provisioning history in this session.</div>
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
            {provHistory.map((p, i) => (
              <div key={i} style={{ background: "rgba(30, 41, 59, 0.4)", borderRadius: 16, border: "1px solid #1e293b", padding: 20 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: 16 }}>
                  <div>
                    <div style={{ fontSize: 15, fontWeight: 700, color: "#f8fafc" }}>{p.email}</div>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 4 }}>
                      <Badge label={p.role} color={ROLE_COLOR[p.role]} />
                      <span style={{ fontSize: 12, color: "#475569", fontWeight: 700 }}>·</span>
                      <span style={{ fontSize: 12, color: "#64748b", fontWeight: 600 }}>{p.department}</span>
                    </div>
                  </div>
                  <div style={{ fontSize: 11, color: "#475569", display: "flex", alignItems: "center", gap: 6, fontWeight: 700 }}>
                    <Clock size={12} /> {new Date(p.provisioned_at).toLocaleTimeString()}
                  </div>
                </div>

                <div style={{ background: "#0b1120", borderRadius: 12, padding: "16px", border: "1px solid #1e293b" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <div>
                      <div className={styles.microLabel}>Security Token</div>
                      <code style={{ fontSize: 14, color: "#3b82f6", fontWeight: 800, letterSpacing: "0.05em" }}>{p.activation_code}</code>
                    </div>
                    <CopyBtn text={p.activation_code} />
                  </div>
                </div>

                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 12 }}>
                  <div style={{ fontSize: 11, color: "#475569", fontWeight: 600 }}>
                    Expires: <span style={{ color: "#64748b" }}>{new Date(p.expires_at).toLocaleString()}</span>
                  </div>
                  <div style={{ fontSize: 11, color: "#3b82f6", fontWeight: 700, background: "rgba(59, 130, 246, 0.1)", padding: "2px 8px", borderRadius: 4 }}>
                    Awaiting Activation
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
