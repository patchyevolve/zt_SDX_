import React from "react";
import { Building2, Plus, ChevronDown, ChevronRight, Check } from "lucide-react";
import styles from "./styles.module.css";
import { Badge, AdminCard } from "./shared";

export default function AdminOrgTab({
  myOrg, orgs, expandedOrg, departments,
  orgName, orgDomain, orgMsg,
  onCreateOrg, onExpandOrg,
  setOrgName, setOrgDomain,
}) {
  return (
    <div className={styles.flexRow}>
      {myOrg ? (
        <AdminCard title="Core Organization" icon={Building2}>
          <div style={{ fontSize: 24, fontWeight: 800, color: "#f8fafc", marginBottom: 4, letterSpacing: "-0.01em" }}>{myOrg.name}</div>
          <div style={{ fontSize: 14, color: "#64748b", fontWeight: 500, marginBottom: 20 }}>{myOrg.domain} · {myOrg.country}</div>

          <button onClick={() => onExpandOrg(myOrg)}
            style={{ background: "rgba(30, 41, 59, 0.5)", border: "1px solid #1e293b", borderRadius: 10, color: "#e2e8f0", padding: "10px 16px", cursor: "pointer", fontSize: 13, display: "flex", alignItems: "center", gap: 8, fontWeight: 600, width: "100%", justifyContent: "center" }}>
            {expandedOrg?.id === myOrg.id ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
            {expandedOrg?.id === myOrg.id ? "Hide Department Hierarchy" : "View Department Hierarchy"}
          </button>

          {expandedOrg?.id === myOrg.id && (
            <div style={{ marginTop: 20, display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
              {departments.map((d) => (
                <div key={d.id} style={{ padding: "10px", background: "rgba(15, 23, 42, 0.5)", borderRadius: 10, border: "1px solid #1e293b", fontSize: 12, color: "#94a3b8", fontWeight: 600, textAlign: "center" }}>
                  {d.name}
                </div>
              ))}
            </div>
          )}

          <div style={{ marginTop: 24, padding: "12px 16px", background: "#0b1120", borderRadius: 10, border: "1px solid #1e293b" }}>
            <div className={styles.microLabel}>System Resource ID</div>
            <code style={{ fontSize: 12, color: "#64748b" }}>{myOrg.id}</code>
          </div>
        </AdminCard>
      ) : (
        <AdminCard title="Initialize Organization" icon={Plus}>
          <p style={{ fontSize: 14, color: "#64748b", marginBottom: 24, fontWeight: 500 }}>Each administrator account is linked to a single, isolated organizational tenant.</p>
          <form onSubmit={onCreateOrg} style={{ display: "flex", flexDirection: "column", gap: 20 }}>
            {[
              { label: "Organization Legal Name", val: orgName, set: setOrgName, ph: "Acme Corp Ltd." },
              { label: "Primary Domain", val: orgDomain, set: setOrgDomain, ph: "acme.com" },
            ].map(({ label, val, set, ph }) => (
              <div key={label}>
                <label className={styles.label}>{label}</label>
                <input
                  value={val} onChange={(e) => set(e.target.value)} placeholder={ph} required
                  className={styles.input}
                />
              </div>
            ))}
            <button type="submit" className={styles.primaryBtn}>Bootstrap Organization</button>
            {orgMsg && (
              <div style={{
                marginTop: 16, padding: "12px", borderRadius: 10, fontSize: 13, fontWeight: 600,
                background: orgMsg.startsWith("✓") ? "rgba(16, 185, 129, 0.1)" : "rgba(239, 68, 68, 0.1)",
                color: orgMsg.startsWith("✓") ? "#10b981" : "#ef4444",
                border: `1px solid ${orgMsg.startsWith("✓") ? "#10b98140" : "#ef444440"}`
              }}>
                {orgMsg}
              </div>
            )}
          </form>
        </AdminCard>
      )}

      <div style={{ flex: 1.5, display: "flex", flexDirection: "column", gap: 24 }}>
        <div style={{ background: "rgba(30, 41, 59, 0.4)", borderRadius: 16, padding: 24, border: "1px solid #1e293b" }}>
          <h3 style={{ fontSize: 14, fontWeight: 700, color: "#f8fafc", marginBottom: 16, textTransform: "uppercase", letterSpacing: "0.05em" }}>Global Tenants</h3>
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {orgs.map((o) => (
              <div key={o.id} style={{ padding: "12px 16px", background: "#0f172a", borderRadius: 10, border: "1px solid #1e293b", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <div>
                  <div style={{ fontSize: 14, fontWeight: 700, color: "#e2e8f0" }}>{o.name}</div>
                  <div style={{ fontSize: 11, color: "#475569", fontWeight: 600 }}>{o.domain}</div>
                </div>
                <Badge label={o.country || "IN"} color="#3b82f6" />
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
