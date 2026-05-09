import React, { useEffect, useState, useCallback } from "react";
import { useAuth } from "../context/AuthContext";
import { createOrg, listOrgs, getDepartments, listUsers, listShares, listRiskProfiles, getUserRiskProfile } from "../api/admin";
import { provision, getMe } from "../api/auth";
import api from "../api/client";
import {
  Building2, Users, Plus, ChevronDown, ChevronRight, ChevronLeft,
  Copy, Check, Clock, RefreshCw, ShieldAlert, X, Shield, CheckCircle, Trash2, Eye
} from "lucide-react";

const ROLES = ["SUPER_ADMIN", "SECURITY_ADMIN", "DEPT_HEAD", "MANAGER", "EMPLOYEE", "AUDITOR"];
const ROLE_COLOR = { SUPER_ADMIN: "#f59e0b", SECURITY_ADMIN: "#ef4444", DEPT_HEAD: "#8b5cf6", MANAGER: "#3b82f6", EMPLOYEE: "#10b981", AUDITOR: "#6366f1" };
const RISK_COLOR = { LOW: "#10b981", MEDIUM: "#f59e0b", HIGH: "#ef4444", CRITICAL: "#dc2626" };
const STATUS_COLOR = { ACTIVE: "#10b981", PENDING_ACTIVATION: "#f59e0b", SUSPENDED: "#ef4444" };

function CopyBtn({ text }) {
  const [ok, setOk] = useState(false);
  return (
    <button onClick={() => { navigator.clipboard.writeText(text); setOk(true); setTimeout(() => setOk(false), 2000); }}
      style={{ background: ok ? "#10b98115" : "#1e293b", border: `1px solid ${ok ? "#10b98140" : "#334155"}`, borderRadius: 8, padding: "4px 12px", cursor: "pointer", color: ok ? "#10b981" : "#94a3b8", fontSize: 12, display: "flex", alignItems: "center", gap: 6, fontWeight: 600 }}>
      {ok ? <Check size={12} /> : <Copy size={12} />}{ok ? "Copied" : "Copy Code"}
    </button>
  );
}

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

function AdminCard({ title, icon: Icon, children, color = "#3b82f6" }) {
  return (
    <div style={{ background: "rgba(30, 41, 59, 0.4)", backdropFilter: "blur(8px)", borderRadius: 16, border: "1px solid #1e293b", padding: 24, flex: 1, minWidth: 360 }}>
      <h3 style={{ fontSize: 14, fontWeight: 700, color: "#f8fafc", marginBottom: 20, textTransform: "uppercase", letterSpacing: "0.05em", display: "flex", alignItems: "center", gap: 8 }}>
        <Icon size={16} color={color} /> {title}
      </h3>
      {children}
    </div>
  );
}

export default function Admin() {
  const { user, setUser } = useAuth();
  const [tab, setTab] = useState("org");
  const [orgs, setOrgs] = useState([]);
  const [myOrg, setMyOrg] = useState(null);
  const [expandedOrg, setExpandedOrg] = useState(null);
  const [departments, setDepartments] = useState([]);

  // Org form
  const [orgName, setOrgName] = useState("");
  const [orgDomain, setOrgDomain] = useState("");
  const [orgMsg, setOrgMsg] = useState("");

  // Provision
  const [provEmail, setProvEmail] = useState("");
  const [provRole, setProvRole] = useState("EMPLOYEE");
  const [provDept, setProvDept] = useState("");
  const [provError, setProvError] = useState("");
  const [provLoading, setProvLoading] = useState(false);
  const [provHistory, setProvHistory] = useState([]);

  // Lists
  const [accounts, setAccounts] = useState([]);
  const [shares, setShares] = useState([]);
  const [riskProfiles, setRiskProfiles] = useState([]);
  const [listLoading, setListLoading] = useState(false);

  // Risk drill-down
  const [riskDetail, setRiskDetail] = useState(null);
  const [riskDetailLoading, setRiskDetailLoading] = useState(false);

  // Account action
  const [actionMsg, setActionMsg] = useState("");

  const loadOrgs = useCallback(() => {
    getMe().then((meRes) => {
      const freshOrgId = meRes.data?.org_id || user?.org_id;
      if (setUser && meRes.data) setUser((prev) => ({ ...prev, ...meRes.data }));
      listOrgs().then((r) => {
        const all = r.data || [];
        setOrgs(all);
        if (freshOrgId) setMyOrg(all.find((o) => o.id === freshOrgId) || null);
      }).catch(() => {});
    }).catch(() => {
      if (user?.org_id) {
        listOrgs().then((r) => {
          const all = r.data || [];
          setOrgs(all);
          setMyOrg(all.find((o) => o.id === user.org_id) || null);
        }).catch(() => {});
      }
    });
  }, [user?.org_id, setUser]);

  useEffect(() => { loadOrgs(); }, [loadOrgs]);

  const loadTab = (t) => {
    setTab(t);
    setActionMsg("");
    if (t === "accounts") {
      setListLoading(true);
      listUsers().then((r) => setAccounts(Array.isArray(r.data) ? r.data : [])).catch(() => {}).finally(() => setListLoading(false));
    }
    if (t === "shares") {
      setListLoading(true);
      listShares().then((r) => setShares(r.data?.shares || [])).catch(() => {}).finally(() => setListLoading(false));
    }
    if (t === "risk") {
      setListLoading(true);
      listRiskProfiles().then((r) => setRiskProfiles(r.data?.profiles || [])).catch(() => {}).finally(() => setListLoading(false));
    }
  };

  const handleExpandOrg = async (org) => {
    if (expandedOrg?.id === org.id) { setExpandedOrg(null); return; }
    setExpandedOrg(org);
    const r = await getDepartments(org.id).catch(() => ({ data: [] }));
    setDepartments(r.data || []);
  };

  const handleCreateOrg = async (e) => {
    e.preventDefault(); setOrgMsg("");
    if (myOrg) { setOrgMsg("You already have an organization. One org per admin."); return; }
    try {
      const r = await createOrg(orgName, orgDomain, "IN");
      setOrgMsg(`✓ "${r.data.name}" created with 6 default departments.`);
      setOrgName(""); setOrgDomain("");
      const meRes = await getMe().catch(() => null);
      if (meRes?.data && setUser) setUser((prev) => ({ ...prev, ...meRes.data }));
      listOrgs().then((res) => {
        const all = res.data || [];
        setOrgs(all);
        setMyOrg(all.find((o) => o.id === r.data?.id) || all[0] || null);
      });
    } catch (err) {
      setOrgMsg(err.response?.data?.detail || "Failed to create org");
    }
  };

  const handleProvision = async (e) => {
    e.preventDefault(); setProvError(""); setProvLoading(true);
    const orgId = myOrg?.id || orgs[0]?.id;
    if (!orgId) { setProvError("Create an organization first."); setProvLoading(false); return; }
    try {
      const r = await provision(orgId, provEmail, provRole, provDept);
      setProvHistory((prev) => [{
        email: provEmail, role: provRole, department: provDept,
        org: myOrg?.name || orgs[0]?.name,
        activation_code: r.data.activation_code,
        expires_at: r.data.expires_at,
        provisioned_at: new Date().toISOString(),
      }, ...prev]);
      setProvEmail(""); setProvDept("");
      listUsers().then((r) => setAccounts(Array.isArray(r.data) ? r.data : [])).catch(() => {});
    } catch (err) {
      setProvError(err.response?.data?.detail || "Provisioning failed");
    } finally { setProvLoading(false); }
  };

  const handleRevokeShare = async (shareId) => {
    try {
      await api.delete(`/shares/${shareId}`).catch(() => {});
      setShares((prev) => prev.map((s) => s.id === shareId ? { ...s, status: "REVOKED" } : s));
      setActionMsg("Share revoked.");
    } catch {
      setActionMsg("Could not revoke share.");
    }
  };

  const handleViewRisk = async (userId) => {
    setRiskDetailLoading(true);
    try {
      const r = await getUserRiskProfile(userId);
      setRiskDetail({ ...r.data, user_id: userId });
    } catch {
      setRiskDetail({ user_id: userId, error: "No risk profile found" });
    } finally { setRiskDetailLoading(false); }
  };

  const TABS = [
    { id: "org", label: "Organization", icon: Building2 },
    { id: "provision", label: "Provisioning", icon: Users, badge: provHistory.length },
    { id: "accounts", label: "Accounts", icon: Users },
    { id: "shares", label: "Active Shares", icon: RefreshCw },
    { id: "risk", label: "Risk Center", icon: ShieldAlert },
  ];

  return (
    <div style={{ animation: "fadeIn 0.5s ease-out" }}>
      <style>{`
        @keyframes fadeIn { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }
        .admin-tab { transition: all 0.2s; }
        .admin-tab:hover { background: rgba(59, 130, 246, 0.1) !important; color: #fff !important; }
        table tbody tr:hover { background: rgba(30, 41, 59, 0.3); }
      `}</style>

      {/* Header Section */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", marginBottom: 32 }}>
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8 }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: "#3b82f6", textTransform: "uppercase", letterSpacing: "0.1em" }}>Control Center</span>
            <div style={{ width: 40, height: 1, background: "#1e293b" }}></div>
          </div>
          <h1 style={{ fontSize: 28, fontWeight: 800, color: "#f8fafc", margin: 0, letterSpacing: "-0.02em" }}>
            Admin <span style={{ color: "#3b82f6" }}>Infrastructure</span>
          </h1>
          <p style={{ color: "#64748b", fontSize: 15, marginTop: 8, fontWeight: 500 }}>
            Manage organizational hierarchy, user access, and system-wide security policies.
          </p>
        </div>
        
        <div style={{ display: "flex", background: "#0f172a", padding: 4, borderRadius: 12, border: "1px solid #1e293b" }}>
          {TABS.map(({ id, label, icon: Icon, badge }) => (
            <button
              key={id}
              className="admin-tab"
              onClick={() => loadTab(id)}
              style={{
                display: "flex", alignItems: "center", gap: 8, padding: "10px 16px",
                background: tab === id ? "#3b82f6" : "transparent",
                color: tab === id ? "#fff" : "#64748b",
                border: "none", borderRadius: 10, cursor: "pointer", fontSize: 13, fontWeight: 700,
                position: "relative"
              }}
            >
              <Icon size={16} />
              {label}
              {badge > 0 && (
                <span style={{ 
                  position: "absolute", top: -4, right: -4, background: "#ef4444", color: "#fff", 
                  borderRadius: 99, fontSize: 9, padding: "2px 5px", fontWeight: 800,
                  boxShadow: "0 2px 4px rgba(239, 68, 68, 0.4)"
                }}>
                  {badge}
                </span>
              )}
            </button>
          ))}
        </div>
      </div>

      {actionMsg && (
        <div style={{ background: "rgba(16, 185, 129, 0.1)", border: "1px solid rgba(16, 185, 129, 0.2)", padding: "12px 16px", borderRadius: 10, color: "#34d399", fontSize: 14, marginBottom: 24, display: "flex", alignItems: "center", gap: 10 }}>
          <Check size={18} /> {actionMsg}
        </div>
      )}

      {/* ── ORGANIZATION ── */}
      {tab === "org" && (
        <div style={{ display: "flex", gap: 24, flexWrap: "wrap" }}>
          {myOrg ? (
            <AdminCard title="Core Organization" icon={Building2}>
              <div style={{ fontSize: 24, fontWeight: 800, color: "#f8fafc", marginBottom: 4, letterSpacing: "-0.01em" }}>{myOrg.name}</div>
              <div style={{ fontSize: 14, color: "#64748b", fontWeight: 500, marginBottom: 20 }}>{myOrg.domain} · {myOrg.country}</div>
              
              <button 
                onClick={() => handleExpandOrg(myOrg)} 
                style={{ 
                  background: "rgba(30, 41, 59, 0.5)", border: "1px solid #1e293b", borderRadius: 10, 
                  color: "#e2e8f0", padding: "10px 16px", cursor: "pointer", fontSize: 13, 
                  display: "flex", alignItems: "center", gap: 8, fontWeight: 600, width: "100%", justifyContent: "center"
                }}
              >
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
                <div style={{ fontSize: 10, color: "#475569", fontWeight: 800, textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: 4 }}>System Resource ID</div>
                <code style={{ fontSize: 12, color: "#64748b" }}>{myOrg.id}</code>
              </div>
            </AdminCard>
          ) : (
            <AdminCard title="Initialize Organization" icon={Plus}>
              <p style={{ fontSize: 14, color: "#64748b", marginBottom: 24, fontWeight: 500 }}>Each administrator account is linked to a single, isolated organizational tenant.</p>
              <form onSubmit={handleCreateOrg} style={{ display: "flex", flexDirection: "column", gap: 20 }}>
                {[
                  { label: "Organization Legal Name", val: orgName, set: setOrgName, ph: "Acme Corp Ltd." },
                  { label: "Primary Domain", val: orgDomain, set: setOrgDomain, ph: "acme.com" },
                ].map(({ label, val, set, ph }) => (
                  <div key={label}>
                    <label style={{ fontSize: 12, fontWeight: 700, color: "#94a3b8", textTransform: "uppercase", letterSpacing: "0.05em", display: "block", marginBottom: 8 }}>{label}</label>
                    <input 
                      value={val} 
                      onChange={(e) => set(e.target.value)} 
                      placeholder={ph} 
                      required
                      style={{ width: "100%", padding: "12px 16px", background: "#0f172a", border: "1px solid #1e293b", borderRadius: 10, color: "#f8fafc", fontSize: 14, boxSizing: "border-box" }} 
                    />
                  </div>
                ))}
                <button type="submit" style={{ width: "100%", padding: "12px", background: "#3b82f6", border: "none", borderRadius: 10, color: "#fff", fontWeight: 700, fontSize: 14, cursor: "pointer", boxShadow: "0 4px 12px rgba(59, 130, 246, 0.3)" }}>
                  Bootstrap Organization
                </button>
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
      )}

      {/* ── PROVISION ── */}
      {tab === "provision" && (
        <div style={{ display: "flex", gap: 24, flexWrap: "wrap", alignItems: "flex-start" }}>
          <AdminCard title="Provision Employee" icon={Users}>
            {myOrg && <p style={{ fontSize: 13, color: "#64748b", marginBottom: 20, fontWeight: 500 }}>Onboarding to: <strong style={{ color: "#3b82f6" }}>{myOrg.name}</strong></p>}
            {!myOrg && <p style={{ fontSize: 13, color: "#ef4444", marginBottom: 20, fontWeight: 600 }}>⚠ Initialize an organization first.</p>}
            <form onSubmit={handleProvision} style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <div>
                <label style={{ fontSize: 12, fontWeight: 700, color: "#94a3b8", textTransform: "uppercase", letterSpacing: "0.05em", display: "block", marginBottom: 8 }}>Email Address</label>
                <input type="email" value={provEmail} onChange={(e) => setProvEmail(e.target.value)} placeholder="employee@company.com" required
                  style={{ width: "100%", padding: "12px 16px", background: "#0f172a", border: "1px solid #1e293b", borderRadius: 10, color: "#f8fafc", fontSize: 14, boxSizing: "border-box" }} />
              </div>
              <div>
                <label style={{ fontSize: 12, fontWeight: 700, color: "#94a3b8", textTransform: "uppercase", letterSpacing: "0.05em", display: "block", marginBottom: 8 }}>Department</label>
                <input value={provDept} onChange={(e) => setProvDept(e.target.value)} placeholder="Engineering" required
                  style={{ width: "100%", padding: "12px 16px", background: "#0f172a", border: "1px solid #1e293b", borderRadius: 10, color: "#f8fafc", fontSize: 14, boxSizing: "border-box" }} />
              </div>
              <div>
                <label style={{ fontSize: 12, fontWeight: 700, color: "#94a3b8", textTransform: "uppercase", letterSpacing: "0.05em", display: "block", marginBottom: 8 }}>Assigned Role</label>
                <select value={provRole} onChange={(e) => setProvRole(e.target.value)}
                  style={{ width: "100%", padding: "12px 16px", background: "#0f172a", border: "1px solid #1e293b", borderRadius: 10, color: "#f8fafc", fontSize: 14, cursor: "pointer" }}>
                  {ROLES.map((r) => <option key={r}>{r}</option>)}
                </select>
              </div>
              <button type="submit" disabled={provLoading || !myOrg} style={{ width: "100%", marginTop: 8, padding: "12px", background: (provLoading || !myOrg) ? "rgba(30, 41, 59, 0.5)" : "#3b82f6", border: "none", borderRadius: 10, color: "#fff", fontWeight: 700, fontSize: 14, cursor: (provLoading || !myOrg) ? "not-allowed" : "pointer", boxShadow: !myOrg ? "none" : "0 4px 12px rgba(59, 130, 246, 0.3)" }}>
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
                          <div style={{ fontSize: 10, color: "#475569", fontWeight: 800, textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: 4 }}>Security Token</div>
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
      )}

      {/* ── ACCOUNTS ── */}
      {tab === "accounts" && (
        <div style={{ background: "#0f172a", borderRadius: 16, border: "1px solid #1e293b", overflow: "hidden", boxShadow: "0 4px 20px rgba(0,0,0,0.2)" }}>
          <div style={{ padding: "20px 24px", borderBottom: "1px solid #1e293b", display: "flex", justifyContent: "space-between", alignItems: "center", background: "rgba(30, 41, 59, 0.2)" }}>
            <h2 style={{ fontSize: 16, fontWeight: 700, color: "#f8fafc", margin: 0 }}>Identity Registry ({accounts.length})</h2>
            <button onClick={() => { setListLoading(true); listUsers().then((r) => setAccounts(Array.isArray(r.data) ? r.data : [])).finally(() => setListLoading(false)); }}
              style={{ background: "none", border: "1px solid #1e293b", borderRadius: 10, color: "#94a3b8", padding: "8px 16px", cursor: "pointer", fontSize: 13, display: "flex", alignItems: "center", gap: 8, fontWeight: 600 }}>
              <RefreshCw size={14} /> Sync Identities
            </button>
          </div>
          
          <div style={{ overflowX: "auto" }}>
            {listLoading ? <div style={{ padding: 64, textAlign: "center", color: "#64748b", fontSize: 15 }}>Establishing identity provider connection...</div> :
              accounts.length === 0 ? <div style={{ padding: 64, textAlign: "center", color: "#64748b", fontSize: 15 }}>No active identities found in this tenant.</div> : (
                <table style={{ width: "100%", borderCollapse: "collapse" }}>
                  <thead>
                    <tr style={{ background: "rgba(15, 23, 42, 0.8)" }}>
                      {["Email Identity", "Access Role", "Department", "Status", "Live Risk", "Clearance", "Actions"].map((h) => (
                        <th key={h} style={{ padding: "16px 24px", textAlign: "left", fontSize: 11, color: "#475569", fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.05em" }}>{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {accounts.map((a) => (
                      <tr key={a.id} style={{ borderTop: "1px solid #1e293b", transition: "all 0.2s" }}>
                        <td style={{ padding: "16px 24px" }}>
                          <div style={{ fontSize: 14, color: "#f8fafc", fontWeight: 600 }}>{a.email}</div>
                          <div style={{ fontSize: 11, color: "#475569", marginTop: 2, fontFamily: "monospace" }}>{a.id.slice(0, 18)}...</div>
                        </td>
                        <td style={{ padding: "16px 24px" }}><Badge label={a.role} color={ROLE_COLOR[a.role]} /></td>
                        <td style={{ padding: "16px 24px", fontSize: 13, color: "#94a3b8", fontWeight: 500 }}>{a.department || "General"}</td>
                        <td style={{ padding: "16px 24px" }}><Badge label={a.status} color={STATUS_COLOR[a.status]} /></td>
                        <td style={{ padding: "16px 24px" }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                            <div style={{ width: 60, height: 4, background: "#1e293b", borderRadius: 99, overflow: "hidden" }}>
                              <div style={{ width: `${Math.min(a.risk_score || 0, 100)}%`, height: "100%", background: (a.risk_score || 0) >= 60 ? "#ef4444" : (a.risk_score || 0) >= 30 ? "#f59e0b" : "#10b981", borderRadius: 99 }} />
                            </div>
                            <span style={{ fontSize: 14, fontWeight: 800, color: (a.risk_score || 0) >= 60 ? "#ef4444" : (a.risk_score || 0) >= 30 ? "#f59e0b" : "#10b981" }}>{a.risk_score ?? 0}</span>
                          </div>
                        </td>
                        <td style={{ padding: "16px 24px", fontSize: 13, color: "#64748b", fontWeight: 700 }}>{a.clearance_level}</td>
                        <td style={{ padding: "16px 24px" }}>
                          <button
                            onClick={() => handleViewRisk(a.id)}
                            style={{ background: "rgba(59, 130, 246, 0.1)", border: "1px solid rgba(59, 130, 246, 0.2)", borderRadius: 8, padding: "6px 12px", cursor: "pointer", color: "#3b82f6", fontSize: 11, fontWeight: 700, transition: "all 0.2s" }}
                            onMouseEnter={(e) => e.currentTarget.style.background = "rgba(59, 130, 246, 0.2)"}
                            onMouseLeave={(e) => e.currentTarget.style.background = "rgba(59, 130, 246, 0.1)"}
                          >
                            Profile
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
          </div>
        </div>
      )}

      {/* ── SHARES ── */}
      {tab === "shares" && (
        <div style={{ background: "#0f172a", borderRadius: 16, border: "1px solid #1e293b", overflow: "hidden", boxShadow: "0 4px 20px rgba(0,0,0,0.2)" }}>
          <div style={{ padding: "20px 24px", borderBottom: "1px solid #1e293b", display: "flex", justifyContent: "space-between", alignItems: "center", background: "rgba(30, 41, 59, 0.2)" }}>
            <h2 style={{ fontSize: 16, fontWeight: 700, color: "#f8fafc", margin: 0 }}>Active Perimeter Shares ({shares.length})</h2>
            <button onClick={() => { setListLoading(true); listShares().then((r) => setShares(r.data?.shares || [])).finally(() => setListLoading(false)); }}
              style={{ background: "none", border: "1px solid #1e293b", borderRadius: 10, color: "#94a3b8", padding: "8px 16px", cursor: "pointer", fontSize: 13, display: "flex", alignItems: "center", gap: 8, fontWeight: 600 }}>
              <RefreshCw size={14} /> Sync Shares
            </button>
          </div>
          
          <div style={{ overflowX: "auto" }}>
            {listLoading ? <div style={{ padding: 64, textAlign: "center", color: "#64748b", fontSize: 15 }}>Fetching external access vectors...</div> :
              shares.length === 0 ? <div style={{ padding: 64, textAlign: "center", color: "#64748b", fontSize: 15 }}>No active data shares in this organization.</div> : (
                <table style={{ width: "100%", borderCollapse: "collapse" }}>
                  <thead>
                    <tr style={{ background: "rgba(15, 23, 42, 0.8)" }}>
                      {["Recipient Identity", "Status", "Quota Left", "Watermark", "Expiry Vector", "Created", "Actions"].map((h) => (
                        <th key={h} style={{ padding: "16px 24px", textAlign: "left", fontSize: 11, color: "#475569", fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.05em" }}>{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {shares.map((s) => {
                      const expired = s.expiry && new Date(s.expiry) < new Date();
                      const statusColor = { ACTIVE: "#10b981", EXHAUSTED: "#f59e0b", EXPIRED: "#ef4444", REVOKED: "#ef4444" }[s.status] || "#64748b";
                      const canRevoke = s.status === "ACTIVE" && !expired;
                      return (
                        <tr key={s.id} style={{ borderTop: "1px solid #1e293b", transition: "all 0.2s" }}>
                          <td style={{ padding: "16px 24px" }}>
                            <div style={{ fontSize: 14, color: "#f8fafc", fontWeight: 600 }}>{s.recipient || "Public Access"}</div>
                            <div style={{ fontSize: 11, color: "#475569", marginTop: 2, fontFamily: "monospace" }}>{s.id.slice(0, 18)}...</div>
                          </td>
                          <td style={{ padding: "16px 24px" }}><Badge label={expired ? "EXPIRED" : s.status} color={expired ? "#ef4444" : statusColor} /></td>
                          <td style={{ padding: "16px 24px", fontSize: 14, color: "#f8fafc", fontWeight: 800 }}>{s.downloads_left}</td>
                          <td style={{ padding: "16px 24px" }}>
                            <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                              <div style={{ width: 6, height: 6, borderRadius: 3, background: s.watermark ? "#10b981" : "#334155" }}></div>
                              <span style={{ fontSize: 12, fontWeight: 700, color: s.watermark ? "#10b981" : "#475569" }}>{s.watermark ? "ENABLED" : "DISABLED"}</span>
                            </div>
                          </td>
                          <td style={{ padding: "16px 24px", fontSize: 13, color: expired ? "#ef4444" : "#64748b", fontWeight: 500 }}>
                            {s.expiry ? new Date(s.expiry).toLocaleString() : "Permanent"}
                          </td>
                          <td style={{ padding: "16px 24px", fontSize: 13, color: "#64748b", fontWeight: 500 }}>
                            {s.created_at ? new Date(s.created_at).toLocaleDateString() : "—"}
                          </td>
                          <td style={{ padding: "16px 24px" }}>
                            {canRevoke && (
                              <button
                                onClick={() => handleRevokeShare(s.id)}
                                style={{ background: "rgba(239, 68, 68, 0.1)", border: "1px solid rgba(239, 68, 68, 0.2)", borderRadius: 8, padding: "6px 12px", cursor: "pointer", color: "#f87171", fontSize: 11, fontWeight: 700, transition: "all 0.2s" }}
                                onMouseEnter={(e) => e.currentTarget.style.background = "rgba(239, 68, 68, 0.2)"}
                                onMouseLeave={(e) => e.currentTarget.style.background = "rgba(239, 68, 68, 0.1)"}
                              >
                                Revoke
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
          </div>
        </div>
      )}

      {/* ── RISK SCORES ── */}
      {tab === "risk" && (
        <div style={{ background: "#0f172a", borderRadius: 16, border: "1px solid #1e293b", overflow: "hidden", boxShadow: "0 4px 20px rgba(0,0,0,0.2)" }}>
          <div style={{ padding: "20px 24px", borderBottom: "1px solid #1e293b", display: "flex", justifyContent: "space-between", alignItems: "center", background: "rgba(30, 41, 59, 0.2)" }}>
            <h2 style={{ fontSize: 16, fontWeight: 700, color: "#f8fafc", margin: 0 }}>Behavioral Risk Index ({riskProfiles.length})</h2>
            <button onClick={() => { setListLoading(true); listRiskProfiles().then((r) => setRiskProfiles(r.data?.profiles || [])).finally(() => setListLoading(false)); }}
              style={{ background: "none", border: "1px solid #1e293b", borderRadius: 10, color: "#94a3b8", padding: "8px 16px", cursor: "pointer", fontSize: 13, display: "flex", alignItems: "center", gap: 8, fontWeight: 600 }}>
              <RefreshCw size={14} /> Refresh Index
            </button>
          </div>
          
          <div style={{ overflowX: "auto" }}>
            {listLoading ? <div style={{ padding: 64, textAlign: "center", color: "#64748b", fontSize: 15 }}>Analyzing behavioral telemetry...</div> :
              riskProfiles.length === 0 ? (
                <div style={{ padding: 64, textAlign: "center", color: "#64748b", fontSize: 15 }}>
                  Risk engine initializing. No active profiles detected.
                </div>
              ) : (
                <table style={{ width: "100%", borderCollapse: "collapse" }}>
                  <thead>
                    <tr style={{ background: "rgba(15, 23, 42, 0.8)" }}>
                      {["Identity ID", "Magnitude Score", "Threat Level", "System Recommendation", "Events Scored", "Actions"].map((h) => (
                        <th key={h} style={{ padding: "16px 24px", textAlign: "left", fontSize: 11, color: "#475569", fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.05em" }}>{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {riskProfiles.map((p, i) => (
                      <tr key={i} style={{ borderTop: "1px solid #1e293b", transition: "all 0.2s" }}>
                        <td style={{ padding: "16px 24px", fontSize: 13, color: "#94a3b8", fontFamily: "monospace" }}>{p.user_id?.slice(0, 24)}...</td>
                        <td style={{ padding: "16px 24px" }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                            <div style={{ width: 80, height: 6, background: "#1e293b", borderRadius: 99, overflow: "hidden" }}>
                              <div style={{ width: `${Math.min(p.risk_score, 100)}%`, height: "100%", background: RISK_COLOR[p.risk_level] || "#64748b", borderRadius: 99 }} />
                            </div>
                            <span style={{ fontSize: 14, fontWeight: 800, color: RISK_COLOR[p.risk_level] || "#64748b" }}>{Math.round(p.risk_score)}</span>
                          </div>
                        </td>
                        <td style={{ padding: "16px 24px" }}><Badge label={p.risk_level} color={RISK_COLOR[p.risk_level]} /></td>
                        <td style={{ padding: "16px 24px" }}>
                          <Badge label={p.recommended_action}
                            color={{ ALLOW: "#10b981", LOG: "#3b82f6", MFA_REQUIRED: "#f59e0b", DENY: "#ef4444" }[p.recommended_action] || "#64748b"} />
                        </td>
                        <td style={{ padding: "16px 24px", fontSize: 14, color: "#f8fafc", fontWeight: 800 }}>{p.score_count}</td>
                        <td style={{ padding: "16px 24px" }}>
                          <button
                            onClick={() => handleViewRisk(p.user_id)}
                            style={{ background: "rgba(59, 130, 246, 0.1)", border: "1px solid rgba(59, 130, 246, 0.2)", borderRadius: 8, padding: "6px 12px", cursor: "pointer", color: "#3b82f6", fontSize: 11, fontWeight: 700 }}
                          >
                            Details
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
          </div>
        </div>
      )}

      {/* Risk detail modal */}
      {riskDetail && (
        <div style={{ position: "fixed", inset: 0, background: "rgba(0,0,0,0.8)", backdropFilter: "blur(4px)", display: "flex", alignItems: "center", justifyContent: "center", zIndex: 100, padding: 16 }}>
          <div style={{ background: "#0f172a", borderRadius: 20, padding: 32, width: "100%", maxWidth: 480, border: "1px solid #1e293b", boxShadow: "0 25px 50px -12px rgba(0,0,0,0.5)" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 24 }}>
              <h3 style={{ fontSize: 18, fontWeight: 800, color: "#f8fafc", margin: 0, display: "flex", alignItems: "center", gap: 10 }}>
                <ShieldAlert size={20} color="#f59e0b" /> Forensic Risk Profile
              </h3>
              <button onClick={() => setRiskDetail(null)} style={{ background: "rgba(30, 41, 59, 0.5)", border: "none", color: "#64748b", cursor: "pointer", width: 32, height: 32, borderRadius: 16, display: "flex", alignItems: "center", justifyContent: "center" }}>
                <X size={18} />
              </button>
            </div>
            
            {riskDetailLoading ? (
              <div style={{ padding: 48, textAlign: "center", color: "#64748b" }}>Analyzing profile vectors...</div>
            ) : riskDetail.error ? (
              <div style={{ color: "#ef4444", fontSize: 14, padding: 20, background: "rgba(239, 68, 68, 0.1)", borderRadius: 12, border: "1px solid rgba(239, 68, 68, 0.2)" }}>{riskDetail.error}</div>
            ) : (
              <>
                <div style={{ marginBottom: 24 }}>
                  <div style={{ fontSize: 10, color: "#475569", fontWeight: 800, textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: 6 }}>Identity Principal</div>
                  <code style={{ fontSize: 13, color: "#3b82f6", background: "rgba(59, 130, 246, 0.05)", padding: "4px 8px", borderRadius: 6, display: "block" }}>{riskDetail.user_id}</code>
                </div>
                
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 20, marginBottom: 24 }}>
                  <div style={{ background: "#0b1120", borderRadius: 16, padding: 20, textAlign: "center", border: "1px solid #1e293b" }}>
                    <div style={{ fontSize: 36, fontWeight: 800, color: RISK_COLOR[riskDetail.risk_level] || "#64748b", letterSpacing: "-0.02em" }}>
                      {Math.round(riskDetail.risk_score || 0)}
                    </div>
                    <div style={{ fontSize: 11, color: "#475569", fontWeight: 700, textTransform: "uppercase", marginTop: 4 }}>Risk Index</div>
                  </div>
                  <div style={{ background: "#0b1120", borderRadius: 16, padding: 20, textAlign: "center", border: "1px solid #1e293b" }}>
                    <div style={{ fontSize: 16, fontWeight: 800, color: RISK_COLOR[riskDetail.risk_level] || "#64748b", textTransform: "uppercase", letterSpacing: "0.05em", marginTop: 12 }}>
                      {riskDetail.risk_level || "UNCERTAIN"}
                    </div>
                    <div style={{ fontSize: 11, color: "#475569", fontWeight: 700, textTransform: "uppercase", marginTop: 8 }}>Threat Level</div>
                  </div>
                </div>
                
                <div style={{ background: "#0b1120", borderRadius: 16, padding: 20, marginBottom: 24, border: "1px solid #1e293b" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
                    <span style={{ fontSize: 13, color: "#94a3b8", fontWeight: 600 }}>Policy Decision</span>
                    <Badge label={riskDetail.recommended_action}
                      color={{ ALLOW: "#10b981", LOG: "#3b82f6", MFA_REQUIRED: "#f59e0b", DENY: "#ef4444" }[riskDetail.recommended_action] || "#64748b"} />
                  </div>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span style={{ fontSize: 13, color: "#94a3b8", fontWeight: 600 }}>Telemetry Events</span>
                    <span style={{ fontSize: 14, color: "#f8fafc", fontWeight: 800 }}>{riskDetail.score_count || 0}</span>
                  </div>
                </div>
                
                <div style={{ marginBottom: 8 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11, color: "#475569", fontWeight: 700, textTransform: "uppercase", marginBottom: 8 }}>
                    <span>Trust Gradient</span>
                    <span>{Math.round(riskDetail.risk_score || 0)}/100</span>
                  </div>
                  <div style={{ width: "100%", height: 10, background: "#0b1120", borderRadius: 99, overflow: "hidden", border: "1px solid #1e293b" }}>
                    <div style={{ width: `${Math.min(riskDetail.risk_score || 0, 100)}%`, height: "100%", background: `linear-gradient(90deg, #10b981, ${RISK_COLOR[riskDetail.risk_level] || "#64748b"})`, borderRadius: 99, transition: "width 1s cubic-bezier(0.4, 0, 0.2, 1)" }} />
                  </div>
                </div>
              </>
            )}
            
            <button 
              onClick={() => setRiskDetail(null)} 
              style={{ width: "100%", marginTop: 32, padding: "14px", background: "#3b82f6", border: "none", borderRadius: 12, color: "#fff", fontWeight: 800, fontSize: 14, cursor: "pointer", boxShadow: "0 4px 12px rgba(59, 130, 246, 0.3)", transition: "all 0.2s" }}
              onMouseEnter={(e) => e.currentTarget.style.transform = "translateY(-2px)"}
              onMouseLeave={(e) => e.currentTarget.style.transform = "translateY(0)"}
            >
              Close Profile
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
