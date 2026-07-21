import React, { useEffect, useState, useCallback, useRef } from "react";
import { useAuth } from "../context/AuthContext";
import { createOrg, listOrgs, getDepartments, listUsers, listShares, listRiskProfiles, getUserRiskProfile } from "../api/admin";
import { provision } from "../api/auth";
import api from "../api/client";
import { Building2, Users, RefreshCw, ShieldAlert, Check } from "lucide-react";
import styles from "./admin/styles.module.css";
import AdminOrgTab from "./admin/AdminOrgTab";
import AdminProvisionTab from "./admin/AdminProvisionTab";
import AdminAccountsTab from "./admin/AdminAccountsTab";
import AdminSharesTab from "./admin/AdminSharesTab";
import AdminRiskTab from "./admin/AdminRiskTab";
import AdminRiskModal from "./admin/AdminRiskModal";

export default function Admin() {
  const { user, refreshUser } = useAuth();
  const [tab, setTab] = useState("org");
  const [orgs, setOrgs] = useState([]);
  const [myOrg, setMyOrg] = useState(null);
  const [expandedOrg, setExpandedOrg] = useState(null);
  const [departments, setDepartments] = useState([]);

  const [orgName, setOrgName] = useState("");
  const [orgDomain, setOrgDomain] = useState("");
  const [orgMsg, setOrgMsg] = useState("");

  const [provEmail, setProvEmail] = useState("");
  const [provRole, setProvRole] = useState("EMPLOYEE");
  const [provDept, setProvDept] = useState("");
  const [provError, setProvError] = useState("");
  const [provLoading, setProvLoading] = useState(false);
  const [provHistory, setProvHistory] = useState([]);

  const [accounts, setAccounts] = useState([]);
  const [shares, setShares] = useState([]);
  const [riskProfiles, setRiskProfiles] = useState([]);
  const [listLoading, setListLoading] = useState(false);

  const [riskDetail, setRiskDetail] = useState(null);
  const [riskDetailLoading, setRiskDetailLoading] = useState(false);

  const [actionMsg, setActionMsg] = useState("");

  const userRef = useRef(user);
  userRef.current = user;

  const loadOrgs = useCallback(() => {
    const currentUser = userRef.current;
    refreshUser().then((meRes) => {
      const freshOrgId = meRes.data?.org_id || currentUser?.org_id;
      listOrgs().then((r) => {
        const all = r.data || [];
        setOrgs(all);
        if (freshOrgId) setMyOrg(all.find((o) => o.id === freshOrgId) || null);
      }).catch(() => {});
    }).catch(() => {
      if (currentUser?.org_id) {
        listOrgs().then((r) => {
          const all = r.data || [];
          setOrgs(all);
          setMyOrg(all.find((o) => o.id === currentUser.org_id) || null);
        }).catch(() => {});
      }
    });
  }, [refreshUser]);

  useEffect(() => { loadOrgs(); }, [loadOrgs]);

  const loadTab = (t) => {
    setTab(t);
    setActionMsg("");
    if (t === "accounts") {
      setListLoading(true);
      listUsers().then((r) => setAccounts(Array.isArray(r.data) ? r.data : [])).catch(() => {}).finally(() => setListLoading(false));
      listRiskProfiles().then((r) => setRiskProfiles(r.data?.profiles || [])).catch(() => {});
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
      await refreshUser().catch(() => null);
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
      await api.delete(`/shares/${shareId}`);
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
    <div className={styles.page}>
      <div className={styles.headerRow}>
        <div>
          <div className={styles.labelRow}>
            <span className={styles.vaultLabel}>Control Center</span>
            <div className={styles.vaultDot}></div>
          </div>
          <h1 className={styles.h1}>
            Admin <span className={styles.h1Accent}>Infrastructure</span>
          </h1>
          <p className={styles.subtitle}>
            Manage organizational hierarchy, user access, and system-wide security policies.
          </p>
        </div>
        <div className={styles.tabBar}>
          {TABS.map(({ id, label, icon: Icon, badge }) => (
            <button key={id} onClick={() => loadTab(id)}
              style={{
                display: "flex", alignItems: "center", gap: 8, padding: "10px 16px",
                background: tab === id ? "#3b82f6" : "transparent",
                color: tab === id ? "#fff" : "#64748b",
                border: "none", borderRadius: 10, cursor: "pointer", fontSize: 13, fontWeight: 700,
                position: "relative"
              }}>
              <Icon size={16} />{label}
              {badge > 0 && <span style={{ position: "absolute", top: -4, right: -4, background: "#ef4444", color: "#fff", borderRadius: 99, fontSize: 9, padding: "2px 5px", fontWeight: 800, boxShadow: "0 2px 4px rgba(239, 68, 68, 0.4)" }}>{badge}</span>}
            </button>
          ))}
        </div>
      </div>

      {actionMsg && (
        <div style={{
          background: "rgba(16, 185, 129, 0.1)", border: "1px solid rgba(16, 185, 129, 0.2)",
          padding: "12px 16px", borderRadius: 10, color: "#34d399", fontSize: 14,
          marginBottom: 24, display: "flex", alignItems: "center", gap: 10
        }}>
          <Check size={18} /> {actionMsg}
        </div>
      )}

      {tab === "org" && (
        <AdminOrgTab
          myOrg={myOrg} orgs={orgs} expandedOrg={expandedOrg} departments={departments}
          orgName={orgName} orgDomain={orgDomain} orgMsg={orgMsg}
          onCreateOrg={handleCreateOrg} onExpandOrg={handleExpandOrg}
          setOrgName={setOrgName} setOrgDomain={setOrgDomain}
        />
      )}

      {tab === "provision" && (
        <AdminProvisionTab
          myOrg={myOrg} provEmail={provEmail} provRole={provRole} provDept={provDept}
          provLoading={provLoading} provError={provError} provHistory={provHistory}
          onProvision={handleProvision}
          setProvEmail={setProvEmail} setProvRole={setProvRole} setProvDept={setProvDept}
        />
      )}

      {tab === "accounts" && (
        <AdminAccountsTab
          accounts={accounts} riskProfiles={riskProfiles} listLoading={listLoading}
          onViewRisk={handleViewRisk}
          onSync={() => { setListLoading(true); listUsers().then((r) => setAccounts(Array.isArray(r.data) ? r.data : [])).catch(() => {}).finally(() => setListLoading(false)); }}
        />
      )}

      {tab === "shares" && (
        <AdminSharesTab
          shares={shares} listLoading={listLoading}
          onRevokeShare={handleRevokeShare}
          onSync={() => { setListLoading(true); listShares().then((r) => setShares(r.data?.shares || [])).catch(() => {}).finally(() => setListLoading(false)); }}
        />
      )}

      {tab === "risk" && (
        <AdminRiskTab
          riskProfiles={riskProfiles} listLoading={listLoading}
          onViewRisk={handleViewRisk}
          onSync={() => { setListLoading(true); listRiskProfiles().then((r) => setRiskProfiles(r.data?.profiles || [])).catch(() => {}).finally(() => setListLoading(false)); }}
        />
      )}

      <AdminRiskModal
        riskDetail={riskDetail} riskDetailLoading={riskDetailLoading}
        onClose={() => setRiskDetail(null)}
      />
    </div>
  );
}
