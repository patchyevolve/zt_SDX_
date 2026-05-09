import React, { useEffect, useState, useCallback } from "react";
import { getAuditEvents, verifyAuditChain } from "../api/admin";
import { Shield, CheckCircle, XCircle, RefreshCw, ChevronLeft, ChevronRight } from "lucide-react";

const ACTION_COLOR = {
  FILE_UPLOAD: "#3b82f6",
  FILE_DOWNLOAD: "#10b981",
  FILE_DELETE: "#ef4444",
  SHARE_CREATED: "#8b5cf6",
  SHARE_DOWNLOAD: "#6366f1",
  SCAN_COMPLETE: "#f59e0b",
  RISK_SCORED: "#f97316",
};

const PAGE_SIZE = 25;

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

export default function Audit() {
  const [events, setEvents] = useState([]);
  const [chain, setChain] = useState(null);
  const [loading, setLoading] = useState(true);
  const [page, setPage] = useState(0);
  const [total, setTotal] = useState(0);
  const [filterAction, setFilterAction] = useState("ALL");
  const [search, setSearch] = useState("");
  const [expanded, setExpanded] = useState(null);

  const loadPage = useCallback((p, action) => {
    setLoading(true);
    const limit = PAGE_SIZE;
    const offset = p * PAGE_SIZE;
    Promise.all([
      getAuditEvents(limit, offset),
      p === 0 ? verifyAuditChain() : Promise.resolve(null),
    ])
      .then(([evR, chR]) => {
        const data = Array.isArray(evR.data) ? evR.data : [];
        setEvents(data);
        if (chR) setChain(chR.data);
        if (chR?.data?.total_logs) setTotal(chR.data.total_logs);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { loadPage(page, filterAction); }, [page, loadPage]);

  const reload = () => {
    setPage(0);
    loadPage(0, filterAction);
    verifyAuditChain().then((r) => setChain(r.data)).catch(() => {});
  };

  const filtered = events.filter((e) => {
    if (filterAction !== "ALL" && e.action !== filterAction) return false;
    if (search && !JSON.stringify(e).toLowerCase().includes(search.toLowerCase())) return false;
    return true;
  });

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const actionTypes = ["ALL", "FILE_UPLOAD", "FILE_DOWNLOAD", "FILE_DELETE", "SHARE_CREATED", "SHARE_DOWNLOAD", "SCAN_COMPLETE", "RISK_SCORED"];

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
            <span style={{ fontSize: 12, fontWeight: 700, color: "#10b981", textTransform: "uppercase", letterSpacing: "0.1em" }}>Governance & Compliance</span>
            <div style={{ width: 40, height: 1, background: "#1e293b" }}></div>
          </div>
          <h1 style={{ fontSize: 28, fontWeight: 800, color: "#f8fafc", margin: 0, letterSpacing: "-0.02em" }}>
            Immutable <span style={{ color: "#10b981" }}>Audit Chain</span>
          </h1>
          <p style={{ color: "#64748b", fontSize: 15, marginTop: 8, fontWeight: 500 }}>
            {total} cryptographically linked events ensuring non-repudiation and forensic integrity.
          </p>
        </div>
        
        <button
          onClick={reload}
          style={{ 
            display: "flex", alignItems: "center", gap: 8, padding: "10px 18px", 
            background: "rgba(30, 41, 59, 0.5)", border: "1px solid #1e293b", borderRadius: 10, color: "#94a3b8", 
            fontSize: 14, fontWeight: 600, cursor: "pointer", transition: "all 0.2s"
          }}
          onMouseEnter={(e) => { e.currentTarget.style.borderColor = "#10b981"; e.currentTarget.style.color = "#f8fafc"; }}
          onMouseLeave={(e) => { e.currentTarget.style.borderColor = "#1e293b"; e.currentTarget.style.color = "#94a3b8"; }}
        >
          <RefreshCw size={16} /> Re-verify Chain
        </button>
      </div>

      {/* Chain integrity indicator */}
      {chain && (
        <div style={{
          background: chain.valid ? "rgba(16, 185, 129, 0.05)" : "rgba(239, 68, 68, 0.05)",
          border: `1px solid ${chain.valid ? "#10b98140" : "#ef444440"}`,
          borderRadius: 16, padding: "20px 24px", marginBottom: 32,
          display: "flex", alignItems: "center", gap: 20,
          boxShadow: chain.valid ? "0 0 20px rgba(16, 185, 129, 0.1)" : "0 0 20px rgba(239, 68, 68, 0.1)",
          position: "relative", overflow: "hidden"
        }}>
          <div style={{ position: "absolute", top: 0, right: 0, width: 100, height: "100%", background: `linear-gradient(90deg, transparent, ${chain.valid ? "#10b98105" : "#ef444405"})` }}></div>
          
          <div style={{ 
            width: 48, height: 48, borderRadius: 12, 
            background: chain.valid ? "#10b981" : "#ef4444",
            display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0,
            boxShadow: `0 0 15px ${chain.valid ? "#10b98140" : "#ef444440"}`
          }}>
            {chain.valid ? <Shield size={24} color="#fff" /> : <XCircle size={24} color="#fff" />}
          </div>

          <div style={{ flex: 1 }}>
            <div style={{ fontSize: 16, fontWeight: 800, color: chain.valid ? "#10b981" : "#ef4444", display: "flex", alignItems: "center", gap: 8 }}>
              {chain.valid ? "FORENSIC INTEGRITY VERIFIED" : "CRITICAL: AUDIT CHAIN COMPROMISED"}
              {chain.valid && <CheckCircle size={16} />}
            </div>
            <div style={{ fontSize: 13, color: "#64748b", marginTop: 4, fontWeight: 500, display: "flex", gap: 16 }}>
              <span>Sequence: <code style={{ color: "#94a3b8" }}>{chain.first_hash?.slice(0, 8)}</code> ... <code style={{ color: "#94a3b8" }}>{chain.last_hash?.slice(0, 8)}</code></span>
              <span>·</span>
              <span>Total Nodes: <span style={{ color: "#e2e8f0", fontWeight: 700 }}>{chain.total_logs}</span></span>
            </div>
            {chain.error && <div style={{ fontSize: 12, color: "#ef4444", marginTop: 8, fontWeight: 600 }}>Error Details: {chain.error}</div>}
          </div>
          
          <div style={{ textAlign: "right", display: "flex", flexDirection: "column", gap: 4 }}>
            <span style={{ fontSize: 10, fontWeight: 800, color: "#475569", textTransform: "uppercase", letterSpacing: "0.05em" }}>Last Verification</span>
            <span style={{ fontSize: 12, fontWeight: 700, color: "#94a3b8" }}>{new Date().toLocaleTimeString()}</span>
          </div>
        </div>
      )}

      {/* Filter Bar */}
      <div style={{ background: "rgba(30, 41, 59, 0.4)", backdropFilter: "blur(8px)", borderRadius: 16, border: "1px solid #1e293b", padding: "16px", marginBottom: 24, display: "flex", gap: 16, alignItems: "center", flexWrap: "wrap" }}>
        <div style={{ position: "relative", flex: 1, minWidth: 300 }}>
          <Shield size={16} color="#475569" style={{ position: "absolute", left: 14, top: "50%", transform: "translateY(-50%)" }} />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by actor ID, resource ID, or source IP..."
            style={{ width: "100%", padding: "12px 16px 12px 42px", background: "#0f172a", border: "1px solid #1e293b", borderRadius: 10, color: "#f8fafc", fontSize: 14 }}
          />
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <span style={{ fontSize: 12, fontWeight: 700, color: "#475569", textTransform: "uppercase" }}>Type</span>
          <select
            value={filterAction}
            onChange={(e) => { setFilterAction(e.target.value); setPage(0); }}
            style={{ padding: "10px 16px", background: "#0f172a", border: "1px solid #1e293b", borderRadius: 10, color: "#f8fafc", fontSize: 13, cursor: "pointer" }}
          >
            {actionTypes.map((a) => <option key={a} value={a}>{a}</option>)}
          </select>
        </div>
      </div>

      {/* Main Log Table */}
      <div style={{ background: "#0f172a", borderRadius: 16, border: "1px solid #1e293b", overflow: "hidden", boxShadow: "0 4px 20px rgba(0,0,0,0.2)" }}>
        {loading ? (
          <div style={{ padding: 80, textAlign: "center", color: "#64748b", fontSize: 15 }}>Decrypting audit chain nodes...</div>
        ) : filtered.length === 0 ? (
          <div style={{ padding: 80, textAlign: "center", color: "#64748b", fontSize: 15 }}>No matching records found in the audit chain.</div>
        ) : (
          <>
            <table style={{ width: "100%", borderCollapse: "collapse" }}>
              <thead>
                <tr style={{ background: "rgba(15, 23, 42, 0.8)" }}>
                  {["Action Vector", "Actor", "Resource ID", "Source IP", "Cryptographic Hash", "Timestamp"].map((h) => (
                    <th key={h} style={{ padding: "16px 24px", textAlign: "left", fontSize: 11, color: "#475569", fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.05em" }}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {filtered.map((e, i) => {
                  const isOpen = expanded === (e.id || i);
                  return (
                    <React.Fragment key={e.id || i}>
                      <tr
                        onClick={() => setExpanded(isOpen ? null : (e.id || i))}
                        style={{ borderTop: "1px solid #1e293b", cursor: "pointer", background: isOpen ? "rgba(30, 41, 59, 0.2)" : "transparent", transition: "all 0.2s" }}
                      >
                        <td style={{ padding: "16px 24px" }}>
                          <Badge label={e.action} color={ACTION_COLOR[e.action]} />
                        </td>
                        <td style={{ padding: "16px 24px", fontSize: 13, color: "#e2e8f0", fontWeight: 600, fontFamily: "monospace" }}>
                          {e.actor === "anonymous" ? <span style={{ color: "#475569" }}>ANONYMOUS</span> : e.actor?.slice(0, 12) + "..."}
                        </td>
                        <td style={{ padding: "16px 24px", fontSize: 13, color: "#94a3b8", fontFamily: "monospace" }}>
                          {e.resource?.slice(0, 12)}...
                        </td>
                        <td style={{ padding: "16px 24px", fontSize: 13, color: "#64748b", fontWeight: 500 }}>{e.ip}</td>
                        <td style={{ padding: "16px 24px" }}>
                          <div style={{ fontSize: 11, color: "#475569", fontFamily: "monospace", display: "flex", alignItems: "center", gap: 6 }}>
                            <code style={{ background: "rgba(30, 41, 59, 0.5)", padding: "2px 6px", borderRadius: 4 }}>{e.hash?.slice(0, 12)}...</code>
                          </div>
                        </td>
                        <td style={{ padding: "16px 24px", fontSize: 12, color: "#64748b", fontWeight: 500 }}>
                          {e.created_at ? new Date(e.created_at).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : "—"}
                        </td>
                      </tr>
                      {isOpen && (
                        <tr style={{ background: "rgba(15, 23, 42, 0.5)" }}>
                          <td colSpan={6} style={{ padding: "0 24px 24px 24px" }}>
                            <div style={{ background: "#0b1120", borderRadius: 12, border: "1px solid #1e293b", padding: 20 }}>
                              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(250px, 1fr))", gap: 16 }}>
                                {[
                                  { label: "Global Event ID", value: e.id },
                                  { label: "Execution Result", value: e.result, color: e.result === "SUCCESS" ? "#10b981" : "#ef4444" },
                                  { label: "Full Actor Identity", value: e.actor },
                                  { label: "Target Resource Path", value: e.resource },
                                  { label: "Source Vector (IP)", value: e.ip },
                                  { label: "SHA-256 Hash Block", value: e.hash }
                                ].map((detail) => (
                                  <div key={detail.label}>
                                    <div style={{ fontSize: 10, color: "#475569", fontWeight: 800, textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: 4 }}>{detail.label}</div>
                                    <div style={{ fontSize: 13, color: detail.color || "#e2e8f0", fontWeight: 600, fontFamily: "monospace", wordBreak: "break-all" }}>{detail.value || "N/A"}</div>
                                  </div>
                                ))}
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>

            {/* Pagination Controls */}
            <div style={{ padding: "20px 24px", borderTop: "1px solid #1e293b", display: "flex", justifyContent: "space-between", alignItems: "center", background: "rgba(15, 23, 42, 0.3)" }}>
              <div style={{ fontSize: 13, color: "#64748b", fontWeight: 500 }}>
                Page <span style={{ color: "#e2e8f0", fontWeight: 700 }}>{page + 1}</span> of {totalPages} <span style={{ margin: "0 8px", color: "#1e293b" }}>|</span> {total} verifiable records
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <button
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                  disabled={page === 0}
                  style={{ 
                    background: "rgba(30, 41, 59, 0.5)", border: "1px solid #1e293b", borderRadius: 8, 
                    color: page === 0 ? "#334155" : "#94a3b8", padding: "8px 16px", 
                    cursor: page === 0 ? "not-allowed" : "pointer", display: "flex", alignItems: "center", gap: 6, 
                    fontSize: 13, fontWeight: 600, transition: "all 0.2s" 
                  }}
                  onMouseEnter={(e) => { if (page !== 0) { e.currentTarget.style.borderColor = "#10b981"; e.currentTarget.style.color = "#f8fafc"; } }}
                  onMouseLeave={(e) => { e.currentTarget.style.borderColor = "#1e293b"; e.currentTarget.style.color = "#94a3b8"; }}
                >
                  <ChevronLeft size={16} /> Previous
                </button>
                <button
                  onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                  disabled={page >= totalPages - 1}
                  style={{ 
                    background: "rgba(30, 41, 59, 0.5)", border: "1px solid #1e293b", borderRadius: 8, 
                    color: page >= totalPages - 1 ? "#334155" : "#94a3b8", padding: "8px 16px", 
                    cursor: page >= totalPages - 1 ? "not-allowed" : "pointer", display: "flex", alignItems: "center", gap: 6, 
                    fontSize: 13, fontWeight: 600, transition: "all 0.2s" 
                  }}
                  onMouseEnter={(e) => { if (page < totalPages - 1) { e.currentTarget.style.borderColor = "#10b981"; e.currentTarget.style.color = "#f8fafc"; } }}
                  onMouseLeave={(e) => { e.currentTarget.style.borderColor = "#1e293b"; e.currentTarget.style.color = "#94a3b8"; }}
                >
                  Next <ChevronRight size={16} />
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
