import api from "./client";

// ── Organizations ──────────────────────────────────────────────────────────
export const createOrg = (name, domain, country = "IN") =>
  api.post("/orgs", { name, domain, country });

export const listOrgs = () => api.get("/orgs");

export const getOrg = (id) => api.get(`/orgs/${id}`);

export const getDepartments = (org_id) => api.get(`/orgs/${org_id}/departments`);

export const addDepartment = (org_id, name) =>
  api.post(`/orgs/${org_id}/departments`, { name });

// ── Users ──────────────────────────────────────────────────────────────────
// GET /users → [{id, email, role, department, status, org_id, clearance_level, risk_score}]
export const listUsers = () => api.get("/users");

// ── Shares ─────────────────────────────────────────────────────────────────
// GET /shares → {shares: [...]}
export const listShares = () => api.get("/shares");

// ── Risk ───────────────────────────────────────────────────────────────────
// GET /risk/users → {profiles: [{user_id, risk_score, risk_level, recommended_action, score_count}]}
export const listRiskProfiles = () => api.get("/risk/users");

// GET /risk/user/{id} → {risk_score, risk_level, recommended_action}
export const getUserRiskProfile = (user_id) => api.get(`/risk/user/${user_id}`);

// ── Audit ──────────────────────────────────────────────────────────────────
// GET /audit/events?limit=100&offset=0 → [{id, actor, action, resource, ip, hash, created_at}]
export const getAuditEvents = (limit = 50, offset = 0, action = "", search = "") =>
  api.get(`/audit/events?limit=${limit}&offset=${offset}${action ? `&action=${action}` : ""}${search ? `&search=${encodeURIComponent(search)}` : ""}`);

// GET /audit/verify → {valid, total_logs, first_hash, last_hash}
export const verifyAuditChain = () => api.get("/audit/verify");

// ── Alerts ─────────────────────────────────────────────────────────────────
// GET /alerts?limit=100 → [{id, type, severity, details, score_delta, created_at}]
export const getAlerts = (limit = 100) => api.get(`/alerts?limit=${limit}`);
