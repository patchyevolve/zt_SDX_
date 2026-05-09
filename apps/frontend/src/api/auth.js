import api from "./client";

// POST /login → {access_token, refresh_token, otp_required, challenge_id?, otp?, risk_score, risk_level, user}
export const login = (email, password, device_fingerprint) =>
  api.post("/login", { email, password, ...(device_fingerprint ? { device_fingerprint } : {}) });

// POST /verify-otp → {access_token, refresh_token, user}
export const verifyOtp = (challenge_id, otp) =>
  api.post("/verify-otp", { challenge_id, otp });

// POST /logout
export const logout = () => api.post("/logout");

// GET /me → {id, email, role, org_id, clearance_level, status}
export const getMe = () => api.get("/me");

// POST /refresh → {access_token, refresh_token}
export const refreshToken = (refresh_token) =>
  api.post("/refresh", { refresh_token });

// POST /auth/register — creates first SUPER_ADMIN (no auth needed)
export const register = (email, password, role = "SUPER_ADMIN", department = "security") =>
  api.post("/auth/register", { email, password, role, department });

// POST /provision — requires SUPER_ADMIN token
export const provision = (org_id, email, role_name, department_name) =>
  api.post("/provision", { org_id, email, role_name, department_name });

// POST /activate — no auth needed
export const activate = (activation_code, password) =>
  api.post("/activate", { activation_code, password });

// POST /auth/devices/register?device_fingerprint=X
export const registerDevice = (device_fingerprint) =>
  api.post(`/auth/devices/register?device_fingerprint=${encodeURIComponent(device_fingerprint)}`);

// GET /auth/devices → {devices: [{id, fingerprint, trusted, last_seen}]}
export const listDevices = () => api.get("/auth/devices");
