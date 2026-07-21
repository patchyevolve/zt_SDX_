import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { login, verifyOtp, register, activate } from "../api/auth";
import { Eye, EyeOff, Shield, Building2, UserPlus } from "lucide-react";
import api from "../api/client";

// ── Static style objects (created once, zero allocations per render) ──────
const S = {
  page: { minHeight: "100vh", background: "#0f172a", display: "flex", alignItems: "center", justifyContent: "center", padding: 16 },
  card: { background: "#1e293b", borderRadius: 16, padding: 36, width: "100%", maxWidth: 460, border: "1px solid #334155" },
  logoWrap: { textAlign: "center", marginBottom: 28 },
  logoIconBox: { display: "flex", justifyContent: "center", marginBottom: 10 },
  logoIcon: { background: "#1d3a5f", borderRadius: 12, padding: 12 },
  h1: { fontSize: 22, fontWeight: 700, color: "#f1f5f9", margin: 0 },
  subtitle: { color: "#64748b", fontSize: 13, marginTop: 4, marginBottom: 0 },
  tabBar: { display: "flex", gap: 4, background: "#0f172a", padding: 4, borderRadius: 10, marginBottom: 24, border: "1px solid #334155" },
  errorBar: { background: "#450a0a", border: "1px solid #ef4444", borderRadius: 8, padding: "10px 14px", color: "#fca5a5", fontSize: 13, marginBottom: 18 },
  successBar: { background: "#0f2a1a", border: "1px solid #16a34a", borderRadius: 8, padding: "10px 14px", color: "#86efac", fontSize: 13, marginBottom: 18 },
  riskHolder: { minHeight: 52 },
  mfaBanner: { background: "#0f2a1a", border: "1px solid #16a34a", borderRadius: 8, padding: "10px 14px", color: "#86efac", fontSize: 13, marginBottom: 18 },
  mfaHint: { fontSize: 11, color: "#4ade80", marginTop: 3 },
  backBtn: { width: "100%", marginTop: 8, padding: "10px", background: "none", border: "1px solid #334155", borderRadius: 8, color: "#94a3b8", fontSize: 14, cursor: "pointer" },
  infoBox: { background: "#1d3a5f", border: "1px solid #3b82f6", borderRadius: 8, padding: "10px 14px", fontSize: 12, color: "#93c5fd", marginBottom: 18 },
  sectionLabel: { fontSize: 12, fontWeight: 700, color: "#64748b", marginBottom: 10, textTransform: "uppercase", letterSpacing: 1 },
  sectionLabelGap: { fontSize: 12, fontWeight: 700, color: "#64748b", margin: "16px 0 10px", textTransform: "uppercase", letterSpacing: 1 },
  fieldWrap: { marginBottom: 14 },
  fieldLabel: { display: "block", fontSize: 13, color: "#94a3b8", marginBottom: 6 },
  pwWrap: { position: "relative" },
  eyeBtn: { position: "absolute", right: 12, top: "50%", transform: "translateY(-50%)", background: "none", border: "none", color: "#64748b", cursor: "pointer", padding: 0 },
  bottomText: { textAlign: "center", fontSize: 12, color: "#475569", marginTop: 16, lineHeight: 1.6 },
  link: { color: "#3b82f6", cursor: "pointer" },
};

const inputStyle = {
  width: "100%", padding: "10px 14px", background: "#0f172a",
  border: "1px solid #334155", borderRadius: 8, color: "#f1f5f9",
  fontSize: 14, outline: "none", boxSizing: "border-box",
};

const btnStyle = (disabled) => ({
  width: "100%", padding: "12px", background: disabled ? "#1d3a5f" : "#3b82f6",
  border: "none", borderRadius: 8, color: "#fff", fontSize: 15,
  fontWeight: 600, cursor: disabled ? "not-allowed" : "pointer",
});

const RISK_COLOR = { LOW: "#10b981", MEDIUM: "#f59e0b", HIGH: "#ef4444", CRITICAL: "#dc2626" };

export default function Login() {
  const { signIn } = useAuth();
  const navigate = useNavigate();

  const [tab, setTab] = useState("login");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [showPw, setShowPw] = useState(false);

  // Login fields
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loginRisk, setLoginRisk] = useState(null); // {risk_score, risk_level}

  // OTP
  const [otpRequired, setOtpRequired] = useState(false);
  const [challengeId, setChallengeId] = useState("");
  const [otpCode, setOtpCode] = useState("");
  const [otpHint, setOtpHint] = useState("");

  // Register fields
  const [regEmail, setRegEmail] = useState("");
  const [regPassword, setRegPassword] = useState("");
  const [regConfirm, setRegConfirm] = useState("");
  const [regOrg, setRegOrg] = useState("");
  const [regDomain, setRegDomain] = useState("");

  // Activate fields
  const [actCode, setActCode] = useState("");
  const [actPassword, setActPassword] = useState("");

  const clear = () => { setError(""); setSuccess(""); setLoginRisk(null); };

  // ── Sign In ────────────────────────────────────────────────────────────────
  const handleLogin = async (e) => {
    e.preventDefault();
    clear();
    setLoading(true);
    try {
      const { data } = await login(email, password);
      if (data.otp_required) {
        setChallengeId(data.challenge_id);
        setOtpHint(data.otp || "");
        setOtpRequired(true);
      } else {
        // Show risk score briefly before redirect
        if (data.risk_score !== undefined) {
          setLoginRisk({ risk_score: data.risk_score, risk_level: data.risk_level || "LOW" });
        }
        signIn(
          { ...data.user, risk_score: data.risk_score, risk_level: data.risk_level },
        );
        setTimeout(() => navigate("/dashboard"), 600);
      }
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(typeof detail === "string" ? detail : JSON.stringify(detail) || "Login failed");
    } finally {
      setLoading(false);
    }
  };

  // ── OTP Verify ─────────────────────────────────────────────────────────────
  const handleOtp = async (e) => {
    e.preventDefault();
    clear();
    setLoading(true);
    try {
      const { data } = await verifyOtp(challengeId, otpCode);
      if (data.risk_score !== undefined) {
        setLoginRisk({ risk_score: data.risk_score, risk_level: data.risk_level || "LOW" });
      }
      signIn(
        { ...data.user, risk_score: data.risk_score, risk_level: data.risk_level },
      );
      setTimeout(() => navigate("/dashboard"), 600);
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(typeof detail === "string" ? detail : "Invalid OTP");
    } finally {
      setLoading(false);
    }
  };

  // ── Register Org + Super Admin ─────────────────────────────────────────────
  const handleRegister = async (e) => {
    e.preventDefault();
    clear();
    if (regPassword !== regConfirm) { setError("Passwords do not match"); return; }
    if (regPassword.length < 8) { setError("Password must be at least 8 characters"); return; }
    setLoading(true);

    // 1. Register SUPER_ADMIN
    try {
      await register(regEmail, regPassword, "SUPER_ADMIN", "security");
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(typeof detail === "string" ? detail : JSON.stringify(detail) || "Registration failed");
      setLoading(false);
      return;
    }

    // 2. Login to get tokens
    let loginData;
    try {
      const { data } = await login(regEmail, regPassword);
      loginData = data;
    } catch (err) {
      setError("Account created! Please sign in.");
      setTab("login");
      setLoading(false);
      return;
    }

    // 4. Create org if name + domain provided
    if (regOrg && regDomain) {
      await api.post("/orgs", { name: regOrg, domain: regDomain, country: "IN" }).catch(() => {});
    }

    // 5. Seed default policies (idempotent)
    await api.post("/policy/seed").catch(() => {});

    signIn(
      { ...loginData.user, risk_score: loginData.risk_score ?? 0, risk_level: loginData.risk_level ?? "LOW" },
    );
    navigate("/dashboard");
    setLoading(false);
  };

  // ── Activate Account ───────────────────────────────────────────────────────
  const handleActivate = async (e) => {
    e.preventDefault();
    clear();
    setLoading(true);
    try {
      await activate(actCode, actPassword);
      setSuccess("Account activated! You can now sign in.");
      setActCode("");
      setActPassword("");
      setTab("login");
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(typeof detail === "string" ? detail : "Activation failed");
    } finally {
      setLoading(false);
    }
  };

  const tabBtn = (t) => ({
    flex: 1, padding: "8px 4px", border: "none", borderRadius: 8, cursor: "pointer",
    fontSize: 13, fontWeight: 600,
    background: tab === t ? "#3b82f6" : "none",
    color: tab === t ? "#fff" : "#64748b",
    display: "flex", alignItems: "center", justifyContent: "center", gap: 5,
  });

  return (
    <div style={S.page}>
      <div style={S.card}>
        {/* Logo */}
        <div style={S.logoWrap}>
          <div style={S.logoIconBox}>
            <div style={S.logoIcon}>
              <Shield size={32} color="#3b82f6" />
            </div>
          </div>
          <h1 style={S.h1}>ZT-SDX</h1>
          <p style={S.subtitle}>Zero Trust Secure Document Exchange</p>
        </div>

        {/* Tabs */}
        <div style={S.tabBar}>
          <button style={tabBtn("login")} onClick={() => { setTab("login"); clear(); setOtpRequired(false); }}>
            Sign In
          </button>
          <button style={tabBtn("register")} onClick={() => { setTab("register"); clear(); }}>
            <Building2 size={13} /> Register Org
          </button>
          <button style={tabBtn("activate")} onClick={() => { setTab("activate"); clear(); }}>
            <UserPlus size={13} /> Activate
          </button>
        </div>

        {/* Error / Success banners */}
        {error && <div style={S.errorBar}>{error}</div>}
        {success && <div style={S.successBar}>{success}</div>}

        {/* Risk score flash after login */}
        <div style={S.riskHolder}>
          {loginRisk && (
            <div style={{ background: "#1e293b", border: `1px solid ${RISK_COLOR[loginRisk.risk_level] || "#3b82f6"}`, borderRadius: 8, padding: "10px 14px", fontSize: 13, marginBottom: 18, display: "flex", alignItems: "center", gap: 10 }}>
              <span style={{ color: "#94a3b8" }}>Your risk score:</span>
              <strong style={{ color: RISK_COLOR[loginRisk.risk_level] || "#3b82f6", fontSize: 16 }}>{loginRisk.risk_score}</strong>
              <span style={{ fontSize: 11, padding: "2px 8px", borderRadius: 99, background: (RISK_COLOR[loginRisk.risk_level] || "#3b82f6") + "22", color: RISK_COLOR[loginRisk.risk_level] || "#3b82f6", fontWeight: 600 }}>{loginRisk.risk_level}</span>
              <span style={{ color: "#64748b", fontSize: 12 }}>Redirecting…</span>
            </div>
          )}
        </div>

        {/* ── SIGN IN ── */}
        {tab === "login" && !otpRequired && (
          <form onSubmit={handleLogin}>
            <Field label="Email" type="email" value={email} onChange={setEmail} placeholder="you@company.com" />
            <PasswordField label="Password" value={password} onChange={setPassword} show={showPw} toggle={() => setShowPw(!showPw)} />
            <button type="submit" disabled={loading} style={{ ...btnStyle(loading), marginTop: 8 }}>
              {loading ? "Signing in…" : "Sign In"}
            </button>
            <p style={S.bottomText}>
              New organization?{" "}
              <strong style={S.link} onClick={() => setTab("register")}>Register Org</strong>
              {" "}tab.
              <br />
              Got an activation code?{" "}
              <strong style={S.link} onClick={() => setTab("activate")}>Activate</strong>
              {" "}tab.
            </p>
          </form>
        )}

        {/* ── OTP ── */}
        {tab === "login" && otpRequired && (
          <form onSubmit={handleOtp}>
            <div style={S.mfaBanner}>
              <strong>MFA Required.</strong>
              {otpHint && <> Your OTP: <strong style={{ letterSpacing: 2 }}>{otpHint}</strong></>}
              <div style={S.mfaHint}>Demo mode — production sends via email/SMS</div>
            </div>
            <Field
              label="Enter OTP Code"
              value={otpCode}
              onChange={setOtpCode}
              placeholder="6-digit code"
              maxLength={6}
              extraStyle={{ fontSize: 22, letterSpacing: 10, textAlign: "center" }}
            />
            <button type="submit" disabled={loading} style={{ ...btnStyle(loading), marginTop: 8 }}>
              {loading ? "Verifying…" : "Verify OTP"}
            </button>
            <button type="button" onClick={() => { setOtpRequired(false); clear(); }} style={S.backBtn}>
              ← Back
            </button>
          </form>
        )}

        {/* ── REGISTER ORG ── */}
        {tab === "register" && (
          <form onSubmit={handleRegister}>
            <div style={S.infoBox}>
              Creates a <strong>SUPER_ADMIN</strong> account and sets up your organization. Use once for first-time setup.
            </div>
            <div style={S.sectionLabel}>Admin Account</div>
            <Field label="Email" type="email" value={regEmail} onChange={setRegEmail} placeholder="admin@company.com" />
            <PasswordField label="Password" value={regPassword} onChange={setRegPassword} show={showPw} toggle={() => setShowPw(!showPw)} />
            <Field label="Confirm Password" type="password" value={regConfirm} onChange={setRegConfirm} placeholder="••••••••" />
            <div style={S.sectionLabelGap}>Organization</div>
            <Field label="Organization Name" value={regOrg} onChange={setRegOrg} placeholder="Acme Corp" required={false} />
            <Field label="Domain" value={regDomain} onChange={setRegDomain} placeholder="acme.com" required={false} />
            <button type="submit" disabled={loading} style={{ ...btnStyle(loading), marginTop: 8 }}>
              {loading ? "Setting up…" : "Create Organization & Admin"}
            </button>
          </form>
        )}

        {/* ── ACTIVATE ── */}
        {tab === "activate" && (
          <form onSubmit={handleActivate}>
            <div style={S.infoBox}>
              Enter the activation code your admin shared with you, then set your password.
            </div>
            <Field label="Activation Code" value={actCode} onChange={setActCode} placeholder="Paste your activation code" />
            <PasswordField label="Set Password" value={actPassword} onChange={setActPassword} show={showPw} toggle={() => setShowPw(!showPw)} />
            <button type="submit" disabled={loading} style={{ ...btnStyle(loading), marginTop: 8 }}>
              {loading ? "Activating…" : "Activate Account"}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}

function Field({ label, type = "text", value, onChange, placeholder, maxLength, extraStyle = {}, required = true }) {
  return (
    <div style={S.fieldWrap}>
      <label style={S.fieldLabel}>{label}</label>
      <input
        type={type}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        maxLength={maxLength}
        required={required}
        style={{ ...inputStyle, ...extraStyle }}
      />
    </div>
  );
}

function PasswordField({ label, value, onChange, show, toggle }) {
  return (
    <div style={S.fieldWrap}>
      <label style={S.fieldLabel}>{label}</label>
      <div style={S.pwWrap}>
        <input
          type={show ? "text" : "password"}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder="••••••••"
          required
          style={{ ...inputStyle, paddingRight: 40 }}
        />
        <button type="button" onClick={toggle} style={S.eyeBtn}>
          {show ? <EyeOff size={16} /> : <Eye size={16} />}
        </button>
      </div>
    </div>
  );
}
