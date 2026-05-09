import React, { useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { logout } from "../api/auth";
import {
  Shield, Files, BarChart2, Bell, Settings,
  LogOut, Menu, X, ChevronRight, Lock
} from "lucide-react";

const ROLE_BADGE = {
  SUPER_ADMIN: { label: "Super Admin", color: "#f59e0b" },
  SECURITY_ADMIN: { label: "Security Admin", color: "#ef4444" },
  DEPT_HEAD: { label: "Dept Head", color: "#8b5cf6" },
  MANAGER: { label: "Manager", color: "#3b82f6" },
  EMPLOYEE: { label: "Employee", color: "#10b981" },
  AUDITOR: { label: "Auditor", color: "#6366f1" },
};

const NAV = [
  { to: "/dashboard", icon: BarChart2, label: "Dashboard", roles: null },
  { to: "/files", icon: Files, label: "Files", roles: null },
  { to: "/alerts", icon: Bell, label: "Alerts", roles: ["SUPER_ADMIN", "SECURITY_ADMIN"] },
  { to: "/audit", icon: Shield, label: "Audit Log", roles: ["SUPER_ADMIN", "SECURITY_ADMIN", "AUDITOR"] },
  { to: "/admin", icon: Settings, label: "Admin", roles: ["SUPER_ADMIN", "SECURITY_ADMIN"] },
];

export default function Layout({ children }) {
  const { user, signOut } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const [open, setOpen] = useState(true);

  const handleLogout = async () => {
    try { await logout(); } catch {}
    signOut();
    navigate("/login");
  };

  const badge = ROLE_BADGE[user?.role] || { label: user?.role, color: "#64748b" };
  const visibleNav = NAV.filter(n => !n.roles || n.roles.includes(user?.role));

  return (
    <div style={{ display: "flex", minHeight: "100vh", background: "#0b1120", fontFamily: "'Inter', system-ui, sans-serif" }}>
      {/* Sidebar */}
      <aside style={{
        width: open ? 260 : 80, transition: "width 0.3s cubic-bezier(0.4, 0, 0.2, 1)",
        background: "#0f172a", display: "flex", flexDirection: "column",
        borderRight: "1px solid #1e293b", flexShrink: 0,
        zIndex: 50,
      }}>
        {/* Logo Section */}
        <div style={{ padding: "24px 20px", display: "flex", alignItems: "center", gap: 12 }}>
          <div style={{
            background: "#3b82f6", borderRadius: 8, padding: 6, display: "flex", alignItems: "center", justifyContent: "center",
            boxShadow: "0 0 15px rgba(59, 130, 246, 0.4)"
          }}>
            <Lock size={20} color="#fff" />
          </div>
          {open && (
            <div style={{ display: "flex", flexDirection: "column" }}>
              <span style={{ fontWeight: 800, fontSize: 18, color: "#f8fafc", letterSpacing: "-0.025em" }}>ZT-SDX</span>
              <span style={{ fontSize: 10, color: "#64748b", fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.05em" }}>Enterprise Security</span>
            </div>
          )}
        </div>

        {/* Navigation */}
        <nav style={{ flex: 1, padding: "20px 12px" }}>
          {visibleNav.map(({ to, icon: Icon, label }) => {
            const active = location.pathname.startsWith(to);
            return (
              <Link key={to} to={to} style={{
                display: "flex", alignItems: "center", gap: 12,
                padding: "12px 16px", textDecoration: "none",
                borderRadius: 8, marginBottom: 4,
                color: active ? "#fff" : "#94a3b8",
                background: active ? "rgba(59, 130, 246, 0.1)" : "transparent",
                transition: "all 0.2s ease",
              }}>
                <Icon size={20} style={{ 
                  flexShrink: 0, 
                  color: active ? "#3b82f6" : "#64748b",
                  filter: active ? "drop-shadow(0 0 8px rgba(59, 130, 246, 0.4))" : "none"
                }} />
                {open && <span style={{ fontSize: 14, fontWeight: active ? 600 : 500 }}>{label}</span>}
              </Link>
            );
          })}
        </nav>

        {/* User & Footer */}
        <div style={{ padding: "20px", borderTop: "1px solid #1e293b", background: "rgba(15, 23, 42, 0.5)" }}>
          {open ? (
            <div style={{ marginBottom: 16 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 12 }}>
                <div style={{ width: 36, height: 36, borderRadius: 18, background: "#1e293b", border: "1px solid #334155", display: "flex", alignItems: "center", justifyContent: "center", color: "#3b82f6", fontWeight: 700, fontSize: 14 }}>
                  {user?.email?.[0].toUpperCase()}
                </div>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ fontSize: 14, color: "#f8fafc", fontWeight: 600, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    {user?.email?.split("@")[0]}
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 4 }}>
                    <div style={{ width: 6, height: 6, borderRadius: 3, background: "#10b981" }}></div>
                    <span style={{ fontSize: 11, color: "#64748b", fontWeight: 500 }}>Online</span>
                  </div>
                </div>
              </div>
              <div style={{
                fontSize: 10, padding: "4px 10px", borderRadius: 6, display: "inline-block",
                background: badge.color + "15", color: badge.color, fontWeight: 700,
                border: `1px solid ${badge.color}30`, textTransform: "uppercase", letterSpacing: "0.025em"
              }}>
                {badge.label}
              </div>
            </div>
          ) : (
            <div style={{ display: "flex", justifyContent: "center", marginBottom: 16 }}>
              <div style={{ width: 36, height: 36, borderRadius: 18, background: "#1e293b", border: "1px solid #334155", display: "flex", alignItems: "center", justifyContent: "center", color: "#3b82f6", fontWeight: 700 }}>
                {user?.email?.[0].toUpperCase()}
              </div>
            </div>
          )}
          
          <button 
            onClick={handleLogout} 
            className="logout-btn"
            style={{
              display: "flex", alignItems: "center", gap: 10,
              background: "rgba(239, 68, 68, 0.05)", border: "1px solid rgba(239, 68, 68, 0.1)", 
              color: "#f87171", borderRadius: 8,
              cursor: "pointer", padding: "10px", fontSize: 13, width: "100%",
              fontWeight: 600, transition: "all 0.2s ease"
            }}
          >
            <LogOut size={16} />
            {open && "Sign out"}
          </button>
        </div>

        {/* Toggle */}
        <button 
          onClick={() => setOpen(!open)} 
          style={{
            position: "absolute", right: -12, top: 32,
            width: 24, height: 24, borderRadius: 12,
            background: "#1e293b", border: "1px solid #334155",
            color: "#94a3b8", cursor: "pointer",
            display: "flex", alignItems: "center", justifyContent: "center",
            boxShadow: "0 4px 6px -1px rgba(0, 0, 0, 0.1)",
            zIndex: 60
          }}
        >
          {open ? <X size={12} /> : <Menu size={12} />}
        </button>
      </aside>

      {/* Main Content */}
      <main style={{ 
        flex: 1, 
        overflow: "auto", 
        padding: "32px 40px",
        background: "radial-gradient(circle at 50% 0%, #111827 0%, #0b1120 100%)",
        position: "relative"
      }}>
        {/* Subtle background decoration */}
        <div style={{ position: "absolute", top: 0, left: 0, right: 0, height: 1, background: "linear-gradient(90deg, transparent, #1e293b, transparent)" }}></div>
        <div style={{ maxWidth: 1200, margin: "0 auto" }}>
          {children}
        </div>
      </main>
    </div>
  );
}

