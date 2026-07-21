import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter, Routes, Route, Navigate, Outlet } from "react-router-dom";
import { AuthProvider, useAuth } from "./context/AuthContext";
import Layout from "./components/Layout";
import Login from "./pages/Login";
import Dashboard from "./pages/Dashboard";
import Files from "./pages/Files";
import Alerts from "./pages/Alerts";
import Audit from "./pages/Audit";
import Admin from "./pages/Admin";

class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }
  static getDerivedStateFromError(error) {
    return { error };
  }
  render() {
    if (this.state.error) {
      return (
        <div style={{ minHeight: "100vh", background: "#0f172a", display: "flex", alignItems: "center", justifyContent: "center", padding: 16 }}>
          <div style={{ textAlign: "center" }}>
            <div style={{ color: "#ef4444", fontSize: 48, marginBottom: 16 }}>⚠</div>
            <h2 style={{ color: "#f1f5f9", fontSize: 20, marginBottom: 8 }}>Something went wrong</h2>
            <p style={{ color: "#64748b", fontSize: 14, marginBottom: 24 }}>{this.state.error.message}</p>
            <button onClick={() => { this.setState({ error: null }); window.location.href = "/"; }}
              style={{ padding: "10px 24px", background: "#3b82f6", border: "none", borderRadius: 8, color: "#fff", fontWeight: 600, cursor: "pointer" }}>
              Retry
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

function ProtectedLayout() {
  const { user, loading } = useAuth();
  if (loading) return <div style={{ color: "#94a3b8", padding: 40, textAlign: "center" }}>Loading…</div>;
  if (!user) return <Navigate to="/login" replace />;
  return (
    <Layout>
      <Outlet />
    </Layout>
  );
}

function RequireRoles({ roles, children }) {
  const { user } = useAuth();
  if (roles && !roles.includes(user.role)) return <Navigate to="/dashboard" replace />;
  return children;
}

function App() {
  const { user } = useAuth();
  return (
    <Routes>
      <Route path="/login" element={user ? <Navigate to="/dashboard" replace /> : <Login />} />
      <Route element={<ProtectedLayout />}>
        <Route path="/dashboard" element={<Dashboard />} />
        <Route path="/files" element={<Files />} />
        <Route path="/alerts" element={<RequireRoles roles={["SUPER_ADMIN", "SECURITY_ADMIN"]}><Alerts /></RequireRoles>} />
        <Route path="/audit" element={<RequireRoles roles={["SUPER_ADMIN", "SECURITY_ADMIN", "AUDITOR"]}><Audit /></RequireRoles>} />
        <Route path="/admin" element={<RequireRoles roles={["SUPER_ADMIN", "SECURITY_ADMIN"]}><Admin /></RequireRoles>} />
      </Route>
      <Route path="*" element={<Navigate to={user ? "/dashboard" : "/login"} replace />} />
    </Routes>
  );
}

ReactDOM.createRoot(document.getElementById("root")).render(
  <BrowserRouter>
    <AuthProvider>
      <ErrorBoundary>
        <App />
      </ErrorBoundary>
    </AuthProvider>
  </BrowserRouter>
);
