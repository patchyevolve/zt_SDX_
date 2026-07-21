import React, { createContext, useContext, useState, useEffect, useRef, useCallback } from "react";
import { useNavigate } from "react-router-dom";
import { getMe, logout } from "../api/auth";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const navigate = useNavigate();
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const generationRef = useRef(0);

  // On mount: restore session via HttpOnly cookie (browser sends automatically)
  useEffect(() => {
    const controller = new AbortController();
    let cancelled = false;
    const gen = generationRef.current;

    getMe(controller.signal)
      .then((r) => {
        if (cancelled) return;
        if (generationRef.current !== gen) return;
        setUser({ ...r.data });
      })
      .catch(() => {
        if (cancelled) return;
        setUser(null);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, []);

  // Called after successful login or OTP verification
  const signIn = (userData) => {
    generationRef.current += 1;
    setUser({
      ...userData,
      risk_score: userData.risk_score ?? 0,
      risk_level: userData.risk_level ?? "LOW",
    });
  };

  const signOut = async () => {
    generationRef.current += 1;
    try { await logout(); } catch {}
    setUser(null);
  };

  const signOutRef = useRef(signOut);
  signOutRef.current = signOut;

  useEffect(() => {
    const handler = () => {
      signOutRef.current();
      navigate("/login", { replace: true });
    };
    window.addEventListener("auth:expired", handler);
    return () => window.removeEventListener("auth:expired", handler);
  }, [navigate]);

  const refreshUser = useCallback(async () => {
    const r = await getMe();
    setUser((prev) => ({ ...prev, ...r.data }));
    return r;
  }, []);

  return (
    <AuthContext.Provider value={{ user, loading, signIn, signOut, refreshUser }}>
      {children}
    </AuthContext.Provider>
  );
}

export const useAuth = () => useContext(AuthContext);
