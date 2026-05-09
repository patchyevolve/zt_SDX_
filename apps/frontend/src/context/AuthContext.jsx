import React, { createContext, useContext, useState, useEffect } from "react";
import { getMe } from "../api/auth";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  // On mount: restore session from localStorage token
  useEffect(() => {
    const token = localStorage.getItem("access_token");
    if (token) {
      getMe()
        .then((r) => {
          // Merge /me data with stored risk metadata (from login response)
          const stored = JSON.parse(localStorage.getItem("user_meta") || "{}");
          setUser({ ...r.data, ...stored });
        })
        .catch(() => {
          localStorage.removeItem("access_token");
          localStorage.removeItem("refresh_token");
          localStorage.removeItem("user_meta");
          setUser(null);
        })
        .finally(() => setLoading(false));
    } else {
      setLoading(false);
    }
  }, []);

  // Called after successful login or OTP verification
  const signIn = (userData, access_token, refresh_token) => {
    localStorage.setItem("access_token", access_token);
    if (refresh_token) localStorage.setItem("refresh_token", refresh_token);
    // Persist risk metadata so it survives page reload
    const meta = {
      risk_score: userData.risk_score ?? 0,
      risk_level: userData.risk_level ?? "LOW",
    };
    localStorage.setItem("user_meta", JSON.stringify(meta));
    setUser({ ...userData, ...meta });
  };

  const signOut = () => {
    localStorage.removeItem("access_token");
    localStorage.removeItem("refresh_token");
    localStorage.removeItem("user_meta");
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ user, loading, signIn, signOut, setUser }}>
      {children}
    </AuthContext.Provider>
  );
}

export const useAuth = () => useContext(AuthContext);
