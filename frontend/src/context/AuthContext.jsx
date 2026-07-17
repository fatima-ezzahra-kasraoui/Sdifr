import React, { createContext, useContext, useEffect, useState, useCallback } from "react";
import { getHealth, getSession, login as apiLogin, logout as apiLogout } from "../api/client";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [authRequired, setAuthRequired] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [checking, setChecking] = useState(true);
  const [error, setError] = useState(null);

  const refresh = useCallback(async () => {
    setChecking(true);
    try {
      const health = await getHealth();
      setAuthRequired(health.auth_required);
      if (health.auth_required) {
        const session = await getSession();
        setAuthenticated(session.authenticated);
      } else {
        setAuthenticated(true);
      }
      setError(null);
    } catch (e) {
      setError("Impossible de joindre l'API backend. Vérifie qu'elle tourne (voir README).");
      setAuthenticated(false);
    } finally {
      setChecking(false);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const login = useCallback(async (apiKey) => {
    await apiLogin(apiKey);
    setAuthenticated(true);
  }, []);

  const logout = useCallback(async () => {
    await apiLogout();
    setAuthenticated(false);
  }, []);

  return (
    <AuthContext.Provider value={{ authRequired, authenticated, checking, error, login, logout, refresh }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}
