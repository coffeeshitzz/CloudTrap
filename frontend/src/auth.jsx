import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { api } from './api/client';

const AuthContext = createContext(null);
export const useAuth = () => useContext(AuthContext);

const RANK = { viewer: 1, operator: 2, admin: 3 };

/**
 * Holds who is signed in. `phase` is one of:
 *   loading | setup (no users yet) | signed-out | signed-in
 */
export function AuthProvider({ children }) {
  const [phase, setPhase] = useState('loading');
  const [user, setUser] = useState(null);
  const [notice, setNotice] = useState(null); // e.g. "Your session expired"
  const [minPassword, setMinPassword] = useState(12);

  const refresh = useCallback(async () => {
    try {
      const status = await api.auth.status();
      setMinPassword(status.min_password_length || 12);
      if (status.setup_required) {
        setUser(null);
        setPhase('setup');
        return;
      }
      try {
        setUser(await api.auth.me());
        setPhase('signed-in');
      } catch (err) {
        // 403 "must change password" still means we are signed in.
        if (err.status === 403) {
          setUser(await api.auth.me().catch(() => null));
          setPhase('signed-in');
        } else {
          setUser(null);
          setPhase('signed-out');
        }
      }
    } catch {
      setPhase('signed-out');
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  // Any 401 from the API means the session ended.
  useEffect(() => {
    const onUnauthorized = (e) => {
      setUser(null);
      setNotice(e.detail || 'Your session ended. Please sign in again.');
      setPhase('signed-out');
    };
    window.addEventListener('aegis:unauthorized', onUnauthorized);
    return () => window.removeEventListener('aegis:unauthorized', onUnauthorized);
  }, []);

  const signIn = async (username, password) => {
    const u = await api.auth.login({ username, password });
    setNotice(null);
    setUser(u);
    setPhase('signed-in');
    return u;
  };

  const completeSetup = async (data) => {
    const u = await api.auth.setup(data);
    setUser(u);
    setPhase('signed-in');
    return u;
  };

  const signOut = async () => {
    try {
      await api.auth.logout();
    } catch {
      /* already signed out */
    }
    setUser(null);
    setNotice('You have been signed out.');
    setPhase('signed-out');
  };

  const rank = RANK[user?.role] || 0;
  const value = {
    phase,
    user,
    notice,
    minPassword,
    signIn,
    signOut,
    completeSetup,
    refresh,
    can: { write: rank >= RANK.operator, admin: rank >= RANK.admin },
  };
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
