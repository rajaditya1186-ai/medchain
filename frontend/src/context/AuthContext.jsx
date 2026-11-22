import React, { createContext, useState, useEffect, useContext, useCallback } from 'react';
import { apiClient } from '../api/client';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchCurrentUser = useCallback(async () => {
    try {
      const currentUser = await apiClient.get('/users/me');
      setUser(currentUser);
      return currentUser;
    } catch (err) {
      try {
        const fallbackUser = await apiClient.get('/auth/me');
        setUser(fallbackUser);
        return fallbackUser;
      } catch (e) {
        setUser(null);
        return null;
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchCurrentUser();
  }, [fetchCurrentUser]);

  const login = async (email, password) => {
    setError(null);
    try {
      const data = await apiClient.post('/auth/login', { email, password });
      if (data && data.csrf_token && typeof sessionStorage !== 'undefined') {
        sessionStorage.setItem('medchain_csrf', data.csrf_token);
      }
      setUser(data);
      return data;
    } catch (err) {
      setError(err.message);
      throw err;
    }
  };

  const register = async (userData) => {
    setError(null);
    try {
      const data = await apiClient.post('/auth/register', userData);
      if (data && data.csrf_token && typeof sessionStorage !== 'undefined') {
        sessionStorage.setItem('medchain_csrf', data.csrf_token);
      }
      setUser(data);
      return data;
    } catch (err) {
      setError(err.message);
      throw err;
    }
  };

  const logout = async () => {
    try {
      await apiClient.post('/auth/logout');
    } catch (err) {
      console.error(err);
    } finally {
      if (typeof sessionStorage !== 'undefined') {
        sessionStorage.removeItem('medchain_csrf');
        sessionStorage.removeItem('medchain_token');
      }
      setUser(null);
    }
  };

  const updateProfileState = (updatedFields) => {
    setUser((prev) => (prev ? { ...prev, ...updatedFields } : updatedFields));
  };

  return (
    <AuthContext.Provider value={{ user, loading, error, login, register, logout, refreshUser: fetchCurrentUser, updateProfileState }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}
