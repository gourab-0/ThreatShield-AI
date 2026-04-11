import axios from 'axios';
import { supabase } from '../lib/supabase';

export const apiClient = axios.create({
  baseURL: import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000',
  timeout: 60000,
  headers: {
    'Content-Type': 'application/json',
  },
});

apiClient.interceptors.request.use(async (config) => {
  const { data } = await supabase.auth.getSession();
  const token = data.session?.access_token;
  if (token) {
    const headers = (config.headers || {}) as any;
    if (typeof headers.set === 'function') {
      headers.set('Authorization', `Bearer ${token}`);
    } else {
      headers.Authorization = `Bearer ${token}`;
      config.headers = headers;
    }
  }
  return config;
});

export const postScan = async (target: string) => {
  const { data } = await apiClient.post('/api/scan', { target });
  return data;
};

export const postFileScan = async (file: File) => {
  const formData = new FormData();
  formData.append('file', file);
  const { data } = await apiClient.post('/api/scan/file', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
    timeout: 120000, 
  });
  return data;
};

export const getScan = async (id: string) => {
  const { data } = await apiClient.get(`/api/scan/${id}`);
  return data;
};

export const getRecentScans = async (limit = 10) => {
  const { data } = await apiClient.get('/api/scans/recent', {
    params: { limit },
  });
  return data;
};

export const getScanStats = async () => {
  const { data } = await apiClient.get('/api/scans/stats');
  return data;
};

export const getScanIocs = async (id: string) => {
  const { data } = await apiClient.get(`/api/scan/${id}/iocs`);
  return data;
};

export const getHealth = async () => {
  const { data } = await apiClient.get('/health');
  return data;
};
