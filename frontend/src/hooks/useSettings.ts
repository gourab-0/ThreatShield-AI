import { useEffect, useMemo, useState } from 'react';
import { supabase } from '../lib/supabase';
import { useAuth } from '../context/AuthContext';

type ThemeMode = 'dark' | 'light';

type SettingsState = {
  autoRefreshHistory: boolean;
  highRiskAlerts: boolean;
  compactMode: boolean;
  theme: ThemeMode;
};

const STORAGE_KEYS = {
  compactMode: 'threatshield.compact_mode',
  theme: 'threatshield.theme',
};

const DEFAULT_SETTINGS: SettingsState = {
  autoRefreshHistory: true,
  highRiskAlerts: true,
  compactMode: false,
  theme: 'dark',
};

function parseBool(value: unknown, fallback: boolean): boolean {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'string') {
    const normalized = value.toLowerCase();
    if (normalized === 'true') return true;
    if (normalized === 'false') return false;
  }
  return fallback;
}

function parseTheme(value: unknown): ThemeMode {
  return value === 'light' ? 'light' : 'dark';
}

export function useSettings() {
  const { user } = useAuth();
  const [settings, setSettings] = useState<SettingsState>(() => {
    const compactRaw = localStorage.getItem(STORAGE_KEYS.compactMode);
    const themeRaw = localStorage.getItem(STORAGE_KEYS.theme);

    return {
      ...DEFAULT_SETTINGS,
      compactMode: parseBool(compactRaw, DEFAULT_SETTINGS.compactMode),
      theme: parseTheme(themeRaw),
    };
  });
  const [isSavingRemote, setIsSavingRemote] = useState(false);

  useEffect(() => {
    if (!user) return;

    const metadata = (user.user_metadata || {}) as Record<string, unknown>;
    setSettings((prev) => ({
      ...prev,
      autoRefreshHistory: parseBool(metadata.auto_refresh_history, prev.autoRefreshHistory),
      highRiskAlerts: parseBool(metadata.high_risk_alerts, prev.highRiskAlerts),
    }));
  }, [user]);

  useEffect(() => {
    localStorage.setItem(STORAGE_KEYS.compactMode, String(settings.compactMode));
  }, [settings.compactMode]);

  useEffect(() => {
    localStorage.setItem(STORAGE_KEYS.theme, settings.theme);
    document.documentElement.classList.toggle('light', settings.theme === 'light');
  }, [settings.theme]);

  const saveRemote = async (patch: Partial<Pick<SettingsState, 'autoRefreshHistory' | 'highRiskAlerts'>>) => {
    if (!user) return;

    const metadataPatch: Record<string, unknown> = {};
    if (patch.autoRefreshHistory !== undefined) {
      metadataPatch.auto_refresh_history = patch.autoRefreshHistory;
    }
    if (patch.highRiskAlerts !== undefined) {
      metadataPatch.high_risk_alerts = patch.highRiskAlerts;
    }

    if (Object.keys(metadataPatch).length === 0) return;

    setIsSavingRemote(true);
    const mergedMetadata = {
      ...(user.user_metadata || {}),
      ...metadataPatch,
    };

    const { error } = await supabase.auth.updateUser({
      data: mergedMetadata,
    });

    setIsSavingRemote(false);
    if (error) {
      throw error;
    }
  };

  const setAutoRefreshHistory = async (value: boolean) => {
    setSettings((prev) => ({ ...prev, autoRefreshHistory: value }));
    await saveRemote({ autoRefreshHistory: value });
  };

  const setHighRiskAlerts = async (value: boolean) => {
    setSettings((prev) => ({ ...prev, highRiskAlerts: value }));
    await saveRemote({ highRiskAlerts: value });
  };

  const setCompactMode = (value: boolean) => {
    setSettings((prev) => ({ ...prev, compactMode: value }));
  };

  const setTheme = (value: ThemeMode) => {
    setSettings((prev) => ({ ...prev, theme: value }));
  };

  return useMemo(() => ({
    settings,
    isSavingRemote,
    setAutoRefreshHistory,
    setHighRiskAlerts,
    setCompactMode,
    setTheme,
  }), [settings, isSavingRemote]);
}
