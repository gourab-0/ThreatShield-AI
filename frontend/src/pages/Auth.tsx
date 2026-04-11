import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { supabase } from '../lib/supabase';
import './Auth.css';

type Mode = 'login' | 'register';

export default function Auth() {
  const navigate = useNavigate();
  const [mode, setMode] = useState<Mode>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [username, setUsername] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [termsChecked, setTermsChecked] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const isRegister = mode === 'register';

  const switchMode = (m: Mode) => {
    setMode(m);
    setError('');
    setSuccess('');
  };

  const handleForgot = async () => {
    setError('');
    setSuccess('');
    if (!email.trim()) {
      setError('Enter your email first, then click Forgot access.');
      return;
    }
    try {
      const { error } = await supabase.auth.resetPasswordForEmail(email.trim());
      if (error) throw error;
      setSuccess('Password reset link sent. Check your email.');
    } catch (err: any) {
      setError(err.message || 'Failed to send reset link.');
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSuccess('');

    if (!email.trim()) { setError('Email address is required.'); return; }
    if (!password) { setError('Password is required.'); return; }
    if (password.length < 8) { setError('Password must be at least 8 characters.'); return; }

    if (isRegister) {
      if (!username.trim()) { setError('Username is required.'); return; }
      if (confirmPassword !== password) { setError('Passwords do not match.'); return; }
      if (!termsChecked) { setError('You must accept the terms of operation.'); return; }
    }

    setSubmitting(true);

    try {
      if (isRegister) {
        const { error } = await supabase.auth.signUp({
          email: email.trim(),
          password,
          options: { data: { username: username.trim() } },
        });
        if (error) throw error;
        navigate('/', { replace: true });
      } else {
        const { error } = await supabase.auth.signInWithPassword({
          email: email.trim(),
          password,
        });
        if (error) throw error;
        navigate('/', { replace: true });
      }
    } catch (err: any) {
      setError(err.message || 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="auth-page">
      <div className="auth-glow" />

      <div className="auth-card-wrap">
        <div className="auth-top-line" />
        <div className="auth-card">
          {/* Brand */}
          <div className="auth-brand">
            <div className="auth-brand-row">
              <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#00ff87" strokeWidth="1.8">
                <path d="M12 3L4 7v5c0 5 3.5 9.74 8 11 4.5-1.26 8-6 8-11V7z" />
              </svg>
              <span className="auth-brand-name">ThreatShield <em>AI</em></span>
            </div>
            <span className="auth-brand-sub">Tactical Analysis Engine</span>
          </div>

          {/* Toggle */}
          <div className="auth-toggle">
            <button
              className={`auth-tab${mode === 'login' ? ' active' : ''}`}
              onClick={() => switchMode('login')}
              type="button"
            >
              Login
            </button>
            <button
              className={`auth-tab${isRegister ? ' active' : ''}`}
              onClick={() => switchMode('register')}
              type="button"
            >
              Register
            </button>
          </div>

          {/* Error / Success */}
          {error && <div className="auth-error-msg">{error}</div>}
          {success && <div className="auth-success-msg">{success}</div>}

          {/* Form */}
          <form onSubmit={handleSubmit} noValidate>
            <div className="auth-fields">
              {/* Username (register only) */}
              <div className={`auth-slide${isRegister ? ' open' : ''}`}>
                <div className="auth-slide-inner">
                  <div className="auth-field">
                    <span className="auth-field-label">Username</span>
                    <div className="auth-inp-wrap">
                      <svg className="auth-inp-icon" viewBox="0 0 24 24">
                        <circle cx="12" cy="8" r="4" />
                        <path d="M4 20c0-4 3.6-7 8-7s8 3 8 7" />
                      </svg>
                      <input
                        type="text"
                        placeholder="agent_zero"
                        autoComplete="username"
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                      />
                    </div>
                  </div>
                </div>
              </div>

              {/* Email */}
              <div className="auth-field">
                <span className="auth-field-label">Email</span>
                <div className="auth-inp-wrap">
                  <svg className="auth-inp-icon" viewBox="0 0 24 24">
                    <rect x="3" y="5" width="18" height="14" rx="2" />
                    <path d="M3 7l9 6 9-6" />
                  </svg>
                  <input
                    type="email"
                    placeholder="operator@domain.io"
                    autoComplete="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                  />
                </div>
              </div>

              {/* Password */}
              <div className="auth-field">
                <div className="auth-label-row">
                  <span className="auth-field-label">Password</span>
                  {!isRegister && (
                    <button type="button" className="auth-forgot-link" onClick={handleForgot}>
                      Forgot access?
                    </button>
                  )}
                </div>
                <div className="auth-inp-wrap">
                  <svg className="auth-inp-icon" viewBox="0 0 24 24">
                    <rect x="5" y="11" width="14" height="10" rx="2" />
                    <path d="M8 11V7a4 4 0 018 0v4" />
                  </svg>
                  <input
                    type={showPassword ? 'text' : 'password'}
                    placeholder="••••••••••••"
                    autoComplete={isRegister ? 'new-password' : 'current-password'}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                  <button
                    type="button"
                    className="auth-eye-btn"
                    onClick={() => setShowPassword((v) => !v)}
                  >
                    <svg viewBox="0 0 24 24" style={{ opacity: showPassword ? 0.5 : 1 }}>
                      <path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z" />
                      <circle cx="12" cy="12" r="3" />
                    </svg>
                  </button>
                </div>
              </div>

              {/* Confirm password (register only) */}
              <div className={`auth-slide${isRegister ? ' open' : ''}`}>
                <div className="auth-slide-inner">
                  <div className="auth-field">
                    <span className="auth-field-label">Confirm Password</span>
                    <div className="auth-inp-wrap">
                      <svg className="auth-inp-icon" viewBox="0 0 24 24">
                        <rect x="5" y="11" width="14" height="10" rx="2" />
                        <path d="M8 11V7a4 4 0 018 0v4" />
                      </svg>
                      <input
                        type={showConfirm ? 'text' : 'password'}
                        placeholder="••••••••••••"
                        autoComplete="new-password"
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                      />
                      <button
                        type="button"
                        className="auth-eye-btn"
                        onClick={() => setShowConfirm((v) => !v)}
                      >
                        <svg viewBox="0 0 24 24" style={{ opacity: showConfirm ? 0.5 : 1 }}>
                          <path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z" />
                          <circle cx="12" cy="12" r="3" />
                        </svg>
                      </button>
                    </div>
                  </div>
                </div>
              </div>

              {/* Terms (register only) */}
              <div className={`auth-slide${isRegister ? ' open' : ''}`}>
                <div className="auth-slide-inner" style={{ paddingTop: 4 }}>
                  <label className="auth-checkbox-row">
                    <input
                      type="checkbox"
                      checked={termsChecked}
                      onChange={(e) => setTermsChecked(e.target.checked)}
                    />
                    <span>
                      I acknowledge the{' '}
                      <a href="#terms">terms of operation</a> and{' '}
                      <a href="#privacy">data protocols</a>
                    </span>
                  </label>
                </div>
              </div>

              {/* Submit */}
              <button type="submit" className="auth-submit-btn" disabled={submitting}>
                {submitting
                  ? 'Processing…'
                  : isRegister
                  ? 'Initialize Account'
                  : 'Authenticate'}
              </button>
            </div>
          </form>

          {/* Divider */}
          <div className="auth-divider">
            <div className="auth-div-line" />
            <span className="auth-div-txt">or</span>
            <div className="auth-div-line" />
          </div>

          {/* Switch mode */}
          <div className="auth-switch-row">
            <span>{isRegister ? 'Already have access?' : 'No account yet?'}</span>
            <button
              type="button"
              className="auth-switch-btn"
              onClick={() => switchMode(isRegister ? 'login' : 'register')}
            >
              {isRegister ? 'Sign in' : 'Create one'}
            </button>
          </div>
        </div>

        {/* Status bar */}
        <div className="auth-status-bar">
          <div className="auth-pulse-dot" />
          <span className="auth-status-txt">Secure channel active</span>
        </div>
      </div>
    </div>
  );
}
