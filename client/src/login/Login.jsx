import { useEffect, useRef, useState } from 'react';
import { signIn } from '../services/api';
import { BastionMark } from './BastionMark';
import { FortScene } from './FortScene';
import './Login.css';

const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

function formatWait(seconds) {
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
}

export function Login({ notice, onSignedIn }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [capsLock, setCapsLock] = useState(false);
  const [missing, setMissing] = useState({});
  const [error, setError] = useState('');
  const [lockedUntil, setLockedUntil] = useState(0);
  const [wait, setWait] = useState(0);
  const [phase, setPhase] = useState('idle');
  const [paused, setPaused] = useState(reducedMotion);
  const usernameRef = useRef(null);
  const passwordRef = useRef(null);

  useEffect(() => {
    if (!lockedUntil) return undefined;
    const update = () => {
      const left = Math.max(0, Math.ceil((lockedUntil - Date.now()) / 1000));
      setWait(left);
      if (!left) setLockedUntil(0);
    };
    update();
    const timer = setInterval(update, 1000);
    return () => clearInterval(timer);
  }, [lockedUntil]);

  const busy = phase === 'checking' || phase === 'granted';

  async function handleSubmit(event) {
    event.preventDefault();
    if (busy || wait) return;

    const gaps = { username: !username.trim(), password: !password };
    setMissing(gaps);
    if (gaps.username || gaps.password) {
      (gaps.username ? usernameRef : passwordRef).current.focus();
      return;
    }

    setError('');
    setPhase('checking');
    try {
      const user = await signIn(username, password);
      setPassword('');
      setPhase('granted');
      setTimeout(() => onSignedIn(user), paused ? 0 : 750);
    } catch (err) {
      const { status, data } = err.response ?? {};
      setPhase('denied');
      setPassword('');
      if (status === 429) {
        setLockedUntil(Date.now() + (data?.retryAfter ?? 60) * 1000);
      } else if (status === 401 || status === 400) {
        setError(data?.error ?? 'Username or password is incorrect.');
      } else {
        setError("Can't reach the BastionX server. Check that it is running, then try again.");
      }
      passwordRef.current.focus();
    }
  }

  const trackCapsLock = (event) => setCapsLock(Boolean(event.getModifierState?.('CapsLock')));

  return (
    <div className="login" data-phase={phase}>
      <div className="login-scene">
        <FortScene phase={phase} paused={paused} />
        <button type="button" className="login-motion" onClick={() => setPaused(!paused)}>
          {paused ? 'Play animation' : 'Pause animation'}
        </button>
      </div>

      <main className="login-panel">
        <div className="login-brand">
          <BastionMark size={40} />
          <span>BastionX</span>
        </div>

        <form className="login-form" onSubmit={handleSubmit} noValidate>
          <h1>Sign in</h1>
          <p className="login-intro">Manage firewall rules and review the traffic they stop.</p>

          <div role="alert">
            {wait > 0 ? (
              <p className="login-message error">
                Too many attempts. Try again in <span aria-live="off">{formatWait(wait)}</span>.
              </p>
            ) : (
              error && <p className="login-message error">{error}</p>
            )}
          </div>
          {notice && !error && !wait && (
            <p className="login-message" role="status">
              {notice}
            </p>
          )}

          <div className="login-field">
            <label htmlFor="username">Username</label>
            <input
              id="username"
              ref={usernameRef}
              name="username"
              autoComplete="username"
              autoCapitalize="none"
              spellCheck="false"
              autoFocus
              maxLength={64}
              value={username}
              onChange={(e) => {
                setUsername(e.target.value);
                setMissing((m) => ({ ...m, username: false }));
              }}
              aria-invalid={missing.username || undefined}
              aria-describedby={missing.username ? 'username-hint' : undefined}
            />
            {missing.username && (
              <p id="username-hint" className="login-hint error">
                Enter your username.
              </p>
            )}
          </div>

          <div className="login-field">
            <label htmlFor="password">Password</label>
            <div className="login-password">
              <input
                id="password"
                ref={passwordRef}
                name="password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="current-password"
                autoCapitalize="none"
                spellCheck="false"
                maxLength={128}
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  setMissing((m) => ({ ...m, password: false }));
                }}
                onKeyDown={trackCapsLock}
                onKeyUp={trackCapsLock}
                onBlur={() => setCapsLock(false)}
                aria-invalid={missing.password || undefined}
                aria-describedby={missing.password || capsLock ? 'password-hint' : undefined}
              />
              <button
                type="button"
                className="login-reveal"
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                onClick={() => setShowPassword(!showPassword)}
              >
                {showPassword ? 'Hide' : 'Show'}
              </button>
            </div>
            {(missing.password || capsLock) && (
              <p id="password-hint" className={`login-hint ${missing.password ? 'error' : ''}`}>
                {missing.password ? 'Enter your password.' : 'Caps Lock is on.'}
              </p>
            )}
          </div>

          <button type="submit" className="login-submit" aria-disabled={busy || wait > 0}>
            {phase === 'checking' ? 'Signing in…' : phase === 'granted' ? 'Signed in' : 'Sign in'}
          </button>
        </form>
      </main>
    </div>
  );
}
