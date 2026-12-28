import { useEffect, useState } from 'react';
import App from './App.jsx';
import { Login } from './login/Login';
import { fetchSession, onSessionEnded, signOut } from './services/api';

export function Root() {
  // undefined: still asking the server. null: signed out.
  const [user, setUser] = useState(undefined);
  const [notice, setNotice] = useState('');

  useEffect(() => {
    fetchSession()
      .then(setUser)
      .catch(() => setUser(null));
    return onSessionEnded(() => {
      setNotice('Your session ended. Sign in again to continue.');
      setUser(null);
    });
  }, []);

  async function handleSignOut() {
    // Throws if the server cannot be reached: the session would still be open.
    await signOut();
    setNotice('You are signed out.');
    setUser(null);
  }

  if (user === undefined) return null;
  if (!user) return <Login notice={notice} onSignedIn={setUser} />;
  return <App user={user} onSignOut={handleSignOut} />;
}
