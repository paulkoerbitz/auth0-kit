import { useAuth0 } from '@auth0/auth0-react';
import { useEffect, type ReactNode } from 'react';
import { useNavigate } from 'react-router-dom';
import { AUTH_BYPASS_KEY } from './config';
import { useAuth } from './AuthKitProvider';

/** Schaltet den Dev-Bypass an und lädt neu. */
export function enableBypass() { localStorage.setItem(AUTH_BYPASS_KEY, '1'); window.location.reload(); }
export function disableBypass() { localStorage.removeItem(AUTH_BYPASS_KEY); window.location.reload(); }

/**
 * Schützt Inhalte. Ungestylt per Default – eigenes Login-UI über `loginScreen` / `loading` übergeben.
 */
export function RequireAuth({ children, loginScreen, loading, requireAdmin, forbidden }: {
  children: ReactNode; loginScreen?: ReactNode; loading?: ReactNode; requireAdmin?: boolean; forbidden?: ReactNode;
}) {
  const { isAuthenticated, isLoading, isAdmin, login, error, retry } = useAuth();
  if (isLoading) return <>{loading ?? null}</>;
  if (error) return <div style={{ padding: 24 }}><p>{error}</p><button onClick={retry}>Erneut versuchen</button></div>;
  if (!isAuthenticated) return <>{loginScreen ?? <button onClick={() => login()}>Anmelden</button>}</>;
  if (requireAdmin && !isAdmin) return <>{forbidden ?? null}</>;
  return <>{children}</>;
}

/** Element für die Route "/callback". */
export function AuthCallback({ redirectTo = '/', loading }: { redirectTo?: string; loading?: ReactNode }) {
  const { isLoading, isAuthenticated, error } = useAuth0();
  const navigate = useNavigate();
  useEffect(() => { if (!isLoading && isAuthenticated) navigate(redirectTo, { replace: true }); }, [isLoading, isAuthenticated, navigate, redirectTo]);
  if (error) return <div style={{ padding: 24 }}><h1>Login fehlgeschlagen</h1><p>{error.message}</p></div>;
  return <>{loading ?? null}</>;
}
