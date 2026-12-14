import { Auth0Provider, useAuth0 } from '@auth0/auth0-react';
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { type AuthKitConfig, isBypassActive, isBypassAvailable } from './config';

export interface AuthProfile {
  access_token: string;
  refresh_token: string;
  expires_in: number;
  sub: string;
  email: string;
  is_admin: boolean;
  name: string | null;
  given_name: string | null;
  family_name: string | null;
}

export interface AuthContextValue {
  isAuthenticated: boolean;
  isLoading: boolean;
  profile: AuthProfile | null;
  auth0Sub: string | null;
  isAdmin: boolean;
  isBypass: boolean;
  bypassAvailable: boolean;
  login: () => Promise<void>;
  logout: () => Promise<void>;
  error: string | null;
  retry: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);
const ConfigContext = createContext<AuthKitConfig | null>(null);

const BYPASS_PROFILE: AuthProfile = {
  access_token: 'dev-bypass', refresh_token: 'dev-bypass', expires_in: 3600,
  sub: 'dev|local-bypass', email: 'dev@local', is_admin: true,
  name: 'Dev User', given_name: 'Dev', family_name: 'User',
};

export function AuthKitProvider({ config, children }: { config: AuthKitConfig; children: ReactNode }) {
  const bypass = isBypassActive(config);
  return (
    <ConfigContext.Provider value={config}>
      {bypass ? (
        <BypassProvider>{children}</BypassProvider>
      ) : (
        <Auth0Provider
          domain={config.auth0Domain}
          clientId={config.auth0ClientId}
          authorizationParams={{
            redirect_uri: `${window.location.origin}${config.callbackPath ?? '/callback'}`,
            scope: 'openid profile email',
          }}
          cacheLocation="localstorage"
          useRefreshTokens
        >
          <BridgeProvider config={config}>{children}</BridgeProvider>
        </Auth0Provider>
      )}
    </ConfigContext.Provider>
  );
}

function BypassProvider({ children }: { children: ReactNode }) {
  const value: AuthContextValue = {
    isAuthenticated: true, isLoading: false, profile: BYPASS_PROFILE,
    auth0Sub: BYPASS_PROFILE.sub, isAdmin: true, isBypass: true, bypassAvailable: true,
    login: async () => {}, logout: async () => {}, error: null, retry: () => {},
  };
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

function BridgeProvider({ config, children }: { config: AuthKitConfig; children: ReactNode }) {
  const { isAuthenticated: a0Authed, isLoading: a0Loading, getAccessTokenSilently, getIdTokenClaims, logout: a0Logout, loginWithRedirect } = useAuth0();
  const [bridged, setBridged] = useState(false);
  const [profile, setProfile] = useState<AuthProfile | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [nonce, setNonce] = useState(0);
  const timer = useRef<ReturnType<typeof setTimeout>>();
  const { supabase } = config;
  const fn = config.exchangeFunction ?? 'auth0-exchange';

  const doExchange = useCallback(async (): Promise<AuthProfile> => {
    await getAccessTokenSilently({ authorizationParams: { scope: 'openid profile email' }, cacheMode: 'off' } as any);
    const idToken = (await getIdTokenClaims())?.__raw;
    if (!idToken) throw new Error('no id_token from Auth0');
    const { data, error } = await supabase.functions.invoke(fn, { body: { id_token: idToken } });
    if (error) throw error;
    const result = data as AuthProfile;
    await supabase.auth.setSession({ access_token: result.access_token, refresh_token: result.refresh_token });
    setProfile(result); setBridged(true); setError(null);
    clearTimeout(timer.current);
    timer.current = setTimeout(() => {
      doExchange().catch(() => { setError('Sitzung abgelaufen. Bitte erneut anmelden.'); setBridged(false); });
    }, Math.max(30, result.expires_in - 60) * 1000);
    return result;
  }, [getAccessTokenSilently, getIdTokenClaims, supabase, fn]);

  useEffect(() => {
    if (a0Loading) return;
    if (!a0Authed) { setBridged(false); setProfile(null); setError(null); return; }
    doExchange().catch(async (e) => {
      let msg = 'Anmeldung fehlgeschlagen.';
      const ctx = (e as { context?: Response })?.context;
      if (ctx && typeof ctx.json === 'function') {
        try { const b = await ctx.json(); if (b?.error) msg = String(b.error); } catch { /* ignore */ }
      } else if (e instanceof Error && e.message) msg = e.message;
      setError(msg); setBridged(false);
    });
    return () => clearTimeout(timer.current);
  }, [a0Authed, a0Loading, doExchange, nonce]);

  const logout = useCallback(async () => {
    clearTimeout(timer.current); setError(null);
    await supabase.auth.signOut();
    await a0Logout({ logoutParams: { returnTo: window.location.origin } });
  }, [a0Logout, supabase]);

  const value: AuthContextValue = {
    isAuthenticated: a0Authed && bridged,
    isLoading: a0Loading || (a0Authed && !bridged && !error),
    profile, auth0Sub: profile?.sub ?? null, isAdmin: profile?.is_admin ?? false,
    isBypass: false, bypassAvailable: isBypassAvailable(config),
    login: () => loginWithRedirect(), logout, error,
    retry: () => { setError(null); setNonce((n) => n + 1); },
  };
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside <AuthKitProvider>');
  return ctx;
}
