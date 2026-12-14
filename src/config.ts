import type { SupabaseClient } from '@supabase/supabase-js';

export interface AuthKitConfig {
  /** Auth0 Tenant-Domain, z.B. "<dein-tenant>.eu.auth0.com" */
  auth0Domain: string;
  /** Auth0 Client-ID der jeweiligen Anwendung */
  auth0ClientId: string;
  /** Supabase/Lovable-Cloud-Client der App */
  supabase: SupabaseClient<any, any, any>;
  /** Name der Edge Function für den Token-Tausch (Default: "auth0-exchange") */
  exchangeFunction?: string;
  /** Pfad der Callback-Route (Default: "/callback") */
  callbackPath?: string;
  /** Dev-Bypass erlauben? Default: lokal (DEV) oder Lovable-Preview-Hostname */
  bypassAvailable?: boolean;
}

export const AUTH_BYPASS_KEY = 'dev_auth_bypass';

export function isBypassAvailable(cfg?: Pick<AuthKitConfig, 'bypassAvailable'>): boolean {
  if (typeof window === 'undefined') return false;
  if (cfg?.bypassAvailable !== undefined) return cfg.bypassAvailable;
  const dev = (import.meta as any).env?.DEV === true;
  return dev || window.location.hostname.includes('-preview--');
}

export function isBypassActive(cfg?: Pick<AuthKitConfig, 'bypassAvailable'>): boolean {
  return isBypassAvailable(cfg) && window.localStorage.getItem(AUTH_BYPASS_KEY) === '1';
}
