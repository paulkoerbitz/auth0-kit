# auth0-cloud-kit

Auth0-Login + Brücke zu einer Lovable-Cloud-Sitzung, wiederverwendbar in mehreren Apps.

## Installation (privates GitHub-Repo, kein npm nötig)

```bash
npm install git+https://github.com/<org>/auth0-kit.git#v0.1.0
# oder bun add github:<org>/auth0-kit#v0.1.0
```
Beim Installieren wird automatisch gebaut (`prepare`). Peer-Deps: react, react-router-dom, @auth0/auth0-react, @supabase/supabase-js.
Für ein privates Repo braucht die installierende Umgebung Lesezugriff (SSH-Key oder Token in der URL / Deploy-Key).

## Einbinden

```tsx
import { AuthKitProvider, RequireAuth, AuthCallback, useAuth } from 'auth0-cloud-kit';
import { supabase } from '@/integrations/supabase/client';

const authConfig = {
  auth0Domain: '<dein-tenant>.eu.auth0.com',
  auth0ClientId: '<Client-ID dieser App>',
  supabase,
};

<BrowserRouter>
  <AuthKitProvider config={authConfig}>
    <Routes>
      <Route path="/callback" element={<AuthCallback />} />
      <Route path="/" element={<RequireAuth loginScreen={<MeinLogin />}><Index /></RequireAuth>} />
      <Route path="/admin" element={<RequireAuth requireAdmin><Admin /></RequireAuth>} />
    </Routes>
  </AuthKitProvider>
</BrowserRouter>
```

`useAuth()` liefert `isAuthenticated, isLoading, profile, isAdmin, login, logout, error, retry, isBypass, bypassAvailable`.
Dev-Bypass: `enableBypass()` / `disableBypass()` – nur lokal und in Lovable-Previews aktiv.

## Backend (Edge Function)

`supabase/functions/auth0-exchange/index.ts` in die App kopieren und deployen. Secrets:
- `AUTH0_DOMAIN`, `AUTH0_CLIENT_ID`
- `ADMIN_EMAILS` – kommagetrennte Liste der Admin-E-Mails (neu, vorher fest im Code)

In Auth0 für jede App `https://<app-domain>/callback` als Callback- und die Domain als Logout-/Web-Origin-URL eintragen.
