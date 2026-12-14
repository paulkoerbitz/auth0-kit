import { jwtVerify, createRemoteJWKSet } from 'npm:jose@5';
import { createClient } from 'npm:@supabase/supabase-js@2';
import { createHmac } from 'node:crypto';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
};

const AUTH0_DOMAIN = Deno.env.get('AUTH0_DOMAIN')!;
const AUTH0_CLIENT_ID = Deno.env.get('AUTH0_CLIENT_ID')!;
const SUPABASE_URL = Deno.env.get('SUPABASE_URL')!;
const SUPABASE_ANON_KEY = Deno.env.get('SUPABASE_ANON_KEY')!;
const SUPABASE_SERVICE_ROLE_KEY = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;

const ADMIN_EMAILS = new Set(
  (Deno.env.get('ADMIN_EMAILS') ?? '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean),
);

const JWKS = createRemoteJWKSet(
  new URL(`https://${AUTH0_DOMAIN}/.well-known/jwks.json`),
);

// Deterministic password derived from auth0 sub + service role secret.
// Service role key is server-only, so attackers cannot reproduce it.
function derivePassword(sub: string): string {
  return createHmac('sha256', SUPABASE_SERVICE_ROLE_KEY)
    .update(`auth0:${sub}`)
    .digest('hex');
}

function err(msg: string, status: number, details?: Record<string, unknown>) {
  console.error('auth0-exchange error', { msg, status, ...details });
  return new Response(JSON.stringify({ error: msg, ...(details ?? {}) }), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  });
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });
  if (req.method !== 'POST') return err('method not allowed', 405);

  if (!AUTH0_DOMAIN || !AUTH0_CLIENT_ID || !SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY || !SUPABASE_ANON_KEY) {
    return err('server config missing', 500);
  }

  let body: { id_token?: string };
  try {
    body = await req.json();
  } catch {
    return err('invalid json', 400);
  }
  const idToken = body.id_token;
  if (!idToken || typeof idToken !== 'string') return err('id_token required', 400);

  let payload: Record<string, unknown>;
  try {
    const verified = await jwtVerify(idToken, JWKS, {
      algorithms: ['RS256'],
      issuer: `https://${AUTH0_DOMAIN}/`,
      audience: AUTH0_CLIENT_ID,
    });
    payload = verified.payload as Record<string, unknown>;
  } catch (e) {
    console.error('jwt verify failed', e);
    return err('invalid token', 401);
  }

  if (typeof payload.email !== 'string' || typeof payload.sub !== 'string') {
    console.error('missing email or sub on token', {
      has_email: typeof payload.email,
      has_sub: typeof payload.sub,
      sub_prefix: typeof payload.sub === 'string' ? payload.sub.split('|')[0] : null,
    });
    return err('invalid token', 400);
  }
  if (payload.email_verified !== true) {
    console.error('email not verified', {
      email: payload.email,
      sub: payload.sub,
      email_verified_value: payload.email_verified,
    });
    return err('email not verified', 403);
  }

  const email = payload.email.toLowerCase();
  const sub = payload.sub;
  const isAdmin = ADMIN_EMAILS.has(email);
  const password = derivePassword(sub);
  const userMetadata = {
    auth0_sub: sub,
    name: typeof payload.name === 'string' ? payload.name : undefined,
    given_name: typeof payload.given_name === 'string' ? payload.given_name : undefined,
    family_name: typeof payload.family_name === 'string' ? payload.family_name : undefined,
  };
  const appMetadata = {
    provider: 'auth0',
    app_role: isAdmin ? 'admin' : 'user',
    auth0_sub: sub,
  };

  const admin = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  // Find or create user.
  // Idempotent: try create first, on "already exists" fall back to update.
  const { data: created, error: createErr } = await admin.auth.admin.createUser({
    email,
    password,
    email_confirm: true,
    user_metadata: userMetadata,
    app_metadata: appMetadata,
  });

  if (createErr) {
    const msg = (createErr.message || '').toLowerCase();
    const alreadyExists = msg.includes('already') || msg.includes('registered') || msg.includes('exists');
    if (!alreadyExists) {
      console.error('createUser failed', createErr);
      return err('user provisioning failed', 500);
    }
    // User exists — locate and update password + metadata to keep them in sync.
    let existing: { id: string } | undefined;
    for (let page = 1; page <= 50 && !existing; page++) {
      const { data: list, error: listErr } = await admin.auth.admin.listUsers({ page, perPage: 1000 });
      if (listErr) {
        console.error('listUsers failed', listErr);
        return err('user lookup failed', 500);
      }
      existing = list.users.find((u) => (u.email || '').toLowerCase() === email);
      if (list.users.length < 1000) break;
    }
    if (!existing) {
      console.error('user not found after create conflict', email);
      return err('user lookup failed', 500);
    }
    const { error: updErr } = await admin.auth.admin.updateUserById(existing.id, {
      password,
      email_confirm: true,
      user_metadata: userMetadata,
      app_metadata: appMetadata,
    });
    if (updErr) {
      console.error('updateUser failed', updErr);
      return err('user update failed', 500);
    }
  } else {
    // Newly created — nothing else to do.
    void created;
  }

  // Sign in with the deterministic password to obtain a real Supabase session.
  const anon = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
    auth: { autoRefreshToken: false, persistSession: false },
  });
  const { data: signIn, error: signInErr } = await anon.auth.signInWithPassword({
    email,
    password,
  });
  if (signInErr || !signIn.session) {
    console.error('signIn failed', signInErr);
    return err('sign-in failed', 500);
  }

  return new Response(
    JSON.stringify({
      access_token: signIn.session.access_token,
      refresh_token: signIn.session.refresh_token,
      expires_in: signIn.session.expires_in,
      sub,
      email,
      is_admin: isAdmin,
      name: payload.name ?? null,
      given_name: payload.given_name ?? null,
      family_name: payload.family_name ?? null,
    }),
    { headers: { ...corsHeaders, 'Content-Type': 'application/json' } },
  );
});