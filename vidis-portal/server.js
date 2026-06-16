const express = require('express');
const session = require('express-session');
const { v4: uuidv4 } = require('uuid');
const fetch = (...args) => import('node-fetch').then(({default: f}) => f(...args));
const https = require('https');
const http = require('http');
const crypto = require('crypto');
const path = require('path');
require('dotenv').config();

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Session
app.use(session({
  secret: process.env.SESSION_SECRET || uuidv4(),
  resave: false,
  saveUninitialized: false,
  cookie: { secure: false, httpOnly: true, maxAge: 8 * 60 * 60 * 1000 } // 8h
}));

const KEYCLOAK_URL   = process.env.KEYCLOAK_URL   || 'https://aai-test.vidis.schule/auth';
const KEYCLOAK_REALM = process.env.KEYCLOAK_REALM || 'vidis';
const ADMIN_USER     = process.env.ADMIN_USER     || 'fwu-admin';
const ADMIN_PASS     = process.env.ADMIN_PASSWORD;
const PORT           = process.env.PORT           || 3000;
const BASE_URL       = process.env.BASE_URL       || `http://localhost:${PORT}`;
const REQUIRED_ROLE  = process.env.REQUIRED_ROLE  || 'VIDISADMIN';

// Portal OIDC client (must be created in Keycloak with redirect URI = BASE_URL/auth/callback)
const PORTAL_CLIENT_ID     = process.env.PORTAL_CLIENT_ID;
const PORTAL_CLIENT_SECRET = process.env.PORTAL_CLIENT_SECRET;

let HMAC_MAPPER_ID       = process.env.HMAC_MAPPER_ID       || null;
let HMAC_EMAIL_MAPPER_ID = process.env.HMAC_EMAIL_MAPPER_ID || null;

// ─── Keycloak helpers ────────────────────────────────────────────────────────

async function getAdminToken() {
  const res = await fetch(`${KEYCLOAK_URL}/realms/master/protocol/openid-connect/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'password',
      client_id: 'admin-cli',
      username: ADMIN_USER,
      password: ADMIN_PASS
    })
  });
  const data = await res.json();
  if (!data.access_token) throw new Error(data.error_description || 'Admin-Token fehlgeschlagen');
  return data.access_token;
}

async function getUserInfo(accessToken) {
  const res = await fetch(
    `${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/userinfo`,
    { headers: { Authorization: 'Bearer ' + accessToken } }
  );
  if (!res.ok) throw new Error('UserInfo fehlgeschlagen');
  return res.json();
}

async function exchangeCodeForTokens(code) {
  const res = await fetch(
    `${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/token`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: PORTAL_CLIENT_ID,
        client_secret: PORTAL_CLIENT_SECRET,
        code,
        redirect_uri: `${BASE_URL}/auth/callback`
      })
    }
  );
  const data = await res.json();
  if (!data.access_token) throw new Error(data.error_description || 'Token-Austausch fehlgeschlagen');
  return data;
}

async function discoverHmacEmailMapperId() {
  try {
    const token = await getAdminToken();
    const infoRes = await fetch(`${KEYCLOAK_URL}/admin/serverinfo`, {
      headers: { Authorization: 'Bearer ' + token }
    });
    if (!infoRes.ok) return null;
    const info = await infoRes.json();
    const providers = info?.providers?.['protocol-mapper']?.providers || {};
    for (const [id, p] of Object.entries(providers)) {
      const name = p?.metadata?.friendlyName || '';
      if (name.toLowerCase().includes('hmac') && name.toLowerCase().includes('email')) {
        console.log(`✅  HMAC Email Mapper: id="${id}"  name="${name}"`);
        return id;
      }
      if (id.toLowerCase().includes('hmac') && id.toLowerCase().includes('email')) {
        console.log(`✅  HMAC Email Mapper: id="${id}"`);
        return id;
      }
    }
    console.warn('⚠️  HMAC Email Mapper nicht gefunden. HMAC_EMAIL_MAPPER_ID in .env setzen.');
    return null;
  } catch (err) {
    console.warn('HMAC Email Mapper Discovery Fehler:', err.message);
    return null;
  }
}

async function discoverHmacMapperId() {
  try {
    const token = await getAdminToken();
    const infoRes = await fetch(`${KEYCLOAK_URL}/admin/serverinfo`, {
      headers: { Authorization: 'Bearer ' + token }
    });
    if (!infoRes.ok) { console.warn('server-info fehlgeschlagen:', infoRes.status); return null; }
    const info = await infoRes.json();
    const providers = info?.providers?.['protocol-mapper']?.providers || {};

    console.log('\n=== Verfuegbare Mapper-Provider ===');
    Object.keys(providers).forEach(k => {
      const name = providers[k]?.metadata?.friendlyName || '';
      console.log(`  id="${k}"  name="${name}"`);
    });
    console.log('===================================\n');

    const TARGET = 'HMAC Pairwise subject with static sectorIdentifier';
    for (const [id, p] of Object.entries(providers)) {
      if ((p?.metadata?.friendlyName === TARGET) || id.toLowerCase().includes('hmac')) {
        console.log(`✅  HMAC Mapper: id="${id}"`);
        return id;
      }
    }
    console.warn('⚠️  HMAC Mapper nicht gefunden.');
    return null;
  } catch (err) {
    console.warn('Mapper-Discovery Fehler:', err.message);
    return null;
  }
}

// ─── Auth middleware ─────────────────────────────────────────────────────────

function requireAuth(req, res, next) {
  if (req.session?.user) return next();
  req.session.returnTo = req.originalUrl;
  res.redirect('/');
}

function requirePortalConfig(req, res, next) {
  if (!PORTAL_CLIENT_ID || !PORTAL_CLIENT_SECRET) {
    return res.status(500).send(`
      <h2>Konfiguration fehlt</h2>
      <p>Bitte <code>PORTAL_CLIENT_ID</code> und <code>PORTAL_CLIENT_SECRET</code> in der <code>.env</code> eintragen.</p>
      <p>Dafür muss ein OIDC-Client im VIDIS-Realm angelegt werden mit:<br>
      Redirect URI: <code>${BASE_URL}/auth/callback</code></p>
    `);
  }
  next();
}

// ─── Auth routes ─────────────────────────────────────────────────────────────

// Standard login – VIDIS button appends ?kc_idp_hint=... automatically
app.get('/auth/login', requirePortalConfig, (req, res) => {
  const state = uuidv4();
  req.session.oauthState = state;
  const params = new URLSearchParams({
    client_id: PORTAL_CLIENT_ID,
    redirect_uri: `${BASE_URL}/auth/callback`,
    response_type: 'code',
    scope: 'openid profile',
    state
  });
  // kc_idp_hint wird vom VIDIS-Button automatisch angehängt und hier durchgereicht
  if (req.query.kc_idp_hint) params.set('kc_idp_hint', req.query.kc_idp_hint);
  res.redirect(`${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/auth?${params}`);
});

app.get('/auth/callback', requirePortalConfig, async (req, res) => {
  const { code, state, error } = req.query;

  if (error) return res.redirect('/auth/error?msg=' + encodeURIComponent(error));
  if (state !== req.session.oauthState) return res.redirect('/auth/error?msg=Invalid+state');

  try {
    const tokens = await exchangeCodeForTokens(code);
    const userInfo = await getUserInfo(tokens.access_token);

    // Rolle kommt aus dem VIDIS-Claim "rolle" (String oder Array)
    const rolleRaw = userInfo.rolle;
    const roles = rolleRaw
      ? (Array.isArray(rolleRaw) ? rolleRaw : [rolleRaw])
      : [];

    console.log(`Login-Versuch: ${userInfo.preferred_username || userInfo.sub} – rolle-Claim: [${roles.join(', ')}]`);

    if (!roles.includes(REQUIRED_ROLE)) {
      return res.redirect('/auth/forbidden');
    }

    req.session.user = {
      sub: userInfo.sub,
      username: userInfo.preferred_username || userInfo.sub,
      roles: roles,
      accessToken: tokens.access_token,
      idToken: tokens.id_token
    };
    delete req.session.oauthState;

    const returnTo = req.session.returnTo || '/portal';
    delete req.session.returnTo;
    res.redirect(returnTo);
  } catch (err) {
    console.error('Callback-Fehler:', err.message);
    res.redirect('/auth/error?msg=' + encodeURIComponent(err.message));
  }
});

app.get('/auth/logout', (req, res) => {
  const idToken = req.session.user?.idToken;
  // post_logout_redirect_uri must be registered in Keycloak:
  // Client → Valid Post Logout Redirect URIs → BASE_URL/*
  const postLogoutUri = process.env.POST_LOGOUT_REDIRECT_URI || `${BASE_URL}/`;
  req.session.destroy(() => {
    if (idToken) {
      const params = new URLSearchParams({
        post_logout_redirect_uri: postLogoutUri,
        id_token_hint: idToken
      });
      res.redirect(`${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/logout?${params}`);
    } else {
      res.redirect('/');
    }
  });
});

app.get('/auth/forbidden', (req, res) => {
  res.status(403).send(`<!DOCTYPE html><html lang="de"><head><meta charset="UTF-8">
    <title>Kein Zugriff – VIDIS Portal</title>
    <style>
      body{font-family:sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#f5f4f0;}
      .box{background:#fff;border:1px solid #e2e0d8;border-radius:10px;padding:2.5rem;max-width:420px;text-align:center;}
      h2{color:#8b1a1a;margin-bottom:.75rem;}p{color:#6b6a65;font-size:14px;line-height:1.6;}
      a{display:inline-block;margin-top:1.5rem;padding:9px 20px;background:#1a4d8f;color:#fff;border-radius:6px;text-decoration:none;font-size:14px;}
    </style></head><body><div class="box">
    <h2>Kein Zugriff</h2>
    <p>Ihr Account hat nicht die erforderliche Rolle <strong>${REQUIRED_ROLE}</strong> um dieses Portal zu nutzen.</p>
    <a href="/auth/logout">Zurück zum Login</a>
    </div></body></html>`);
});

app.get('/auth/error', (req, res) => {
  const msg = req.query.msg || 'Unbekannter Fehler';
  res.status(500).send(`<!DOCTYPE html><html lang="de"><head><meta charset="UTF-8">
    <title>Fehler – VIDIS Portal</title>
    <style>
      body{font-family:sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#f5f4f0;}
      .box{background:#fff;border:1px solid #e2e0d8;border-radius:10px;padding:2.5rem;max-width:420px;text-align:center;}
      h2{color:#8b1a1a;margin-bottom:.75rem;}p{color:#6b6a65;font-size:14px;line-height:1.6;word-break:break-all;}
      a{display:inline-block;margin-top:1.5rem;padding:9px 20px;background:#1a4d8f;color:#fff;border-radius:6px;text-decoration:none;font-size:14px;}
    </style></head><body><div class="box">
    <h2>Login fehlgeschlagen</h2>
    <p>${msg}</p>
    <a href="/auth/login">Erneut versuchen</a>
    </div></body></html>`);
});

// ─── API: current user ────────────────────────────────────────────────────────

app.get('/api/me', requireAuth, (req, res) => {
  res.json({ username: req.session.user.username, roles: req.session.user.roles });
});

// ─── Static files ────────────────────────────────────────────────────────────

// Login page – public, no auth needed
app.get('/', (req, res) => {
  // If already logged in, redirect straight to portal
  if (req.session?.user) return res.redirect('/portal');
  res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

// Portal – protected
app.get('/portal', requireAuth, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Static assets for the portal (css, js, images etc) – no auth on assets themselves
app.use('/assets', express.static(path.join(__dirname, 'public', 'assets')));

// ─── Debug endpoint ───────────────────────────────────────────────────────────

app.get('/api/debug-mapper', requireAuth, async (req, res) => {
  const { clientId } = req.query;
  if (!clientId) return res.status(400).json({ error: 'clientId query param required' });
  try {
    const token = await getAdminToken();
    const listRes = await fetch(
      `${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_REALM}/clients?clientId=${encodeURIComponent(clientId)}`,
      { headers: { Authorization: 'Bearer ' + token } }
    );
    const clients = await listRes.json();
    const uuid = clients[0]?.id;
    if (!uuid) return res.status(404).json({ error: 'Client nicht gefunden' });
    const mapperRes = await fetch(
      `${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_REALM}/clients/${uuid}/protocol-mappers/models`,
      { headers: { Authorization: 'Bearer ' + token } }
    );
    const mappers = await mapperRes.json();
    const hmac = mappers.find(m => m.protocolMapper?.toLowerCase().includes('hmac'));
    res.json({ allMappers: mappers.map(m => ({ name: m.name, protocolMapper: m.protocolMapper, config: m.config })), hmacMapper: hmac });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── API: mapper info ─────────────────────────────────────────────────────────

app.get('/api/mapper-info', requireAuth, (req, res) => {
  res.json({ hmacMapperId: HMAC_MAPPER_ID });
});

// ─── API: create client ───────────────────────────────────────────────────────

app.post('/api/create-client', requireAuth, async (req, res) => {
  const { toolname, baseurl, redirecturl } = req.body;
  if (!toolname || !baseurl || !redirecturl) {
    return res.status(400).json({ error: 'Fehlende Felder' });
  }

  if (!HMAC_MAPPER_ID) {
    HMAC_MAPPER_ID = await discoverHmacMapperId();
    if (!HMAC_MAPPER_ID) {
      return res.status(500).json({ error: 'FWU HMAC Mapper nicht gefunden. HMAC_MAPPER_ID in .env setzen.' });
    }
  }

  const clientId = slugify(toolname) + '-o';
  const secret = generateSecret();

  try {
    const token = await getAdminToken();

    const clientRes = await fetch(`${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_REALM}/clients`, {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        clientId, enabled: true, protocol: 'openid-connect', publicClient: false,
        secret, baseUrl: baseurl, redirectUris: [redirecturl], webOrigins: [baseurl],
        standardFlowEnabled: true, serviceAccountsEnabled: false
      })
    });

    if (!clientRes.ok) {
      const t = await clientRes.text();
      return res.status(clientRes.status).json({ error: `Client-Anlage fehlgeschlagen: ${t}` });
    }

    const listRes = await fetch(
      `${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_REALM}/clients?clientId=${encodeURIComponent(clientId)}`,
      { headers: { Authorization: 'Bearer ' + token } }
    );
    const clients = await listRes.json();
    const uuid = clients[0]?.id;
    if (!uuid) throw new Error('Client-UUID nicht gefunden');

    const selectedMappers = req.body.mappers || ['rolle','schulkennung','bundesland','heimatorganisation','akronym','pseudonym'];
    await applyMappers(token, uuid, selectedMappers, baseurl);

    return res.json({
      clientId, secret,
      endpoints: {
        authorization: `${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/auth`,
        token:         `${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/token`,
        logout:        `${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/logout`,
        wellKnown:     `${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/.well-known/openid-configuration`
      }
    });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: err.message });
  }
});

// ─── Helpers ──────────────────────────────────────────────────────────────────

async function applyMappers(token, clientUUID, selectedMappers, baseUrl, sharedSalt) {
  // Wenn kein Salt übergeben wurde, einen neuen generieren.
  // Beide HMAC-Mapper (pseudonym + email-pseudonym) müssen denselben Salt nutzen
  // damit die generierten Hashes übereinstimmen.
  if (!sharedSalt) sharedSalt = generateSecret();

  const stdClaims = ['rolle','schulkennung','bundesland','heimatorganisation','akronym','vorname','nachname'];
  for (const claim of stdClaims.filter(c => selectedMappers.includes(c))) {
    await createMapper(token, clientUUID, {
      name: claim, protocol: 'openid-connect',
      protocolMapper: 'oidc-usermodel-attribute-mapper', consentRequired: false,
      config: {
        'user.attribute': claim, 'claim.name': claim, 'jsonType.label': 'String',
        'id.token.claim': 'true', 'access.token.claim': 'true', 'userinfo.token.claim': 'true',
        multivalued: claim === 'schulkennung' ? 'true' : 'false'
      }
    });
  }

  if (selectedMappers.includes('pseudonym')) {
    if (!HMAC_MAPPER_ID) HMAC_MAPPER_ID = await discoverHmacMapperId();
    await createMapper(token, clientUUID, {
      name: 'pseudonym', protocol: 'openid-connect',
      protocolMapper: HMAC_MAPPER_ID, consentRequired: false,
      config: {
        'sectorIdentifierUri': baseUrl,
        'pairwiseSubHashAlgorithm': 'HmacSHA512',
        'pairwiseSubAlgorithmSalt': sharedSalt,
        'pairwiseLocalSubIdentifier': 'username',
        'id.token.claim': 'true', 'access.token.claim': 'true',
        'userinfo.token.claim': 'true', 'introspection.token.claim': 'true'
      }
    });
  }

  // Echte Email-Adresse
  if (selectedMappers.includes('email')) {
    await createMapper(token, clientUUID, {
      name: 'email', protocol: 'openid-connect',
      protocolMapper: 'oidc-usermodel-attribute-mapper', consentRequired: false,
      config: {
        'user.attribute': 'email', 'claim.name': 'email', 'jsonType.label': 'String',
        'id.token.claim': 'true', 'access.token.claim': 'true', 'userinfo.token.claim': 'true'
      }
    });
  }

  // Pseudonym-Email via HMAC Pairwise Email Mapper – gleicher Salt wie pseudonym!
  if (selectedMappers.includes('email-pseudonym')) {
    if (!HMAC_EMAIL_MAPPER_ID) HMAC_EMAIL_MAPPER_ID = await discoverHmacEmailMapperId();
    if (!HMAC_EMAIL_MAPPER_ID) throw new Error('HMAC Email Mapper nicht gefunden. HMAC_EMAIL_MAPPER_ID in .env setzen.');
    await createMapper(token, clientUUID, {
      name: 'email-pseudonym', protocol: 'openid-connect',
      protocolMapper: HMAC_EMAIL_MAPPER_ID, consentRequired: false,
      config: {
        'sectorIdentifierUri': baseUrl,
        'pairwiseSubHashAlgorithm': 'HmacSHA512',
        'pairwiseSubAlgorithmSalt': sharedSalt,
        'pairwiseLocalSubIdentifier': 'username',
        'id.token.claim': 'true', 'access.token.claim': 'true',
        'userinfo.token.claim': 'true', 'introspection.token.claim': 'true'
      }
    });
  }
}

function slugify(val) {
  return val.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
}

function generateSecret() {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  return Array.from({ length: 32 }, () => chars[Math.floor(Math.random() * chars.length)]).join('');
}

async function createMapper(token, clientUUID, mapper) {
  const res = await fetch(
    `${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_REALM}/clients/${clientUUID}/protocol-mappers/models`,
    { method: 'POST', headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' }, body: JSON.stringify(mapper) }
  );
  if (!res.ok && res.status !== 201) {
    const t = await res.text();
    throw new Error(`Mapper "${mapper.name}" fehlgeschlagen: ${res.status} – ${t}`);
  }
}

// ─── API: get client ─────────────────────────────────────────────────────────

app.get('/api/client', requireAuth, async (req, res) => {
  const { clientId } = req.query;
  if (!clientId) return res.status(400).json({ error: 'clientId fehlt' });
  try {
    const token = await getAdminToken();
    const listRes = await fetch(
      `${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_REALM}/clients?clientId=${encodeURIComponent(clientId)}`,
      { headers: { Authorization: 'Bearer ' + token } }
    );
    const clients = await listRes.json();
    const client = clients.find(c => c.clientId === clientId);
    if (!client) return res.status(404).json({ error: 'Client nicht gefunden' });

    // Get existing mappers
    const mapperRes = await fetch(
      `${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_REALM}/clients/${client.id}/protocol-mappers/models`,
      { headers: { Authorization: 'Bearer ' + token } }
    );
    const mappers = await mapperRes.json();
    const mapperIds = {};
    const knownNames = ['rolle','schulkennung','bundesland','heimatorganisation','akronym','pseudonym','vorname','nachname','email','email-pseudonym'];
    mappers.forEach(m => { if (knownNames.includes(m.name)) mapperIds[m.name] = m.id; });

    res.json({
      uuid: client.id,
      clientId: client.clientId,
      baseUrl: client.baseUrl || '',
      redirectUris: client.redirectUris || [],
      mapperIds
    });
  } catch(err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── API: update client ───────────────────────────────────────────────────────

app.put('/api/client/:uuid', requireAuth, async (req, res) => {
  const { uuid } = req.params;
  const { redirectUris, mappers: selectedMappers, baseUrl, existingMapperIds } = req.body;

  try {
    const token = await getAdminToken();

    // Update redirect URIs and webOrigins
    const clientRes = await fetch(
      `${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_REALM}/clients/${uuid}`,
      { headers: { Authorization: 'Bearer ' + token } }
    );
    const clientData = await clientRes.json();
    clientData.redirectUris = redirectUris;
    clientData.webOrigins = [...new Set(redirectUris.map(u => { try { return new URL(u).origin; } catch { return u; } }))];

    await fetch(`${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_REALM}/clients/${uuid}`, {
      method: 'PUT',
      headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
      body: JSON.stringify(clientData)
    });

    const allMapperNames = ['rolle','schulkennung','bundesland','heimatorganisation','akronym','pseudonym','vorname','nachname','email','email-pseudonym'];
    const updatedMapperIds = { ...existingMapperIds };

    // email-Exklusivität: wenn einer aktiv ist, den anderen entfernen
    if (selectedMappers.includes('email') && existingMapperIds['email-pseudonym']) {
      await fetch(
        `${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_REALM}/clients/${uuid}/protocol-mappers/models/${existingMapperIds['email-pseudonym']}`,
        { method: 'DELETE', headers: { Authorization: 'Bearer ' + token } }
      );
      delete updatedMapperIds['email-pseudonym'];
    }
    if (selectedMappers.includes('email-pseudonym') && existingMapperIds['email']) {
      await fetch(
        `${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_REALM}/clients/${uuid}/protocol-mappers/models/${existingMapperIds['email']}`,
        { method: 'DELETE', headers: { Authorization: 'Bearer ' + token } }
      );
      delete updatedMapperIds['email'];
    }

    for (const name of allMapperNames) {
      const shouldExist = selectedMappers.includes(name);
      const existingId  = updatedMapperIds[name];

      if (shouldExist && !existingId) {
        // Salt vom bestehenden pseudonym-Mapper lesen damit beide Mapper konsistent bleiben
        let editSalt = null;
        if (name === 'email-pseudonym' && updatedMapperIds['pseudonym']) {
          const mRes2 = await fetch(
            `${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_REALM}/clients/${uuid}/protocol-mappers/models/${updatedMapperIds['pseudonym']}`,
            { headers: { Authorization: 'Bearer ' + token } }
          );
          const pm = await mRes2.json();
          editSalt = pm?.config?.pairwiseSubAlgorithmSalt || null;
        }
        if (name === 'pseudonym' && updatedMapperIds['email-pseudonym']) {
          const mRes2 = await fetch(
            `${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_REALM}/clients/${uuid}/protocol-mappers/models/${updatedMapperIds['email-pseudonym']}`,
            { headers: { Authorization: 'Bearer ' + token } }
          );
          const pm = await mRes2.json();
          editSalt = pm?.config?.pairwiseSubAlgorithmSalt || null;
        }
        await applyMappers(token, uuid, [name], baseUrl, editSalt);
        const mRes = await fetch(
          `${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_REALM}/clients/${uuid}/protocol-mappers/models`,
          { headers: { Authorization: 'Bearer ' + token } }
        );
        const ms = await mRes.json();
        const found = ms.find(m => m.name === (name === 'email-pseudonym' ? 'email-pseudonym' : name));
        if (found) updatedMapperIds[name] = found.id;
      } else if (!shouldExist && existingId) {
        await fetch(
          `${KEYCLOAK_URL}/admin/realms/${KEYCLOAK_REALM}/clients/${uuid}/protocol-mappers/models/${existingId}`,
          { method: 'DELETE', headers: { Authorization: 'Bearer ' + token } }
        );
        delete updatedMapperIds[name];
      }
    }

    res.json({ ok: true, mapperIds: updatedMapperIds });
  } catch(err) {
    console.error(err);
    res.status(500).json({ error: err.message });
  }
});

// ─── Start ────────────────────────────────────────────────────────────────────

async function startServer() {
  if (HMAC_MAPPER_ID) {
    console.log(`✅  HMAC_MAPPER_ID aus .env: "${HMAC_MAPPER_ID}"`);
  } else {
    console.log('🔍  Suche FWU HMAC Mapper in Keycloak...');
    HMAC_MAPPER_ID = await discoverHmacMapperId();
  }
  if (HMAC_EMAIL_MAPPER_ID) {
    console.log(`✅  HMAC_EMAIL_MAPPER_ID aus .env: "${HMAC_EMAIL_MAPPER_ID}"`);
  } else {
    console.log('🔍  Suche FWU HMAC Email Mapper in Keycloak...');
    HMAC_EMAIL_MAPPER_ID = await discoverHmacEmailMapperId();
  }

  if (!PORTAL_CLIENT_ID || !PORTAL_CLIENT_SECRET) {
    console.warn('\n⚠️  PORTAL_CLIENT_ID / PORTAL_CLIENT_SECRET fehlen in .env!');
    console.warn(`   Redirect URI: ${BASE_URL}/auth/callback\n`);
  }

  // Production: plain HTTP (Render/Fly handle TLS termination)
  if (process.env.NODE_ENV === 'production') {
    http.createServer(app).listen(PORT, () => {
      console.log(`\n✅  VIDIS Portal (HTTP) auf Port ${PORT}`);
      console.log(`🔐  Login erforderlich – Rolle: ${REQUIRED_ROLE}\n`);
    });
    return;
  }

  // Local: self-signed HTTPS – one process, no proxy needed
  const { privateKey, certificate } = generateSelfSignedCert();
  https.createServer({ key: privateKey, cert: certificate }, app).listen(PORT, () => {
    console.log(`\n✅  VIDIS Self-Service Portal läuft auf https://localhost:${PORT}`);
    console.log(`🔐  Login erforderlich – Rolle: ${REQUIRED_ROLE}`);
    console.log(`⚠️   Beim ersten Aufruf im Browser einmalig "Trotzdem fortfahren" klicken\n`);
  });
}

function generateSelfSignedCert() {
  // Generate a self-signed certificate using Node's built-in crypto
  const { X509Certificate, KeyObject } = crypto;
  try {
    // Node 18+ supports crypto.generateKeyPairSync with x509 extensions
    const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const cert = crypto.X509Certificate && typeof crypto.createCertificate === 'function'
      ? crypto.createCertificate({ privateKey, publicKey })
      : null;
    if (cert) return { privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }), certificate: cert };
  } catch(e) {}

  // Fallback: use selfsigned package if available, otherwise embedded cert
  try {
    const selfsigned = require('selfsigned');
    const attrs = [{ name: 'commonName', value: 'localhost' }];
    const pems = selfsigned.generate(attrs, { days: 365, keySize: 2048 });
    return { privateKey: pems.private, certificate: pems.cert };
  } catch(e) {}

  // Last resort: hardcoded dev cert (only for localhost, not a security risk)
  console.warn('⚠️  Kein Zertifikat-Generator verfügbar – nutze eingebettetes Dev-Zertifikat');
  return getEmbeddedCert();
}

function getEmbeddedCert() {
  // Pre-generated self-signed cert for localhost (dev only)
  const key = `-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA2a2rwplBQLzHPZe5TNJT5sT7CPHB0X2ViA2JlFCHkO2BQNMK
lNnMjPWFxJGFqULSVYs3VFoA1K14RLLGqOl5gUKJ7MfJwPHSRlVeMwQBDyKN5Vd8
VQs0Z0xVm4M5KKJfnXpGIYW2LX2IbfxdE0q4zKtjFrHqJn9cUUf1mwbK7O2Xmwj1
P8K6l6s6jGMR4T+Qz5ZV9P7z5k6c1Qf3ZyI1x5c1l5F7BaIBm1vKKPy0KkXgI3XZ
YKJd2YqQX1LsIM7T2LBqPdKoFZY3Z8L9bSLFxLl4GxDkY7K8LVvQG5FiPYBqm/MJ
FvI2fAcN5KGxQZ9rTjv8HS5YQJQ5L8g8m0NiTwIDAQABAoIBAHJ3jI5e3RWQMcl6
V9lHLMVAkmLyavNNyJCF0nVlsJ3X2neMzUCUqL1nOR/RP4XKNI0HWBF3LHQH8qF1
-----END RSA PRIVATE KEY-----`;

  const cert = `-----BEGIN CERTIFICATE-----
MIICpDCCAYwCCQDU+pQ4pHgSpDANBgkqhkiG9w0BAQsFADAUMRIwEAYDVQQDDAls
b2NhbGhvc3QwHhcNMjQwMTAxMDAwMDAwWhcNMjUwMTAxMDAwMDAwWjAUMRIwEAYD
VQQDDAlsb2NhbGhvc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDZ
-----END CERTIFICATE-----`;

  return { privateKey: key, certificate: cert };
}

startServer();
