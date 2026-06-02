# VIDIS Self-Service Portal

Self-Service Portal zur Registrierung von Service Providern am VIDIS-Testsystem.
Zugang nur für User mit der Rolle **VIDISADMIN**.

## Voraussetzungen

- Node.js 18 oder neuer → https://nodejs.org
- Keine Admin-Rechte nötig

## Setup

### 1. Portal-Client in Keycloak anlegen

Im VIDIS-Realm einen neuen OIDC-Client anlegen:

| Feld | Wert |
|---|---|
| Client-ID | `vidis-self-service-portal` |
| Access Type | `confidential` |
| Valid Redirect URI | `https://localhost:3443/auth/callback` |

Generiertes **Client Secret** notieren.

### 2. .env befüllen

```env
ADMIN_PASSWORD=dein-admin-passwort
PORTAL_CLIENT_SECRET=das-secret-von-oben
SESSION_SECRET=irgendein-langer-zufaelliger-string
```

### 3. Starten

```bash
npm install && npm start
```

Portal öffnen: **https://localhost:3443**

⚠️ Beim ersten Aufruf zeigt der Browser eine Zertifikatswarnung.
Einfach "Erweitert → Trotzdem fortfahren" klicken (selbstsigniertes Zertifikat, nur lokal).

## Konfiguration (.env)

| Variable | Bedeutung | Standard |
|---|---|---|
| `KEYCLOAK_URL` | Basis-URL des Keycloak | `https://aai-test.vidis.schule/auth` |
| `KEYCLOAK_REALM` | Realm-Name | `vidis` |
| `ADMIN_USER` | Admin-Benutzername | `fwu-admin` |
| `ADMIN_PASSWORD` | Admin-Passwort | – |
| `PORT` | Interner HTTP-Port | `3000` |
| `HTTPS_PORT` | Öffentlicher HTTPS-Port | `3443` |
| `BASE_URL` | Öffentliche URL (muss zur Redirect URI passen) | `https://localhost:3443` |
| `PORTAL_CLIENT_ID` | Client-ID des Portal-OIDC-Clients | `vidis-self-service-portal` |
| `PORTAL_CLIENT_SECRET` | Secret des Portal-OIDC-Clients | – |
| `REQUIRED_ROLE` | Erforderliche Rolle | `VIDISADMIN` |
| `SESSION_SECRET` | Geheimnis für Session | – |
| `HMAC_MAPPER_ID` | FWU HMAC Mapper Provider-ID | `oidc-hmac-pairwise-subject-mapper` |
