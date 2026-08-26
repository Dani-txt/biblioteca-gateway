import { randomBytes, createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';

// ── Rellena estos tres desde tu ficha ──────────────────────────────
const AUTHORIZATION_ENDPOINT = 'https://bibliotecadani123.ciamlogin.com/b222ff90-8ad2-4f39-9fe4-f0bb9634a264/oauth2/v2.0/authorize';   // tramo 6
const CLIENT_ID              = '9ec22116-2fb7-4509-9724-85dbd56e595a';   // el de biblioteca-CLIENTE, tramo 4.1
const SCOPE_API              = 'api://ad41c7c7-be18-442d-a6aa-b9bd738c2f1b/libros.leer';   // api://.../libros.leer, tramo 3.3
// ───────────────────────────────────────────────────────────────────

// PKCE: un secreto al azar, y su huella SHA-256.
const verificador = randomBytes(32).toString('base64url');
const desafio = createHash('sha256').update(verificador).digest('base64url');

// El secreto se guarda: lo necesitas en el tramo 8 para probar que fuiste tú.
writeFileSync('datos/verificador.txt', verificador);

const parametros = new URLSearchParams({
  client_id: CLIENT_ID,
  response_type: 'code',
  redirect_uri: 'http://localhost:4200/',
  response_mode: 'query',
  scope: `openid ${SCOPE_API}`,
  code_challenge: desafio,
  code_challenge_method: 'S256',
});

console.log('Abre esta dirección en el navegador:\n');
console.log(`${AUTHORIZATION_ENDPOINT}?${parametros}`);