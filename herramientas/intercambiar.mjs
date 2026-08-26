import { readFileSync } from 'node:fs';

// ── Rellena estos tres desde tu ficha ──────────────────────────────
const TOKEN_ENDPOINT = 'https://bibliotecadani123.ciamlogin.com/b222ff90-8ad2-4f39-9fe4-f0bb9634a264/oauth2/v2.0/token';   // tramo 6
const CLIENT_ID      = '9ec22116-2fb7-4509-9724-85dbd56e595a';   // el de biblioteca-CLIENTE
const SCOPE_API      = 'api://ad41c7c7-be18-442d-a6aa-b9bd738c2f1b/libros.leer';   // api://.../libros.leer
// ───────────────────────────────────────────────────────────────────

const codigo = process.argv[2];
if (!codigo) {
  console.error('Uso: node herramientas/intercambiar.mjs <el-codigo>');
  process.exit(1);
}

// El secreto que generó login.mjs. Esto es lo que Entra va a verificar.
const verificador = readFileSync('datos/verificador.txt', 'utf8').trim();

const cuerpo = new URLSearchParams({
  client_id: CLIENT_ID,
  grant_type: 'authorization_code',
  code: codigo,
  redirect_uri: 'http://localhost:4200/',
  code_verifier: verificador,
  scope: `openid ${SCOPE_API}`,
});

const respuesta = await fetch(TOKEN_ENDPOINT, {
  method: 'POST',
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: cuerpo,
});

const datos = await respuesta.json();

if (!respuesta.ok) {
  console.error('Entra rechazó el canje:\n');
  console.error(datos.error, '-', datos.error_description);
  process.exit(1);
}

console.log('ACCESS TOKEN (este es el que va al gateway):\n');
console.log(datos.access_token);
console.log('\nvence en', datos.expires_in, 'segundos');