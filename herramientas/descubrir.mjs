const SUBDOMINIO = 'bibliotecadani123';   // tu Domain Name SIN el .onmicrosoft.com
const TENANT_ID  = 'b222ff90-8ad2-4f39-9fe4-f0bb9634a264';   // el GUID del tramo 3.1
// ───────────────────────────────────────────────────────────────────

const url = `https://${SUBDOMINIO}.ciamlogin.com/${TENANT_ID}/v2.0/.well-known/openid-configuration`;
console.log('Pidiendo:', url, '\n');

const respuesta = await fetch(url);
if (!respuesta.ok) {
  console.error('No respondió bien:', respuesta.status, respuesta.statusText);
  process.exit(1);
}

const doc = await respuesta.json();

console.log('issuer                 :', doc.issuer);
console.log('authorization_endpoint :', doc.authorization_endpoint);
console.log('token_endpoint         :', doc.token_endpoint);
console.log('jwks_uri               :', doc.jwks_uri);