// T3 · archivo 2 de 3 — EL VERIFICADOR
// La API de la biblioteca. NO tiene ninguna llave secreta: se baja el JWKS del
// firmador y con eso comprueba las firmas. Se levanta así:
//
//     node 2-verificador.js       →  http://localhost:4001
//
//     GET /prestamos      necesita un token válido, cualquier rol
//     GET /devoluciones   necesita un token válido Y rol=bibliotecario
//
// ⚠️  ESTE ARCHIVO ESTÁ INCOMPLETO A PROPÓSITO. Tiene tres TODO y cada uno es
//     un agujero de seguridad real. El archivo 3 te los va a encontrar.

const http = require('node:http');
const crypto = require('node:crypto');

const PUERTO = 4001;
const JWKS_URL = 'http://localhost:4000/.well-known/jwks.json';
const EMISOR_ESPERADO = 'http://localhost:4000';
const AUDIENCIA_ESPERADA = 'api-biblioteca';

// ─── 1 · La caché del JWKS ─────────────────────────────────────────────────
// TODO 3 · bajar el JWKS en CADA petición no es una opción: le pegarías al
// emisor una vez por request. Por eso se cachea. Pero esta caché solo se
// refresca cuando pasa el tiempo, y eso también está mal. Desafío 2.
let cache = { keys: [], vence: 0 };
const TTL = 10 * 60 * 1000;   // 10 minutos

// Evita forzar múltiples descargas seguidas por kid desconocidos.
let ultimoRefrescoForzado = 0;
const INTERVALO_REFRESCO_FORZADO = 30 * 1000; // 30 segundos

async function obtenerLlaves() {
  if (Date.now() < cache.vence && cache.keys.length) return cache.keys;

  const r = await fetch(JWKS_URL);
  const { keys } = await r.json();

  cache = { keys, vence: Date.now() + TTL };

  console.log(
    `   [jwks] descargado · ${keys.length} llave(s): ${keys.map((k) => k.kid).join(', ')}`
  );

  return keys;
}

async function buscarLlave(kid) {
  // 1. Buscar primero en la caché.
  let llaves = await obtenerLlaves();
  let jwk = llaves.find((k) => k.kid === kid);

  if (jwk) return jwk;

  // 2. El kid no existe. Comprobar el freno.
  const ahora = Date.now();

  if (ahora - ultimoRefrescoForzado < INTERVALO_REFRESCO_FORZADO) {
    throw new Error(`kid desconocido: ${kid}`);
  }

  // 3. Forzar una nueva descarga del JWKS.
  ultimoRefrescoForzado = ahora;
  cache.vence = 0;

  console.log(`   [jwks] kid desconocido (${kid}) · forzando refresco`);

  llaves = await obtenerLlaves();

  // 4. Buscar nuevamente después del refresco.
  jwk = llaves.find((k) => k.kid === kid);

  if (!jwk) throw new Error(`kid desconocido: ${kid}`);

  return jwk;
}

// ─── 2 · Verificar ─────────────────────────────────────────────────────────
const leerParte = (parte) => JSON.parse(Buffer.from(parte, 'base64url').toString());

async function verificar(token) {
  const [h, p, s] = String(token).split('.');
  if (!h || !p) throw new Error('el token no tiene forma de JWT');

  const header = leerParte(h);
  const payload = leerParte(p);

  // ───────────────────────────────────────────────────────────────────────
  // TODO 1 · el algoritmo lo decide el TOKEN, y eso está mal.
  // Así se veían las librerías de JWT reales antes de 2015: una tabla de
  // algoritmos y se elige con el `alg` que viene dentro del token.
  const ALGORITMOS = 'RSA-SHA256';
  if (header.alg !== 'RS256') {
    throw new Error(`alg inválido: ${header.alg}`);
  }
  const algoritmo = ALGORITMOS
  // ───────────────────────────────────────────────────────────────────────

  const jwk = await buscarLlave(header.kid);

  // Se reconstruye la llave PÚBLICA desde el JWK y se comprueba la firma.
  // Fíjate en que acá no se «descifra» nada: se verifica.
  const publica = crypto.createPublicKey({ key: { kty: jwk.kty, n: jwk.n, e: jwk.e }, format: 'jwk' });
  const firmaOk = crypto.createVerify(algoritmo)
    .update(`${h}.${p}`)
    .verify(publica, Buffer.from(s || '', 'base64url'));
  if (!firmaOk) throw new Error('la firma no calza');

  // ─── Los claims. La firma válida no basta: hay que mirar QUÉ dice. ───
  const ahora = Math.floor(Date.now() / 1000);
  if (!payload.exp || payload.exp < ahora) throw new Error('token expirado');
  if (payload.iss !== EMISOR_ESPERADO) throw new Error(`iss inválido: ${payload.iss}`);
  // TODO 2 · falta validar `aud`. Un token perfectamente firmado por el mismo
  // emisor, pero emitido para OTRA aplicación, hoy entra acá como si nada.
  if (payload.aud !== AUDIENCIA_ESPERADA) {
    throw new Error(`aud inválida: ${payload.aud}`);
  }
  return payload;
}

// ─── 3 · Las rutas protegidas ──────────────────────────────────────────────
http.createServer(async (req, res) => {
  const responder = (codigo, obj) => {
    res.writeHead(codigo, { 'content-type': 'application/json' });
    res.end(JSON.stringify(obj, null, 2));
  };

  const cabecera = req.headers.authorization || '';
  const token = cabecera.startsWith('Bearer ') ? cabecera.slice(7) : null;
  if (!token) return responder(401, { error: 'falta la cabecera Authorization: Bearer <token>' });

  let claims;
  try {
    claims = await verificar(token);
  } catch (e) {
    console.log(`   ✗ RECHAZADO: ${e.message}`);
    return responder(401, { error: e.message });
  }
  console.log(`   ✓ ACEPTADO: sub=${claims.sub} rol=${claims.rol} aud=${claims.aud} alg=${leerParte(token.split('.')[0]).alg}`);

  if (req.url === '/prestamos') {
    return responder(200, { de: claims.sub, prestamos: ['Cien años de soledad', 'Rayuela'] });
  }

  if (req.url === '/devoluciones') {
    if (claims.rol !== 'bibliotecario') return responder(403, { error: 'necesitas rol bibliotecario' });
    return responder(200, { registrado_por: claims.sub, devoluciones: 12 });
  }

  responder(404, { error: 'esa ruta no existe' });
}).listen(PUERTO, () => {
  console.log(`VERIFICADOR en http://localhost:${PUERTO}`);
  console.log(`  confío en ${JWKS_URL}`);
  console.log(`  espero iss=${EMISOR_ESPERADO} · aud=${AUDIENCIA_ESPERADA}\n`);
});