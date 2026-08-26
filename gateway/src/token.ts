import { UnauthorizedException } from '@nestjs/common';
import { Buffer } from 'buffer';

// ── Rellena con lo que viste en el tramo 8 ─────────────────────────
const ISSUER_ESPERADO =
  'https://b222ff90-8ad2-4f39-9fe4-f0bb9634a264.ciamlogin.com/b222ff90-8ad2-4f39-9fe4-f0bb9634a264/v2.0'; // el claim iss, tal cual
const AUDIENCE_ESPERADA = 'ad41c7c7-be18-442d-a6aa-b9bd738c2f1b'; // el claim aud, tal cual
// ───────────────────────────────────────────────────────────────────

export function revisarToken(authorization?: string) {
  if (!authorization?.startsWith('Bearer ')) {
    throw new UnauthorizedException(
      'falta el header Authorization con un Bearer',
    );
  }

  const partes = authorization.slice('Bearer '.length).split('.');
  if (partes.length !== 3) {
    throw new UnauthorizedException('esto no tiene forma de JWT');
  }

  let carga: any;
  try {
    // eslint-disable-next-line @typescript-eslint/no-unsafe-assignment
    carga = JSON.parse(Buffer.from(partes[1], 'base64url').toString());
  } catch {
    throw new UnauthorizedException('la carga del token no es JSON');
  }

  // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access
  if (carga.iss !== ISSUER_ESPERADO) {
    throw new UnauthorizedException(`emisor no reconocido: ${carga.iss}`);
  }
  // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access
  if (carga.aud !== AUDIENCE_ESPERADA) {
    throw new UnauthorizedException(`este token no es para mí: ${carga.aud}`);
  }
  // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access
  if (carga.exp <= Math.floor(Date.now() / 1000)) {
    throw new UnauthorizedException('el token venció');
  }

  // eslint-disable-next-line @typescript-eslint/no-unsafe-return
  return carga;
}
