import {
  Controller,
  ForbiddenException,
  Get,
  Headers,
  UnauthorizedException,
} from '@nestjs/common';
import { estaEnGrupo, tieneScope, verificar } from './auth/verificador';

@Controller('v1/prestamos')
export class PrestamosController {
  @Get()
  async listar(
    @Headers('authorization') authorization?: string,
  ): Promise<unknown> {
    // ── autenticación: ¿este token es de fiar? ──
    let claims;
    try {
      claims = await verificar(authorization);
    } catch (e) {
      throw new UnauthorizedException((e as Error).message); // → 401
    }

    // ── autorización: ¿tiene el scope necesario? ──
    if (!tieneScope(claims, 'biblioteca/libros.leer')) {
      throw new ForbiddenException(
        'te falta el permiso biblioteca/libros.leer',
      ); // → 403
    }

    // ── autorización: ¿pertenece al grupo bibliotecarios? ──
    if (!estaEnGrupo(claims, 'bibliotecarios')) {
      throw new ForbiddenException('debes pertenecer al grupo bibliotecarios'); // → 403
    }

    // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access
    console.log(`[gateway] deja pasar a ${claims.sub} a préstamos`);

    // Mantenemos el puerto 3002 que es el del microservicio de préstamos
    const respuesta = await fetch('http://localhost:3002/prestamos');
    return respuesta.json();
  }
}
