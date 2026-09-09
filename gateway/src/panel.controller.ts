import {
  Body, Controller, Delete, ForbiddenException, Get, Headers, HttpException,
  Param, ParseIntPipe, Post, ServiceUnavailableException, UnauthorizedException,
} from '@nestjs/common';
import { verificar, tieneScope } from './auth/verificador';

const BFF_URL = process.env.BFF_URL!;

@Controller('v1/panel')
export class PanelController {
  private async haciaElBff(
    ruta: string,
    authorization?: string,
    metodo: string = 'GET',
    cuerpo?: unknown,
  ): Promise<unknown> {
    let claims;
    try {
      claims = await verificar(authorization);
    } catch (e) {
      throw new UnauthorizedException((e as Error).message);
    }

    if (!tieneScope(claims, 'biblioteca/libros.leer')) {
      throw new ForbiddenException('te falta el permiso biblioteca/libros.leer');
    }

    // El token sigue viaje. Sin esta cabecera, el BFF responde 401.
    let respuesta: Response;
    try {
      const headers: Record<string, string> = { authorization: authorization! };
      if (cuerpo) headers['Content-Type'] = 'application/json';

      respuesta = await fetch(`${BFF_URL}${ruta}`, {
        method: metodo,
        headers,
        body: cuerpo ? JSON.stringify(cuerpo) : undefined,
      });
    } catch {
      throw new ServiceUnavailableException('el BFF no responde');
    }

    // El codigo del BFF se respeta TAL CUAL: 403 sigue siendo 403, y 503 sigue siendo 503.
    const datos: unknown = await respuesta.json();
    if (!respuesta.ok) {
      throw new HttpException(datos as Record<string, unknown>, respuesta.status);
    }
    return datos;
  }

  @Get()
  async panel(@Headers('authorization') authorization?: string) {
    return this.haciaElBff('/panel', authorization);
  }

  @Get('todos')
  async todos(@Headers('authorization') authorization?: string) {
    return this.haciaElBff('/panel/todos', authorization);
  }

  @Post('prestamos')
  async prestar(
    @Headers('authorization') authorization?: string,
    @Body() cuerpo?: unknown,
  ) {
    return this.haciaElBff('/panel/prestamos', authorization, 'POST', cuerpo);
  }

  @Delete('prestamos/:id')
  async devolver(
    @Headers('authorization') authorization?: string,
    @Param('id', ParseIntPipe) id?: number,
  ) {
    return this.haciaElBff(`/panel/prestamos/${id}`, authorization, 'DELETE');
  }
}