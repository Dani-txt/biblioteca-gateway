/* eslint-disable @typescript-eslint/no-unsafe-member-access */
import { Controller, Get, Headers } from '@nestjs/common';
import { revisarToken } from './token';

@Controller('v1/prestamos')
export class PrestamosController {
  @Get()
  async listar(
    @Headers('authorization') authorization?: string,
  ): Promise<unknown> {
    // Delegamos la validación a nuestra función centralizada
    // eslint-disable-next-line @typescript-eslint/no-unsafe-assignment
    const usuario = revisarToken(authorization);
    console.log(
      `[gateway] deja pasar a ${usuario.name} (${usuario.sub}) a préstamos`,
    );

    // Mantenemos el puerto 3002 que es el del microservicio de préstamos
    const respuesta = await fetch('http://localhost:3002/prestamos');
    return respuesta.json();
  }
}
