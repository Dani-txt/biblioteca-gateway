import { Controller, Get, Headers } from '@nestjs/common';
import { revisarToken } from './token';

@Controller('v1/libros')
export class LibrosController {
  @Get()
  async listar(@Headers('authorization') authorization?: string) {
    // eslint-disable-next-line @typescript-eslint/no-unsafe-assignment
    const usuario = revisarToken(authorization);
    // eslint-disable-next-line @typescript-eslint/no-unsafe-member-access
    console.log(`[gateway] deja pasar a ${usuario.name} (${usuario.sub})`);

    const respuesta = await fetch('http://localhost:3001/libros');
    // eslint-disable-next-line @typescript-eslint/no-unsafe-return
    return respuesta.json();
  }
}
