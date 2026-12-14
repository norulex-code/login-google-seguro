// Toda rota /api/app/* exige sessão válida e usuário cadastrado e ativo.
// Leitores só consultam (GET/HEAD). Escritas exigem Origin igual à origem oficial (proteção contra CSRF).
import { autenticar } from '../../_lib/acesso.js';
import { garantirEsquema, json, ErroHttp } from '../../_lib/db.js';
import { papelDe } from '../../_lib/usuarios.js';
import { configGoogle } from '../../_lib/google.js';

export async function onRequest(context) {
  try {
    const { request, env } = context;
    await garantirEsquema(env.DB);
    const quem = await autenticar(request, env);
    if (!quem) return json({ erro: 'Acesso não autorizado.', codigo: 'login' }, 401);
    const leitura = request.method === 'GET' || request.method === 'HEAD';
    if (!leitura) {
      const origem = request.headers.get('origin');
      const cfg = configGoogle(env);
      // A origem oficial é fixa (AUTH_ORIGEM); não depende do host com que a requisição chegou ao servidor.
      if (!origem || origem !== (cfg ? cfg.origem : new URL(request.url).origin))
        return json({ erro: 'Origem da requisição não autorizada.', codigo: 'origem' }, 403);
    }
    const papel = await papelDe(env.DB, quem.usuario, env);
    if (!papel) return json({ erro: 'Seu usuário não tem acesso ao sistema.', codigo: 'sem_acesso' }, 403);
    if (papel !== 'admin' && !leitura) return json({ erro: 'Seu usuário é somente leitura.', codigo: 'somente_leitura' }, 403);
    context.data.usuario = quem.usuario.toLowerCase();
    context.data.papel = papel;
    context.data.via = quem.via;
    return await context.next();
  } catch (e) {
    if (e instanceof ErroHttp) return json({ erro: e.message }, e.status);
    return json({ erro: 'Erro interno.' }, 500);
  }
}
