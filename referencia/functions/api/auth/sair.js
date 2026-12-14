// POST /api/auth/sair → encerra a sessão deste navegador.
import { encerrarSessao, apagarSessao } from '../../_lib/sessao.js';
import { garantirEsquema, json } from '../../_lib/db.js';
import { configGoogle } from '../../_lib/google.js';

export async function onRequestPost({ request, env }) {
  const cfg = configGoogle(env);
  const origem = request.headers.get('origin');
  if (origem && origem !== (cfg ? cfg.origem : new URL(request.url).origin)) return json({ erro: 'Origem não autorizada.' }, 403);
  await garantirEsquema(env.DB);
  await encerrarSessao(env.DB, request);
  return json({ ok: true }, 200, { 'set-cookie': apagarSessao() });
}
