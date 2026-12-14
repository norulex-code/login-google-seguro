// Quem está fazendo a requisição: { usuario, via } ou null. Só vale a sessão criada depois do login
// Google validado no servidor; nada vindo do navegador (cabeçalhos, e-mail, id) é aceito como identidade.
import { lerSessao } from './sessao.js';

export async function autenticar(request, env) {
  const s = await lerSessao(env.DB, request);
  return s ? { usuario: s.usuario, via: 'google' } : null;
}
