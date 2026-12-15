// Quem está fazendo a requisição: { usuario, via } ou null.
// Com AUTH_MODO=google, só vale a sessão criada depois do login Google validado no servidor; nada vindo do
// navegador (cabeçalhos, e-mail, id) é aceito como identidade. Com o modo desligado, as sessões do Google não
// valem e entra a proteção anterior do projeto (autenticarAnterior), útil durante a migração e para voltar atrás.
import { lerSessao } from './sessao.js';

export async function autenticar(request, env) {
  if (env.AUTH_MODO === 'google') {
    const s = await lerSessao(env.DB, request);
    return s ? { usuario: s.usuario, via: 'google' } : null;
  }
  return autenticarAnterior(request, env);
}

/**
 * Proteção anterior ao login Google (ex.: Cloudflare Access, que valida o cabeçalho Cf-Access-Jwt-Assertion).
 * Substitua pela do projeto. O padrão é recusar todos: com o login Google desligado e nada configurado aqui,
 * ninguém entra (falha fechada).
 */
export async function autenticarAnterior(_request, _env) {
  return null;
}
