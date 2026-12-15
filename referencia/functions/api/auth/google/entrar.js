// GET /api/auth/google/entrar?volta=/app/ → redireciona para o login do Google.
import { configGoogle, loginGoogleAtivo, origemPublica, voltaSegura, aleatorio, sha256, URL_AUTORIZACAO } from '../../../_lib/google.js';
import { cookieEstado, limparExpirados } from '../../../_lib/sessao.js';
import { garantirEsquema } from '../../../_lib/db.js';
import { pagina } from '../../../_lib/pagina.js';

export async function onRequestGet({ request, env }) {
  const cfg = configGoogle(env);
  if (!cfg || !loginGoogleAtivo(env)) return pagina('Login indisponível', 'O login com o Google não está ativo neste servidor.', 503);
  const url = new URL(request.url);
  // Só a origem oficial inicia o login (a URL de retorno cadastrada no Google é exatamente esta origem).
  if (origemPublica(request, cfg) !== cfg.origem) return Response.redirect(cfg.origem + url.pathname + url.search, 302);

  const db = env.DB;
  await garantirEsquema(db);
  const state = aleatorio(32), nonce = aleatorio(32);
  await db.batch([
    ...limparExpirados(db),
    db.prepare('INSERT INTO oauth_estados (id_hash, nonce, volta, expira_em) VALUES (?,?,?,?)')
      .bind(await sha256(state), nonce, voltaSegura(url.searchParams.get('volta')), new Date(Date.now() + 600e3).toISOString()),
  ]);
  const g = new URL(URL_AUTORIZACAO);
  g.search = new URLSearchParams({
    client_id: cfg.clientId,
    redirect_uri: cfg.redirectUri,
    response_type: 'id_token',
    response_mode: 'form_post',
    scope: 'openid email profile',
    state,
    nonce,
    prompt: 'select_account',
  });
  return new Response(null, { status: 302, headers: { location: g.toString(), 'set-cookie': cookieEstado(state), 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' } });
}
