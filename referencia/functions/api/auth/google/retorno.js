// POST /api/auth/google/retorno (form_post do Google): valida state, ID Token e cria a sessão.
import { configGoogle, origemPublica, verificarIdToken, ErroToken, sha256, iguais } from '../../../_lib/google.js';
import { lerCookie, COOKIE_ESTADO, apagarEstado, criarSessao, cookieSessao } from '../../../_lib/sessao.js';
import { resolverLogin } from '../../../_lib/identidade.js';
import { garantirEsquema, ErroHttp, agora, stmtAuditoria } from '../../../_lib/db.js';
import { pagina, esc } from '../../../_lib/pagina.js';

const falha = (titulo, texto, status) => pagina(titulo, texto, status, { headers: [['set-cookie', apagarEstado()]] });

export async function onRequestPost({ request, env }) {
  const cfg = configGoogle(env);
  if (!cfg) return pagina('Login indisponível', 'O login com o Google ainda não foi configurado neste servidor.', 503);
  if (origemPublica(request, cfg) !== cfg.origem) return falha('Login inválido', 'Endereço de retorno não autorizado.', 400);

  let form;
  try { form = await request.formData(); } catch { return falha('Login inválido', 'Resposta do Google em formato inesperado.', 400); }
  if (form.get('error')) return falha('Login cancelado', 'O Google não concluiu o login. Tente de novo.', 400);

  // state: tem de ser o mesmo do cookie deste navegador e existir no banco (uso único, 10 minutos).
  const state = String(form.get('state') || '');
  const doCookie = lerCookie(request, COOKIE_ESTADO);
  if (!state || !doCookie || !iguais(state, doCookie)) return falha('Login expirado', 'A tentativa de login não corresponde a este navegador ou expirou. Comece de novo.', 400);
  const db = env.DB;
  await garantirEsquema(db);
  const h = await sha256(state);
  const est = await db.prepare('SELECT nonce, volta, expira_em FROM oauth_estados WHERE id_hash = ?').bind(h).first();
  await db.prepare('DELETE FROM oauth_estados WHERE id_hash = ?').bind(h).run();
  if (!est || est.expira_em <= agora()) return falha('Login expirado', 'A tentativa de login expirou ou já foi usada. Comece de novo.', 400);

  let claims;
  try {
    claims = await verificarIdToken(String(form.get('id_token') || ''), { clientId: cfg.clientId, nonce: est.nonce });
  } catch (e) {
    const motivo = e instanceof ErroToken ? e.message : 'erro ao validar';
    await stmtAuditoria(db, null, 'sessao', null, 'login_recusado', null, { motivo }).run().catch(() => {});
    return falha('Login recusado', 'Não foi possível validar o login do Google (' + esc(motivo) + ').', 401);
  }

  let r;
  try {
    r = await resolverLogin(db, claims, env);
  } catch (e) {
    if (e instanceof ErroHttp) {
      await stmtAuditoria(db, null, 'sessao', null, 'login_recusado', null, { motivo: e.message, email: claims.email || null }).run().catch(() => {});
      return falha('Sem acesso', esc(e.message), e.status);
    }
    throw e;
  }
  const token = await criarSessao(db, r.usuario, request, { provedor: 'google', sub: claims.sub });
  await stmtAuditoria(db, r.usuario, 'sessao', null, 'login', null, { provedor: 'google', vinculou: r.vinculou, ip: request.headers.get('cf-connecting-ip') || null }).run().catch(() => {});
  const hs = new Headers({ location: cfg.origem + est.volta, 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' });
  hs.append('set-cookie', cookieSessao(token));
  hs.append('set-cookie', apagarEstado());
  return new Response(null, { status: 303, headers: hs });
}

