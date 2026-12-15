// /api/auth/google/confirmar: código de uso único enviado ao e-mail, para concluir a primeira vinculação de
// contas Google fora do Gmail/Workspace (veja identidade.js, regra 3).
//   GET  → formulário (o e-mail aparece mascarado)
//   POST → confere o código; se certo, vincula e cria a sessão.
import { configGoogle, loginGoogleAtivo, origemPublica, voltaSegura } from '../../../_lib/google.js';
import { lerCookie, COOKIE_VINCULO, apagarVinculo, criarSessao, cookieSessao } from '../../../_lib/sessao.js';
import { pendenteDe, confirmarVinculo } from '../../../_lib/identidade.js';
import { garantirEsquema, ErroHttp, stmtAuditoria } from '../../../_lib/db.js';
import { pagina, esc } from '../../../_lib/pagina.js';

const mascarar = (e) => String(e).replace(/^(.)(.*)(@.*)$/, (_, a, m, d) => a + '*'.repeat(Math.min(m.length, 6)) + d);
const expirou = () => pagina('Confirmação expirada', 'A confirmação expirou ou já foi usada. Entre de novo com o Google.', 400, { headers: [['set-cookie', apagarVinculo()]] });

function formulario(email, erro = '', status = 200) {
  return pagina(
    'Confirme o seu e-mail',
    `${erro ? `<b>${esc(erro)}</b><br><br>` : ''}Enviamos um código de 6 dígitos para <b>${esc(mascarar(email))}</b>. Digite-o para concluir o primeiro acesso. Ele vale por 10 minutos.</p>
<form method="post" action="/api/auth/google/confirmar"><input name="codigo" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required autofocus
 style="font:700 24px/1 system-ui;letter-spacing:6px;width:9ch;padding:10px;border-radius:10px;border:0;text-align:center"> <button style="font:600 16px system-ui;padding:12px 18px;border-radius:10px;border:0;cursor:pointer">Confirmar</button></form><p>`,
    status,
  );
}

function verificarOrigem(request, env) {
  const cfg = configGoogle(env);
  if (!cfg || !loginGoogleAtivo(env)) return { erro: pagina('Login indisponível', 'O login com o Google não está ativo neste servidor.', 503) };
  if (origemPublica(request, cfg) !== cfg.origem) return { erro: pagina('Endereço inválido', 'Use o endereço oficial do site.', 400) };
  return { cfg };
}

export async function onRequestGet({ request, env }) {
  const { erro } = verificarOrigem(request, env);
  if (erro) return erro;
  await garantirEsquema(env.DB);
  const p = await pendenteDe(env.DB, lerCookie(request, COOKIE_VINCULO));
  return p ? formulario(p.email) : expirou();
}

export async function onRequestPost({ request, env }) {
  const { cfg, erro } = verificarOrigem(request, env);
  if (erro) return erro;
  // Formulário só deste site: Origin obrigatório e igual à origem oficial.
  if (request.headers.get('origin') !== cfg.origem) return pagina('Origem não autorizada', 'Envie o código pela página do site.', 403);
  const db = env.DB;
  await garantirEsquema(db);
  const token = lerCookie(request, COOKIE_VINCULO);
  let codigo = '';
  try { codigo = String((await request.formData()).get('codigo') || ''); } catch { /* formulário vazio */ }
  let r;
  try {
    r = await confirmarVinculo(db, token, codigo);
  } catch (e) {
    if (!(e instanceof ErroHttp)) throw e;
    const p = e.status === 400 && /incorreto/.test(e.message) ? await pendenteDe(db, token) : null;
    if (p) return formulario(p.email, e.message, 400);
    return pagina('Não foi possível confirmar', esc(e.message), e.status, { headers: [['set-cookie', apagarVinculo()]] });
  }
  const sessao = await criarSessao(db, r.usuario, request, { provedor: 'google', sub: r.sub });
  await stmtAuditoria(db, r.usuario, 'sessao', null, 'login', null, { provedor: 'google', vinculou: true, prova_do_email: 'codigo' }).run().catch(() => {});
  const hs = new Headers({ location: cfg.origem + voltaSegura(r.volta), 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' });
  hs.append('set-cookie', cookieSessao(sessao));
  hs.append('set-cookie', apagarVinculo());
  return new Response(null, { status: 303, headers: hs });
}
