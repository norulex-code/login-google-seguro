// As páginas de /app só abrem para quem tem sessão válida e está cadastrado; sem sessão, vai para o login Google.
import { autenticar } from '../_lib/acesso.js';
import { garantirEsquema } from '../_lib/db.js';
import { papelDe } from '../_lib/usuarios.js';
import { configGoogle } from '../_lib/google.js';
import { pagina, esc } from '../_lib/pagina.js';

export async function onRequest(context) {
  const { request, env } = context;
  let quem;
  try {
    await garantirEsquema(env.DB);
    quem = await autenticar(request, env);
  } catch {
    return pagina('Indisponível', 'Não foi possível verificar seu acesso agora. Tente novamente em instantes.', 503);
  }
  if (!quem) {
    const cfg = configGoogle(env);
    if (!cfg) return pagina('Login indisponível', 'O login com o Google ainda não foi configurado neste servidor.', 503);
    const u = new URL(request.url);
    return Response.redirect(`${cfg.origem}/api/auth/google/entrar?volta=${encodeURIComponent(u.pathname + u.search)}`, 302);
  }
  if (!(await papelDe(env.DB, quem.usuario, env)))
    return pagina('Sem acesso', `O e-mail <b>${esc(quem.usuario)}</b> ainda não foi autorizado. Peça a um administrador para incluir você.`, 403);
  const r = await context.next();
  const h = new Headers(r.headers);
  h.set('cache-control', 'no-store');
  h.set('x-frame-options', 'DENY');
  h.set('referrer-policy', 'same-origin');
  return new Response(r.body, { status: r.status, headers: h });
}
