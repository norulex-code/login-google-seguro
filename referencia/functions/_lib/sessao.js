// Sessões próprias do sistema (depois do login Google validado no servidor).
// O token é aleatório (256 bits) e só o seu hash SHA-256 fica no banco.
import { aleatorio, sha256 } from './google.js';
import { agora } from './db.js';

export const COOKIE_SESSAO = '__Host-sessao';
export const COOKIE_ESTADO = '__Host-oauth';
export const DURACAO_H = 12;

export function lerCookie(request, nome) {
  const c = request.headers.get('cookie') || '';
  for (const parte of c.split(';')) {
    const i = parte.indexOf('=');
    if (i > 0 && parte.slice(0, i).trim() === nome) return decodeURIComponent(parte.slice(i + 1).trim());
  }
  return null;
}

// __Host-: só HTTPS, sem Domain (preso ao host exato), Path=/.
export const cookieSessao = (token) => `${COOKIE_SESSAO}=${token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${DURACAO_H * 3600}`;
export const apagarSessao = () => `${COOKIE_SESSAO}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0`;
// O Google devolve o login por POST vindo de outro site (form_post): o cookie do state precisa de SameSite=None.
export const cookieEstado = (state) => `${COOKIE_ESTADO}=${state}; Path=/; Secure; HttpOnly; SameSite=None; Max-Age=600`;
export const apagarEstado = () => `${COOKIE_ESTADO}=; Path=/; Secure; HttpOnly; SameSite=None; Max-Age=0`;

// Vinculação aguardando o código enviado por e-mail (10 minutos). __Host- exige Path=/. Lax: a página do código abre logo após o retorno vindo do Google.
export const COOKIE_VINCULO = '__Host-vinculo';
export const cookieVinculo = (token) => `${COOKIE_VINCULO}=${token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600`;
export const apagarVinculo = () => `${COOKIE_VINCULO}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0`;

export async function criarSessao(db, usuario, request, { provedor = 'google', sub = null } = {}) {
  const token = aleatorio(32);
  const t = new Date();
  await db
    .prepare('INSERT INTO sessoes (id_hash, usuario, provedor, sub, criada_em, expira_em, ip, navegador) VALUES (?,?,?,?,?,?,?,?)')
    .bind(await sha256(token), usuario, provedor, sub, t.toISOString(), new Date(t.getTime() + DURACAO_H * 3600e3).toISOString(),
      request.headers.get('cf-connecting-ip') || null, (request.headers.get('user-agent') || '').slice(0, 160))
    .run();
  return token;
}

/** Usuário da sessão do cookie (ou null). Sessão de conta desativada ou excluída não vale. */
export async function lerSessao(db, request) {
  const token = lerCookie(request, COOKIE_SESSAO);
  if (!token || token.length > 100) return null;
  const s = await db
    .prepare(`SELECT s.usuario, s.provedor, s.sub FROM sessoes s JOIN usuarios u ON u.email = s.usuario AND u.ativo = 1
              WHERE s.id_hash = ? AND s.expira_em > ?`)
    .bind(await sha256(token), agora())
    .first();
  // Se a identidade foi desvinculada depois do login, a sessão também cai.
  if (s && s.provedor === 'google') {
    const i = await db.prepare("SELECT 1 FROM identidades WHERE provedor = 'google' AND sub = ? AND usuario = ?").bind(s.sub, s.usuario).first();
    if (!i) return null;
  }
  return s;
}

export async function encerrarSessao(db, request) {
  const token = lerCookie(request, COOKIE_SESSAO);
  if (token) await db.prepare('DELETE FROM sessoes WHERE id_hash = ?').bind(await sha256(token)).run();
}

export const stmtRevogarSessoes = (db, usuario) => db.prepare('DELETE FROM sessoes WHERE usuario = ?').bind(usuario);
export const limparExpirados = (db) => [
  db.prepare('DELETE FROM sessoes WHERE expira_em <= ?').bind(agora()),
  db.prepare('DELETE FROM oauth_estados WHERE expira_em <= ?').bind(agora()),
  db.prepare('DELETE FROM vinculos_pendentes WHERE expira_em <= ?').bind(agora()),
];
