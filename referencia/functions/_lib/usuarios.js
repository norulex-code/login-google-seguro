// Papéis dos usuários autorizados.
import { agora } from './db.js';

const EMAIL_OK = /^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$/;
const normEmail = (e) => String(e || '').trim().toLowerCase();

/**
 * Papel do usuário ('admin' | 'leitor') ou null se não tem acesso.
 * Na instalação (tabela vazia) cadastra como administradores os e-mails da variável ADMINS_INICIAIS
 * (separados por vírgula). Eles entram como e-mail NÃO confirmado: o primeiro login Google faz a limpeza.
 */
export async function papelDe(db, email, env) {
  email = normEmail(email);
  let u = await db.prepare('SELECT papel, ativo FROM usuarios WHERE email = ?').bind(email).first();
  if (!u) {
    const { n } = await db.prepare('SELECT COUNT(*) AS n FROM usuarios').first();
    if (n === 0 && env.ADMINS_INICIAIS) {
      const t = agora();
      const lista = env.ADMINS_INICIAIS.split(',').map(normEmail).filter((e) => EMAIL_OK.test(e));
      await db.batch(lista.map((e) => db.prepare("INSERT OR IGNORE INTO usuarios (email, papel, ativo, criado_em, criado_por, atualizado_em) VALUES (?, 'admin', 1, ?, 'instalação', ?)").bind(e, t, t)));
      u = await db.prepare('SELECT papel, ativo FROM usuarios WHERE email = ?').bind(email).first();
    }
  }
  return u && u.ativo ? u.papel : null;
}
