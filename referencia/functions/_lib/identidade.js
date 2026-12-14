// Resolução da conta a partir de um ID Token do Google já validado (google.js).
//
// Regras:
// 1. A identidade é o "sub" do Google (imutável). Se já existe identidade com esse sub, entra nessa conta,
//    mesmo que o e-mail do Google tenha mudado; o e-mail é só atualizado como contato.
// 2. Sem identidade ainda: só vincula a um usuário cadastrado (convite feito por um administrador) com o
//    mesmo e-mail se o Google afirmar email_verified = true. Nunca cria conta sozinho.
// 3. Se o e-mail da conta local nunca foi confirmado pelo dono (convite digitado por um administrador),
//    antes de vincular: apaga a credencial local (senha_hash) e encerra todas as sessões dessa conta.
//    Tudo num único batch (transação): ou vincula limpo, ou nada muda.
// 4. Conta que já tem outro sub do Google vinculado não aceita um sub diferente com o mesmo e-mail
//    (e-mail reciclado ou outra conta Google): é preciso um administrador desvincular antes.
import { ErroHttp, agora, stmtAuditoria } from './db.js';
import { papelDe } from './usuarios.js';
import { stmtRevogarSessoes } from './sessao.js';

const normEmail = (e) => String(e || '').trim().toLowerCase();
const PROVEDOR = 'google';

export async function resolverLogin(db, claims, env) {
  const sub = claims.sub;
  const email = normEmail(claims.email);
  const verificado = claims.email_verified === true || claims.email_verified === 'true';
  const t = agora();

  // 1. Pela identidade imutável.
  const idt = await db.prepare('SELECT * FROM identidades WHERE provedor = ? AND sub = ?').bind(PROVEDOR, sub).first();
  if (idt) {
    const u = await db.prepare('SELECT email, ativo FROM usuarios WHERE email = ?').bind(idt.usuario).first();
    if (!u || !u.ativo) throw new ErroHttp(403, 'Sua conta Google está vinculada a um usuário que foi desativado ou removido. Fale com um administrador.');
    await db.prepare('UPDATE identidades SET ultimo_login = ?, email_contato = COALESCE(?, email_contato) WHERE provedor = ? AND sub = ?')
      .bind(t, verificado && email ? email : null, PROVEDOR, sub).run();
    return { usuario: u.email, vinculou: false };
  }

  // 2. Primeiro login desta conta Google: precisa de e-mail verificado pelo Google.
  if (!email || !verificado) throw new ErroHttp(403, 'O Google não confirmou o seu e-mail. Use uma conta Google com e-mail verificado.');
  await papelDe(db, email, env); // na instalação (tabela vazia) cadastra os administradores iniciais
  const u = await db.prepare('SELECT * FROM usuarios WHERE email = ?').bind(email).first();
  if (!u || !u.ativo) throw new ErroHttp(403, `O e-mail ${email} não tem acesso ao sistema. Peça a um administrador para incluir você.`);

  // 4. Já vinculada a outro sub: não vincula.
  const outra = await db.prepare('SELECT sub FROM identidades WHERE provedor = ? AND usuario = ?').bind(PROVEDOR, email).first();
  if (outra) throw new ErroHttp(403, 'Este usuário já está vinculado a outra conta Google. Um administrador precisa desvincular antes.');

  // 3. Vinculação.
  const localConfirmado = Number(u.email_verificado) === 1;
  const stmts = [];
  if (!localConfirmado) {
    stmts.push(
      db.prepare('UPDATE usuarios SET senha_hash = NULL, email_verificado = 1, vinculado_em = ?, atualizado_em = ? WHERE email = ?').bind(t, t, email),
      stmtRevogarSessoes(db, email),
    );
  } else {
    stmts.push(db.prepare('UPDATE usuarios SET vinculado_em = ?, atualizado_em = ? WHERE email = ?').bind(t, t, email));
  }
  stmts.push(
    db.prepare('INSERT INTO identidades (provedor, sub, usuario, email_contato, criado_em, ultimo_login) VALUES (?,?,?,?,?,?)').bind(PROVEDOR, sub, email, email, t, t),
    stmtAuditoria(db, email, 'usuarios', email, 'vincular_google', null, {
      provedor: PROVEDOR,
      email_local_confirmado: localConfirmado,
      credencial_local: localConfirmado ? 'mantida' : 'removida',
      sessoes_anteriores: localConfirmado ? 'mantidas' : 'encerradas',
    }),
  );
  await db.batch(stmts);
  return { usuario: email, vinculou: true, limpou: !localConfirmado };
}

/** Desvincula a conta Google de um usuário (administrador): apaga a identidade e encerra as sessões. */
export async function desvincular(db, quem, emailAlvo) {
  const email = normEmail(emailAlvo);
  const idt = await db.prepare('SELECT sub FROM identidades WHERE provedor = ? AND usuario = ?').bind(PROVEDOR, email).first();
  if (!idt) throw new ErroHttp(404, 'Este usuário não tem conta Google vinculada.');
  await db.batch([
    db.prepare('DELETE FROM identidades WHERE provedor = ? AND usuario = ?').bind(PROVEDOR, email),
    // Volta a "não confirmado": o próximo vínculo passa de novo pela limpeza de credenciais e sessões.
    db.prepare('UPDATE usuarios SET email_verificado = 0, vinculado_em = NULL, atualizado_em = ? WHERE email = ?').bind(agora(), email),
    stmtRevogarSessoes(db, email),
    stmtAuditoria(db, quem, 'usuarios', email, 'desvincular_google', null, { provedor: PROVEDOR }),
  ]);
  return { ok: true };
}
