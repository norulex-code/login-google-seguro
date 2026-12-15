// Resolução da conta a partir de um ID Token do Google já validado (google.js).
//
// Regras:
// 1. A identidade é o "sub" do Google (imutável). Se já existe identidade com esse sub, entra nessa conta,
//    mesmo que o e-mail do Google tenha mudado; o e-mail é só atualizado como contato.
// 2. Sem identidade ainda: só vincula a um usuário cadastrado (convite feito por um administrador) com o
//    mesmo e-mail, e só se o Google afirmar email_verified = true. Nunca cria conta sozinho.
// 3. email_verified só comprova a posse atual da caixa no Gmail e no Google Workspace (hd = domínio do e-mail).
//    Nos outros casos, a vinculação fica pendente até a pessoa digitar um código de uso único enviado ao
//    e-mail (10 minutos, 5 tentativas). Enquanto isso a conta local não muda: nem senha, nem sessões.
// 4. Se o e-mail da conta local nunca foi confirmado (convite digitado por um administrador), antes de
//    vincular: apaga a credencial local (senha_hash) e encerra todas as sessões dessa conta.
//    Tudo num único batch (transação): ou vincula limpo, ou nada muda.
// 5. Conta que já tem outro sub do Google vinculado não aceita um sub diferente com o mesmo e-mail
//    (e-mail reciclado ou outra conta Google): é preciso um administrador desvincular antes.
import { ErroHttp, agora, stmtAuditoria } from './db.js';
import { papelDe } from './usuarios.js';
import { stmtRevogarSessoes } from './sessao.js';
import { emailConfiavel, aleatorio, sha256, iguais } from './google.js';
import { enviarCodigo } from './email.js';

const normEmail = (e) => String(e || '').trim().toLowerCase();
const PROVEDOR = 'google';
export const VALIDADE_CODIGO_S = 600;
export const MAX_TENTATIVAS = 5;
const INTERVALO_REENVIO_S = 60;

/**
 * Devolve { usuario, vinculou, limpou } quando o login pode seguir, ou
 * { pendente: true, usuario, sub, email } quando a vinculação precisa do código por e-mail.
 */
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

  // 2. Primeiro login desta conta Google: precisa de e-mail verificado pelo Google e de convite.
  if (!email || !verificado) throw new ErroHttp(403, 'O Google não confirmou o seu e-mail. Use uma conta Google com e-mail verificado.');
  await papelDe(db, email, env); // na instalação (tabela vazia) cadastra os administradores iniciais
  await conferirVinculavel(db, email);

  // 3. E-mail fora do Gmail/Workspace: posse atual ainda não comprovada.
  if (!emailConfiavel(claims)) return { pendente: true, usuario: email, sub, email };

  return { usuario: email, ...(await vincular(db, { usuario: email, sub, email, prova: 'google' })) };
}

async function conferirVinculavel(db, email) {
  const u = await db.prepare('SELECT ativo FROM usuarios WHERE email = ?').bind(email).first();
  if (!u || !u.ativo) throw new ErroHttp(403, `O e-mail ${email} não tem acesso ao sistema. Peça a um administrador para incluir você.`);
  const outra = await db.prepare('SELECT sub FROM identidades WHERE provedor = ? AND usuario = ?').bind(PROVEDOR, email).first();
  if (outra) throw new ErroHttp(403, 'Este usuário já está vinculado a outra conta Google. Um administrador precisa desvincular antes.');
}

/** Cria o vínculo (regra 4). As chaves únicas de identidades impedem dois vínculos simultâneos. */
async function vincular(db, { usuario, sub, email, prova }) {
  const t = agora();
  const u = await db.prepare('SELECT email_verificado FROM usuarios WHERE email = ?').bind(usuario).first();
  const localConfirmado = Number(u && u.email_verificado) === 1;
  const stmts = localConfirmado
    ? [db.prepare('UPDATE usuarios SET vinculado_em = ?, atualizado_em = ? WHERE email = ?').bind(t, t, usuario)]
    : [
        db.prepare('UPDATE usuarios SET senha_hash = NULL, email_verificado = 1, vinculado_em = ?, atualizado_em = ? WHERE email = ?').bind(t, t, usuario),
        stmtRevogarSessoes(db, usuario),
      ];
  stmts.push(
    db.prepare('INSERT INTO identidades (provedor, sub, usuario, email_contato, criado_em, ultimo_login) VALUES (?,?,?,?,?,?)').bind(PROVEDOR, sub, usuario, email, t, t),
    stmtAuditoria(db, usuario, 'usuarios', usuario, 'vincular_google', null, {
      provedor: PROVEDOR,
      prova_do_email: prova, // 'google' (Gmail/Workspace) ou 'codigo' (código enviado ao e-mail)
      email_local_confirmado: localConfirmado,
      credencial_local: localConfirmado ? 'mantida' : 'removida',
      sessoes_anteriores: localConfirmado ? 'mantidas' : 'encerradas',
    }),
  );
  await db.batch(stmts);
  return { vinculou: true, limpou: !localConfirmado };
}

/**
 * Regra 3: guarda a vinculação pendente e envia o código. Devolve o token do cookie do navegador.
 * Sem envio de e-mail configurado, recusa (falha fechada) sem alterar nada.
 */
export async function iniciarConfirmacao(db, env, { usuario, sub, email, volta = null }) {
  const ultima = await db.prepare('SELECT criado_em FROM vinculos_pendentes WHERE usuario = ? ORDER BY criado_em DESC LIMIT 1').bind(usuario).first();
  if (ultima && Date.now() - Date.parse(ultima.criado_em) < INTERVALO_REENVIO_S * 1000)
    throw new ErroHttp(429, 'Acabamos de enviar um código para este e-mail. Aguarde um minuto antes de pedir outro.');
  const token = aleatorio(32), idHash = await sha256(token);
  const codigo = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1e6).padStart(6, '0');
  const t = agora();
  await db.batch([
    db.prepare('DELETE FROM vinculos_pendentes WHERE usuario = ?').bind(usuario),
    db.prepare('INSERT INTO vinculos_pendentes (id_hash, usuario, sub, email, codigo_hash, tentativas, volta, criado_em, expira_em) VALUES (?,?,?,?,?,0,?,?,?)')
      .bind(idHash, usuario, sub, email, await sha256(idHash + ':' + codigo), volta, t, new Date(Date.now() + VALIDADE_CODIGO_S * 1000).toISOString()),
  ]);
  try {
    await enviarCodigo(env, email, codigo);
  } catch (e) {
    await db.prepare('DELETE FROM vinculos_pendentes WHERE id_hash = ?').bind(idHash).run();
    throw e instanceof ErroHttp ? e : new ErroHttp(503, 'Não foi possível enviar o código de confirmação agora. Tente de novo em instantes.');
  }
  await stmtAuditoria(db, usuario, 'usuarios', usuario, 'vinculo_pendente', null, { provedor: PROVEDOR, motivo: 'email fora do Gmail/Workspace' }).run();
  return token;
}

/** E-mail da vinculação pendente deste navegador (para mostrar mascarado na tela), ou null. */
export async function pendenteDe(db, token) {
  if (!token || token.length > 100) return null;
  return db.prepare('SELECT email, expira_em FROM vinculos_pendentes WHERE id_hash = ? AND expira_em > ?').bind(await sha256(token), agora()).first();
}

/** Confere o código e conclui a vinculação. O registro pendente é consumido de forma atômica (uso único). */
export async function confirmarVinculo(db, token, codigo) {
  if (!token || token.length > 100) throw new ErroHttp(400, 'A confirmação expirou. Entre de novo com o Google.');
  codigo = String(codigo || '').replace(/\D/g, '');
  const idHash = await sha256(token);
  const p = await db.prepare('SELECT * FROM vinculos_pendentes WHERE id_hash = ? AND expira_em > ?').bind(idHash, agora()).first();
  if (!p) throw new ErroHttp(400, 'A confirmação expirou ou já foi usada. Entre de novo com o Google.');
  if (codigo.length !== 6 || !iguais(await sha256(idHash + ':' + codigo), p.codigo_hash)) {
    const r = await db.prepare('UPDATE vinculos_pendentes SET tentativas = tentativas + 1 WHERE id_hash = ? RETURNING tentativas').bind(idHash).first();
    if (!r || r.tentativas >= MAX_TENTATIVAS) {
      await db.prepare('DELETE FROM vinculos_pendentes WHERE id_hash = ?').bind(idHash).run();
      throw new ErroHttp(429, 'Código incorreto muitas vezes. Entre de novo com o Google para receber outro código.');
    }
    throw new ErroHttp(400, `Código incorreto. Restam ${MAX_TENTATIVAS - r.tentativas} tentativa(s).`);
  }
  // Consome uma única vez: só segue quem realmente apagou o registro.
  const c = await db.prepare('DELETE FROM vinculos_pendentes WHERE id_hash = ? AND codigo_hash = ? AND tentativas < ? AND expira_em > ? RETURNING usuario, sub, email, volta')
    .bind(idHash, p.codigo_hash, MAX_TENTATIVAS, agora()).first();
  if (!c) throw new ErroHttp(400, 'A confirmação expirou ou já foi usada. Entre de novo com o Google.');
  const idt = await db.prepare('SELECT usuario FROM identidades WHERE provedor = ? AND sub = ?').bind(PROVEDOR, c.sub).first();
  if (idt) throw new ErroHttp(409, 'Esta conta Google já foi vinculada. Entre de novo com o Google.');
  await conferirVinculavel(db, c.usuario);
  return { usuario: c.usuario, sub: c.sub, volta: c.volta, ...(await vincular(db, { usuario: c.usuario, sub: c.sub, email: c.email, prova: 'codigo' })) };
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
    db.prepare('DELETE FROM vinculos_pendentes WHERE usuario = ?').bind(email),
    stmtRevogarSessoes(db, email),
    stmtAuditoria(db, quem, 'usuarios', email, 'desvincular_google', null, { provedor: PROVEDOR }),
  ]);
  return { ok: true };
}
