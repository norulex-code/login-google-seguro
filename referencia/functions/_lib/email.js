// Envio do código de confirmação da vinculação (Cloudflare Email Service, binding send_email "EMAIL").
// Variáveis: EMAIL_REMETENTE (endereço de um domínio habilitado para envio). Sem elas, a vinculação de e-mails
// fora do Gmail/Workspace é recusada (falha fechada): nada é alterado e a pessoa é orientada a falar com um admin.
import { ErroHttp } from './db.js';

export async function enviarCodigo(env, para, codigo) {
  if (!env.EMAIL || !env.EMAIL_REMETENTE)
    throw new ErroHttp(403, 'Para vincular este e-mail (fora do Gmail e do Google Workspace) é preciso confirmar um código enviado a ele, mas o envio de e-mails não está configurado. Fale com um administrador.');
  const texto = `Seu código para vincular a conta Google ao sistema: ${codigo}\n\nEle vale por 10 minutos e só pode ser usado uma vez.\nSe não foi você que tentou entrar, ignore esta mensagem: nada foi alterado na sua conta.`;
  await env.EMAIL.send({
    to: para,
    from: { email: env.EMAIL_REMETENTE, name: env.EMAIL_NOME || 'Login' },
    subject: `Código de confirmação: ${codigo}`,
    text: texto,
    html: `<p>Seu código para vincular a conta Google ao sistema:</p><p style="font-size:28px;font-weight:700;letter-spacing:4px">${codigo}</p><p>Ele vale por 10 minutos e só pode ser usado uma vez.<br>Se não foi você que tentou entrar, ignore esta mensagem: nada foi alterado na sua conta.</p>`,
  });
}
