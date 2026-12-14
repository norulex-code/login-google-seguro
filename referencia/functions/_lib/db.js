// Utilitários de banco (Cloudflare D1) usados pelo login.
import { COMANDOS } from './schema.js';

let pronto = null;
/** Cria as tabelas que ainda não existem (uma vez por instância). */
export function garantirEsquema(db) {
  if (!db) throw new ErroHttp(500, 'Banco de dados não configurado (binding DB).');
  if (!pronto) pronto = db.batch(COMANDOS.map((c) => db.prepare(c))).catch((e) => { pronto = null; throw e; });
  return pronto;
}

export class ErroHttp extends Error {
  constructor(status, mensagem) { super(mensagem); this.status = status; }
}

export const json = (dados, status = 200, extra = {}) =>
  new Response(JSON.stringify(dados), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra } });

export const agora = () => new Date().toISOString();

export const stmtAuditoria = (db, usuario, tabela, id, acao, antes, depois) =>
  db.prepare('INSERT INTO auditoria (quando,usuario,tabela,registro_id,acao,antes,depois) VALUES (?,?,?,?,?,?,?)')
    .bind(agora(), usuario || null, tabela, id, acao, antes ? JSON.stringify(antes) : null, depois ? JSON.stringify(depois) : null);
