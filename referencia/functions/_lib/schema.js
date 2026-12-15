// Gerado a partir de referencia/schema.sql (mantenha os dois iguais).
export const COMANDOS = [
  "CREATE TABLE IF NOT EXISTS usuarios ( email TEXT PRIMARY KEY, nome TEXT, papel TEXT NOT NULL DEFAULT 'leitor', ativo INTEGER NOT NULL DEFAULT 1, criado_em TEXT, criado_por TEXT, atualizado_em TEXT, email_verificado INTEGER DEFAULT 0, senha_hash TEXT, vinculado_em TEXT )",
  "CREATE TABLE IF NOT EXISTS identidades ( provedor TEXT NOT NULL, sub TEXT NOT NULL, usuario TEXT NOT NULL, email_contato TEXT, criado_em TEXT, ultimo_login TEXT, PRIMARY KEY (provedor, sub) )",
  "CREATE UNIQUE INDEX IF NOT EXISTS ux_identidades_usuario ON identidades (provedor, usuario)",
  "CREATE TABLE IF NOT EXISTS sessoes ( id_hash TEXT PRIMARY KEY, usuario TEXT NOT NULL, provedor TEXT, sub TEXT, criada_em TEXT NOT NULL, expira_em TEXT NOT NULL, ip TEXT, navegador TEXT )",
  "CREATE INDEX IF NOT EXISTS ix_sessoes_usuario ON sessoes (usuario)",
  "CREATE TABLE IF NOT EXISTS oauth_estados ( id_hash TEXT PRIMARY KEY, nonce TEXT NOT NULL, volta TEXT, expira_em TEXT NOT NULL )",
  "CREATE TABLE IF NOT EXISTS vinculos_pendentes ( id_hash TEXT PRIMARY KEY, usuario TEXT NOT NULL, sub TEXT NOT NULL, email TEXT NOT NULL, codigo_hash TEXT NOT NULL, tentativas INTEGER NOT NULL DEFAULT 0, volta TEXT, criado_em TEXT NOT NULL, expira_em TEXT NOT NULL )",
  "CREATE INDEX IF NOT EXISTS ix_vinculos_pendentes_usuario ON vinculos_pendentes (usuario)",
  "CREATE TABLE IF NOT EXISTS auditoria ( id INTEGER PRIMARY KEY AUTOINCREMENT, quando TEXT NOT NULL, usuario TEXT, tabela TEXT, registro_id TEXT, acao TEXT, antes TEXT, depois TEXT )",
  "CREATE INDEX IF NOT EXISTS ix_auditoria_usuario ON auditoria (usuario, quando)"
];
