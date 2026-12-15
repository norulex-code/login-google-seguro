-- Tabelas do login Google seguro (SQLite / Cloudflare D1).

-- Usuários autorizados (cadastrados por um administrador). O e-mail é o identificador local da conta;
-- a identidade de login é o "sub" do Google, na tabela identidades.
CREATE TABLE IF NOT EXISTS usuarios (
  email TEXT PRIMARY KEY,
  nome TEXT,
  papel TEXT NOT NULL DEFAULT 'leitor',      -- 'admin' | 'leitor'
  ativo INTEGER NOT NULL DEFAULT 1,
  criado_em TEXT,
  criado_por TEXT,
  atualizado_em TEXT,
  email_verificado INTEGER DEFAULT 0,        -- 1 só depois de confirmado pelo dono (ex.: vínculo Google verificado)
  senha_hash TEXT,                           -- credencial local, se existir; é apagada ao vincular conta não confirmada
  vinculado_em TEXT
);
-- Identidades de login externas. A chave é o identificador imutável do provedor (claim "sub" do Google);
-- o e-mail fica só como contato, porque pode mudar ou ser reciclado.
CREATE TABLE IF NOT EXISTS identidades (
  provedor TEXT NOT NULL,
  sub TEXT NOT NULL,
  usuario TEXT NOT NULL,
  email_contato TEXT,
  criado_em TEXT,
  ultimo_login TEXT,
  PRIMARY KEY (provedor, sub)
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_identidades_usuario ON identidades (provedor, usuario);
-- Sessões: só o hash SHA-256 do token fica no banco; o token vai num cookie __Host- HttpOnly.
CREATE TABLE IF NOT EXISTS sessoes (
  id_hash TEXT PRIMARY KEY,
  usuario TEXT NOT NULL,
  provedor TEXT,
  sub TEXT,
  criada_em TEXT NOT NULL,
  expira_em TEXT NOT NULL,
  ip TEXT,
  navegador TEXT
);
CREATE INDEX IF NOT EXISTS ix_sessoes_usuario ON sessoes (usuario);
-- Estado de cada login em andamento (hash do state + nonce), de uso único e com validade de 10 minutos.
CREATE TABLE IF NOT EXISTS oauth_estados (
  id_hash TEXT PRIMARY KEY,
  nonce TEXT NOT NULL,
  volta TEXT,
  expira_em TEXT NOT NULL
);
-- Primeira vinculação de e-mails fora do Gmail/Workspace: aguarda o código de uso único enviado ao e-mail.
-- id_hash = SHA-256 do token do cookie do navegador; codigo_hash = SHA-256(id_hash + ':' + código).
CREATE TABLE IF NOT EXISTS vinculos_pendentes (
  id_hash TEXT PRIMARY KEY,
  usuario TEXT NOT NULL,
  sub TEXT NOT NULL,
  email TEXT NOT NULL,
  codigo_hash TEXT NOT NULL,
  tentativas INTEGER NOT NULL DEFAULT 0,
  volta TEXT,
  criado_em TEXT NOT NULL,
  expira_em TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_vinculos_pendentes_usuario ON vinculos_pendentes (usuario);
-- Auditoria de logins, recusas, vínculos e desvínculos.
CREATE TABLE IF NOT EXISTS auditoria (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  quando TEXT NOT NULL,
  usuario TEXT,
  tabela TEXT,
  registro_id TEXT,
  acao TEXT,
  antes TEXT,
  depois TEXT
);
CREATE INDEX IF NOT EXISTS ix_auditoria_usuario ON auditoria (usuario, quando);
