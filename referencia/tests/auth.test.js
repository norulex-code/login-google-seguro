// Login com o Google: validação do ID Token no servidor, identidade pelo "sub", vinculação segura e sessões.
// Roda sem rede: chaves RSA geradas no teste e banco SQLite em memória.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { d1 } from './apoio/d1.js';
import { COMANDOS } from '../functions/_lib/schema.js';
import { verificarIdToken, voltaSegura, configGoogle, origemPublica, emailConfiavel, URL_CHAVES, sha256 } from '../functions/_lib/google.js';
import { resolverLogin, desvincular } from '../functions/_lib/identidade.js';
import { lerSessao, criarSessao, COOKIE_SESSAO, COOKIE_ESTADO, COOKIE_VINCULO } from '../functions/_lib/sessao.js';
import { garantirEsquema } from '../functions/_lib/db.js';
import { onRequestGet as entrar } from '../functions/api/auth/google/entrar.js';
import { onRequestPost as retorno } from '../functions/api/auth/google/retorno.js';
import { onRequestPost as sair } from '../functions/api/auth/sair.js';
import { onRequest as mwApi } from '../functions/api/app/_middleware.js';
import { onRequestGet as confirmarGet, onRequestPost as confirmarPost } from '../functions/api/auth/google/confirmar.js';

const CLIENT = '123-abc.apps.googleusercontent.com';
const ORIGEM = 'https://app.exemplo.com.br';
const b64u = (x) => Buffer.from(typeof x === 'string' ? x : new Uint8Array(x)).toString('base64url');
const gerar = () => crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
const par = await gerar(), intruso = await gerar();
const jwk = { ...(await crypto.subtle.exportKey('jwk', par.publicKey)), kid: 'g1', alg: 'RS256', use: 'sig' };
const CHAVES = [jwk];

// Produção busca as chaves em URL_CHAVES: simulamos só essa URL.
globalThis.fetch = async (url) => {
  assert.equal(String(url), URL_CHAVES);
  return new Response(JSON.stringify({ keys: CHAVES }), { headers: { 'cache-control': 'max-age=60' } });
};

async function assinar(dados, { chave = par.privateKey, cab = { alg: 'RS256', kid: 'g1', typ: 'JWT' } } = {}) {
  const h = b64u(JSON.stringify(cab)), p = b64u(JSON.stringify(dados));
  const s = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', chave, new TextEncoder().encode(`${h}.${p}`));
  return `${h}.${p}.${b64u(s)}`;
}
const agoraS = () => Math.floor(Date.now() / 1000);
const claims = (x = {}) => ({ iss: 'https://accounts.google.com', aud: CLIENT, azp: CLIENT, sub: '1001', email: 'ana@exemplo.com', email_verified: true, hd: 'exemplo.com', iat: agoraS(), exp: agoraS() + 3600, nonce: 'N1', ...x });
const verif = (t, o = {}) => verificarIdToken(t, { clientId: CLIENT, nonce: 'N1', chaves: CHAVES, ...o });
const recusa = async (t, msg, o) => assert.rejects(verif(t, o), (e) => { assert.match(e.message, msg); return true; });

async function banco(usuarios = [], opcoes = {}) {
  const db = d1(opcoes);
  await db.batch(COMANDOS.map((c) => db.prepare(c)));
  await garantirEsquema(db); // marca o esquema como pronto para os handlers
  for (const u of usuarios)
    db.sql.prepare('INSERT INTO usuarios (email, papel, ativo, criado_em, atualizado_em, email_verificado, senha_hash) VALUES (?,?,?,?,?,?,?)')
      .run(u.email, u.papel || 'admin', u.ativo ?? 1, 't', 't', u.verificado ?? 0, u.senha ?? null);
  return db;
}
const linha = (db, q, ...a) => db.sql.prepare(q).get(...a);
const conta = (db, q, ...a) => Object.values(db.sql.prepare(q).get(...a))[0];
const env = (db, x = {}) => ({ DB: db, GOOGLE_CLIENT_ID: CLIENT, AUTH_ORIGEM: ORIGEM, AUTH_MODO: 'google', ...x });
const pedido = (cookie) => new Request(ORIGEM + '/api/app/eu', { headers: cookie ? { cookie } : {} });

// ---------------------------------------------------------------- 2. validação do ID Token no servidor
test('ID Token válido é aceito e devolve as claims', async () => {
  const c = await verif(await assinar(claims()));
  assert.equal(c.sub, '1001');
  assert.equal((await verif(await assinar(claims({ iss: 'accounts.google.com' })))).sub, '1001');
});

test('recusa assinatura adulterada, de outra chave, alg none/HS256 e kid desconhecido', async () => {
  const t = await assinar(claims());
  const [h, , s] = t.split('.');
  await recusa(`${h}.${b64u(JSON.stringify(claims({ email: 'intruso@x.com' })))}.${s}`, /assinatura/);
  await recusa(await assinar(claims(), { chave: intruso.privateKey }), /assinatura/);
  await recusa(`${b64u(JSON.stringify({ alg: 'none', kid: 'g1' }))}.${b64u(JSON.stringify(claims()))}.`, /algoritmo/);
  await recusa(`${b64u(JSON.stringify({ alg: 'HS256', kid: 'g1' }))}.${b64u(JSON.stringify(claims()))}.${b64u('x')}`, /algoritmo/);
  await recusa(await assinar(claims(), { cab: { alg: 'RS256', kid: 'outra' } }), /chave/);
  await recusa('abc.def', /malformado/);
  await recusa('', /malformado|ausente/);
});

test('recusa emissor, audiência, azp, expiração, iat futuro, nonce e sub inválidos', async () => {
  await recusa(await assinar(claims({ iss: 'https://evil.com' })), /emissor/);
  await recusa(await assinar(claims({ aud: 'outro-app.apps.googleusercontent.com', azp: undefined })), /audiência/);
  await recusa(await assinar(claims({ aud: [CLIENT, 'outro'], azp: 'outro' })), /azp/);
  await recusa(await assinar(claims({ exp: agoraS() - 120 })), /expirado/);
  await recusa(await assinar(claims({ exp: undefined })), /expirado/);
  await recusa(await assinar(claims({ iat: agoraS() + 600 })), /futuro/);
  await recusa(await assinar(claims({ nonce: 'outro' })), /nonce/);
  await recusa(await assinar(claims()), /nonce/, { nonce: '' });
  await recusa(await assinar(claims({ sub: '' })), /sub/);
  await assert.rejects(verificarIdToken(await assinar(claims()), { nonce: 'N1', chaves: CHAVES }), /client id/);
});

test('chaves vêm só do endereço oficial do Google (e são rebuscadas em rotação)', async () => {
  const c = await verificarIdToken(await assinar(claims()), { clientId: CLIENT, nonce: 'N1' });
  assert.equal(c.sub, '1001');
});

// ---------------------------------------------------------------- 1. URL de retorno exata
test('URL de retorno é fixa (AUTH_ORIGEM) e só https; volta só aceita caminho relativo', () => {
  assert.equal(configGoogle({ GOOGLE_CLIENT_ID: CLIENT, AUTH_ORIGEM: ORIGEM }).redirectUri, ORIGEM + '/api/auth/google/retorno');
  assert.equal(configGoogle({ GOOGLE_CLIENT_ID: CLIENT, AUTH_ORIGEM: 'http://app.exemplo.com.br' }), null);
  assert.equal(configGoogle({ GOOGLE_CLIENT_ID: CLIENT, AUTH_ORIGEM: 'https://*.pages.dev' }), null);
  assert.equal(configGoogle({ GOOGLE_CLIENT_ID: CLIENT, AUTH_ORIGEM: ORIGEM + '/x' }), null);
  assert.equal(configGoogle({ AUTH_ORIGEM: ORIGEM }), null);
  for (const v of ['https://evil.com', '//evil.com', '/\\evil.com', 'javascript:alert(1)', '', '/a\nb'])
    assert.equal(voltaSegura(v), '/app/', v);
  assert.equal(voltaSegura('/app/#painel'), '/app/#painel');
});

test('entrar: em host de preview/outro domínio manda para a origem oficial; na oficial usa a URL exata', async () => {
  const db = await banco();
  const r1 = await entrar({ request: new Request('https://abc.projeto.pages.dev/api/auth/google/entrar?volta=/app/'), env: env(db) });
  assert.equal(r1.status, 302);
  assert.equal(r1.headers.get('location'), ORIGEM + '/api/auth/google/entrar?volta=/app/');
  assert.equal(r1.headers.get('set-cookie'), null);

  const r2 = await entrar({ request: new Request(ORIGEM + '/api/auth/google/entrar?volta=https://evil.com'), env: env(db) });
  const g = new URL(r2.headers.get('location'));
  assert.equal(g.origin + g.pathname, 'https://accounts.google.com/o/oauth2/v2/auth');
  assert.equal(g.searchParams.get('redirect_uri'), ORIGEM + '/api/auth/google/retorno');
  assert.equal(g.searchParams.get('client_id'), CLIENT);
  assert.equal(g.searchParams.get('response_type'), 'id_token');
  assert.match(r2.headers.get('set-cookie'), new RegExp(`^${COOKIE_ESTADO}=[\\w-]{40,}; Path=/; Secure; HttpOnly; SameSite=None`));
  const est = linha(db, 'SELECT * FROM oauth_estados');
  assert.equal(est.id_hash, await sha256(g.searchParams.get('state'))); // o state em si não fica no banco
  assert.equal(est.nonce, g.searchParams.get('nonce'));
  assert.equal(est.volta, '/app/');

  const r3 = await entrar({ request: new Request(ORIGEM + '/api/auth/google/entrar'), env: env(db, { GOOGLE_CLIENT_ID: '' }) });
  assert.equal(r3.status, 503);
});

test('origem pública: confia no host repassado só quando vem do Worker da zona oficial', async () => {
  const cfg = configGoogle({ GOOGLE_CLIENT_ID: CLIENT, AUTH_ORIGEM: ORIGEM });
  const via = (h) => new Request('https://projeto.pages.dev/api/auth/google/entrar', { headers: h });
  assert.equal(origemPublica(via({ 'cf-worker': 'app.exemplo.com.br', 'x-forwarded-host': 'app.exemplo.com.br', 'x-forwarded-proto': 'https' }), cfg), ORIGEM);
  assert.equal(origemPublica(via({ 'cf-worker': 'app.exemplo.com.br', 'x-forwarded-host': 'www.app.exemplo.com.br' }), cfg), 'https://www.app.exemplo.com.br');
  assert.equal(origemPublica(via({ 'cf-worker': 'evil.com', 'x-forwarded-host': 'app.exemplo.com.br' }), cfg), 'https://projeto.pages.dev');
  assert.equal(origemPublica(via({ 'x-forwarded-host': 'app.exemplo.com.br' }), cfg), 'https://projeto.pages.dev');
  assert.equal(origemPublica(via({ 'cf-worker': 'app.exemplo.com.br', 'x-forwarded-host': 'app.exemplo.com.br/x' }), cfg), 'https://projeto.pages.dev');
  // pelo Worker com host www: manda para a origem oficial (sem laço); pelo host oficial: segue para o Google
  const db = await banco();
  const r1 = await entrar({ request: new Request('https://projeto.pages.dev/api/auth/google/entrar?volta=/app/', { headers: { 'cf-worker': 'app.exemplo.com.br', 'x-forwarded-host': 'www.app.exemplo.com.br' } }), env: env(db) });
  assert.equal(r1.headers.get('location'), ORIGEM + '/api/auth/google/entrar?volta=/app/');
  const r2 = await entrar({ request: new Request('https://projeto.pages.dev/api/auth/google/entrar?volta=/app/', { headers: { 'cf-worker': 'app.exemplo.com.br', 'x-forwarded-host': 'app.exemplo.com.br' } }), env: env(db) });
  assert.match(r2.headers.get('location'), /^https:\/\/accounts\.google\.com\//);
});

// ---------------------------------------------------------------- fluxo completo pelo handler de retorno
async function iniciar(db, x = {}) {
  const r = await entrar({ request: new Request(ORIGEM + '/api/auth/google/entrar?volta=/app/%23contas'), env: env(db, x) });
  const g = new URL(r.headers.get('location'));
  return { state: g.searchParams.get('state'), nonce: g.searchParams.get('nonce') };
}
async function voltar(db, { state, nonce }, c = {}, { cookie = state, url = ORIGEM + '/api/auth/google/retorno', token, x = {} } = {}) {
  const form = new URLSearchParams({ state, id_token: token ?? (await assinar(claims({ nonce, ...c }))) });
  return retorno({ request: new Request(url, { method: 'POST', body: form, headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: `${COOKIE_ESTADO}=${cookie}` } }), env: env(db, x) });
}
const cookieDe = (r) => (r.headers.getSetCookie().find((c) => c.startsWith(COOKIE_SESSAO + '=') && !c.includes('Max-Age=0')) || '').split(';')[0];

test('retorno: login válido cria sessão (só o hash no banco) e redireciona para a origem oficial', async () => {
  const db = await banco([{ email: 'ana@exemplo.com' }]);
  const r = await voltar(db, await iniciar(db));
  assert.equal(r.status, 303);
  assert.equal(r.headers.get('location'), ORIGEM + '/app/#contas');
  const ck = cookieDe(r);
  assert.ok(ck);
  assert.match(r.headers.getSetCookie().join('\n'), /__Host-sessao=[^;]+; Path=\/; Secure; HttpOnly; SameSite=Lax/);
  const tok = ck.split('=')[1];
  assert.equal(conta(db, 'SELECT COUNT(*) FROM sessoes WHERE id_hash = ?', tok), 0);
  assert.equal(conta(db, 'SELECT COUNT(*) FROM sessoes WHERE id_hash = ?', await sha256(tok)), 1);
  assert.equal((await lerSessao(db, pedido(ck))).usuario, 'ana@exemplo.com');
  assert.equal(conta(db, 'SELECT COUNT(*) FROM oauth_estados'), 0);
});

test('retorno: state de outro navegador, reutilizado ou de outra origem é recusado', async () => {
  const db = await banco([{ email: 'ana@exemplo.com' }]);
  const e1 = await iniciar(db);
  assert.equal((await voltar(db, e1, {}, { cookie: 'outro-navegador' })).status, 400);
  assert.equal((await voltar(db, e1, {}, { url: 'https://evil.pages.dev/api/auth/google/retorno' })).status, 400);
  const e2 = await iniciar(db);
  assert.equal((await voltar(db, e2)).status, 303);
  assert.equal((await voltar(db, e2)).status, 400, 'state de uso único');
  // ID Token roubado de outra tentativa (nonce de outra sessão) não serve
  const e3 = await iniciar(db), e4 = await iniciar(db);
  const r = await voltar(db, e4, {}, { token: await assinar(claims({ nonce: e3.nonce })) });
  assert.equal(r.status, 401);
  assert.equal(cookieDe(r), '');
});

test('retorno: o servidor ignora qualquer e-mail mandado pelo navegador; só vale o token assinado', async () => {
  const db = await banco([{ email: 'ana@exemplo.com' }, { email: 'chefe@exemplo.com' }]);
  const e = await iniciar(db);
  const form = new URLSearchParams({ state: e.state, id_token: await assinar(claims({ nonce: e.nonce })), email: 'chefe@exemplo.com', sub: '999' });
  const r = await retorno({ request: new Request(ORIGEM + '/api/auth/google/retorno', { method: 'POST', body: form, headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: `${COOKIE_ESTADO}=${e.state}` } }), env: env(db) });
  assert.equal((await lerSessao(db, pedido(cookieDe(r)))).usuario, 'ana@exemplo.com');
});

// ---------------------------------------------------------------- 2. sub como chave da identidade
test('identidade é o sub: e-mail do Google trocado continua na mesma conta e só atualiza o contato', async () => {
  const db = await banco([{ email: 'ana@exemplo.com' }]);
  await resolverLogin(db, claims(), {});
  assert.equal(linha(db, 'SELECT usuario FROM identidades WHERE provedor = ? AND sub = ?', 'google', '1001').usuario, 'ana@exemplo.com');
  const r = await resolverLogin(db, claims({ email: 'ana.nova@outro.com' }), {});
  assert.equal(r.usuario, 'ana@exemplo.com');
  assert.equal(linha(db, 'SELECT email_contato FROM identidades').email_contato, 'ana.nova@outro.com');
  // e-mail não verificado não sobrescreve o contato, mas o sub continua valendo
  await resolverLogin(db, claims({ email: 'x@y.com', email_verified: false }), {});
  assert.equal(linha(db, 'SELECT email_contato FROM identidades').email_contato, 'ana.nova@outro.com');
});

test('e-mail reciclado: outro sub com o mesmo e-mail não entra na conta já vinculada', async () => {
  const db = await banco([{ email: 'ana@exemplo.com' }]);
  await resolverLogin(db, claims(), {});
  await assert.rejects(resolverLogin(db, claims({ sub: '2002' }), {}), (e) => e.status === 403 && /outra conta Google/.test(e.message));
  assert.equal(conta(db, 'SELECT COUNT(*) FROM identidades'), 1);
});

test('sem cadastro, conta desativada ou e-mail não verificado pelo Google: sem acesso e nada é criado', async () => {
  const db = await banco([{ email: 'ana@exemplo.com' }, { email: 'off@exemplo.com', ativo: 0 }]);
  await assert.rejects(resolverLogin(db, claims({ email: 'estranho@exemplo.com' }), {}), (e) => e.status === 403);
  await assert.rejects(resolverLogin(db, claims({ sub: '3', email: 'off@exemplo.com' }), {}), (e) => e.status === 403);
  for (const v of [false, 'false', undefined])
    await assert.rejects(resolverLogin(db, claims({ email_verified: v }), {}), (e) => e.status === 403 && /não confirmou/.test(e.message));
  assert.equal(conta(db, 'SELECT COUNT(*) FROM identidades'), 0);
  assert.equal(conta(db, 'SELECT COUNT(*) FROM usuarios'), 2);
});

// ---------------------------------------------------------------- 3. pré-sequestro na vinculação
test('conta local nunca confirmada: remove a senha local e encerra todas as sessões antes de vincular', async () => {
  const db = await banco([{ email: 'ana@exemplo.com', verificado: 0, senha: 'pbkdf2$plantada-pelo-atacante' }]);
  db.sql.prepare("INSERT INTO identidades (provedor, sub, usuario, criado_em) VALUES ('google','x','zz','t')").run(); // outra conta, não afeta
  const req = new Request(ORIGEM + '/');
  const t1 = await criarSessao(db, 'ana@exemplo.com', req, { provedor: 'local' });
  await criarSessao(db, 'ana@exemplo.com', req, { provedor: 'local' });
  assert.equal(conta(db, "SELECT COUNT(*) FROM sessoes WHERE usuario = 'ana@exemplo.com'"), 2);

  const r = await resolverLogin(db, claims(), {});
  assert.deepEqual(r, { usuario: 'ana@exemplo.com', vinculou: true, limpou: true });
  const u = linha(db, "SELECT * FROM usuarios WHERE email = 'ana@exemplo.com'");
  assert.equal(u.senha_hash, null);
  assert.equal(u.email_verificado, 1);
  assert.ok(u.vinculado_em);
  assert.equal(conta(db, "SELECT COUNT(*) FROM sessoes WHERE usuario = 'ana@exemplo.com'"), 0);
  assert.equal(await lerSessao(db, pedido(`${COOKIE_SESSAO}=${t1}`)), null);
  const aud = JSON.parse(linha(db, "SELECT depois FROM auditoria WHERE acao = 'vincular_google'").depois);
  assert.equal(aud.credencial_local, 'removida');
  assert.equal(aud.sessoes_anteriores, 'encerradas');
});

test('conta local já confirmada nos dois lados: vincula sem apagar nada', async () => {
  const db = await banco([{ email: 'ana@exemplo.com', verificado: 1, senha: 'hash-do-dono' }]);
  const t1 = await criarSessao(db, 'ana@exemplo.com', new Request(ORIGEM + '/'), { provedor: 'local' });
  const r = await resolverLogin(db, claims(), {});
  assert.equal(r.limpou, false);
  assert.equal(linha(db, 'SELECT senha_hash FROM usuarios').senha_hash, 'hash-do-dono');
  assert.equal(conta(db, 'SELECT COUNT(*) FROM sessoes WHERE id_hash = ?', await sha256(t1)), 1);
});

test('vinculação é atômica: se falhar, nem a senha nem as sessões são apagadas', async () => {
  const db = await banco([{ email: 'ana@exemplo.com', verificado: 0, senha: 'h' }]);
  await criarSessao(db, 'ana@exemplo.com', new Request(ORIGEM + '/'), { provedor: 'local' });
  db.sql.exec("CREATE TRIGGER falha BEFORE INSERT ON identidades BEGIN SELECT RAISE(ABORT, 'simulada'); END");
  await assert.rejects(resolverLogin(db, claims(), {}), /simulada/);
  assert.equal(linha(db, 'SELECT senha_hash FROM usuarios').senha_hash, 'h');
  assert.equal(conta(db, 'SELECT COUNT(*) FROM sessoes'), 1);
});

test('desvincular: remove a identidade, derruba as sessões e exige nova limpeza no próximo vínculo', async () => {
  const db = await banco([{ email: 'ana@exemplo.com' }]);
  const e = await iniciar(db);
  const ck = cookieDe(await voltar(db, e));
  assert.ok(await lerSessao(db, pedido(ck)));
  await desvincular(db, 'admin@exemplo.com', 'ana@exemplo.com');
  assert.equal(await lerSessao(db, pedido(ck)), null);
  assert.equal(conta(db, 'SELECT COUNT(*) FROM identidades'), 0);
  assert.equal(linha(db, 'SELECT email_verificado FROM usuarios').email_verificado, 0);
  await assert.rejects(desvincular(db, 'admin@exemplo.com', 'ana@exemplo.com'), (x) => x.status === 404);
});

// ---------------------------------------------------------------- sessões e API
test('sessão vale só com conta ativa, dentro do prazo e com cookie íntegro', async () => {
  const db = await banco([{ email: 'ana@exemplo.com' }]);
  const ck = cookieDe(await voltar(db, await iniciar(db)));
  assert.ok(await lerSessao(db, pedido(ck)));
  assert.equal(await lerSessao(db, pedido(ck + 'x')), null);
  assert.equal(await lerSessao(db, pedido(`${COOKIE_SESSAO}=` + 'a'.repeat(43))), null);
  db.sql.prepare("UPDATE sessoes SET expira_em = '2000-01-01T00:00:00.000Z'").run();
  assert.equal(await lerSessao(db, pedido(ck)), null);
  db.sql.prepare("UPDATE sessoes SET expira_em = '2999-01-01T00:00:00.000Z'").run();
  db.sql.prepare('UPDATE usuarios SET ativo = 0').run();
  assert.equal(await lerSessao(db, pedido(ck)), null);
});

test('API: usuário vem só da sessão; escrita exige Origin oficial; sair encerra a sessão', async () => {
  const db = await banco([{ email: 'ana@exemplo.com', papel: 'admin' }]);
  const ck = cookieDe(await voltar(db, await iniciar(db)));
  const chamar = (metodo, headers) => {
    const data = {};
    return mwApi({ request: new Request(ORIGEM + '/api/app/eu', { method: metodo, headers }), env: env(db), data, next: async () => Response.json({ usuario: data.usuario, via: data.via }) });
  };
  const sem = await chamar('GET', { 'x-dev-usuario': 'chefe@exemplo.com', 'cf-access-jwt-assertion': 'x' });
  assert.equal(sem.status, 401);
  const ok = await chamar('GET', { cookie: ck });
  assert.deepEqual(await ok.json(), { usuario: 'ana@exemplo.com', via: 'google' });
  assert.equal((await chamar('POST', { cookie: ck })).status, 403, 'POST sem Origin');
  assert.equal((await chamar('POST', { cookie: ck, origin: 'https://evil.com' })).status, 403);
  assert.equal((await chamar('POST', { cookie: ck, origin: ORIGEM })).status, 200);

  const r = await sair({ request: new Request(ORIGEM + '/api/auth/sair', { method: 'POST', headers: { cookie: ck, origin: ORIGEM } }), env: env(db) });
  assert.deepEqual(await r.json(), { ok: true });
  assert.match(r.headers.get('set-cookie'), /Max-Age=0/);
  assert.equal(conta(db, 'SELECT COUNT(*) FROM sessoes'), 0);
  assert.equal((await chamar('GET', { cookie: ck })).status, 401);
});

test('caminhos codificados para áreas protegidas não chegam aos arquivos estáticos', async () => {
  const { onRequest } = await import('../functions/_middleware.js');
  const ir = (p) => onRequest({ request: new Request('https://app.exemplo.com.br' + p), next: async () => new Response('estático') });
  for (const p of ['/app%2F', '/%61pp/', '/%41PP/index.html', '/api%2Fapp/eu', '/api/app%2Feu', '/app%5Cbackup.html', '/api/auth%2Fgoogle/entrar'])
    assert.equal((await ir(p)).status, 404, p);
  assert.equal((await ir('/%E0%A4%A')).status, 400);
  for (const p of ['/app/', '/fotos/a%20b.jpg', '/login/', '/'])
    assert.equal(await (await ir(p)).text(), 'estático', p);
});

// ---------------------------------------------------------------- e-mail fora do Gmail/Workspace: código por e-mail
test('email_verified só basta no Gmail e no Workspace (hd igual ao domínio)', () => {
  assert.equal(emailConfiavel({ email: 'Ana@Gmail.com', email_verified: true }), true);
  assert.equal(emailConfiavel({ email: 'ana@googlemail.com', email_verified: true }), true);
  assert.equal(emailConfiavel({ email: 'ana@empresa.com', email_verified: true, hd: 'empresa.com' }), true);
  assert.equal(emailConfiavel({ email: 'ana@empresa.com', email_verified: true }), false);
  assert.equal(emailConfiavel({ email: 'ana@empresa.com', email_verified: true, hd: 'outra.com' }), false);
  assert.equal(emailConfiavel({ email: 'ana@gmail.com', email_verified: false }), false);
});

function correio() {
  const enviados = [];
  return { enviados, x: { EMAIL: { send: async (m) => { enviados.push(m); return { messageId: 'm' + enviados.length }; } }, EMAIL_REMETENTE: 'login@exemplo.com.br' } };
}
const codigoDe = (m) => /(\d{6})/.exec(m.text)[1];
const vinculoDe = (r) => (r.headers.getSetCookie().find((c) => c.startsWith(COOKIE_VINCULO + '=') && !c.includes('Max-Age=0')) || '').split(';')[0];
const confirmar = (db, x, ck, codigo, origin = ORIGEM) => confirmarPost({ request: new Request(ORIGEM + '/api/auth/google/confirmar', { method: 'POST', body: new URLSearchParams({ codigo }), headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: ck, ...(origin ? { origin } : {}) } }), env: env(db, x) });

test('e-mail fora do Gmail/Workspace: pede código e não mexe na conta enquanto ele não for confirmado', async () => {
  const db = await banco([{ email: 'ana@exemplo.com', verificado: 0, senha: 'h-local' }]);
  await criarSessao(db, 'ana@exemplo.com', new Request(ORIGEM + '/'), { provedor: 'local' });
  const m = correio();
  const r = await voltar(db, await iniciar(db), { hd: undefined }, { x: m.x });
  assert.equal(r.status, 303);
  assert.equal(r.headers.get('location'), ORIGEM + '/api/auth/google/confirmar');
  assert.equal(cookieDe(r), '', 'sem sessão antes do código');
  assert.match(r.headers.getSetCookie().join('\n'), /__Host-vinculo=[^;]+; Path=\/; Secure; HttpOnly; SameSite=Lax/);
  assert.equal(m.enviados.length, 1);
  assert.equal(m.enviados[0].to, 'ana@exemplo.com');
  // pendente: senha, sessões e identidades intactas; o código não fica em claro no banco
  assert.equal(linha(db, 'SELECT senha_hash FROM usuarios').senha_hash, 'h-local');
  assert.equal(conta(db, 'SELECT COUNT(*) FROM sessoes'), 1);
  assert.equal(conta(db, 'SELECT COUNT(*) FROM identidades'), 0);
  assert.equal(conta(db, 'SELECT COUNT(*) FROM vinculos_pendentes WHERE codigo_hash LIKE ?', '%' + codigoDe(m.enviados[0]) + '%'), 0);
  // a página mostra o e-mail mascarado
  const ck = vinculoDe(r);
  const pg = await (await confirmarGet({ request: new Request(ORIGEM + '/api/auth/google/confirmar', { headers: { cookie: ck } }), env: env(db, m.x) })).text();
  assert.match(pg, /a\*\*@exemplo\.com/);

  // código certo: vincula com a limpeza da regra 4, cria a sessão e volta para onde ia
  const ok = await confirmar(db, m.x, ck, codigoDe(m.enviados[0]));
  assert.equal(ok.status, 303);
  assert.equal(ok.headers.get('location'), ORIGEM + '/app/#contas');
  assert.equal((await lerSessao(db, pedido(cookieDe(ok)))).usuario, 'ana@exemplo.com');
  assert.equal(linha(db, 'SELECT senha_hash FROM usuarios').senha_hash, null);
  assert.equal(conta(db, "SELECT COUNT(*) FROM sessoes WHERE provedor = 'local'"), 0);
  assert.equal(JSON.parse(linha(db, "SELECT depois FROM auditoria WHERE acao = 'vincular_google'").depois).prova_do_email, 'codigo');
  // uso único
  assert.equal((await confirmar(db, m.x, ck, codigoDe(m.enviados[0]))).status, 400);
});

test('código: errado conta tentativas e bloqueia na 5ª; vencido não vale; exige Origin', async () => {
  const db = await banco([{ email: 'ana@exemplo.com' }]);
  const m = correio();
  const ck = vinculoDe(await voltar(db, await iniciar(db), { hd: undefined }, { x: m.x }));
  const certo = codigoDe(m.enviados[0]), errado = certo === '000000' ? '111111' : '000000';
  assert.equal((await confirmar(db, m.x, ck, certo, null)).status, 403, 'sem Origin');
  assert.equal((await confirmar(db, m.x, ck, certo, 'https://evil.com')).status, 403);
  for (let i = 1; i <= 4; i++) {
    const r = await confirmar(db, m.x, ck, errado);
    assert.equal(r.status, 400);
    assert.match(await r.text(), new RegExp(`Restam ${5 - i}`));
  }
  assert.equal((await confirmar(db, m.x, ck, errado)).status, 429);
  assert.equal((await confirmar(db, m.x, ck, certo)).status, 400, 'bloqueado mesmo com o código certo');
  assert.equal(conta(db, 'SELECT COUNT(*) FROM identidades'), 0);

  const db2 = await banco([{ email: 'ana@exemplo.com' }]);
  const m2 = correio();
  const ck2 = vinculoDe(await voltar(db2, await iniciar(db2), { hd: undefined }, { x: m2.x }));
  db2.sql.prepare("UPDATE vinculos_pendentes SET expira_em = '2000-01-01T00:00:00.000Z'").run();
  assert.equal((await confirmar(db2, m2.x, ck2, codigoDe(m2.enviados[0]))).status, 400);
  assert.equal(conta(db2, 'SELECT COUNT(*) FROM identidades'), 0);
});

test('sem envio de e-mail configurado: recusa a vinculação (falha fechada) e não altera nada', async () => {
  const db = await banco([{ email: 'ana@exemplo.com', senha: 'h' }]);
  const r = await voltar(db, await iniciar(db), { hd: undefined });
  assert.equal(r.status, 403);
  assert.equal(cookieDe(r), '');
  assert.equal(vinculoDe(r), '');
  assert.equal(conta(db, 'SELECT COUNT(*) FROM vinculos_pendentes'), 0);
  assert.equal(linha(db, 'SELECT senha_hash FROM usuarios').senha_hash, 'h');
  // reenvio rápido é limitado
  const m = correio();
  await voltar(db, await iniciar(db), { hd: undefined }, { x: m.x });
  assert.equal((await voltar(db, await iniciar(db), { hd: undefined }, { x: m.x })).status, 429);
  assert.equal(m.enviados.length, 1);
});

// ---------------------------------------------------------------- state de uso único sob concorrência
test('mesmo state enviado em paralelo cria no máximo uma sessão', async () => {
  const db = await banco([{ email: 'ana@exemplo.com' }], { latencia: true });
  const e = await iniciar(db);
  const token = await assinar(claims({ nonce: e.nonce }));
  const rs = await Promise.all(Array.from({ length: 5 }, () => voltar(db, e, {}, { token })));
  assert.equal(rs.filter((r) => r.status === 303).length, 1);
  assert.equal(conta(db, 'SELECT COUNT(*) FROM sessoes'), 1);
});

test('mesmo código de confirmação enviado em paralelo vincula e cria sessão uma vez só', async () => {
  const db = await banco([{ email: 'ana@exemplo.com' }], { latencia: true });
  const m = correio();
  const ck = vinculoDe(await voltar(db, await iniciar(db), { hd: undefined }, { x: m.x }));
  const rs = await Promise.all(Array.from({ length: 5 }, () => confirmar(db, m.x, ck, codigoDe(m.enviados[0]))));
  assert.equal(rs.filter((r) => r.status === 303).length, 1);
  assert.equal(conta(db, 'SELECT COUNT(*) FROM sessoes'), 1);
  assert.equal(conta(db, 'SELECT COUNT(*) FROM identidades'), 1);
});

// ---------------------------------------------------------------- AUTH_MODO
test('modo desligado: não inicia login, não aceita retorno e as sessões do Google deixam de valer', async () => {
  const db = await banco([{ email: 'ana@exemplo.com' }]);
  const e = await iniciar(db);
  const ck = cookieDe(await voltar(db, await iniciar(db)));
  assert.ok(ck);
  const off = env(db, { AUTH_MODO: '' });
  assert.equal((await entrar({ request: new Request(ORIGEM + '/api/auth/google/entrar'), env: off })).status, 503);
  const form = new URLSearchParams({ state: e.state, id_token: await assinar(claims({ nonce: e.nonce })) });
  const r = await retorno({ request: new Request(ORIGEM + '/api/auth/google/retorno', { method: 'POST', body: form, headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: `${COOKIE_ESTADO}=${e.state}` } }), env: off });
  assert.equal(r.status, 503);
  assert.equal(conta(db, 'SELECT COUNT(*) FROM sessoes'), 1, 'nenhuma sessão nova');
  const data = {};
  const api = await mwApi({ request: pedido(ck), env: off, data, next: async () => new Response('ok') });
  assert.equal(api.status, 401, 'sessão do Google ignorada com o modo desligado');
  assert.equal((await mwApi({ request: pedido(ck), env: env(db), data: {}, next: async () => new Response('ok') })).status, 200);
});
