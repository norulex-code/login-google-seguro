// Login com o Google (OpenID Connect) validado no servidor.
// Fluxo: response_type=id_token + response_mode=form_post, com "state" ligado a um cookie do navegador
// e "nonce" de uso único guardado no banco. Não usa client secret.
//
// Configuração (variáveis do projeto Pages):
//   GOOGLE_CLIENT_ID  ID do cliente OAuth (público).
//   AUTH_ORIGEM       Origem exata da aplicação, ex.: https://seusite.com.br
// A URL de retorno é sempre AUTH_ORIGEM + CAMINHO_RETORNO: nunca é montada a partir do Host da requisição,
// e é a única cadastrada no Google (sem coringas).

export const CAMINHO_RETORNO = '/api/auth/google/retorno';
export const EMISSORES = ['https://accounts.google.com', 'accounts.google.com'];
export const URL_CHAVES = 'https://www.googleapis.com/oauth2/v3/certs';
export const URL_AUTORIZACAO = 'https://accounts.google.com/o/oauth2/v2/auth';
const FOLGA_RELOGIO_S = 60;

export class ErroToken extends Error {}

/** Configuração do login Google, ou null se não estiver completa. */
export function configGoogle(env) {
  const clientId = String(env.GOOGLE_CLIENT_ID || '').trim();
  let origem = String(env.AUTH_ORIGEM || '').trim();
  if (!clientId || !/^https:\/\/[a-z0-9.-]+$/i.test(origem)) return null;
  origem = origem.toLowerCase();
  return { clientId, origem, redirectUri: origem + CAMINHO_RETORNO };
}

/**
 * Origem que o navegador está usando. O domínio chega ao Pages por um Worker da zona, que repassa a
 * requisição para *.pages.dev (request.url fica com o host do pages.dev) e informa o host original em
 * X-Forwarded-Host. Esse cabeçalho só é considerado quando a requisição vem do Worker da própria zona
 * oficial (CF-Worker, preenchido pela Cloudflare). Serve para manter o login preso à origem oficial;
 * a proteção do login em si vem do state ligado ao cookie, do nonce e da validação do ID Token.
 */
export function origemPublica(request, cfg) {
  const url = new URL(request.url);
  const fh = (request.headers.get('x-forwarded-host') || '').toLowerCase();
  if (cfg && fh && request.headers.get('cf-worker') === new URL(cfg.origem).hostname.replace(/^www\./, '') && /^[a-z0-9.-]+$/.test(fh))
    return (request.headers.get('x-forwarded-proto') === 'http' ? 'http://' : 'https://') + fh;
  return url.origin;
}

/**
 * Login Google ligado? Só com AUTH_MODO=google e a configuração completa. Desligado, nenhuma sessão nova é
 * criada pelo Google e as sessões existentes deixam de valer (a proteção anterior continua no lugar).
 */
export const loginGoogleAtivo = (env) => env.AUTH_MODO === 'google' && !!configGoogle(env);

/**
 * O "email_verified" do Google só comprova a posse ATUAL da caixa para endereços do Gmail e para contas do
 * Google Workspace (claim "hd" igual ao domínio do e-mail). Em outras contas Google ele pode refletir uma
 * verificação antiga: nesses casos a vinculação exige um código enviado ao e-mail (identidade.js).
 * https://developers.google.com/identity/gsi/web/guides/verify-google-id-token
 */
export function emailConfiavel(claims) {
  if (!(claims.email_verified === true || claims.email_verified === 'true')) return false;
  const email = String(claims.email || '').trim().toLowerCase();
  const dominio = email.split('@')[1] || '';
  if (dominio === 'gmail.com' || dominio === 'googlemail.com') return true;
  const hd = String(claims.hd || '').trim().toLowerCase();
  return !!hd && hd === dominio;
}

/** Só caminhos relativos do próprio site (evita redirecionamento aberto). */
export function voltaSegura(v) {
  v = String(v || '');
  if (!v.startsWith('/') || v.startsWith('//') || v.startsWith('/\\') || /[\u0000-\u001f]/.test(v)) return '/app/';
  return v.slice(0, 300);
}

const b64url = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), (c) => c.charCodeAt(0));
const json64 = (s) => JSON.parse(new TextDecoder().decode(b64url(s)));
export const aleatorio = (n = 32) => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(n)))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export async function sha256(s) {
  const h = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
/** Comparação em tempo constante de duas strings. */
export function iguais(a, b) {
  a = String(a ?? ''); b = String(b ?? '');
  let d = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) d |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return d === 0;
}

let cache = { chaves: null, ate: 0 };
async function chavesGoogle(forcar = false) {
  if (!forcar && cache.chaves && cache.ate > Date.now()) return cache.chaves;
  const r = await fetch(URL_CHAVES);
  if (!r.ok) throw new ErroToken('não foi possível obter as chaves do Google (' + r.status + ')');
  const { keys } = await r.json();
  const m = /max-age=(\d+)/.exec(r.headers.get('cache-control') || '');
  cache = { chaves: keys, ate: Date.now() + Math.min(+(m && m[1]) || 3600, 86400) * 1000 };
  return keys;
}

/**
 * Valida um ID Token do Google e devolve as claims.
 * Confere: formato, algoritmo RS256, assinatura com a chave pública do Google (kid), emissor, audiência
 * (e azp), expiração, data de emissão, nonce e presença do sub. Qualquer falha lança ErroToken.
 * opts.chaves permite passar um JWKS fixo (testes); em produção as chaves vêm de URL_CHAVES.
 */
export async function verificarIdToken(token, { clientId, nonce, agora = Date.now(), chaves } = {}) {
  if (!clientId) throw new ErroToken('client id não configurado');
  if (typeof token !== 'string' || token.length > 8192) throw new ErroToken('token ausente');
  const partes = token.split('.');
  if (partes.length !== 3) throw new ErroToken('token malformado');
  const [h, p, s] = partes;
  let cab, dados;
  try { cab = json64(h); dados = json64(p); } catch { throw new ErroToken('token malformado'); }
  if (cab.alg !== 'RS256' || typeof cab.kid !== 'string') throw new ErroToken('algoritmo não aceito');

  let lista = chaves || (await chavesGoogle());
  let jwk = lista.find((k) => k.kid === cab.kid);
  if (!jwk && !chaves) { lista = await chavesGoogle(true); jwk = lista.find((k) => k.kid === cab.kid); } // rotação de chaves
  if (!jwk || jwk.kty !== 'RSA') throw new ErroToken('chave de assinatura desconhecida');
  const chave = await crypto.subtle.importKey('jwk', { kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RS256', ext: true }, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  let ok = false;
  try { ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', chave, b64url(s), new TextEncoder().encode(`${h}.${p}`)); } catch { ok = false; }
  if (!ok) throw new ErroToken('assinatura inválida');

  if (!EMISSORES.includes(dados.iss)) throw new ErroToken('emissor inválido');
  const auds = Array.isArray(dados.aud) ? dados.aud : [dados.aud];
  if (!auds.includes(clientId)) throw new ErroToken('audiência inválida');
  if ((auds.length > 1 || dados.azp !== undefined) && dados.azp !== clientId) throw new ErroToken('azp inválido');
  const t = Math.floor(agora / 1000);
  if (typeof dados.exp !== 'number' || dados.exp + FOLGA_RELOGIO_S < t) throw new ErroToken('token expirado');
  if (typeof dados.iat !== 'number' || dados.iat - FOLGA_RELOGIO_S > t) throw new ErroToken('token emitido no futuro');
  if (!nonce || !iguais(dados.nonce, nonce)) throw new ErroToken('nonce inválido');
  if (typeof dados.sub !== 'string' || !dados.sub || dados.sub.length > 255) throw new ErroToken('sub ausente');
  return dados;
}
