// Página HTML simples (login indisponível, sem acesso, erros), com CSP restrita.
export const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

export function pagina(titulo, textoHtml, status = 200, { links = '<a href="/api/auth/google/entrar">Entrar com outra conta Google</a> · <a href="/">Voltar ao site</a>', headers = [] } = {}) {
  const h = new Headers({
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'x-frame-options': 'DENY',
    'referrer-policy': 'no-referrer',
    'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
  });
  for (const [k, v] of headers) h.append(k, v);
  return new Response(
    `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${esc(titulo)}</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:linear-gradient(135deg,#0b4a31,#16253a);font:16px/1.5 system-ui,sans-serif;color:#fff;padding:16px}
.c{max-width:460px;background:rgba(255,255,255,.12);border:1px solid rgba(255,255,255,.25);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);border-radius:20px;padding:28px;box-shadow:0 20px 50px rgba(0,0,0,.35)}
h1{margin:0 0 10px;font-size:22px}a{color:#bff5d8}</style></head><body><div class="c"><h1>${esc(titulo)}</h1><p>${textoHtml}</p>
<p>${links}</p></div></body></html>`,
    { status, headers: h },
  );
}
