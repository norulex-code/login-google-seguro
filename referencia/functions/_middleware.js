// Bloqueia caminhos codificados (%2F, %66…) que apontem para áreas protegidas. Sem isso, um endereço como
// /app%2F ou /%61pp/ não casa com o middleware de /app e o Pages entrega o arquivo estático.
const PROTEGIDOS = ['/app', '/api/app', '/api/auth'];

export async function onRequest({ request, next }) {
  const bruto = new URL(request.url).pathname;
  if (bruto.includes('%')) {
    let dec;
    try { dec = decodeURIComponent(bruto); } catch { return new Response('Endereço inválido.', { status: 400 }); }
    const d = dec.replace(/\\/g, '/').replace(/\/{2,}/g, '/').toLowerCase();
    if (PROTEGIDOS.some((p) => d === p || d.startsWith(p + '/') || d.startsWith(p + '.')))
      return new Response('Não encontrado.', { status: 404, headers: { 'cache-control': 'no-store' } });
  }
  return next();
}
