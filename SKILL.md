---
name: login-google-seguro
description: Padrão obrigatório de autenticação "Entrar com o Google" (OIDC) para todo site ou sistema web do usuário. Use sempre que um projeto precisar de login, área restrita, usuários, painel administrativo ou proteção de páginas/API, mesmo que o pedido não cite Google nem segurança, e ao revisar autenticação existente.
---

# Login com o Google seguro (padrão de todos os sites)

Todo site ou sistema com área restrita usa este padrão desde o início. Não use senha própria, links mágicos ou um
login "provisório" no lugar dele. Um proxy de identidade (como Cloudflare Access) só vale como camada extra, nunca como
substituto. O código de referência, já usado em produção, está em `referencia/` (Cloudflare Pages Functions + D1);
adapte para a plataforma do projeto mantendo todas as regras abaixo.

## Regras obrigatórias

### 1. URLs de redirecionamento exatas
- Cadastre no Google Cloud (cliente OAuth) só a URL exata de produção, ex.: `https://dominio.com.br/api/auth/google/retorno`.
  Nada de coringas, `*.pages.dev`, `*.vercel.app`, `www` duplicado, `http` ou caminhos genéricos.
- A URL de retorno vem da configuração do servidor (`AUTH_ORIGEM` + caminho fixo), nunca do Host da requisição.
- Ambientes de preview/homologação não têm o login configurado (ou têm um cliente OAuth próprio, restrito ao projeto).
- O início do login só acontece na origem oficial: qualquer outro host é redirecionado para ela antes de criar o state.
- Se o domínio chega ao servidor por um proxy/Worker (request.url com outro host), a origem pública só pode vir de
  X-Forwarded-Host quando a requisição comprovadamente vem do proxy da própria zona (ex.: `CF-Worker` = zona oficial).
- Depois do deploy, teste no endpoint de autorização do Google que só a URL exata é aceita e as variações são recusadas
  (`redirect_uri_mismatch`).

### 2. Token validado no backend; identidade pelo `sub`
- Fluxo: `response_type=id_token`, `response_mode=form_post`, `state` aleatório ligado a um cookie `__Host-` do navegador
  e guardado no banco (hash, uso único, 10 min), `nonce` aleatório guardado no servidor.
- O `state` é consumido numa única operação atômica (`DELETE … WHERE id_hash = ? AND expira_em > ? RETURNING nonce, volta`):
  nunca ler e apagar em passos separados, senão duas requisições paralelas com o mesmo state passam as duas.
- O servidor valida o ID Token: só RS256 com `kid` conhecido do JWKS oficial (`https://www.googleapis.com/oauth2/v3/certs`,
  com cache e nova busca quando o kid é desconhecido), assinatura, `iss` (`https://accounts.google.com` ou
  `accounts.google.com`), `aud` = client id (e `azp` quando presente), `exp` e `iat` com folga de 60 s, `nonce`, `sub`.
- Nunca use nome, e-mail ou id vindos do frontend; só as claims do token validado.
- Chave primária da identidade: tabela `identidades(provedor, sub)`. O e-mail é só contato (atualizado apenas quando
  `email_verified` é verdadeiro). E-mail trocado no Google continua na mesma conta; outro `sub` com o mesmo e-mail
  (e-mail reciclado) NÃO entra numa conta já vinculada.

### 3. Vinculação sem pré-sequestro
- Só vincula a uma conta local se `email_verified === true` no Google e a conta local existir e estiver ativa
  (cadastro feito por administrador; nunca criar conta automaticamente, salvo pedido explícito).
- `email_verified` só comprova a posse ATUAL da caixa no Gmail (`@gmail.com`/`@googlemail.com`) e no Google Workspace
  (claim `hd` igual ao domínio do e-mail). Nos outros casos ele pode refletir uma verificação antiga
  ([documentação do Google](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token)): a primeira
  vinculação fica pendente até a pessoa digitar um código de 6 dígitos enviado ao e-mail (uso único, 10 min,
  5 tentativas, reenvio limitado, só o hash no banco, consumo atômico). Enquanto está pendente, a conta local não muda.
  Sem envio de e-mail configurado, recusar a vinculação (falha fechada).
- Se o e-mail da conta local nunca foi confirmado (convite digitado por terceiros conta como não confirmado):
  apagar a senha local (`senha_hash = NULL`), marcar como verificado e encerrar TODAS as sessões ativas dessa conta,
  tudo na mesma transação da criação do vínculo, com registro em auditoria.
- Desvincular (administrador) apaga a identidade, volta `email_verificado = 0` e derruba as sessões.
- O projeto não tem login por senha local; se um dia tiver, a primeira vinculação de uma conta local já confirmada
  também deve exigir a reautenticação local antes de alterar credenciais ou sessões.

### 4. Modo de ativação (`AUTH_MODO`)
- O login Google só funciona com `AUTH_MODO=google`. Desligado: `entrar`, `retorno` e `confirmar` respondem 503
  (nenhuma sessão nova), as sessões do Google deixam de valer e entra a proteção anterior do projeto
  (`autenticarAnterior` em `acesso.js`, que por padrão recusa todos). Serve para a migração e para voltar atrás.

## Sessões e o resto da proteção
- Sessão própria: token aleatório de 256 bits no cookie `__Host-…; Secure; HttpOnly; SameSite=Lax`; no banco só o
  SHA-256. Validade de 12 h; vale apenas com usuário ativo e identidade ainda vinculada.
- Escritas (POST/PUT/DELETE) exigem `Origin` igual à origem oficial fixa.
- `volta` (para onde voltar após o login) aceita só caminho relativo (`/…`, sem `//`, `/\` ou caracteres de controle).
- Middleware de raiz bloqueia caminhos codificados (`%2F`, `%66…`) que apontem para áreas protegidas: sem isso,
  `/area%2F` escapa do middleware e o servidor entrega o arquivo estático.
- Páginas e API protegidas: cabeçalhos `cache-control: no-store`, `X-Frame-Options: DENY`, CSP nas páginas de login.
- Sair: POST que apaga a sessão no banco e o cookie.
- Backup nunca exporta `senha_hash`; restaurar usuários/identidades apaga todas as sessões.
- Segredos (client secret, tokens) só em variáveis secretas do servidor, nunca no repositório nem no chat. Este fluxo
  com id_token + form_post não precisa de client secret.

## Testes obrigatórios (ver `referencia/tests/auth.test.js`)
Rodam sem rede, com chaves RSA geradas no teste e SQLite em memória (`referencia/tests/apoio/d1.js`). Precisam cobrir:
token válido; assinatura adulterada; outra chave; `alg` none/HS256; kid desconhecido; iss/aud/azp errados; expirado;
iat no futuro; nonce trocado; sem sub; state de outro navegador, reutilizado ou de outra origem; e-mail enviado pelo
navegador ignorado; mesmo sub com e-mail novo; sub novo com e-mail já vinculado; e-mail não verificado; conta local não
confirmada perde senha e sessões; vinculação atômica; desvincular; sessão expirada/conta desativada; Origin nas escritas;
caminhos codificados; e-mail fora do Gmail/Workspace fica pendente sem alterar a conta; código certo, errado (5
tentativas), vencido, reutilizado e sem Origin; sem envio de e-mail → recusa; state e código enviados em paralelo
criam no máximo uma sessão (banco de teste com latência); modo desligado.

## Implantação (ordem segura)
1. Implementar e testar com o login antigo ainda ativo; publicar com o modo novo desligado (ex.: `AUTH_MODO` vazio).
2. Configurar `GOOGLE_CLIENT_ID` e `AUTH_ORIGEM` (texto simples) em produção; nada no preview.
3. Pedir ao usuário para cadastrar a URL exata no Google Cloud Console (ele faz no navegador; não pedir senhas).
4. Verificar no Google que a URL exata é aceita e as variações recusadas.
5. Com aprovação explícita do usuário: ligar o modo Google e só então retirar a proteção antiga (guardando backup dela).
6. Conferir em produção: páginas protegidas redirecionam ao login, API sem sessão responde 401, caminhos codificados
   dão 404, e o primeiro login vincula a conta (auditoria `vincular_google`).

## Arquivos de referência (Cloudflare Pages Functions + D1; testes com `npm test`, Node 22.5+)
- `referencia/schema.sql` (e `functions/_lib/schema.js`, gerado dele): `usuarios`, `identidades`, `sessoes`,
  `oauth_estados`, `vinculos_pendentes`, `auditoria`.
- `referencia/functions/_lib/google.js`: configuração, origem pública, validação do ID Token, utilitários.
- `referencia/functions/_lib/sessao.js`: cookies `__Host-` e sessões (só o hash no banco).
- `referencia/functions/_lib/identidade.js`: conta pelo `sub`, vinculação sem pré-sequestro e confirmação por código.
- `referencia/functions/_lib/email.js`: envio do código (Cloudflare Email Service, binding `EMAIL`).
- `referencia/functions/_lib/acesso.js`, `usuarios.js`, `db.js`, `pagina.js`: sessão → usuário, papéis, banco, páginas.
- `referencia/functions/api/auth/google/entrar.js`, `retorno.js` e `confirmar.js`, `api/auth/sair.js`: login,
  confirmação por código e saída.
- `referencia/functions/_middleware.js`: bloqueio de caminhos codificados para áreas protegidas.
- `referencia/functions/app/_middleware.js` e `api/app/_middleware.js`: proteção das páginas e da API
  (`/app` e `/api/app` são exemplos; troque pelos caminhos do projeto e atualize `PROTEGIDOS`).
- `referencia/tests/auth.test.js` e `tests/apoio/d1.js`: os testes de segurança, sem rede.

Variáveis: `GOOGLE_CLIENT_ID`, `AUTH_ORIGEM` (ex.: `https://seusite.com.br`), `AUTH_MODO` (`google` para ligar),
`ADMINS_INICIAIS` (e-mails separados por vírgula, só para a primeira instalação; guarde como variável do servidor, nunca
no repositório) e, para e-mails fora do Gmail/Workspace, o binding `EMAIL` (send_email) com `EMAIL_REMETENTE`
(endereço de um domínio habilitado para envio) e, opcionalmente, `EMAIL_NOME`. Segredos locais ficam em `.dev.vars`,
que o `.gitignore` já exclui.
