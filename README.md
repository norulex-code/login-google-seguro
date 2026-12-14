# login-google-seguro

Skill para o [Claude](https://claude.ai) que torna padrão, em qualquer site ou sistema web, o login
**"Entrar com o Google" validado no servidor**. Traz código de referência (Cloudflare Pages Functions + D1)
e testes automatizados de segurança.

## O que a skill garante

1. **Redirect URI exata**: só a URL de produção cadastrada no Google, sem coringas de plataformas de hospedagem
   (`*.pages.dev`, `*.vercel.app` etc.). A URL vem da configuração do servidor, nunca do Host da requisição.
   Previews não têm login, ou usam um cliente OAuth próprio restrito ao projeto.
2. **ID Token validado no backend**: assinatura RS256 com as chaves públicas do Google, `iss`, `aud`/`azp`,
   `exp`/`iat`, `nonce` e `state` de uso único preso ao navegador. Nada enviado pelo frontend (e-mail, id) é usado
   como identidade. A conta é identificada pelo `sub` do Google; o e-mail é só contato.
3. **Sem pré-sequestro na vinculação**: só junta com uma conta local se o e-mail estiver verificado no Google e a
   conta existir. Se o e-mail local nunca foi confirmado, apaga a senha local e encerra todas as sessões antes de
   vincular, na mesma transação.

Além disso: sessões com cookie `__Host-` HttpOnly e só o hash no banco, `Origin` obrigatório em escritas,
redirecionamento pós-login só para caminhos relativos e bloqueio de caminhos codificados (`/app%2F`) que
escapariam do middleware.

## Instalar no Claude

1. Baixe o [`dist/login-google-seguro.zip`](dist/login-google-seguro.zip) (botão de download na página do arquivo).
2. No claude.ai: **Configurações → Capacidades → Skills → Enviar skill** e escolha o arquivo.

A skill passa a ser usada sempre que um projeto precisar de login, área restrita ou proteção de páginas e API.
No Claude Code também dá para copiar esta pasta para `~/.claude/skills/login-google-seguro/`.

## Usar o código de referência

```
referencia/
  schema.sql                       tabelas usuarios, identidades, sessoes, oauth_estados, auditoria
  functions/_middleware.js         bloqueio de caminhos codificados
  functions/_lib/                  google.js, sessao.js, identidade.js, acesso.js, usuarios.js, db.js, pagina.js
  functions/api/auth/google/       entrar.js (inicia o login) e retorno.js (recebe o form_post do Google)
  functions/api/auth/sair.js       encerra a sessão
  functions/app/_middleware.js     protege as páginas de /app
  functions/api/app/_middleware.js protege a API de /api/app
  tests/                           testes de segurança (sem rede)
```

Variáveis do servidor: `GOOGLE_CLIENT_ID`, `AUTH_ORIGEM` (ex.: `https://seusite.com.br`) e, só na primeira
instalação, `ADMINS_INICIAIS` (e-mails separados por vírgula). No Google Cloud Console, cadastre como URI de
redirecionamento autorizado exatamente `AUTH_ORIGEM + /api/auth/google/retorno`. O fluxo usa
`response_type=id_token` + `form_post` e não precisa de client secret.

## Testes

```bash
npm test
```

Requer Node.js 22.5 ou mais novo (usa `node:sqlite`). Cobre token adulterado, `alg` none/HS256, chave
desconhecida, emissor/audiência/azp errados, expiração, nonce e state inválidos, e-mail forjado pelo navegador,
e-mail reciclado, e-mail não verificado, limpeza de credenciais na vinculação, vinculação atômica, sessões,
CSRF e caminhos codificados.

## Licença

[MIT](LICENSE)
