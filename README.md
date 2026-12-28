# login-google-seguro

Skill para o [Claude](https://claude.ai) que torna padrão, em qualquer site ou sistema web, o login
**"Entrar com o Google" validado no servidor**. Traz código de referência (Cloudflare Pages Functions + D1)
e testes automatizados de segurança.

## O que a skill garante

1. **Redirect URI exata**: só a URL de produção cadastrada no Google, sem coringas de plataformas de hospedagem
   (`*.pages.dev`, `*.vercel.app` etc.). A URL vem da configuração do servidor, nunca do Host da requisição.
   Previews não têm login, ou usam um cliente OAuth próprio restrito ao projeto.
2. **ID Token validado no backend**: assinatura RS256 com as chaves públicas do Google, `iss`, `aud`/`azp`,
   `exp`/`iat`, `nonce` e `state` de uso único (consumido de forma atômica) preso ao navegador. Nada enviado pelo
   frontend (e-mail, id) é usado como identidade. A conta é identificada pelo `sub` do Google; o e-mail é só contato.
3. **Sem pré-sequestro na vinculação**: só junta com uma conta local se o e-mail estiver verificado no Google e a
   conta existir. Fora do Gmail e do Google Workspace, onde `email_verified` pode ser antigo, a primeira vinculação
   exige um código de uso único enviado ao e-mail, e a conta não muda até ele ser confirmado. Se o e-mail local nunca
   foi confirmado, apaga a senha local e encerra todas as sessões antes de vincular, na mesma transação.
4. **Modo de ativação**: `AUTH_MODO=google` liga o login; desligado, nenhuma sessão nova é criada pelo Google e a
   proteção anterior continua valendo.

Além disso: sessões com cookie `__Host-` HttpOnly e só o hash no banco, `Origin` obrigatório em escritas,
redirecionamento pós-login só para caminhos relativos e bloqueio de caminhos codificados (`/app%2F`) que
escapariam do middleware.

## Instalar no Claude

### Pelo pacote da Release (claude.ai)

1. Na [página de Releases](https://github.com/norulex-code/login-google-seguro/releases), baixe
   `login-google-seguro.zip` e `SHA256SUMS` da versão escolhida para a mesma pasta.
2. Confira os bytes e a procedência (o pacote é gerado pelo GitHub Actions a partir do commit da tag, depois dos
   testes e da varredura de segredos):

   ```sh
   sha256sum -c SHA256SUMS
   gh attestation verify login-google-seguro.zip -R norulex-code/login-google-seguro
   ```

3. No claude.ai: **Configurações → Capacidades → Skills → Enviar skill** e escolha o ZIP.

### Pelo Git (Claude Code)

```sh
git clone https://github.com/norulex-code/login-google-seguro
cd login-google-seguro
git checkout <SHA completo do commit revisado>   # fixe a revisão que você conferiu
npm test                                         # Node.js 22.5+
```

Leia o `SKILL.md` e os arquivos que serão instalados. Depois escolha o alcance:

- **Só em um projeto**: copie a pasta para `<projeto>/.claude/skills/login-google-seguro/`. A skill vale apenas ali.
- **Em todos os projetos**: copie para `~/.claude/skills/login-google-seguro/`. A descrição da skill pede que ela seja
  usada sempre que um projeto precisar de login; prefira o alcance por projeto se não quiser essa política geral.

Copie só `SKILL.md`, `README.md`, `LICENSE`, `package.json` e `referencia/` (o mesmo conteúdo do ZIP).

## Usar o código de referência

```
referencia/
  schema.sql                       usuarios, identidades, sessoes, oauth_estados, vinculos_pendentes, auditoria
  functions/_middleware.js         bloqueio de caminhos codificados
  functions/_lib/                  google.js, sessao.js, identidade.js, email.js, acesso.js, usuarios.js, db.js, pagina.js
  functions/api/auth/google/       entrar.js (inicia o login), retorno.js (recebe o form_post do Google),
                                   confirmar.js (código por e-mail na primeira vinculação fora do Gmail/Workspace)
  functions/api/auth/sair.js       encerra a sessão
  functions/app/_middleware.js     protege as páginas de /app
  functions/api/app/_middleware.js protege a API de /api/app
  tests/                           testes de segurança (sem rede)
```

Variáveis do servidor:

| Variável | Uso |
|---|---|
| `GOOGLE_CLIENT_ID` | ID do cliente OAuth (público) |
| `AUTH_ORIGEM` | origem exata, ex.: `https://seusite.com.br` |
| `AUTH_MODO` | `google` liga o login; vazio mantém a proteção anterior (`autenticarAnterior` em `acesso.js`) |
| `ADMINS_INICIAIS` | e-mails dos primeiros administradores, separados por vírgula (só na instalação) |
| `EMAIL` + `EMAIL_REMETENTE` | binding `send_email` do Cloudflare Email Service e remetente, para o código de confirmação; sem eles, e-mails fora do Gmail/Workspace não são vinculados |

No Google Cloud Console, cadastre como URI de redirecionamento autorizado exatamente
`AUTH_ORIGEM + /api/auth/google/retorno`. O fluxo usa `response_type=id_token` + `form_post` e não precisa de client
secret. Segredos locais ficam em `.dev.vars`, que o `.gitignore` exclui.

## Testes

```bash
npm test
```

Requer Node.js 22.5 ou mais novo (usa `node:sqlite`). Cobre token adulterado, `alg` none/HS256, chave
desconhecida, emissor/audiência/azp errados, expiração, nonce e state inválidos, e-mail forjado pelo navegador,
e-mail reciclado, e-mail não verificado, confirmação por código (certo, errado, vencido, reutilizado), limpeza de
credenciais na vinculação, vinculação atômica, concorrência no state e no código (banco de teste com latência),
modo desligado, sessões, CSRF e caminhos codificados.

## Publicar uma versão (mantenedores)

O ZIP não fica no Git. Para publicar, use um dos dois caminhos:

- **Pelo GitHub**: Actions → **Publicar skill** → **Run workflow** (branch `main`) e informe a versão, ex.: `v1.1.0`.
  A tag é criada no commit testado.
- **Pelo terminal**: envie uma tag de versão.

  ```sh
  git tag -a v1.1.0 -m "v1.1.0"
  git push origin v1.1.0
  ```

O workflow `Publicar skill` roda os testes, gera o ZIP com `git archive` a partir do commit da tag, confere o
conteúdo contra o commit, procura segredos com o Gitleaks e só então cria a Release com o ZIP, o `SHA256SUMS` e a
atestação de procedência. Se algum passo falhar, nada é publicado. Recomenda-se uma regra de proteção de tags
(Settings → Rules) para que só mantenedores criem tags `v*`.

## Licença

[Licença proprietária Norulex](LICENSE): uso exclusivo de Norulex. É proibido copiar, distribuir, modificar ou criar obras derivadas sem autorização por escrito.
