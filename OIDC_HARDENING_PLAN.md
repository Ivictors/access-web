# Plano de conclusão do fluxo OIDC

## Escopo e ordem

1. Corrigir a sintaxe do utilitário local `tools/hash-password.php` e confirmar `php -l`.
2. Encerrar callbacks OIDC inválidos com status 400 ou 503 e uma resposta curta, com mensagem escapada e sem renderizar a página administrativa.
3. Validar esquema, host, porta e caminho do endpoint de logout antes do redirecionamento. Rejeitar caracteres de controle e manter o retorno local `/` em caso de falha.
4. Configurar `ACCESS_OIDC_POST_LOGOUT_REDIRECT_URI` explicitamente. Exigir a mesma origem do callback e registrar o valor exato no client `access-web` do Keycloak. O overlay local usa `http://localhost:8000/`, já cadastrado no realm.
5. Cobrir cancelamento, state inválido, falha de conclusão, URL de logout confiável e URLs hostis com testes; executar lint e testes HTTP/OIDC.
6. Revisar os diffs, integrar primeiro `access-web` e depois `access-infra`, e verificar o fluxo OIDC completo com a stack local.

## Critérios de aceite

- Callback rejeitado devolve 400 ou 503, consome o state e exibe somente mensagem escapada e link de retorno.
- Logout sempre encerra a sessão local; usa o endpoint do issuer somente quando a URL é confiável.
- O parâmetro `post_logout_redirect_uri` é idêntico ao valor configurado no overlay e no realm.
- Os testes OIDC, HTTP e lint passam; o smoke da stack confirma login e logout SSO.

## Verificação em 2026-12-06

Lint PHP, testes `OidcClientTest.php`, `OidcHttpFlowTest.php`, `LoginThrottleTest.php` e `http_flow_test.py` passaram. O smoke `scripts/check-oidc.py` passou com os checkouts atuais e confirmou login, validação de JWT, acesso administrativo, evento de dispositivo e logout SSO. Os contêineres de teste foram parados sem remover os volumes.
