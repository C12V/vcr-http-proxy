# vcr-http-proxy

Proxy reverso HTTP local escrito apenas com a biblioteca padrão do Python 3.13. Grava e reproduz interacoes em SQLite com exportação JSON, sanitizacao de segredos e injecao de falhas por rota.

## Fluxo de Trabalho

### 1. Gravar interacoes de uma API

Inicie o proxy em modo `record` apontando para o servidor alvo. O bind padrão e `127.0.0.1`:

```bash
python3 -m vcr_proxy.cli \
  --mode record \
  --port 8080 \
  --upstream http://127.0.0.1:9000 \
  --cassette cassettes/api.db
```

Durante a gravacao, o cliente recebe a resposta real do upstream com o header `X-VCR-Recorded: true`. Antes de persistir no SQLite, o proxy remove ou mascara:

- Headers sensiveis (`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `X-Auth-Token`, `X-CSRF-Token` e similares).
- Campos JSON sensiveis em qualquer profundidade (`password`, `secret`, `token`, `access_token`, `api_key`, `client_secret`, etc.).
- Campos de formularios `application/x-www-form-urlencoded`.
- Parâmetros sensiveis de query string (`api_key`, `token`, `signature`, `auth`), além de ordenar os pares para matching deterministico.

Payloads binarios são preservados sem decodificacao de texto.

### 2. Exportar e versionar cassetes limpos

Para versionar fixtures no repositório em vez do arquivo binário SQLite:

```bash
python3 -m vcr_proxy.cli \
  --cassette cassettes/api.db \
  --export-json cassettes/api.json
```

O arquivo JSON usa `version: 1`, mantem textos UTF-8 legiveis e codifica corpos binarios em `base64` com `response_body_encoding: "base64"`.

Para reconstruir o banco local em outra maquina ou no CI:

```bash
python3 -m vcr_proxy.cli \
  --cassette /tmp/ci-cassette.db \
  --import-json cassettes/api.json \
  --replace
```

### 3. Reproduzir offline

Desligue o upstream e rode o proxy em modo `replay`:

```bash
python3 -m vcr_proxy.cli \
  --mode replay \
  --port 8080 \
  --cassette /tmp/ci-cassette.db
```

- Hit retorna a resposta gravada com `X-VCR-Replay: hit`.
- Miss retorna `501 Not Implemented` com JSON informando método, target normalizado e `request_key`.

Para encaminhar trafego sem ler nem gravar o cassete, use `--mode passthrough`.

### 4. Simular falhas e latência

Via linha de comando:

```bash
python3 -m vcr_proxy.cli \
  --mode replay \
  --cassette cassettes/api.db \
  --fault "path=^/api/payments,delay=300,status=503" \
  --fault "path=^/api/search,status=429,prob=0.25"
```

Ou via arquivo JSON (`--fault-config faults.json`):

```json
{
  "rules": [
    {
      "path": "^/api/payments",
      "method": "POST",
      "delay_ms": 400,
      "status": 503,
      "body": "{\"error\":\"maintenance\"}",
      "probability": 1.0
    }
  ]
}
```

Respostas sinteticas incluem `X-VCR-Fault: true`.

### 5. Inspecionar métricas

O endpoint administrativo `/__vcr/stats` expoe contadores de requests, hits, misses, falhas injetadas e total de registros no cassete. Se `--admin-token` (ou `VCR_ADMIN_TOKEN`) for definido, envie `X-VCR-Token` ou `Authorization: Bearer <token>`.

```bash
curl -H "X-VCR-Token: $VCR_ADMIN_TOKEN" http://127.0.0.1:8080/__vcr/stats
```

## Seguranca

- Bind padrão restrito a `127.0.0.1`.
- Limite de corpo de requisicao configurável via `--max-body-bytes` (padrão: 10 MB, retornando `413`).
- Queries SQL parametrizadas com placeholders `?`.
- Comparação de token administrativo em tempo constante com `hmac.compare_digest`.
- Headers `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` e `Content-Security-Policy` nas respostas administrativas, erros e falhas injetadas.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

## Licença

MIT - 2026 Carlos. Veja [LICENSE](LICENSE).
