# ddns-proxy

Token-authenticated DDNS proxy service.

## Purpose

`ddns-proxy` receives a client token and an IP, then updates a configured DNS record at a DNS provider.

Use case:
- edge nodes store only a client token
- DNS provider credentials are stored only on the proxy service

## API

### `POST /update`

Headers:
- `Authorization: Bearer <client-token>`

JSON body:
- `ip` (optional string)

If `ip` is omitted, service uses caller IP.
When trusted proxies are configured, forwarded headers are honored only for trusted proxy CIDRs.

Response:
- JSON object: `status`, `message`, optional `client`

## Config

Use one YAML file.

- `server.listen_addr`
- `server.trusted_proxy_cidrs`
- `server.read_timeout`
- `server.write_timeout`
- `clients[]`
: each client maps token auth to one record update

Token fields:
- `token` (raw)
- `token_hash` (bcrypt or `sha256:<hex>`)

Provider fields:
- `provider` (currently implemented: `cloudflare`)
- `record`
- `credentials`

See `config.example.yaml`.

## Run

```bash
go run ./cmd/ddns-proxy -config config.example.yaml
```

## Run (Docker)

```bash
docker run --rm -p 8080:8080 \
  -v "$(pwd)/config.example.yaml:/config.yaml:ro" \
  ghcr.io/ikarpovich/ddns-proxy:latest \
  -config /config.yaml
```

## Run (Helm)

Chart path:
- `charts/ddns-proxy`

Create a values file with runtime config:

```yaml
image:
  repository: ghcr.io/ikarpovich/ddns-proxy
  tag: v0.1.1

config:
  server:
    listen_addr: ":8080"
    trusted_proxy_cidrs: []
    read_timeout: 10s
    write_timeout: 15s
  clients:
    - name: node1
      token: replace-me
      provider: cloudflare
      record:
        domain: example.com
        sub_domain: home
      credentials:
        secret: replace-me
```

Install:

```bash
helm upgrade --install ddns-proxy ./charts/ddns-proxy \
  --namespace ddns-proxy \
  --create-namespace \
  -f values.yaml
```

Probe check:

```bash
kubectl -n ddns-proxy port-forward svc/ddns-proxy 8080:8080
curl -sS http://127.0.0.1:8080/healthz
curl -sS http://127.0.0.1:8080/readyz
```

## Test

```bash
go test ./...
```
