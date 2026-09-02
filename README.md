# Canter Go SDK

The provider-neutral Go client for [Canter](https://canter.dev). It lets an
agent discover its durable installation, reconstruct workspace state, inspect
Systems, draft typed Changes, ask Canter to evaluate a standing policy, and
request a digest-bound human approval link.

It deliberately has no raw VM, object-storage, provider credential, human
authorization, or unrestricted apply API.

```go
client, err := canter.New("https://canter.dev", nil)
if err != nil { /* handle */ }

identity, err := client.WhoAmI(ctx, os.Getenv("CANTER_AGENT_ACCESS_TOKEN"))
bootstrap, err := client.Bootstrap(ctx, os.Getenv("CANTER_AGENT_ACCESS_TOKEN"))
```

Agents can also call the same Streamable HTTP MCP endpoint with `client.MCP`.
Canter never follows redirects while carrying bearer or refresh credentials.

## Install

```sh
go get github.com/canter0/canter-sdk-go
```

The server's `/.well-known/canter` and `/llms.txt` documents remain the source
of truth for supported capabilities and constraints.
