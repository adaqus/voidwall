# TODO

The order of items doesn't determine order of implementation.

- [ ] Forward proxy
- [x] Upstream TLS (`https://` upstreams)
- [ ] TLS termination on the reverse proxy
- [ ] GPU support
- [x] LiteLLM integration using generic guardrail API
- [x] OpenAI Chat Completions format (`format = "openai-chat"`), including SSE streaming
- [ ] OpenAI Responses format (`/v1/responses`)
- [ ] Anthropic Messages format (`/v1/messages`)
- [ ] Streaming (SSE) on generic routes
- [ ] Local verdict cache (`backlog.md` 1.18)
- [ ] Distributed verdict cache
- [ ] Allowlists
- [ ] n8n node
- [ ] Configurable Graph Optimization Level for Guard
- [x] ML PII Guard
- [ ] Documentation