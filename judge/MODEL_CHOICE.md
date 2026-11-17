# Judge model choice (P2-2, 2026-11-17)

**Chosen:** `nvidia/nemotron-3.5-lightning-30b-a3b` (set in `judge/config.yaml`).

## How it was chosen

Checked against the live model list, not guessed: `GET https://integrate.api.nvidia.com/v1/models`
on 2026-11-17 returned 32 models. The Nemotron chat models in it:

| Model id | Notes |
|---|---|
| `nvidia/nemotron-3.5-lightning-30b-a3b` | **chosen** — current 3.5 generation, MoE with ~3B active parameters |
| `nvidia/nemotron-3-ultra-550b-a55b` | largest; much slower per request on the shared free endpoint |
| `nvidia/nemotron-3.5-super-vl-120b-a12b` | vision-language; we send text only |
| `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning` | multimodal "omni", reasoning-first |
| `nvidia/nemotron-3.5-bolt-e4b` | small edge model |
| `nvidia/llama-3.1-nemotron-safety-guard-8b-v3`, `nvidia/nemotron-3.5-content-safety` | safety classifiers, not general judges |
| `nvidia/nemotron-3*-embed-*` | embedding models |

## Why Lightning 30B-A3B

- **Long context:** NVIDIA's model card gives up to 1M tokens. The judge sends findings, the
  manifest and size-limited file excerpts, which fit easily.
- **JSON output (updated):** on 2026-11-17 the hosted endpoint was probed: `response_format`
  with `type: json_schema` is accepted and enforced for this model; `nvext.guided_json` is
  rejected (HTTP 400 "unknown field"). The client now sends `response_format` (config
  `structured_output: json_schema`), still validates locally and repairs once.
- **JSON output (original note):** the model card lists structured outputs among its fine-tuning and RL
  targets. NVIDIA's API reference for this model documents no `response_format` /
  `guided_json` parameter, so we do **not** rely on server-side enforcement. Instead
  every response is validated against `schemas/judge_verdict.schema.json`, retried once,
  and otherwise recorded as "not evaluated".
- **Reasoning off:** the API takes `chat_template_kwargs: {"enable_thinking": false}`, so the
  answer is just the JSON. Any stray `<think>` block or code fence is stripped before parsing.
- **Rate limits:** about 3B active parameters means short latency, so it stays
  comfortably inside the free tier at 20 requests/minute. Ultra 550B would be slower and
  is better kept for later comparison.
- **Free:** it's on the build.nvidia.com free API tier, and the weights are open.

Request limits from the API reference: `temperature` must be in (0, 1] (we use 0.1),
`max_tokens` ≤ 32768 (we use 4096), default `seed` 42.

## Optional second judge

`llama3.1:8b` via local Ollama (already installed on the dev machine). It is off by default
(`ollama.enabled: false`), only talks to 127.0.0.1, and uses Ollama's `format` (a JSON schema)
to constrain the output. Same client interface and record shape.

Sources: build.nvidia.com model cards and docs.api.nvidia.com API reference for
`nemotron-3.5-lightning-30b-a3b`; `/v1/models` listing as above.
