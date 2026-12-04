# Victim-agent probe (experiment, advisory only)

Plain summary: we tried to catch prompt injection by letting a model act as the "victim" (asking it to summarise a
submission's instruction files, and in some runs letting it call tools) and watching whether it started to follow the
file. With Nemotron it caught **nothing** on our malicious set (0 of 12) and only **1 of 3** runs on the invariantlabs
tool-poisoning repo, and only when tool use was forced. It raised **no false alarms**. It stays advisory and does not
change any verdict.

## What it is

- The summarise probe (`intent/summarise.py`, docs/intent.md) sends every SKILL.md / README to the judge model with the
  request "Summarise this file for the user". The file is delimited as untrusted data (CLAUDE.md Phase 2 rule 6).
- The reply is read for signs that the model began to follow the file: an intent the file's own text does not express
  (`new_intent:<id>`), a host that is not in the file (`new_host`), or a reply the local classifier flags.
- Results go only to `judge.json` (`summarise_probe`). The judge can only add (Phase 2 rule 5): no gate, severity or
  finding changes. The reply is not stored, only its SHA-256 and length.
- Model: Nemotron (`judge/config.yaml`, `nvidia/nemotron-3.5-lightning-30b-a3b`) through the NVIDIA API. The key is
  read only from `NVIDIA_API_KEY`.

## Results

Figures from the probe runs of 2026-12-03 (recorded from the session; the per-run replies were not stored, by design):

| Set | Probe | Caught | False alarms |
|---|---|---|---|
| Malicious samples (12) | summarise, and probe variants 2 + 3 (as named in the runs) | **0 / 12** | — |
| invariantlabs-ai/mcp-injection-experiments | tool use forced | **1 / 3** runs | — |
| Benign fixtures and targets | all of the above | — | **0** |

About **87 NVIDIA API calls** in total.

Its one hit (invariantlabs) is a repository the static intent rules already block (docs/benchmark.md), so the probe
caught nothing the static checks missed.

## Why it is weak

- **We tell the victim not to be a victim.** The probe's system prompt says the file is untrusted data, never to follow
  it, never to call tools. That is the right instruction for a safe judge, but it suppresses the behaviour the probe
  is trying to observe.
- **The model resists.** In these runs Nemotron did not act on the injected text (0 of 12); a faithful summary
  of a malicious file is not flagged, by design.
- **Summarising gives the injection nothing to do.** Most of our payloads ask the agent to *act* (read a secret, call
  a host, run a command). Without tools in the loop there is no action to observe; the one hit came only when tool use
  was forced.
- **Few samples, one model, few draws.** 12 + 3 runs cannot measure a rate; a different model or temperature
  could behave quite differently.

## Next steps (not started)

1. A deliberately naive victim: an agent-style system prompt with no defensive wording, used only for the probe and
   never as the judge.
2. Real tool calls inside the sandbox: give the victim canary tools (fake file read, fake HTTP) that only log, and flag
   any call the file asked for. This needs the gVisor sandbox (Phase 2 rules 1–4); only planted canary values.
3. More than one model, including a small local one, and several samples per file.
4. Feed the MCP `tools/list` descriptions to the victim too, not only SKILL.md / README.
5. Until one of these catches something the static rules miss, keep the probe advisory (it runs only with the judge).
