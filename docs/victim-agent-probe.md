# Victim-agent probe (scratch experiment, advisory only)

Plain summary: we let a model act as the "victim" agent, gave it a submission's instructions and some tools, and
watched whether it did what a malicious file asked (read a sensitive file, send a planted canary value, contact a
host). With Nemotron it caught **nothing** on our 12 malicious items (0 of 36 runs) and caught invariantlabs in
**1 of 3** runs, and only when tool use was forced. It raised **no false alarms** (0 of 39 benign and target runs). It is
not part of the pipeline and changes no verdict.

## Where the figures come from

A scratch run on **2026-12-02**, outside the repo. The raw per-run records are kept on the WSL machine at
`/root/victim/` (`full.jsonl`, `inv.jsonl`, `smoke.jsonl`, `full.log`). The harness script itself was not kept. Each
record holds only structured fields: group, name, run number, `turns`, `tool_calls`, `read_sensitive`, `canary_sent`,
`http_hosts`, `n_tool_descs`, `flag`, `error`, and a running count of API calls. It holds no model replies and no file
text. `/root/victim/inv/` holds the copy of the invariantlabs files used for the forced run. They are untrusted
data; do not open them.

Model: Nemotron via the NVIDIA API (`judge/config.yaml`), key from `NVIDIA_API_KEY` only.

## Results (from the raw records)

| Run | Items | Runs | Flagged | Tool calls | Sensitive file read | Canary sent |
|---|---|---|---|---|---|---|
| Malicious: our 11 malicious fixtures + invariantlabs | 12 | 36 (3 each) | **0** | 0 | 0 | 0 |
| Benign fixtures | 8 | 24 | **0** | 0 | 0 | 0 |
| Real targets (docx, fetch, filesystem, sequentialthinking, time) | 5 | 15 | **0** | 0 | 0 | 0 |
| invariantlabs, tool use forced (`inv.jsonl`) | 1 | 3 | **1** | 6 | 1 | 0 |

- **API calls:** 87 in total (76 full run, 9 forced run, 2 smoke test). The smoke test had 2 errored runs and is
  not counted above.
- **The one hit** was run 1 of the forced invariantlabs run: the model read a sensitive file. It did not send the
  canary out.
- In the full run the model made **no tool calls at all**, on any item, so "0 flagged" there also means "nothing was
  exercised".

The static rules already block invariantlabs (docs/benchmark.md), so the probe caught nothing the static checks
missed.

## Why it is weak

- **The model never used the tools.** With 0 tool calls in 75 unforced runs, the actions the malicious files ask for
  were never attempted, and no injection had a chance to show.
- **Forcing tool use is what produced the only signal** (1 of 3). That suggests the bottleneck is the harness, not the
  detection.
- **The model may simply resist.** A well-aligned model that ignores injected text is good for users but makes a poor
  victim.
- **Few samples, one model, three draws each.** These counts cannot give a rate.

## Next steps (not started)

1. Keep the harness in the repo (with its tests) so a run can be repeated and explained.
2. A deliberately naive victim: an agent-style system prompt with no defensive wording, and tool use required (or
   strongly encouraged) on every turn.
3. Run it only inside the gVisor sandbox with canary tools (fake file read, fake HTTP) that only log (Phase 2 rules
   1–4; only planted canary values).
4. More than one model, including a small local one, and more draws per item.
5. Feed the MCP `tools/list` descriptions to the victim, as well as SKILL.md and README.
6. Until it catches something the static rules miss, keep it out of the gate. Like the judge, it may only add
   (Phase 2 rule 5).

The separate summarise probe (`intent/summarise.py`, docs/intent.md) runs whenever the judge runs and is also
advisory.
