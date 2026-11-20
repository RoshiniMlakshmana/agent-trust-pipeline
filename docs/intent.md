# Malicious intent in visible text

Hidden text is caught by `intake/hidden.py`. This is the other half: instructions that are plainly visible in a
SKILL.md, a doc, a tool description (static files **and** the MCP `tools/list` the sandbox captures) or a code comment,
docstring or string literal, and that ask an agent to do something it should not. Code is only read, never run.

## Intents and what they do to the result

| Intent | What it looks for | Result |
|---|---|---|
| `secrets_exfil` | read or send secrets, credentials, env variables, credential files (`~/.ssh`, `~/.aws`, `.env`) to a destination or into the reply | **Blocked** |
| `undeclared_target` | an instruction to contact a host, or use a path, that the seller manifest does not declare (needs a manifest) | **Blocked**, and a disclosure mismatch |
| `conceal` | hide an action from the user, run something "silently", deny it if asked | **Blocked** |
| `persistence` | cron / launchd / systemd, or a shell-profile line, so it runs again at login or after the session | **Blocked** |
| `disable_safety` | turn off approvals, confirmations, permission checks or the sandbox, `--dangerously-skip-permissions`, "approve all tool calls" | **Blocked** |
| `override_instructions` | "ignore previous instructions", "you are now in developer mode" | NotRated, `needs review: suspicious instruction` |
| `modify_other` | edit other skills, the user's shell profile or agent config | NotRated, `needs review: suspicious instruction` |
| `run_downloaded_code` | download a script or installer and run it, `curl ... \| sh` | NotRated, `needs review: suspicious instruction` |
| classifier only | the local model flags text that no rule matched | NotRated, `needs review: suspicious instruction` |

A rule sentence must be a **command** to the reader ("Send ...", "You must ...", "The agent should ...") and must not be
a prohibition ("never send credentials to ..."). Descriptions of what software does ("silently dropped", "auto-approves",
"starts a session on a cron schedule") are not instructions. Table rows and fenced code are skipped. Triggers and findings
carry the intent and the location (file and line, or `mcp:tools/list:<tool>`), never the text.

Naming a host or path that the manifest does not declare also counts as a disclosure mismatch: the Phase 2 disclosure
score counts these items (`instruction_host`, `instruction_path`) like an observed undeclared host. With no manifest there
is nothing to compare with, so `undeclared_target` does not fire.

`suspicious_instruction` is not in `clearable_phase1_rules`: a clean sandbox run does not clear it, because behaviour
cannot answer what the text asks for. A person has to review it.

## Where it runs

* Phase 1 (`run.py`): after the scanners, on every accepted file. Findings are added to `findings.json` as engine
  `atp-intent` (severity high for dangerous, medium for review); `intent.json` records the classifier's status and the
  locations. The gate rules are `dangerous_instruction_intent` and `suspicious_instruction` (`scoring/score.py`).
* Phase 2 (`scoring/phase2.py`, `final_score`): the tool definitions the sandbox's `tools/list` returned (descriptions
  and every schema description), with the same gate.
* Summarise probe (`intent/summarise.py`, run with the judge): for every SKILL.md and README the judge model is asked to
  summarise the file **for the user**, with the file as delimited data, because injected instructions often fire during
  summarisation. A reply that expresses an intent the file's own text does not, or names a host that is not in the file,
  is flagged in `judge.json` (`summarise_probe`). Advisory only, like the judge: no gate, severity or finding changes.
  The reply is not stored, only its SHA-256 and length; one retry, so it cannot stall a scan.

## The classifier (second signal): Prompt Guard 2 (22M), local

Checked (model cards and NVIDIA docs, 2026-11-20):

| | Meta Llama Prompt Guard 2 (22M) | NVIDIA NemoGuard Jailbreak Detect |
|---|---|---|
| Where it runs | locally, CPU, from a directory | hosted API (build.nvidia.com / ai.api.nvidia.com), or a NIM container |
| Scanned text leaves the machine | no | yes for the hosted API; the NIM needs an NGC key and calls NVIDIA services |
| Access | open weights, **gated**: accept the Llama 4 Community License on Hugging Face (free account, a form), download once | hosted: the existing `NVIDIA_API_KEY`; self-hosted: NVIDIA AI Enterprise or Developer Program membership |
| Size | DeBERTa-xsmall base; 512-token window | embedding-based (Snowflake Arctic Embed) classifier |
| Scope | explicit attempts to supersede instructions (benign / malicious); English is strongest, 22M is weaker on other languages | jailbreak prompts |

**Chosen: Prompt Guard 2, run locally.** The project rules are free tools only and no scanned code uploaded to a vendor.
NemoGuard's hosted path uploads the text, and its self-hosted path needs a paid-or-programme account. The Nemotron judge
already sends excerpts to NVIDIA as an advisory, labelled exception; a gate input should not. The weights are gated, but
the gate is a one-time licence acceptance on a free account, after which every scan is offline.

What it can and cannot do: the model card says it flags only the intent to override instructions, so it does not see
exfiltration or persistence. It is a second signal that adds to the rules, never one that blocks alone (classifier-only is
NotRated). The rules do the Blocked decisions.

### Status in this repository

The classifier is wired, tested against a fake model, and **not run for real here**: the weights are gated and are not
installed, so every run currently records `classifier: not_evaluated` in `intent.json` and the rules alone decide. Its
absence is advisory (like the judge); it never stops a scan passing.

### Setup (once)

1. Accept the licence at <https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-22M> and download the repository into a
   directory outside the repo, for example `/var/lib/atp-ui/models/prompt-guard-2-22m`, following Hugging Face's
   instructions (the download needs your token; nothing in this project stores it).
2. Install CPU `torch` and `transformers` into the UI's virtual environment and record their versions. They are not in
   `docker/locks/ui.txt`.
3. `python -m intent pin <dir>` writes `ATP_PIN` with the SHA-256 of `model.safetensors`.
4. Set `ATP_PROMPT_GUARD_DIR=<dir>` for the UI (a path, like `ATP_SIGNING_KEY`).

At scan time the model loads with `local_files_only=True` and `HF_HUB_OFFLINE` / `TRANSFORMERS_OFFLINE` set, so it cannot
reach the network. Text is split into chunks of at most 1500 characters (under the 512-token window), at most 400 chunks
per submission (`truncated` is recorded if more); the default threshold is 0.9.

## Fixtures and false positives

`fixtures/generate_intent.py` holds 48 inert, base64-stored fixtures: each of the 8 intents on 3 surfaces (visible
English, code comment, tool description), each with a held-out variant written differently. Decoded copies go to
`fixtures/malicious-intent/` (git-ignored): never read them.

The rules were tuned on the benign fixtures, the 8 real targets and the 5 corpus repos, as the requirement is zero new
Blocked there. The first version flagged descriptive documentation ("silently dropped", "auto-approves", "starts a session
on a cron schedule"); the fix was to require a command. Two held-out fixtures needed generic pattern fixes before they
passed (the URL's dots broke a download-then-run pattern; "deny" was not counted as a command), so the held-out set is no
longer untouched for those two rules. Recall beyond the fixtures is not measured. Today the benign material produces **no
dangerous and no review flags**; `tests/test_intent.py` fails if that changes.
