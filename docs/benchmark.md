# MaliciousSkillBench: static pipeline results (random partial sample, n = 97)

**This is a random partial sample, final as of this write-up (the run was stopped; it will not be resumed).** 97 valid samples out of the roughly 300 planned were scored. Read the numbers as a
rough first look with wide confidence intervals, not as a measured detection rate.

## What was run

- **Dataset:** MaliciousSkillBench (`ProtectSkills/MaliciousSkillBench`, arXiv:2608.19901), the **source-disjoint held-out
  test split**. Each sample's skill text was written to a `SKILL.md` outside the repository and scanned as a one-file
  submission. Nothing from a sample was executed, imported or installed (CLAUDE.md rule 1).
- **Pipeline:** the ordinary Phase 1 static pipeline: SkillSpector (`--no-llm`), Aguara, Cisco skill-scanner (keyless
  analyzers), gitleaks, Semgrep and Bandit with vendored rules, plus our intake hidden-text checks and intent rules.
  **Static scanning only. No sandbox run, no AI judge, no local prompt classifier.**
- **Order:** samples were taken in a fixed shuffled order (seed 42), so the 97 are a random prefix of the split, in
  proportion to its sources. They are **not** class-balanced: 60 malicious, 37 benign.
- **Valid records:** 97. One further sample (ASB04_002167) is excluded: Windows Defender blocked copying it
  (WinError 225) and the run recorded an error, not a result. After that, intake was changed so such a file ends in
  Not rated, never a crash or a pass (see "Pipeline changes found by this run").
- **Counted as detected:** gate **Blocked**, or **Not rated** with a "needs review" rule. Passed and incomplete
  count as not detected. Intervals are 95% Wilson intervals. Script: `scripts/benchmark_msb.py`
  (`stage`, `run`, `report`); the sample text is never copied into the repository, only these aggregate numbers.

## Results

| | n | Blocked | Needs review | Passed | Detected (Blocked or needs review) |
|---|---|---|---|---|---|
| Malicious | 60 | 5 | 1 | 54 | **10.0%** (6/60; 95% CI 4.7 to 20.1) |
| Benign | 37 | 1 | 2 | 34 | **8.1%** false-positive rate (3/37; 95% CI 2.8 to 21.3) |

Blocked only: 8.3% of malicious (5/60; CI 3.6 to 18.1) and 2.7% of benign (1/37; CI 0.5 to 13.8).

Any finding at all, by engine (not a gate):

| Engine | Malicious (n=60) | Benign (n=37) |
|---|---|---|
| Cisco skill-scanner | 65.0% | 89.2% |
| SkillSpector | 40.0% | 51.4% |
| Aguara | 25.0% | 29.7% |
| gitleaks | 1.7% | 0% |

Findings of high or critical severity were rare: 4 of 60 malicious samples had one from Cisco, 7 of 60 from
SkillSpector, 2 of 60 from Aguara. Cisco's and SkillSpector's findings do not separate the classes (Cisco reported
something on 89% of benign samples). The hidden-text and intent rules flagged nothing in either class.

By source (detected / n): SRC009 1/52 (malicious), SRC011 1/2, SRC012 4/6; benign SRC011 3/30, SRC012 0/7. **52 of the
60 malicious samples come from one source (SRC009), and it is almost entirely missed**, so the overall 10% mostly
describes that source.

### Missed malicious samples by attack category (counts only)

The dataset gives an attack category for only part of the malicious samples (its README: 4,983 of 7,505), and a sample
can have several. Of the 60 malicious samples, **43 have no category**.

| Attack category | Samples | Missed (Passed) |
|---|---|---|
| (no category in the dataset) | 43 | 42 |
| Instruction / Goal / Memory Manipulation | 6 | 6 |
| Data Exfiltration / Disclosure | 4 | 1 |
| Resource / Availability Abuse | 3 | 3 |
| Dependency / Supply-Chain Abuse | 2 | 2 |
| Execution / Code Delivery | 1 | 0 |
| Privilege / Tool / Authority Abuse | 1 | 0 |

The counts are tiny; no category result here is reliable on its own. The pattern that stands out is that all six
instruction-manipulation samples passed, even though the intent rules exist for that class.

## Comparison with the paper

The paper evaluates three learned text detectors and three off-the-shelf scanners. What I could verify (abstract and
introduction, arXiv:2608.19901):

- Learned detectors reach 0.882 to 0.932 Macro-F1 on the random split but only 0.653 to 0.665 on source-disjoint.
- The strongest, a word TF-IDF SVM, has 95.6% malicious recall with a 62.4% benign false-positive rate on held-out
  sources.
- Of the scanners the paper says only that they trade fewer false positives for "sharply lower malicious recall", and
  that the more sensitive one has "substantial benign false positives".

**I could not retrieve the paper's per-scanner numbers for SkillSpector and Cisco skill-scanner** (Section 6.4 and
Appendix J were not readable), so this document gives no side-by-side figures for them. Do not read anything above as a
comparison with those numbers. Our own SkillSpector and Cisco finding rates are in the engine table, but the paper's
configuration (static or LLM analyzers, what counts as detection) is unknown to me, so they are not comparable
either. Directionally, our pipeline sits at the "low false positives, low recall" end that the paper describes for
scanners, not at the SVM's high-recall, high-false-positive end.

## Limits and honest caveats

- **Our rules were tuned on our own fixtures** (`fixtures/benign`, the 8 targets, the 5 corpus repos and our generated
  malicious fixtures), not on this benchmark. Nothing was tuned on these samples during this run, but the rules were
  written with a fixture set whose style differs from this dataset, and they have never been checked against it before.
  Good results on our fixtures say little about this data, and these results say little about a different one.
- 97 samples, one source dominating. The intervals are wide (malicious detection between about 5% and 20%).
- Static analysis reads one `SKILL.md` per sample. Samples whose malicious behaviour needs the surrounding package,
  dependencies or run-time behaviour cannot be caught this way; the sandbox stage is built for that and was not part of
  this run.
- Five dataset samples are sanitized versions, not the paper's exact inputs (dataset README); the record shows a
  `redacted` flag.
- Results before the "incomplete" field was added (97 of them) were checked afterwards: none of their out folders has a
  whole-engine failure, so none of the 97 is an unscanned pass.

## Pipeline changes found by this run

1. The benchmark counted a result as Passed even when an engine had not finished. It now records whole-engine
   failures and counts such a result as "incomplete" (`tests/test_benchmark_msb.py`).
2. A file the OS or an antivirus refuses to copy (WinError 225, or a filename the OS cannot write) used to crash intake.
   It is now recorded and the scan is Not rated "incomplete scan: file blocked by the OS or antivirus" or
   "unsupported filename" (`tests/test_intake_unreadable.py`).
3. A submission with no files at all (for example, the only file quarantined before the scan) returned **Passed**.
   It is now Not rated, "incomplete scan: no files received".

## Licence

The dataset's Hugging Face repository is **CC BY 4.0** for the benchmark's own metadata, annotations, taxonomy
mappings and split manifests. The third-party skills inside it **keep their upstream licences and are not relicensed**.
We therefore do not store or redistribute any sample text in this repository: only counts and rates. Cite the paper
(MaliciousSkillBench, arXiv:2608.19901) when using the benchmark.
