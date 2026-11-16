# Version-command golden outputs

Real stdout+stderr of each scanner's version command (and `grype db status -o json`),
captured from `agent-trust-scanners:phase1` on 2026-11-16 with
`--network none --read-only --tmpfs /tmp`. onnxruntime GPU-probe warnings filtered out.
`docker/collect_versions.py` parses these at image build time; its tests use these files.
