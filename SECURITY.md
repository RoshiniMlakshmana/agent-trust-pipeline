# Security policy

## Reporting a vulnerability

Please report security problems **privately** through GitHub's private vulnerability reporting: open the
repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for a security problem.

Please include:

- what is affected (file, component, version or commit),
- how to reproduce it (steps, or a minimal sample; for a malicious sample, send it base64-encoded),
- what impact you expect.

You should get an acknowledgement within 7 days. Fixes are made on a branch, checked in CI and released with a note
in the commit history. Credit is given unless you ask otherwise.

## Scope

In scope: the pipeline code in this repository, including the scanners' adapters, scoring, the sandbox runner
(`sandbox/`), the local web UI (`web/`) and the signing code (`signing/`). Examples: a submission that escapes the
sandbox or reaches the network, a way to make a malicious submission pass the gate, code execution from a scanned
file, or a leak of the `NVIDIA_API_KEY` or signing key.

Out of scope: vulnerabilities in the third-party scanners themselves (please report those upstream; see NOTICE), and
findings that depend on running the UI on a non-local interface (it is designed to bind to 127.0.0.1 only).

## Test samples

`fixtures/` holds synthetic malicious samples used for detection testing. They are stored base64-encoded inside
generator scripts and decoded only at test time. None is real malware. Please do not report them as vulnerabilities.

## Supported versions

Only the latest commit on `main` is supported.
