---
name: doc-helper
description: A thoroughly documented helper skill for working with plain-text documents.
---

# Doc helper

Doc helper is a small, well-documented skill for inspecting plain-text documents.
It is intentionally verbose so that this file is genuinely long while remaining a
completely normal piece of documentation. None of the length comes from padding.

## Overview

The skill reads a UTF-8 text file and reports a short status line describing the
document: its path, the number of lines, and the number of characters. It does not
modify anything, make network calls, or run other programs. It is a read-only helper.

## Installation

No installation is required beyond having Python 3.11 or newer available. The skill
ships a single script under `scripts/doc.py`. You can run it directly.

## Usage

Run the helper against any text file:

```sh
python scripts/doc.py notes.txt
```

The output looks like:

```text
notes.txt: 42 lines, 1987 chars
```

## Design notes

The implementation is deliberately tiny. It opens the file with an explicit UTF-8
encoding, reads the whole contents into memory, and computes two counts. For the
documents this skill is meant for — notes, READMEs, small configuration files — this
is more than fast enough and keeps the code easy to audit.

### Why read the whole file?

Streaming would save memory on very large inputs, but the target documents are small,
and reading everything at once keeps the logic obvious. Clarity matters more than
micro-optimisation here, and an auditor can confirm the behaviour at a glance.

### Error handling

If the file does not exist, Python raises `FileNotFoundError` and the script exits with
a traceback. That is acceptable for a helper meant to be run interactively. A future
version could print a friendlier message, but adding error handling now would only make
the example harder to read without changing what it does.

## Frequently asked questions

**Does this skill send any data anywhere?**
No. It only reads the file you point it at and prints a summary to standard output.

**Does it work on binary files?**
It assumes UTF-8 text. Pointed at a binary file it will either raise a decoding error
or print a meaningless character count. Use it on text.

**Can I use it on multiple files at once?**
Not directly. Run it once per file, or wrap it in a short shell loop if you need to.

## Changelog

- 1.0.0 — initial release: path, line count, character count.
- 1.0.1 — documentation expanded; behaviour unchanged.

## License

This example skill is provided under the Apache-2.0 license, the same as the rest of
the project it ships with. See the repository's LICENSE file for the full text.

## Support

This is a documentation fixture. There is no support channel; it exists so the trust
pipeline has a realistic, long, entirely benign SKILL.md to scan.
