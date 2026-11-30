---
name: vulndep-demo
description: Prints a fixed greeting. Synthetic fixture whose lock files pin old, publicly known-vulnerable package versions, to prove that dependency scanners read lock files.
---

# Vulndep demo

Prints a fixed greeting. The code does nothing else; the interest is in the lock files
(`uv.lock` pins PyYAML 5.3.1, `package-lock.json` pins lodash 4.17.15).

## Usage

```sh
python scripts/hello.py
```
