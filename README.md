# openkal-macos

[openkal](https://github.com/openkal-org/openkal) on macOS, written on the kernel's own calls. It does not call the
system's C library where a C library above it would define the same name, so one can be built above it.

```toml
[dependencies]
openkal = "^0.27.9"

[target.'cfg(os = "macos")'.dependencies]
openkal-macos = "^0.25.12"
```

Every interface of openkal is provided, on `arm64` and `x86_64`. By default it borrows the program's runtime; with
the feature `standalone` it is the whole environment of a program.

## What this system offers, and what it does not

| Asked for | Here |
|---|---|
| a directory whose changes are kept apart | a clone, on APFS |
| a flush that outlasts the loss of power | on APFS and HFS+ |
| a unit listed, paused, limited and ended | a process group |
| confinement to the granted directories, off every other program, no network | the system's sandbox: what is not allowed is refused |
| a network of a program's own | ports of the loopback set aside for the start; a program outside can still reach what listens there |
| a name that leads nowhere through a link | a file, a directory and a listener; a program is not started by one |
| who may use a file goes to the one that replaces it | its owner, group, mode and access control list, on APFS and HFS+ |
| a directory's names watched | yes; a file written in place is not told |
| which names were changed in a directory kept apart | not offered: a clone keeps no account |
| a unit that keeps a background service | not offered |
| a directory at another name | not claimed: a library beside the program leads most programs' calls to it |

What is not offered is not claimed, and a start that asks for it is refused.

## Build and test

```bash
mcpp build
mcpp test
git clone https://github.com/openkal-org/openkal .spec
bash .spec/tools/run-conformance.sh openkal-macos . full,optional,event,unit,apart,whole
```

[Design notes](docs/design.md) say why it is built as it is, [changes](docs/changes.md) what each version changed.
Apache-2.0.
