# openkal-macos

An implementation of [openkal](https://github.com/openkal-org/openkal) for macOS, written on the
kernel's own calls. Its purpose is as much to test the specification as to be used: a second
implementation on a different system is what turns "portable" from a claim into an observation.

```toml
[dependencies]
openkal = "^0.27.2"

[target.'cfg(os = "macos")'.dependencies]
openkal-macos = "^0.25.2"
```

| | |
|---|---|
| Release | 0.25.2, for openkal 0.27.2 |
| Interfaces | every interface of `SURFACE.txt` but `openkal.prof` and `openkal.debug`, which are a loader's (clause 12.3); `openkal.event` over a kqueue |
| Architectures | `arm64`, `x86_64` |
| Dependencies | none at run time: the kernel's calls and layouts are in `src/sys.h` |

## What it is

- **Not the system's C library.** It sits beneath a C library (`openkal-musl`), so it cannot call
  the one it would replace; its calls go to the kernel.
- **Where macOS differs from Linux,** each difference is a test of the specification: no
  `accept4`, `poll` instead of `ppoll`, a region writable then executable and never both
  (`openkal.exec`), the duplicate told by the call's second result (`openkal.space`).
- **Two arrangements.** It borrows the program's runtime by default; the `standalone` feature makes
  it the whole environment.
- **Completion over readiness.** `openkal.event` performs the submitted operation inside the
  caller's own `kal_event_wait` once the kqueue reports it; a program's end is its process filter.

## Build and test

```bash
mcpp build
mcpp test
git clone https://github.com/openkal-org/openkal .spec
bash .spec/tools/run-conformance.sh openkal-macos . full,optional,event
```

## Documentation

- [Design notes](docs/design.md): the interfaces on this system, why it does not borrow the
  system's C library, where macOS differs from Linux, the region a context stands on,
  observable process units, the `standalone` feature, conformance, architectures.
- [Changes](docs/changes.md): what each release added, changed or fixed.
- The specification: [openkal](https://github.com/openkal-org/openkal).

## License

Apache-2.0.
