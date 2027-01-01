# openkal-macos: design notes

How this package is built and why: the details the README points to.

## Observable process units

The process interface provides the OpenKal 0.24 declared-unit operations.
References retain the original process identity, birth and boot session.
Retirement checks the live continuation before and after membership migration;
ambiguity reports `unknown`. No process registry is installed.

**What an observation answers (0.24.0, openkal 0.26, clause 7.18).** This kernel
has one process space, so a reference names its boot session and nothing else.
A reference of another boot session is `empty`, where `kal_process_job_open`
refused it; one whose number a program of another start now holds is `empty`,
where it was `unknown`: a number is given again only once no program holds it as
its group. `KAL_PROCESS_PROP_JOB_OBSERVE` is claimed only where the boot session
and the caller's start can be read. `tests/a_unit_reference_names_its_boot_session.cpp`.

**A start is bounded by the kernel alone (0.24.0, openkal 0.26, clause 7.6).** An
argument vector or an environment of more than 512 entries was refused and
reported as `kal_err_no_memory`; the constant guarded no buffer. It is removed:
the kernel bounds the bytes of both together (`ARG_MAX`), and its refusal
(`E2BIG`) is reported as `kal_err_no_space`, where it was `kal_err_io`.
`tests/a_start_is_bounded_by_the_kernel_alone.cpp`.

**The confinement rules are as long as the grants make them (0.22.1).** The
sandbox profile names each grant in the write rule and in the read rule. Its
buffer was a fixed 16 KiB, and sixteen grants with names near `MAXPATHLEN`
exceeded it; the start was refused with `kal_err_invalid`. The buffer is now
sized to the bound of what the rules can contain for the grants of that start.
A start whose rules cannot be held reports `kal_err_no_memory`; overflowing the
bound, which the bound excludes, reports `kal_err_no_space`. The dependency on
OpenKal is the compatible range `^0.24.0`.

## A unit held from outside, and a directory kept apart

| openkal 0.27.4 | On this system |
|---|---|
| list a unit | the kernel lists a process group's members (`proc_info`) |
| pause, resume | `SIGSTOP` to the group until the kernel's record says that each is stopped; `SIGCONT` |
| a unit that keeps its programs | not offered: a background service leaves its group by `setsid`, and there is no other set |
| a directory kept apart | a clone (`clonefileat`) in the directory of changes, on APFS |
| names and formats of a program's own | not offered to a program without privilege; most programs find their names by a library (below) |
| a network of its own (0.27.8) | ports of the loopback set aside for the start (below) |
| which names were changed (0.27.6) | not offered: a clone keeps no account of what became of it |

A clone takes the time of its entries and not of its contents. The directory it was made of and the clone are
two, so a change made to the first by another program meanwhile is not seen through the second; clause 7.30
asks that there be none. The lock that keeps a second holder away is of the open directory, so it is held by
each program the handle was granted or sent to.

## What a confined program may do

The rules of the system's sandbox say what is allowed; all else is refused by the kernel. A program that goes around everything
openkal does for it meets the same rules.

| | A confined program |
|---|---|
| files | its grants with their rights, and what the system starts any program with: its libraries, the zone, who the users are, and where Xcode lies; a part given to be read alone within a directory that is written is so, and no directory on the way to it is moved; what a grant's name covers of another one is not reached by its own path |
| programs | signals and looks at those of its own start; no list of processes is given, for the kernel's has everybody's |
| services | those the system's library asks for a user's name, a zone and a log |
| network | the caller's, none, or its own ports |
| a sandbox of its own | is refused: this kernel holds a program to one |

**Names with a link in them.** `/etc`, `/var` and `/tmp` are links on this system. The kernel asks whether something is there by
the name as it was written, and everything else by the one the link leads to: the rules have both.

**Ports.** This system has one loopback. A block of 32 ports from 24576 on is taken for a start by a lock, and a file of the
block says which of them stands for which port; the sandbox lets the start's programs bind and reach these alone. A program outside
can reach a port of the block. Two starts may both listen at 8080. The block is the start's until its first program has ended: a
program of it that left its unit (`setsid`) keeps the rules it began with, and a later start may be given the same block.

**Names.** The library in `names/` takes the place of the system's functions that carry a path or a port, by the loader's own
means (`DYLD_INSERT_LIBRARIES`, `__interpose`). The system takes that variable from the programs it protects, those of `/bin` and
`/usr/bin` among them (measured), so these and what they start find paths as they are; a shell that is installed beside the program
does not lose it. Where that protection is off nothing takes it away, and the loader ends a program of the system's own interface (arm64e) that
is told to have an ordinary library: so such a program is started without it, and is told a script by its place. The library is a convenience and holds nobody.

**What it costs** (M1 Pro, macOS 15.5): a start takes 12.6 ms, where the rules before took 6.6 ms and none take 1.3 ms;
200 grants add about 32 ms. The rules are compiled anew for each start.

## Interfaces provided

Every interface of `SURFACE.txt` except `openkal.prof` and `openkal.debug`, which are a
loader's (clause 12.3). `tools/check-surface.sh --complete` in the specification package
compares the exported names against `SURFACE.txt`.

The five that openkal 0.8 added were declined by this implementation until now,
and each is provided in whole:

| | on this system |
| --- | --- |
| `openkal.net` | the kernel's own socket calls. There is no `accept4` and no flag upon `socket` that closes a descriptor across a spawn, so close-on-exec is set afterwards with `fcntl` |
| `openkal.datagram` | the same calls, with `SOCK_DGRAM` |
| `openkal.timeout` | `poll`, and a transfer that does not wait ([below](#contexts-that-wait-for-one-thing)). Its bound is stated in milliseconds. `ppoll` does not exist here, so a millisecond is the granularity this implementation reports — what the environment can distinguish rather than what would be convenient |
| `openkal.space` | the duplication primitive `openkal.process` was already built on. The duplicate is distinguished by the call's **second** return value: both images receive a process identifier in the first, so an implementation testing that one against zero would decide that neither image was the duplicate |
| `openkal.exec` | a mapping obtained writable and made executable afterwards, which is the only order this system permits. The instruction-cache maintenance is **not** performed here: `__builtin___clear_cache` becomes a call to `___clear_cache` in the compiler's support library on `arm64`, and this implementation is reachable from a program that carries no other runtime. The specification places that maintenance upon the program |

**Clause 6.5 names this system and `openkal.exec` in terms**, and says
availability may be settled by how the artifact is *produced* — a signed
declaration applied after the link. That clause is about memory which is
writable and executable **at the same time**, which is not what this interface
offers: a region here is writable, then published, then executable, and never
both. The conformance suite reserves a region, writes an instruction sequence
into it, publishes it, **calls it**, and compares what it returned — so the
reading is settled by the system rather than by this paragraph. If that
observation stops holding, the remedy is clause 6.5's: a feature of this
package, provided at dependency resolution.

The package exports no module: the interface belongs to the specification, and
this package supplies definitions.

## Why it does not borrow the system's C library

openkal says nothing about what else a program contains, and a program above it
may supply every name the system's own library supplies. If it does, and the
names agree, this implementation's calls resolve to the program's and the
program's resolve back here. The recursion is unbounded and it appears in
neither side's source.

Version 0.2 of this implementation borrowed the system's library. That is a
correct implementation of openkal for a program that borrows nothing, and it is
wrong for the program clause 1 names first among the consumers the specification
expects. Version 0.3 issues the kernel's calls instead.

**Two names remain, and both were chosen for one property: no C library defines
them.** A program that defines every ordinary name still leaves them reachable.

| name | why a kernel call could not replace it |
| --- | --- |
| `clock_gettime_nsec_np` | this system counts elapsed time in a unit of the processor's; the conversion lives in a library rather than in the kernel |
| `pthread_create_from_mach_thread` | creating an execution context here means arranging state the kernel does not arrange, and reproducing that arrangement would be reproducing a part of this system inside an implementation of openkal |

The second is required only under the `standalone` feature. Which names were
reachable and which were not was measured on the system rather than remembered:
`.github/workflows/probe.yml` asked it, and the sources are written against its
answers.

## The `standalone` feature

Whether this implementation is the whole of the program's environment.

Ordinarily a program already carries a runtime of its own, that runtime has
received control from the loader, and it creates execution contexts. This
implementation borrows both, and that is the default.

Sometimes there is no such runtime — because the program supplies one itself, or
because it has none. Then nothing in the program has received control and
nothing creates contexts, and this implementation supplies the entry point and
creates contexts through the one name above. That is what `standalone` selects.

It is a statement about the program, not a smaller or faster variant of the
implementation, and the consumer that knows which arrangement holds is the one
that declares it.

## Where this system differs from Linux, and what each difference demonstrates

These are recorded because they are the return on writing a second
implementation. Each is a place where an interface could have assumed a
mechanism, and did not.

**A failure is reported by a flag, not by the sign of the result.** The kernel's
convention is not the one openkal's reference implementation meets, and openkal
does not name a convention: an operation reports one of thirteen values from a
closed set, and how the environment reported it is the implementation's business.

**The monotonic clock continues during suspension.** On Linux it stops. A
program measuring an interval across a suspension obtains different answers from
the two, and no operation reports which it is dealing with.
`KAL_TIME_PROP_MONOTONIC_SUSPENDS` exists for this, and this divergence is the
clearest evidence in either implementation that the properties of clause 6.2
were necessary rather than decorative.

**Names are compared without regard to case.** A program that creates two names
differing only in case succeeds on one implementation and not on the other.
`KAL_FS_PROP_CASE_SENSITIVE` reports it in advance, which no operation could.

**There is no kernel call that suspends for a duration.** What this system's own
library uses is a wait upon an object a program carrying no other runtime does
not have. So the wait `openkal.task` already requires is used, upon an address
nothing ever wakes. That is not a substitute for a sleep; it is a sleep,
expressed with the operation this system has.

**There is no kernel call that starts a program relative to a directory.** The
program's name is made absolute from the path of the base directory
(`F_GETPATH`) before the program is duplicated, and the duplicate enters the
working directory the caller named before it replaces itself --- a duplicate
that exists for the length of a few calls and is not a resource the caller
receives, which is exactly what openkal declines to offer as an operation of its
own. The caller's working directory is untouched, which is the property the
interface requires. Because the program is started by its absolute name, no
descriptor has to survive the start for a program that needs an interpreter.

**A started program receives the three streams and its grants, and nothing
else.** Clause 7.13. Every source is first moved above the positions being
filled, so that placing one cannot overwrite another; everything above the
grants is then marked to close on replacement, including what the calling
program itself inherited. This kernel has no `close_range`: the descriptors are
read from `/dev/fd`, which lists those of the process reading it, and where it
cannot be read every number below the descriptor limit is marked, an unlimited
limit being taken as `OPEN_MAX`. No program keeps a descriptor for its own file,
because the program is started by its whole name rather than through a
descriptor, and an interpreter reopens that name.

**Granted directories are named in the environment.** A grant arrives as a
descriptor at 3 and upward, and its name in the variable
`KAL_PREOPENS=<pid>{;<fd>,<len>,<name>}`, spelled as openkal-linux spells it.
`<pid>` is written by the started process itself, so a value inherited through a
program that does not read it names no one. A program started with grants
enumerates exactly those directories, the first of which is the directory it
regards as the one it was started in; a program started without them enumerates
the working directory and `/`, as before. A grant names directories to a program
that confines itself to its preopens; it does not confine a program that opens
`/` on its own, which is the environment's responsibility (clause 11, entry 6).

**The suspension primitive exists here too.** `openkal.task` declares its
boundary as a wait upon a word. This kernel offers that operation under a
different name and with no shared ancestry with the one Linux offers. That two
unrelated systems provide it is the evidence that it is the shape of the thing
rather than the shape of one kernel — and version 0.2, which built the primitive
out of a mutex and a condition variable, had this backwards.

**A context's identity is read, not asked of the kernel.** `kal_task_current`
is the call a C library above makes most often: openkal-musl finds `errno`,
thread-specific data and an ok image's thread-local variables through it, 1.58
million times in one `clangd --check`. Linux answers it from a per-thread cache;
here it was a system call per answer until 0.17.1, and clangd.okb parsed 1.25 to
1.96 times slower than the native clangd on the macOS arm64 runners while the
same image parses as fast on Linux arm64. Since 0.17.1 it is the same kernel identifier, read from the record
this system's library keeps for each thread (`pthread_threadid_np`, a name no C
library in this ecosystem defines).

## The region a context stands on

`kal_task_stack` reports the stack of the calling context, and this
implementation asks the library that arranged the thread rather than measuring
anything: `_pthread_self` names the caller and the two `_np` enquiries answer
where its stack is. Nothing here can be wrong in the way a computed bound can,
because no bound is computed.

The three names are chosen the way this implementation chooses every name it
takes from that library: a name is reachable from here when no C library in this
ecosystem defines it. `pthread_self` is a name musl defines --- so the
underscored `_pthread_self` is the one called, and the ordinary spelling would
have handed this system's library a thread record of another library's layout.
Neither `pthread_get_stackaddr_np` nor `pthread_get_stacksize_np` is defined by
any C library here, so both are called as they are spelled.

The answer is the library's own: the reservation for a thread whose stack the
limit sizes, and the usable mapping for one whose stack was allocated. The
specification does not require an implementation to tell the two apart, and this
one does not.

The pair is what the cross-link finds, not what the source reads. A Mach-O
symbol carries one more underscore than its C name, so `_pthread_self` is
`__pthread_self` in `port/libSystem.tbd` while the two `_np` names are not ---
measured by linking a program that calls the enquiry and reading what the linker
asked for, which is also how the stub's list was produced.

## Contexts that wait for one thing

Readiness is reported to every context that waits for one thing, and what is there is had by one of them. A bounded operation
(clause 6.6) is therefore a wait for the report and a transfer that does not wait, for as long as one finds nothing and the
bound is not over. `O_NONBLOCK` is not set: it belongs to the open file, which other holders share.

| Descriptor | The transfer that does not wait |
|---|---|
| a socket | `recv` with `MSG_DONTWAIT`; `send` with the kernel's `MSG_NBIO` beside it, since `MSG_DONTWAIT` alone lets a send wait |
| a terminal | the same terminal opened once more, without waiting, by its name (`F_GETPATH`) |
| a listener | made with `O_NONBLOCK`: it is this module's alone |
| a pipe, a named pipe, a terminal's master side | none: the contexts of this program take turns |
| a file of a volume | the ordinary call |

**The turns.** One context at a time looks again and makes the ordinary call. A read takes what is there, so after the look it
does not wait; a write is made in pieces of no more than `PIPE_BUF`, the room a report stands for. `kal_stream_read` and
`kal_stream_write` wait inside the call and say so: while one of them is at a descriptor, whoever has a bound takes nothing
there, and that call has what comes.

**What is not held.**

- Where the turns are, another program that holds the same end of a pipe, or this program reading or writing it past openkal,
  can take what was seen between the look and the call, which then waits past the bound.
- A terminal's master side may report room for less than a piece.
- A file of a volume waits for its device or for who holds the volume.
- A message whose sender is held with a part of it sent, where the system gave the connection less than a message's buffer.

## Conformance

The suite lives in the specification package and is the same suite every
implementation runs. That it is the same suite is the point: a conformance
suite that differed between implementations would be testing implementations
rather than the specification.

```bash
git clone https://github.com/openkal-org/openkal .spec
bash .spec/tools/run-conformance.sh openkal-macos . full,optional
```

The `secret` section writes into the user's keychain, so it runs only where the
keychain is the run's, and is told so:

```bash
OPENKAL_CONFORMANCE_SECRET=1 bash .spec/tools/run-conformance.sh openkal-macos . full,optional,secret
```

## Architectures

`arm64` and `x86_64`. The system-call numbers are the same on both; what differs
is the calling convention, the register the current context's record is reached
through, and one field of a signal context. All three are in `src/sys.h`.
