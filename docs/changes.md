# openkal-macos: what each version changed

Newest first, as the README kept them before it was shortened; the README states the current release.

## What 0.25.14 adds (openkal 0.27.13, entry 91)

**Which instructions a program may use** (openkal 0.27.13, `kal_task_instructions`, `KAL_TASK_PROP_INSTRUCTIONS`), on 64-bit ARM: the value
of an identification register, composed of what this system says of each part of the architecture (`hw.optional.arm.*`).

**What ended a program is kept for whoever started it** (`KAL_REPORTS`, a directory): the report of a fault, which its user reads on the
error stream, is written there as well, in `<number of the program>.report`. A program that ends itself (`kal_abort`) tells its user its message and
no more, as C has it of `abort`; there it is written with the frames it came by, so an exception nobody takes says where it was thrown. What
memory the program held, and the most it did, follows the frames there. A
directory that cannot be written to changes nothing. A stack that is used up is called that, where the report had named it an access to memory
that is not there.

## What 0.25.13 mends and adds (openkal 0.27.12, entry 90)

**Two contexts that make copies at once leave the program able to be asked to end.** `kal_space_start` has the requests to end wait while the
copy is made (0.25.12), by `sigprocmask`, which on this kernel sets what every context of the program holds back. Each of the two gave back what
it had found, which was the other's: from then on SIGINT, SIGTERM and SIGHUP were held for good, and the program ended by none of them. The call
is `__pthread_sigmask` now, for the calling context alone, here and where a terminal's foreground is set.

**A function runs in another context** (`kal_task_interrupt`, `KAL_TASK_PROP_INTERRUPT`), on 64-bit ARM. It is SIGURG to one thread, found by its
number among the program's. The kernel keeps a signal once however often it was sent, so one that is taken asks for itself again where more is
there for its thread. In a process that is another's (clause 10.2) the operation is refused.

## What 0.25.12 mends (openkal 0.27.10, entry 88)

**A request ends a copy of a program that took its requests over.** `kal_space_start` copied the handler that counts requests on the word of
`kal_process_stop_requested`, and not the contexts that wait upon it: a request to the copy changed a word nobody looked at. In the copy the
requests are the environment's again until it asks for the word itself, which is zero then; they wait while the copy is made, so that none is
lost.

## What 0.25.11 mends (openkal 0.27.9, clause 6.6)

**Of several contexts that wait for one thing, each with a bound returns by it.** `kal_timeout_read`, `_write`, `_accept` and
`_recv_from` waited for a report and then made the ordinary call, which waits: a second reader that was told of the same byte
slept past its bound, without one. A transfer after a report no longer waits (`src/without_waiting.cpp`). The
[design notes](design.md#contexts-that-wait-for-one-thing) say how for each kind of descriptor, and where a bound cannot be
held.

- **A bounded write returns by its bound** with what had moved. It wrote the whole buffer once there was any room.
- **A queue's wait keeps its own bound** where another context had what was reported, and its sends do not wait: this system
  lets a send wait though `MSG_DONTWAIT` asks it not to.
- **One context at a time takes a message of a connection.** A message is read from a stream in parts, and two contexts that
  received upon one connection took each other's bytes.
- **A signal does not begin a bound again** (`kal_task_wait`, `kal_event_wait`), `kal_timeout_read` is no longer over at the
  first one, and a bound in part of a millisecond is not over early.
- A listener does not wait (`O_NONBLOCK`); `kal_conn_accept` waits for the report.

**A connection that is sent and closed at once arrives whole** (`src/handing.cpp`). At the close of any local socket of any program this kernel
may look for descriptors that are in messages alone and end them, and one that somebody is about to receive is among them for a moment.
Of 3,000 connections that were sent and closed beside programs that make and close sockets, 2,732 came empty (macOS 15.5); none does now.
A connection that was sent is closed once it was received, which the receiver says on the socket itself: some 30 microseconds. Of a receiver
that does not say so, an earlier version of this package among them, a close waits 20 ms at most, and the connection is kept a second beyond it.

**A helper leaves its unit also where the program that goes on is in another session** (`kal_process_job_retire`, clause 7.18): its group
cannot be entered, and the state was `unknown` for good. The helper leaves for a group of its own now.

## What 0.25.10 adds and mends (openkal 0.27.8)

**A confined program is held off the person's other programs** (`src/confine.cpp`). The rules allowed all but the files outside
the grants: such a program ended other programs, read their variables, and reached the clipboard, the key store and the service that
starts programs (measured on macOS 15.5). They are now a list of what is allowed, and `KAL_PROCESS_PROP_CONFINE_PROGRAMS` is stated.

**A network of a program's own** (`KAL_SPAWN_OWN_NETWORK`, `src/ports.cpp`): 32 ports of the loopback are set aside for a start.
Its programs listen and connect at the ports they were written with, and find each other alone. The system refuses about one port in
seven its own rules allow (`listen` answers EPERM, always for the same numbers; macOS 15.5): such a port is passed over, so a start has some 27.

**Grants at the names they were given under, for most programs** (`src/names.cpp`, `names/`): a library that is loaded into a
started program leads its paths to the grants. A program that is not linked with the system's library, or that the system lets load
none, does not find them; `KAL_PROCESS_PROP_GRANT_NAMES` is therefore not stated. The library is a package of its own, and
stands beside the program or in the `lib` beside its directory. Without it there are no names, but for programs that ask this
interface: one that a confined program starts with no grants of its own finds those of the start, at their names.

Mended:
- A program above a C library of its own that asked for its own name ended there, for the variables are handed over in another way.
- A file's instructions mapped at a start are executed where the system asks for signatures: the pages are read first and
  allowed to be executed after.

The [design notes](design.md#what-a-confined-program-may-do) say what such a program does not have, and what it costs.

**A directory a confined program is sent is of use to it** (`src/sandbox.cpp`, `vouch`; `KAL_CONN_PROP_DIRS_CONFINED`). The sandbox asks at
each name whether the program may reach it, whoever opened the directory. A message with a directory now has with it what lets a confined
program use it: an extension of the sandbox, as the system's own panel for choosing a file hands over, which lasts until the program ends.
Whoever opened the directory adds it, and nobody else: a program that passes a directory on passes on what came with it. A confined program
can open the top of all files and send that, so one that vouched for what it was sent gave whoever sent it the whole computer.
A program of an earlier version takes no message with a directory from one of this.

**A directory that may only be read takes no place in the table of what is kept of a tree** (`src/rights.cpp`). The table has 64, for
a record and for a tree that does not change; the 65th directory of a start that is only read was refused, or came without its rights.

**A start gives 128 directories at most** (`kal_process_limits`), where it was 64: this system shows a directory at no other name than its
own, so whoever makes an environment gives one that lies elsewhere at both of its names.

## What 0.25.9 adds (openkal 0.27.6)

It is built over openkal 0.27.4 and 0.27.5 as well: what 0.27.6 added is declared in `src/interface.h`.

- **Names that lead nowhere** (`KAL_DIR_NO_RESOLVE`): the kernel's `O_NOFOLLOW_ANY`, for an operation it has no such form of
  upon the directory above the last part, which has to be readable then. A pipe, a socket or a device is not opened.
  Two operations rest on more than one call, since this kernel follows a link there. A listener is bound to a name nobody can guess
  and renamed to its own; a connection is taken for one to the name where the directory's time of change is the same before and
  after (APFS; on HFS+, which records the second alone, it is `kal_err_not_supported`). **A program is not started
  beneath such a handle**: this kernel starts one by its name and follows a link that has it, which is
  `kal_err_not_supported`.
- **Who may use a file that replaces another** (`KAL_RENAME_KEEP_ACCESS`, `src/rename.cpp`): its owner and group, the nine
  bits of its mode and its access control list, given in one call (`setattrlistat`).
- **Whether a node may be written** (`kal_fs_set_writable_at`): the owner's bit of its mode, and all three of a directory's;
  nobody's where it may not be.
- **A directory's names, committed** (`kal_fs_flush_dir`, `KAL_FS_PROP_DURABLE_NAMES`): `F_FULLFSYNC` of the directory, as of a file, and
  `fsync` where a volume does not take that. Stated for APFS and HFS+.
- **A directory's names** (`kal_event_watch`): the filter of its node (`EVFILT_VNODE`). It says nothing of a file written in place, so
  `KAL_EVENT_PROP_WATCH_WRITES` is not stated. On a network volume a watch is refused.
- **A bound upon connecting** (`kal_timeout_conn_open`): a connect that does not block, and `poll`.
- **How many directories a start gives** (`kal_process_limits`): 64.
- **Not claimed:** which names were changed in a directory whose changes are kept apart. A clone keeps no account of it.

Corrected: a connector at a name whose listener has as many as it takes waits until there is room, as `timeout.h` describes it. This kernel
refuses it, and it was told `kal_err_not_found`, as where nobody listens.

Corrected: a connection whose connector has closed its end before it was accepted is accepted, and its end is found where it
is used. This kernel takes no option on such a socket, which was reported as a failure of the device.

Corrected: a program may have as many descriptors as its user may, up to 10,240, and not the 256 a shell begins it with; what it
starts is begun with those. One more than there is room for is `kal_err_no_memory`; it was a failure of the device. A program
limits, or asks the use of, 4,096 units (64 before).
- **A message to every host of a link** (`KAL_DGRAM_PROP_BROADCAST`): `SO_BROADCAST` is set when a datagram endpoint is opened.

Corrected: a file two programs create at one moment is created, and both have it. This kernel's `openat` told one of the two that it
does not exist, its directory being there: 2,589 of 10,000 such opens on macOS 27.0.1. It is asked again.

## What 0.25.8 changes

This implementation is built over openkal 0.27.4 as well as over 0.27.5. A build holds one openkal, and a platform names
it for every package; 0.25.7 asked for 0.27.5, so a build program that uses this package beside a target of a platform
that names 0.27.4 held a second openkal, which mcpp up to 2026.12.24.1 refuses. What 0.27.5 added is answered over either
(`src/interface.h`).

## What 0.25.7 adds (openkal 0.27.5)

A program of this system that uses a library written above openkal states so by defining
`openkal_process_lent` (openkal 0.27.5, clause 10.2), and the process stays as it arranged it (`src/lent.h`,
`KAL_PROCESS_PROP_LENT`). A program that states nothing is as before, and so is one that defines `openkal_process_own`:
the program's own word stands over that of what it is composed with.

- **Signals.** `SIGPIPE` and the faults keep the treatment they have. This system sends the signal of a write that
  nobody reads to the process and not to the writing context, so the open description is marked for the length of the
  write (`F_SETNOSIGPIPE`, `src/lent.cpp`) and unmarked after it, by the last of the writes to one pipe or socket.
- **Directories.** The first is the one the program works in and the second its root, whenever a name beneath them is
  used. Neither is held. What a starter granted is not taken over.
- **Named values** are those the program has when one is asked for.
- **Not claimed:** requests to end, samples and touches, the report of a fault.

Whether a lock would be granted is answered without taking it (`KAL_LOCK_ASK`, `KAL_FS_PROP_LOCK_ASK`), by the
kernel's own question (`F_OFD_GETLK`).

A program started in `/` is given that directory once: it was given it twice under one name, and names are distinct.

Corrected: an attenuation gives its place back when the last handle of its tree is released (`src/rights.cpp`). The
table has 64, and the 65th attenuation in the life of a program was refused with `kal_err_no_memory`.

Corrected: what is wrong with an endpoint is told apart (`src/sys.h`, `src/endpoint.h`), for a connection and a datagram
alike: one that is taken is `kal_err_exists`, a connection to where nothing listens `kal_err_not_found`, an address this
machine does not have `kal_err_invalid`, a family it does not have `kal_err_not_supported`. Each was `kal_err_io`; a name
in a directory was told apart already.

## What 0.25.6 corrects (openkal 0.27.4)

**A confined start in a program with a graphics device.** The duplicate compiled the sandbox's rules
(`sandbox_init_with_parameters`). The compiler writes to the system's log, whose records such a program keeps in memory
a duplicate does not receive: the duplicate was ended by a signal at every start, and `kal_process_wait` reported that
end as the program's. The rules are now compiled before the duplication (`src/sandbox.cpp`), and the duplicate makes one
kernel call. Rules the system refuses are `kal_err_invalid` before anything starts. A confined start no longer performs
the preparations of this system's `fork`; `kal_space_start` does as before.

## What 0.25.4 corrects (openkal 0.27.4)

`kal_env_image` answers the name the program was started by, its links followed, where the program's file has
several names (hard links), and answers it for as long as the program runs. The kernel's record, asked since 0.25.3,
is of the file, and gives the name last looked up: a program was told another name of its file once anything had
started that one.

## What 0.25.3 adds (openkal 0.27.4)

- **A unit is listed, paused and referred to from outside** (`src/process.cpp`, clause 7.26):
  `kal_process_job_members`, `_pause`, `_resume`, `_reference`; `kal_process_name`. This kernel has no set of
  programs that a background service does not leave, so `KAL_SPAWN_KEEP_UNIT` is refused.
- **A directory whose changes are kept apart** (`src/apart.cpp`, clause 7.30) is a clone of it on APFS, held by one
  holder at a time by a lock that travels with the handle.
- **A flush reaches the device** (`src/stream.cpp`): `kal_stream_flush` uses `F_FULLFSYNC` where the volume takes
  it, and APFS and HFS+ state `KAL_FS_PROP_DURABLE_FLUSH`. A flush takes as long as the device needs.
- **When a file's entry last changed** (`kal_node_info::changed_ns`), in an enquiry and in a listing.
- **A modification time is set to the nanosecond** (`src/fs.cpp`), and the access time is left alone; it was set to
  the microsecond, and the access time written back.
- A start may carry 64 grants instead of 16.
- **A send through a queue** (`src/event.cpp`, clause 7.24): what the socket's filter reports room for at each
  report, keeping its place.
- `KAL_PROCESS_PROP_TERMINATE_ASKS` (clause 7.31) is claimed: the request is the signal it was.

Views of a started program (clauses 7.27 to 7.29) are not offered by this kernel to a program without
privilege; their properties are not claimed and a start that asks for one is refused.

Corrected: a directory with fewer rights keeps them when it is sent in a message, and is refused beside the
bytes of a stream; it arrived with all of them. A rename between two volumes is `kal_err_not_supported`; it was
reported as a failure of the device. A receive submitted to a queue is performed once the whole message is there; a
sender stopped in the middle of one held the context that waits for them all. A paused program is no longer taken for
one that has ended: this kernel's `waitid` answers a stop although only the end was asked for (measured on macOS 15.8:
`CLD_STOPPED`, 17 as the status), and a wait returned 17. `kal_env_image` names the file a program was started from
where a link was named: this kernel's answer was taken for a refusal, and the link was told.

## What 0.25.2 adds (openkal 0.27.2)

**A started program off the network, and a unit's processor time** (`src/process.cpp`, clause 7.25).

- `KAL_SPAWN_NO_NETWORK`: the started program is put in this system's sandbox before it is replaced
  (the same `sandbox_init_with_parameters` a confinement uses, alone or after its rules), with rules
  that refuse reaching, binding or listening at any IP address of either family, the loopback's
  included (`network-outbound (remote ip)`, `network-bind` and `network-inbound (local ip)`); a socket
  of the system's own domain, which a named connection is, is left. The sandbox is inherited by every
  program it starts. `KAL_PROCESS_PROP_NO_NETWORK` is claimed.
- `kal_job_usage::cpu_ns` (`KAL_PROCESS_PROP_JOB_CPU`): this kernel accounts no process group, so the
  time is each member's own and its collected children's (`proc_pid_rusage`, `RUSAGE_INFO_V1`, in the
  kernel's ticks converted by its timebase), with the last time seen of a member collected outside
  the unit kept, from the unit's first usage or limit, as openkal-linux does; it never decreases.
- `KAL_JOB_LIMIT_PROCESSOR`: supervised beside the memory ceiling, looked at again after the time left
  over twice the processors (10 to 500 ms), the whole unit ended with `KAL_TERMINATED_LIMIT`.

Every source compiles for arm64 and x86_64 (`clang++ --target=*-apple-macos13`) against openkal
0.27.2; the suite runs in this repository's CI.

## What 0.25.1 adds (openkal 0.27.1)

**`openkal.event`** (`src/event.cpp`): many sources in one wait, over a kqueue. The submitted
operation is performed inside the caller's own `kal_event_wait` once its filter reports, so nothing
watches between two waits; a write moves the room its filter reports at each report and completes
once, with the whole buffer or the condition that stopped it. A regular file's
filter reports only what lies before its end, so a file's operation is performed at submission. A
program's end is its process filter (`NOTE_EXIT`), and a program that ended before the filter was
added is answered at submission. Every resource is stated; a post rings the queue's user filter.
Releasing a source (`kal_close`) completes what is submitted upon it with `kal_err_closed`.

## What 0.25.0 changes (openkal 0.27)

openkal 0.27 converges the surface (its `docs/model.md` is the model, `docs/migration/0.27.md` the
names), and this implementation follows it: what it provided behaves as before under the new names, and what is
new is stated here.

- **One release and one stream view** (`src/handle.cpp`): `kal_close` and `kal_stream_of` dispatch on
  the handle's kind. An owned stream (`KAL_KIND_STREAM_OWNED`) is a pipe's end or a stream received.
- **One enquiry of properties** (`src/version.cpp`): `kal_props(KAL_IFACE_*)`.
- **`openkal.conn`** (`src/conn.cpp`). Every shape is a stream socket on this system: a stream is TCP
  or a local stream socket, a message shape the framed local socket of 0.24.4's channel, the stream with
  handles a local stream socket with `SCM_RIGHTS` beside its bytes, a received descriptor a file. The
  socket cannot say which shape it is, so a message-shaped connection's word carries one position the packed
  descriptor never uses (`src/internal.h`); nothing is kept in a table. A message carries a
  message-shaped connection; a stream-shaped one travels as its stream.
- **A file with no name** (`KAL_OPEN_ANONYMOUS`): a shared memory object whose name is removed as it is
  made. It is reached by mapping only, and its length is given once.
- **The pipe** is `kal_process_pipe`, and `KAL_PROCESS_PROP_PIPE`.

The sections below use the names of the openkal each version was written against.

## What 0.24.5 adds (openkal 0.26.4)

`KAL_TERM_PASS_OUTPUT`: what a program writes reaches the display as written. The kernel's
processing of output (`OPOST`) is off while the position is set, and every flag it governs
(`ONLCR` among them) is kept for when it is on again; the mode word reports it from the same
flag. A session that relays the terminal its command runs on needs it. The terminal suite
observes the byte through a pseudo terminal.

## What 0.24.4 adds (openkal 0.26.3)

**A unit in the terminal's foreground.** With `KAL_SPAWN_FOREGROUND` the started
program, in the process group that is its unit, sets the terminal's foreground group
to its own before it replaces itself, where the caller's group holds it, with
`SIGTTOU` held. `kal_process_job_foreground` gives the foreground to a unit where the
caller's group holds it and takes it back where the group holding it has no member
left (`kill(-group, 0)` is `ESRCH`); nothing is kept between the two (clause 7.20).

**A program without a controlling terminal.** `KAL_SPAWN_NO_TERMINAL` makes the
started program call `setsid` instead of `setpgid`. A terminal among its streams
(`TIOCGETA` answers on it), a foreground beside it and a unit that exists are refused
before anything is started (clause 7.21). `tests/openkal_0_27.cpp` drives both on a
pseudo-terminal that is the controlling terminal of a session the test makes.

**A channel that carries handles** (`openkal.channel`, clause 7.22). This system has
no local socket that keeps message boundaries and also reports its peer's end, so a
channel is a pair of local stream sockets and each message is framed here: its
length, its handle count and each handle's kind, then its bytes, written by one
`sendmsg` with the descriptors (`SCM_RIGHTS`) attached. A message that does not fit
is measured with a peek that takes neither bytes nor descriptors, and stays. Each
socket has `SO_NOSIGPIPE`, so a send to a peer that has gone reports it instead of
ending the program. `KAL_PROCESS_PROP_UNIT_HELD` is not claimed: a unit is a process
group, which a member may leave. Observed across a start in `tests/openkal_0_27.cpp`.
**Reached by a name** (`kal_channel_listen_at`, `kal_channel_accept`,
`kal_channel_connect_at`): the channel is a local stream socket already, so the
rendezvous is `kal_net_listen_at`'s own, each end prepared as a pair's is; a
connector's messages wait in its socket until it is accepted.

## What 0.24.3 adds (openkal 0.26.2)

**`openkal.secret`: a secret the user's keychain keeps** (clause 11, entry 67).

| | on this system |
| --- | --- |
| the store | the user's keychains as the system's tool knows them: a put goes to the default keychain, a get and a removal find the pair in the keychains the user lists |
| who touches an item | `/usr/bin/security`, never this program: the system binds an item to the code of the program that made it, and a program no vendor signed is another program after every build (measured: refused, -25293). The tool's code does not change with the program's, so the secret is the user's and every program of the user reaches it the same way --- as gh's keyring library does |
| nobody is waited for | the tool asks a person when the keychain is locked and waits (measured: still waiting after 15 s). The default keychain is first asked whether it is unlocked, in this process and read-only, through Security.framework loaded at run time by the loader's `NSAddImage` family (names no C library defines; weak); locked is `kal_err_again`, none is `kal_err_not_found`. What still asks a person is bounded: five seconds, then the tool is ended and the answer is `kal_err_again` |
| the secret | never on a command line: a put's command is the tool's standard input (`security -i`), the secret quoted as text where it can be and in hexadecimal otherwise. The tool reads 4094 bytes of command; longer is `kal_err_no_space` --- with the longest names, 1517 bytes of any secret, above `KAL_SECRET_MIN_CAPACITY` |
| read back | exactly, from what `find-generic-password -g` prints: `"text"` or `0x` and hexadecimal (measured for every kind of byte) |

`tests/secret_store.cpp` writes into the keychain only where
`OPENKAL_CONFORMANCE_SECRET=1` says it is the run's, and makes a locked scratch
keychain the default for a moment only where `OPENKAL_MACOS_SECRET_SCRATCH=1` also
says so; CI sets both.

## What 0.24.2 changes

**A start that states no preference leaves the environment as it was given**
(openkal 0.26.1, clause 7.17). A start removed every `KAL_RESOURCES` variable the
caller gave and wrote this process's own preference where it was not balanced, so
a program that is not an openkal program received a variable its caller had not
written, and a caller that composed an environment could not start a program with
the default. The variable is now written only for a start that states a
preference; a caller that passes its own environment on passes its preference with
it. The suite of 0.26.1 observes both starts.

## What 0.24.1 corrects

**A request acted on by another context ends the program as the request.**
`kal_process_end_as_requested` restores the request's default treatment, unblocks
it and sends it to the program again; a program still there a moment later ends
with the status a shell gives one so ended. The kernel gives a signal sent to the
program to the first of its contexts that does not block it, which need not be
the caller, and the moment was not waited for: called from a context other than
the first, `kill` returned before the signal was delivered and the exit ended the
program first, so its starter saw the status 143 where the request's own end was
`SIGTERM` (measured: okrun 0.7.0, whose own context acts on the request, on the
macos-15 arm64 runners). The call now waits up to a tenth of a second for the
delivery, as openkal-linux does, before that exit.
`tests/stop_word_and_sigpipe.cpp` runs twenty copies whose second context acts on
the request while the first waits for it; each ends by `SIGTERM`.

## What 0.23.5 corrects

**A part of `fork` the library does not export is not called.** Starting a context
(`kal_space_start`, and a confined start) calls the parts of the library's own `fork`
by their names: dyld's, the allocator's, the C library's and the thread library's
handlers. They were ordinary imports, so a system built from the same sources whose
library does not export every one of them did not start the program at all (measured
on PureDarwin 26.5: `dyld: Symbol not found: __pthread_atfork_prepare`, expected in
`/usr/lib/libSystem.B.dylib`). Each is now a weak import, called when it is bound. On
macOS every one is bound and nothing changes.

## What 0.23.4 corrects

**The stub of `libSystem` lists `__bzero` for x86_64.** Clang lowers a zeroing
`memset` to `__bzero` on this system's x86_64, and this package's objects carry
such stores in a release build. A link with no SDK --- the cross link that the
stub serves --- therefore stopped at `undefined symbol: __bzero`, so a release
build for `x86_64-macos-musl` failed for every program. The stub now lists the
name for x86_64, and the program binds it to the system's library when it runs.
CI links such a program on Linux and runs it on an Intel Mac.

## What 0.23.3 corrects

**The stub of `libSystem` is supplied only when the link has no SDK.** A build
for this system with a target requested (`mcpp build --target aarch64-macos`) on
a Mac put `port/` on the link, ahead of the SDK that mcpp has named there since
2026.8.25.2, and the three names of the stub shadowed the SDK's complete library
(`undefined symbol: strlen`). The build program now asks mcpp's
`MCPP_TARGET_SDK` (2026.11.14.1+), the SDK the link names, and supplies the stub
when a target was requested and that is empty: a cross link from another host.
An older mcpp sets no such variable, and the condition is then the previous one.

## What 0.23.2 corrects

The manifest declares `openkal = "^0.25.0"`. An implementation written against a
patch release of the specification conforms to every later patch of that minor
version (openkal clause 8); with an exact version, a consumer that names openkal
0.25.1 could not resolve with this implementation.

## What 0.23.1 corrects

**A handle is retired before its descriptor is closed.** A connection, a listener
and a datagram socket were closed first and retired second. The kernel gives a
closed number to the next open in any context, so a file opened by another context
between the two took the number with the generation the socket's handle still had,
and the retire then made the file's handle stale: its stream was answered as zero,
which is standard input, its reads returned nothing of the file, and its descriptor
was never closed (openkal-linux#53; this implementation has the same construction).
Every release is now one function, which retires and then closes.

**One release closes.** The generation is advanced by a compare-and-exchange from
the value the handle carries, so a second release of the same word, in the same
context or another, closes nothing. It is read and advanced through the atomic
operations.

**A released handle's stream is no stream.** `kal_fs_stream` and `kal_net_stream`
answer a handle that names no live descriptor with a word no descriptor has, and a
transfer upon it reports `kal_err_invalid`. They answered zero.

## What 0.23 adds (openkal 0.25)

**A second name for a file** (`kal_fs_hard_link`) is `linkat` with no flags, so a
final link receives the name itself. `KAL_FS_PROP_HARD_LINKS` is claimed on APFS
and HFS+, which store several names for one file, and not on a network volume,
whose answer depends on its server. A directory is refused with
`kal_err_is_directory` before the call, because the kernel's own answer (`EPERM`)
names a permission; two volumes are refused by the kernel with `EXDEV`, which is
reported as `kal_err_not_supported`.

**The requests to end are counted.** The handler adds one to the stop word for each
request, and one where the count would wrap to zero, in a single compare-and-exchange,
so two handlers that interrupt one another each count.

## What 0.21 adds (openkal 0.23)

**A region at an address.** `kal_exec_alloc_at` passes the address as a hint,
which this kernel honours where nothing is there, and releases a mapping placed
elsewhere: `MAP_FIXED` would replace what is there. `KAL_EXEC_PROP_PLACE` is
claimed where executable memory is available.

**A part sealed, a part read in.** `kal_exec_seal_part` lowers the part's
greatest protection with `mach_vm_protect` for `KAL_EXEC_SEAL_FOREVER`, which
this kernel does not raise again; `KAL_EXEC_MAP_PREFETCH` is `MADV_WILLNEED`.

**A handle with less** (`kal_fs_dir_attenuate`), with its record and the
statement that nothing beneath changes: the table openkal-linux keeps, with the
listing read by `getdirentries64` and a record reopened to append through the
name `F_GETPATH` gives. **A listing with attributes**: `getattrlistbulk` returns
a batch of entries with their kind, size, time and identity, and
`KAL_FS_PROP_LIST_INFO` is claimed.

**Confinement** (`KAL_SPAWN_CONFINE`): a sandbox profile written from the grants
and their rights, applied with `sandbox_init_with_parameters` in the duplicate
before it is replaced.

**Observation.** A fault is reported on an alternate stack, naming each frame's
file from `proc_pidinfo(PROC_PIDREGIONPATHINFO)` and its symbol from the file's
Mach-O or ELF table. Samples are `ITIMER_PROF` and `SIGPROF`; touches are a part
made readable and not executable, each page made executable again at its first
execution (`SIGBUS` or `SIGSEGV`) and recorded. `kal_process_info`
reports faults from `getrusage` for this program and `PROC_PIDTASKINFO` for
another; `kal_memory_info` is `hw.memsize` and `kern.memorystatus_level`.

**A suspension is not processor time (0.21.1).** The kernel reads the word a
wait names (`ulock_wait`) without taking a fault and answers `EFAULT` for a page
not yet present. `kal_time_sleep` waited on a word of zeros nothing had written,
so every wait failed at once and a sleep was a spin of the processor for its
whole length: 200 ms asleep cost 127 to 200 ms of processor time on the arm64
and x86_64 runners. The word is now on the sleeping context's stack, and every
wait reads its word and asks again on `EFAULT`, as the system's own C library
does. The conformance suite asserts that 200 ms asleep is under 50 ms of
processor time.

**Asked before this implementation's initialiser ran (0.21.3).** This format
runs initialisers in link order, and an initialiser linked ahead of this package
asks first: openkal-musl's, which reads the program's directories when it brings
the C library up, ahead of this package in the hosted arrangement. It was
answered as though the program had been started with none: the directories a
starter granted, with their rights, gave way to this implementation's defaults,
the whole file system writable (mcpplibs/os's process test: a program granted a
directory read-only created a file in it). The arguments and the environment
are now taken from the loader's record of them (`_NSGetArgc`, `_NSGetArgv`,
`_NSGetEnviron`) when they have not been recorded yet. The conformance suite
asks from an initialiser linked ahead of the package.

**The granularity is the machine's (0.21.2).** `kal_time_monotonic_granularity`
read the source until it changed, and the difference --- 41, 42 or more as the
reading loop was scheduled --- differed from one start of a program to the next.
It is now the kernel's tick (`mach_timebase_info`) rounded up: 42 ns on arm64,
1 ns on x86_64. openkal-image's runner compares it among the implementation's
facts before it uses a snapshot of a program's initialisers, and declined one
for that difference alone. The conformance suite asserts that another start of
a program states the same granularity.

## What 0.20 adds (openkal 0.22)

**The null device at a position.** `KAL_SPAWN_NULL_IN`, `KAL_SPAWN_NULL_OUT` and
`KAL_SPAWN_NULL_ERR` place `/dev/null` at the started program's standard input,
output or error; `KAL_PROCESS_PROP_NULL_STREAMS` is claimed. The device is opened
in the duplicate that becomes the program, so the caller holds no descriptor for
it. A flag beside a stream at the same position is `kal_err_invalid`.

## What 0.19 adds (openkal 0.21)

**Instructions from a file.** `kal_exec_map_part` maps the file's pages over part
of a region (`mmap` with `MAP_FIXED`, private), read, or read and executed;
`KAL_EXEC_PROP_FILE` is claimed where executable memory is available.

**An ended program's processor time.** `kal_process_info` reports `cpu_ns` of a
started program that has ended from the record the kernel keeps until it is
collected (`proc_pid_rusage`), as its peak memory.

**A chunk of `kal_alloc` is carved as it is used.** A free list threaded through
each 1 MiB chunk when it was mapped made the whole chunk resident. A block is
now carved when it is handed out, and an alignment wider than 4096 bytes is
mapped.

## What 0.18 adds (openkal 0.20)

**Transfers at an offset** are the kernel's `pread` and `pwrite`.

**Regions.** `openkal.region` over `mmap`: this kernel does not charge backing
apart from reservation, so `KAL_REGION_PROP_OVERCOMMIT` is claimed and
`kal_region_commit` makes no call. Returning a part's backing is a fresh fixed
anonymous mapping over it --- the kernel's advice for unneeded pages keeps their
contents until it wants the memory, and the specification promises zero after
`kal_region_decommit` --- and discarding is that advice, `madvise(MADV_FREE)`.

**A volume is asked once.** Whether a file may be started is a property of its
volume as well as of its node (`KAL_INFO_EXECUTABLE`); the volume's answer
(`fstatfs64`) is kept by the device number the node reports, so a `stat` that
wants the field makes one system call. Eight volumes are kept.

**What a program and a unit use.** `KAL_PINFO_MEMORY` is the footprint the
system's own tools report (`proc_pid_rusage`, `ri_phys_footprint` and
`ri_lifetime_max_phys_footprint`). The kernel keeps an ended program's record
until it is collected, so `kal_process_wait` waits without collecting (`waitid`
with `WNOWAIT`) and `kal_process_close` collects. A unit is a process group; the
kernel lists its members (`proc_listpgrppids`) and a unit's use is their
footprints summed (`KAL_PROCESS_PROP_JOB_USAGE`).

**A limit on a unit is supervised** (`KAL_PROCESS_PROP_JOB_LIMIT_SUPERVISED`):
a context started with the first limit observes the limited units every 500 ms
below half the limit, 200 ms below four fifths and 100 ms above, and ends a unit
over its limit with SIGKILL; `kal_process_wait` reports its programs with
`KAL_TERMINATED_LIMIT`. This kernel has no ceiling upon a set of programs to
which the limit could be left.
