#include "sys.h"
#include "handle.h"
#include "internal.h"
#include "endpoint.h"
#include "interface.h"
#include "without_waiting.h"
#include <openkal/timeout.h>
#include <openkal/time.h>

// openkal.timeout upon poll(2), transfers that do not wait, and wait4(2).
//
// A BOUNDED OPERATION IS A BOUNDED WAIT FOR READINESS AND A TRANSFER THAT DOES NOT WAIT, for as long
// as one finds nothing and the bound is not over (without_waiting.h). Readiness is reported to every
// context that waits for one thing, so a report is no promise that the thing is still there; a
// transfer that waited would wait for the next, past the bound (openkal 0.27.9, clause 6.6).
//
// The bound is therefore upon the WAIT: a transfer that has begun is not interrupted. What cannot be
// held is said in without_waiting.cpp.
//
// THIS KERNEL'S `poll' STATES ITS BOUND IN MILLISECONDS, and `ppoll' --- the
// call the other kernel uses, which takes nanoseconds --- does not exist here.
// The granularity this interface reports is therefore a millisecond, which is
// what the environment can distinguish rather than what would be convenient.

namespace {

// The bound over `once', a transfer that does not wait: what it answers, or -kal_err_again.
template <class F>
kal_intptr within(int fd, short events, okm_u64 until, F once) {
    for (unsigned missed = 0;;) {
        if (const int rc = okm::await(fd, events, until); rc != kal_ok) return -rc;
        const okm_long r = once();
        if (okm::interrupted(r)) continue;
        if (r != -okm::e_again) return okm::failed(r) ? -okm::translate(r) : static_cast<kal_intptr>(r);
        if (okm::over(until)) return -kal_err_again;
        okm::step_back(++missed, until);
    }
}

// A STREAM HANDLE IS A DESCRIPTOR AND IS NOT DECODED. stream.cpp states it in
// terms, kal_stream_read and kal_stream_write take it as one, and so must the
// wait that precedes them: the wait and the transfer that follows it have to
// name the same object or the wait answers about something else.
//
// THIS FILE USED TO DECODE IT AS AN OWNED HANDLE, AND THE DECODE SUCCEEDED.
// handle.h packs an owned handle as (generation << 32) | (fd + 1), so a bare
// descriptor N has exactly the shape of a packed handle naming N-1, and
// okm::unpack accepts it whenever generation N-1 is still zero -- which is
// every index at which no owned handle has yet been released. The wait was
// therefore performed upon descriptor N-1 and the transfer upon N.
//
// The former reading tested `unpack` and fell back when it failed, on the
// stated ground that the standard streams are not packed. That ground is
// correct and the conclusion drawn from it was not: NO stream handle is packed
// here, and of the three standard ones only kal_stdin, whose handle is zero,
// fails to decode. kal_stdout decoded to descriptor 0 and kal_stderr to 1.
//
// What a caller observed was an expiry for a stream that had bytes waiting, or
// a wait without bound inside an operation that states one, according to what
// happened to occupy the descriptor below. Both are functions of the process's
// descriptor history, so the same program answered differently when run alone
// and when run after something else -- and the index healed for good once an
// owned handle at N-1 had been released, because that advances the generation
// and makes the decode fail correctly.
//
// Found in openkal-linux, whose timeout.cpp is this file's counterpart and
// carried the same four call sites with the same two wrong.
int stream_fd(kal_stream s) { return static_cast<int>(s.h); }

}  // namespace

extern "C" {

kal_intptr kal_timeout_read(kal_stream s, void* buf, kal_uintptr len, kal_u64 ns) {
    // A transfer of zero bytes does not wait and is not bounded. Waiting first
    // would turn a call that always succeeds into one that can expire.
    if (len == 0) return 0;

    const int fd = stream_fd(s);
    return within(fd, static_cast<short>(okm::poll_in), okm::deadline(ns), [&] { return okm::take_now(fd, buf, len); });
}

// The whole buffer, or what had moved when the bound was over or a condition was met (clause 7.4):
// the room a report stands for may be less than what is to be written. A pipe takes a piece at a
// time (without_waiting.cpp), so up to a pipe's worth goes on into room that is there already
// though the bound is over: none of it waits, and a caller that asked not to wait is not given
// one piece of what there is room for.
kal_intptr kal_timeout_write(kal_stream s, const void* buf, kal_uintptr len, kal_u64 ns) {
    if (len == 0) return 0;

    const int fd = stream_fd(s);
    const okm_u64 until = okm::deadline(ns);
    const auto* from = static_cast<const unsigned char*>(buf);
    kal_uintptr done = 0;
    for (;;) {
        const kal_intptr n = within(fd, static_cast<short>(okm::poll_out), until, [&] { return okm::give_now(fd, from + done, len - done); });
        if (n <= 0) return done != 0 ? static_cast<kal_intptr>(done) : n;
        done += static_cast<kal_uintptr>(n);
        if (done == len || (done >= 65536 && okm::over(until))) return static_cast<kal_intptr>(done);
    }
}

// THE TWO OPERATIONS BELOW DO DECODE, AND THAT IS NOT AN INCONSISTENCY WITH THE
// TWO ABOVE. A listener and a datagram are owned: their handles are made by
// okm::pack and released by okm::retire, so the decode is the operation that
// recovers the descriptor and its failure is how a released handle is refused.
// A stream is borrowed and carries no generation. The four call sites divide
// exactly along that line, and the two that were wrong were the two that had a
// borrowed handle in hand.
int kal_timeout_accept(kal_listener l, kal_u64 ns, kal_conn* out) {
    if (out == nullptr) return kal_err_invalid;
    const int fd = okm::unpack(okm::conn_word(l.h));
    if (fd < 0) return kal_err_invalid;

    const okm_u64 until = okm::deadline(ns);
    for (unsigned missed = 0;;) {
        if (const int rc = okm::await(fd, static_cast<short>(okm::poll_in), until); rc != kal_ok) return rc;
        const int e = okm::accept_now(l, out);   // the listener's shape is the connection's
        if (e != kal_err_again) return e;
        if (okm::over(until)) return kal_err_again;
        okm::step_back(++missed, until);
    }
}

int kal_timeout_conn_open(kal_uintptr shape, const kal_place* at, kal_u64 ns, kal_conn* out) {
    return okm_conn_open(shape, at, ns, out);
}

kal_intptr kal_timeout_recv_from(kal_datagram d, void* buf, kal_uintptr len,
                                 kal_endpoint* from, kal_u64 ns) {
    const int fd = okm::unpack(d.h);
    if (fd < 0) return -kal_err_invalid;

    const okm_u64 until = okm::deadline(ns);
    for (unsigned missed = 0;;) {
        if (const int rc = okm::await(fd, static_cast<short>(okm::poll_in), until); rc != kal_ok) return -rc;
        const kal_intptr n = okm_datagram_recv(d, buf, len, from, false);
        if (n != -kal_err_again) return n;
        if (okm::over(until)) return n;
        okm::step_back(++missed, until);
    }
}

int kal_timeout_wait_process(kal_process p, kal_u64 ns, int* status, int* terminated) {
    if (p.h == 0) return kal_err_invalid;

    // WNOHANG AND A POLLING LOOP, BECAUSE THIS KERNEL HAS NO BOUNDED WAIT FOR A
    // CHILD EITHER. `wait4' blocks or does not wait at all; there is no bound.
    //
    // The alternative is a handler for the signal a child's end raises, which
    // is process-wide state: an implementation that installed one would take a
    // facility away from the program above it. The loop is what the environment
    // permits, and the interval is the granularity this interface reports so
    // that the polling cost is stated rather than hidden.
    constexpr okm_u64 interval_ns = 1000000ull;   // one millisecond
    // By the clock: a suspension may take longer than it was asked for.
    const okm_u64 until = okm::deadline(ns);

    for (;;) {
        // Read without collecting it (0.18): `okm_process_close' collects, as
        // after `kal_process_wait'.
        bool ended = false;
        const int e = okm::child_outcome(static_cast<okm_long>(p.h & 0xffffffffu), false,
                                         status, terminated, ended);
        if (e != kal_ok || ended) return e;

        if (okm::over(until)) return kal_err_again;

        // openkal.time's own suspension, rather than a second spelling of it.
        // This implementation provides that interface and time.cpp records what
        // this system's suspension is expressed with; reproducing it here would
        // be the same decision written twice.
        kal_time_sleep(interval_ns);
    }
}

// The bound this kernel distinguishes. `poll' takes milliseconds and there is
// no call here that takes less, so a millisecond is what an implementation can
// honestly report --- and it is also the interval the child-waiting loop above
// polls at, so a caller asking for less is not told a number one of the
// operations cannot meet.
kal_u64 kal_timeout_granularity(void) { return 1000000u; }

}  // extern "C"
