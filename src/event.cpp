// openkal.event upon kqueue(2) (openkal 0.27.1, clause 7.24).
//
// A COMPLETION QUEUE OVER A READINESS ONE, WITH NOTHING WATCHING BETWEEN TWO WAITS. A kqueue
// reports that a descriptor would transfer without blocking, and that a program ended; the
// operation the caller submitted --- the read into its buffer, the receive, the accept, the wait
// for a program --- is performed inside the caller's own kal_event_wait once it is reported,
// which is the call the caller would have made then (clause 6.3). The queue keeps the submitted
// operations and their filters in the kqueue, and no context of its own. A post rings the
// queue's own user filter.
//
// WHAT IS PERFORMED DOES NOT WAIT (without_waiting.h). Another context may have had what was
// reported, or filled the room --- several may wait for one thing (clause 6.6) --- and the wait
// here has a bound of its own, so an operation that finds nothing stays submitted until the next
// report. A write moves what there is room for at each report and keeps its place, so it
// completes once with the whole buffer or with the condition that stopped it, as kal_stream_write
// does (clauses 7.4, 7.24); so does a message's send, and one cancelled after a part of it had left
// ends the connection's sending, so that its peer finds the end and not the next message's bytes. A
// message received in part is not waited for: the filter is asked for the whole of it (NOTE_LOWAT),
// since its sender may be held for as long as its owner likes. A regular file's filter reports only what lies before its end, so a read at
// the end would never be reported: a regular file's operation is performed at submission, which a
// disk transfer is in every environment.
//
// A PROGRAM'S END IS ITS PROCESS FILTER (NOTE_EXIT). The record of an ended program is kept until
// its handle is released (process.cpp), so the wait performed after the report does not block; a
// program that ended before its filter was added is refused by the kernel (ESRCH) and is
// performed at submission.
//
// A DIRECTORY'S NAMES (0.25.9) ARE THE FILTER OF ITS NODE, which reports that a name in it was made, removed or
// given to something else, and that the directory itself is gone. It reports no writing of a file, so
// KAL_EVENT_PROP_WATCH_WRITES is not stated. The filter is upon a descriptor the operation opens for reports alone
// (O_EVTONLY), which keeps no volume from being unmounted. On a volume another computer keeps, this kernel tells
// of this one's changes alone, and a watch is refused.
//
// RELEASING A SOURCE CANCELS WHAT IS SUBMITTED UPON IT (clause 7.24): kal_close calls
// `okm::event_forget' with the descriptor before closing it, which removes it from every queue
// and completes its operations with kal_err_closed.
#include "sys.h"
#include "handle.h"
#include "internal.h"
#include "lent.h"
#include "without_waiting.h"
#include <openkal/event.h>
#include <openkal/fs.h>
#include <openkal/conn.h>
#include <openkal/process.h>
#include <openkal/memory.h>
#include <openkal/time.h>

namespace okm { int process_pid(kal_process h); }

namespace {

constexpr unsigned kMagic = 0x6b65766eu;   // "kevn"

// This kernel's queue: its calls and `struct kevent' as a 64-bit program sees it.
constexpr okm_long nr_kqueue = 362, nr_kevent = 363;
constexpr short filt_read = -1, filt_write = -2, filt_vnode = -4, filt_proc = -5, filt_user = -10;
constexpr unsigned short ev_add = 0x0001, ev_delete = 0x0002, ev_clear = 0x0020, ev_error = 0x4000, ev_eof = 0x8000;
constexpr okm_u32 note_trigger = 0x01000000u, note_exit = 0x80000000u, note_lowat = 0x00000001u;
constexpr okm_u32 note_names = 0x01u | 0x02u | 0x10u | 0x20u | 0x40u;   // of a node: DELETE, WRITE, LINK, RENAME, REVOKE

struct kevent_t {
    okm_uptr       ident;
    short          filter;
    unsigned short flags;
    okm_u32        fflags;
    okm_long       data;
    void*          udata;
};
static_assert(sizeof(kevent_t) == 32, "struct kevent");

struct ktimespec { okm_long sec, nsec; };

enum class op_kind : unsigned { read, write, recv, send, accept, exit, watch };

struct op {
    bool          used = false;
    op_kind       kind = op_kind::read;
    kal_u64       tag = 0;
    int           ident = -1;     // the descriptor; the program's number for an end; a watch's own descriptor
    kal_uintptr   word = 0;       // the handle as the caller gave it
    void*         buf = nullptr;
    kal_uintptr   len = 0;
    kal_uintptr   moved = 0;      // a write's or a send's progress: what earlier reports moved
    kal_message*  msg = nullptr;
    okm_texts     with;           // a send's, with its directories
};

struct done { kal_u64 tag; kal_intptr result; kal_uintptr word, count; };

struct queue {
    unsigned     magic = kMagic;
    int          kq = -1;
    int          lock = 0;
    int          waiting = 0;
    op*          ops = nullptr;
    kal_uintptr  ops_cap = 0;
    done*        ready = nullptr;
    kal_uintptr  ready_n = 0, ready_cap = 0;
    queue*       next = nullptr;
};

// THE LOCKS ARE HELD FOR A FEW WORDS' WORK, NEVER ACROSS A WAIT: a spin is what they need.
void spin_lock(int& l) { while (__atomic_exchange_n(&l, 1, __ATOMIC_ACQUIRE)) okm::relax(); }
void spin_unlock(int& l) { __atomic_store_n(&l, 0, __ATOMIC_RELEASE); }

// Every live queue, for a release of a source to find its operations.
int    g_lock = 0;
queue* g_queues = nullptr;

queue* of(kal_event q) {
    auto* p = reinterpret_cast<queue*>(q.h);
    return p && p->magic == kMagic ? p : nullptr;
}

template <class T>
bool grow(T*& a, kal_uintptr& cap, kal_uintptr want) {
    if (want <= cap) return true;
    kal_uintptr n = cap ? cap * 2 : 16;
    while (n < want) n *= 2;
    auto* b = static_cast<T*>(kal_alloc(n * sizeof(T), alignof(T)));
    if (!b) return false;
    for (kal_uintptr i = 0; i < n; ++i) b[i] = T{};
    for (kal_uintptr i = 0; i < cap; ++i) b[i] = a[i];
    if (a) kal_free(a, cap * sizeof(T), alignof(T));
    a = b;
    cap = n;
    return true;
}

short filter_of(op_kind k) {
    return k == op_kind::write || k == op_kind::send ? filt_write : k == op_kind::exit ? filt_proc
         : k == op_kind::watch ? filt_vnode : filt_read;
}

okm_long change(int kq, okm_uptr ident, short filter, unsigned short flags, okm_u32 fflags = 0, okm_long data = 0) {
    kevent_t c{ ident, filter, flags, fflags, data, nullptr };
    return okm::sys(nr_kevent, kq, reinterpret_cast<okm_long>(&c), 1, 0, 0, 0);
}

void ring(queue* q) { change(q->kq, 0, filt_user, 0, note_trigger); }

// A completion handed back at the next wait; the caller holds the lock. False without room.
bool finish(queue* q, kal_u64 tag, kal_intptr result, kal_uintptr word = 0, kal_uintptr count = 0) {
    if (!grow(q->ready, q->ready_cap, q->ready_n + 1)) return false;
    q->ready[q->ready_n++] = done{ tag, result, word, count };
    return true;
}

// The slot leaves the kqueue: one filter per (descriptor, direction) and per program, so the
// filter is this operation's alone. A program's filter has gone with its report.
void drop(queue* q, op& o) {
    o.used = false;
    okm_texts_release(&o.with);
    change(q->kq, static_cast<okm_uptr>(o.ident), filter_of(o.kind), ev_delete);
    if (o.kind == op_kind::watch) okm::sys(okm::nr_close, o.ident);
}

// A message whose first part has left and whose rest will not: the connection takes no other.
void cut(const op& o) {
    if (o.used && o.kind == op_kind::send && o.moved > 0) okm::sys(okm::nr_shutdown, o.ident, 1 /* SHUT_WR */);
}

// A cancelled operation, handed back at the next wait; the caller holds the lock.
void cancel(queue* q, op& o) {
    const kal_u64 tag = o.tag;
    cut(o);
    drop(q, o);
    finish(q, tag, -kal_err_closed);
}

bool regular(int fd) {
    okm::kstat64 st{};
    const okm_long r = okm::sys(okm::nr_fstat64, fd, reinterpret_cast<okm_long>(&st));
    return !okm::failed(r) && (okm::stat_mode(st) & 0170000u) == 0100000u;
}

// What has come on a socket and is not read (FIONREAD).
okm_uptr come(int fd) {
    int n = 0;
    return okm::failed(okm::sys(okm::nr_ioctl, fd, 0x4004667f, reinterpret_cast<okm_long>(&n))) || n < 0 ? 0 : static_cast<okm_uptr>(n);
}

// THE OPERATION, PERFORMED NOW THAT ITS FILTER REPORTED (or at submission, above). `room' is what
// the filter reported, the bytes there are or the bytes there is room for; ~0 where nothing bounds
// it, or the other end has gone. Completes it and releases its slot; the caller holds the lock.
//
// False where nothing moved: another context had what was reported, or took the room, and the
// operation stays submitted. `taken' is the descriptor a message was received from.
bool perform(queue* q, op& o, okm_uptr room, int& taken) {
    kal_intptr result = 0;
    kal_uintptr word = 0, count = 0;
    switch (o.kind) {
        case op_kind::read: {
            okm_long r;
            do r = okm::take_now(o.ident, o.buf, o.len);
            while (okm::interrupted(r));
            if (r == -okm::e_again) return false;
            result = okm::failed(r) ? -okm::translate(r) : static_cast<kal_intptr>(r);
            break;
        }
        case op_kind::write: {
            // What there is room for now; the rest at the next report (clause 7.4: the whole buffer, or
            // the condition that prevented it). A file is written whole.
            okm_long r = 0;
            const kal_uintptr had = o.moved;
            while (o.moved < o.len) {
                do r = okm::give_now(o.ident, static_cast<const char*>(o.buf) + o.moved, o.len - o.moved);
                while (okm::interrupted(r));
                if (okm::failed(r) || r == 0) break;
                o.moved += static_cast<kal_uintptr>(r);
            }
            if (r == -okm::e_again) return o.moved != had;   // full again: waits on with its place kept
            result = okm::failed(r) ? -okm::translate(r) : static_cast<kal_intptr>(o.len);
            break;
        }
        case op_kind::recv: {
            int e;
            if (!okm::message_conn(o.word)) {
                e = okm_conn_recv(kal_conn{ o.word }, o.msg, false);
                if (e == kal_err_again) return false;
            } else {
                // One receive at a time takes a message (conn.cpp): what has come is looked at with the turn held.
                if (!okm::claim_alone(o.ident, okm::way::in)) return false;
                if (room != ~okm_uptr{0}) {
                    const okm_uptr there = come(o.ident);
                    const kal_uintptr next = there == 0 ? 1 : okm_channel_next(kal_conn{ okm::conn_word(o.word) }, there);
                    if (next > there) {   // none, or the rest of it, at the next report
                        change(q->kq, static_cast<okm_uptr>(o.ident), filt_read, ev_add, note_lowat, static_cast<okm_long>(next));
                        okm::unclaim(o.ident, okm::way::in);
                        return false;
                    }
                }
                e = okm_conn_recv(kal_conn{ o.word }, o.msg, false);
                okm::unclaim(o.ident, okm::way::in);
                taken = o.ident;
            }
            result = e == kal_ok ? static_cast<kal_intptr>(o.msg->len) : -e;
            count = e == kal_ok ? o.msg->count : 0;
            break;
        }
        case op_kind::send: {
            const kal_message& m = *o.msg;
            const bool message = okm::message_conn(o.word);
            const kal_uintptr had = o.moved;
            // Never ~0: the queue's sends do not wait.
            const okm_uptr within = room != ~okm_uptr{0} ? room : ~okm_uptr{0} - 1;
            const int e = message ? okm_channel_send_part(kal_conn{ okm::conn_word(o.word) }, m.bytes, m.len, m.handles, m.count, &o.with, within, &o.moved)
                                  : okm_stream_send(o.ident, m.bytes, m.len, m.handles, m.count, within, &o.moved);
            if (e == kal_err_again || (e == kal_ok && message && o.moved < okm_channel_size(m.len, m.count, o.with)))
                return o.moved != had;   // the rest at the next report
            result = e != kal_ok ? -e : static_cast<kal_intptr>(message ? m.len : o.moved);
            break;
        }
        case op_kind::accept: {
            kal_conn c{};
            const int e = okm::accept_now(kal_listener{ o.word }, &c);
            if (e == kal_err_again) return false;   // another accepted what was reported
            result = e == kal_ok ? 0 : -e;
            word = e == kal_ok ? c.h : 0;
            break;
        }
        case op_kind::exit: {
            int status = 0, terminated = 0;
            const int e = kal_process_wait(kal_process{ o.word }, &status, &terminated);
            result = e == kal_ok ? 0 : -e;
            word = static_cast<kal_uintptr>(status);
            count = static_cast<kal_uintptr>(terminated);
            break;
        }
        case op_kind::watch: break;   // which name it was is not told: the caller looks
    }
    const kal_u64 tag = o.tag;
    drop(q, o);
    finish(q, tag, result, word, count);
    return true;
}

// One more operation. kal_err_again where one already waits upon the same source in the same
// direction.
int submit(kal_event qh, op o) {
    queue* q = of(qh);
    if (!q || o.ident < 0) return kal_err_invalid;
    spin_lock(q->lock);
    for (kal_uintptr i = 0; i < q->ops_cap; ++i) {
        const op& p = q->ops[i];
        const bool same = o.kind == op_kind::watch ? p.kind == o.kind && p.word == o.word : p.ident == o.ident && filter_of(p.kind) == filter_of(o.kind);
        if (p.used && same) {
            spin_unlock(q->lock);
            return kal_err_again;
        }
    }
    kal_uintptr slot = q->ops_cap;
    for (kal_uintptr i = 0; i < q->ops_cap; ++i)
        if (!q->ops[i].used) { slot = i; break; }
    if (slot == q->ops_cap && !grow(q->ops, q->ops_cap, q->ops_cap + 1)) {
        spin_unlock(q->lock);
        return kal_err_no_memory;
    }
    o.used = true;
    q->ops[slot] = o;
    // A regular file: its filter would not report the end. Performed now; its completion waits
    // for the next wait.
    if (o.kind != op_kind::exit && o.kind != op_kind::watch && regular(o.ident)) {
        int taken = -1;
        perform(q, q->ops[slot], ~okm_uptr{0}, taken);
        spin_unlock(q->lock);
        ring(q);
        return kal_ok;
    }
    const okm_long r = change(q->kq, static_cast<okm_uptr>(o.ident), filter_of(o.kind), o.kind == op_kind::watch ? ev_add | ev_clear : ev_add,
                              o.kind == op_kind::exit ? note_exit : o.kind == op_kind::watch ? note_names : 0);
    if (r == -okm::e_srch && o.kind == op_kind::exit) {
        // The program ended before its filter was added; its record is kept, so the wait is at once.
        int taken = -1;
        perform(q, q->ops[slot], 0, taken);
        spin_unlock(q->lock);
        ring(q);
        return kal_ok;
    }
    if (okm::failed(r)) {
        q->ops[slot].used = false;
        spin_unlock(q->lock);
        return okm::translate(r);
    }
    spin_unlock(q->lock);
    return kal_ok;
}

}  // namespace

namespace okm {

// A MESSAGE WAS TAKEN FROM `fd'. A queue may have asked to be told once the whole of it had come (NOTE_LOWAT),
// and the next one may be shorter: every queue's filter asks for the first byte again, or a message would lie
// before a context that is asleep (clause 6.6).
void event_taken(int fd) {
    if (!__atomic_load_n(&g_queues, __ATOMIC_ACQUIRE)) return;
    spin_lock(g_lock);
    for (queue* q = g_queues; q; q = q->next) {
        spin_lock(q->lock);
        for (kal_uintptr i = 0; i < q->ops_cap; ++i)
            if (const op& o = q->ops[i]; o.used && o.kind == op_kind::recv && o.ident == fd)
                change(q->kq, static_cast<okm_uptr>(fd), filt_read, ev_add, note_lowat, 1);
        spin_unlock(q->lock);
    }
    spin_unlock(g_lock);
}

// Before a source is released: its operations, in every queue, complete with kal_err_closed.
// (internal.h).
void event_forget(kal_uintptr kind, kal_uintptr word, int fd) {
    const bool program = kind == KAL_KIND_PROCESS, directory = kind == KAL_KIND_DIR;
    if (!__atomic_load_n(&g_queues, __ATOMIC_ACQUIRE)) return;   // no queue: every release pays one load
    spin_lock(g_lock);
    for (queue* q = g_queues; q; q = q->next) {
        spin_lock(q->lock);
        bool any = false;
        for (kal_uintptr i = 0; i < q->ops_cap; ++i) {
            op& o = q->ops[i];
            if (!o.used) continue;
            const bool match = program     ? o.kind == op_kind::exit && o.word == word
                             : directory   ? o.kind == op_kind::watch && o.word == word
                                           : o.kind != op_kind::exit && o.kind != op_kind::watch && o.ident == fd;
            if (!match) continue;
            cancel(q, o);
            any = true;
        }
        spin_unlock(q->lock);
        if (any) ring(q);
    }
    spin_unlock(g_lock);
}

kal_uintptr event_props() {
    return KAL_EVENT_PROP_PIPE | KAL_EVENT_PROP_CONN | KAL_EVENT_PROP_MESSAGE | KAL_EVENT_PROP_SEND | KAL_EVENT_PROP_FILE
         | KAL_EVENT_PROP_TERMINAL | KAL_EVENT_PROP_EXIT | KAL_EVENT_PROP_WATCH;
}

void event_close(kal_event qh) {
    queue* q = of(qh);
    if (!q) return;
    spin_lock(g_lock);
    for (queue** p = &g_queues; *p; p = &(*p)->next)
        if (*p == q) { *p = q->next; break; }
    spin_unlock(g_lock);
    for (kal_uintptr i = 0; i < q->ops_cap; ++i) cut(q->ops[i]), okm_texts_release(&q->ops[i].with);
    okm::sys(okm::nr_close, q->kq);   // its filters go with it
    for (kal_uintptr i = 0; i < q->ops_cap; ++i)
        if (q->ops[i].used && q->ops[i].kind == op_kind::watch) okm::sys(okm::nr_close, q->ops[i].ident);
    if (q->ops) kal_free(q->ops, q->ops_cap * sizeof(op), alignof(op));
    if (q->ready) kal_free(q->ready, q->ready_cap * sizeof(done), alignof(done));
    q->magic = 0;
    kal_free(q, sizeof(queue), alignof(queue));
}

}  // namespace okm

extern "C" {

int kal_event_open(kal_event* out) {
    if (!out) return kal_err_invalid;
    const okm_long kq = okm::sys(nr_kqueue);
    if (okm::failed(kq)) return okm::translate(kq);
    okm::sys(okm::nr_fcntl, kq, okm::f_setfd, okm::fd_cloexec);
    if (okm::failed(change(static_cast<int>(kq), 0, filt_user, ev_add | ev_clear))) {
        okm::sys(okm::nr_close, kq);
        return kal_err_not_supported;
    }
    void* mem = kal_alloc(sizeof(queue), alignof(queue));
    if (!mem) { okm::sys(okm::nr_close, kq); return kal_err_no_memory; }
    auto* q = static_cast<queue*>(mem);
    *q = queue{};
    q->kq = static_cast<int>(kq);
    spin_lock(g_lock);
    q->next = g_queues;
    g_queues = q;
    spin_unlock(g_lock);
    out->h = reinterpret_cast<kal_uintptr>(q);
    return kal_ok;
}

int kal_event_read(kal_event q, kal_stream s, void* buf, kal_uintptr len, kal_u64 tag) {
    if (!buf && len) return kal_err_invalid;
    if (s.h >= static_cast<kal_uintptr>(okm::kMaxDescriptor)) return kal_err_invalid;
    op o;
    o.kind = op_kind::read; o.tag = tag; o.ident = static_cast<int>(s.h); o.word = s.h; o.buf = buf; o.len = len;
    return submit(q, o);
}

int kal_event_write(kal_event q, kal_stream s, const void* buf, kal_uintptr len, kal_u64 tag) {
    if (!buf && len) return kal_err_invalid;
    if (s.h >= static_cast<kal_uintptr>(okm::kMaxDescriptor)) return kal_err_invalid;
    op o;
    o.kind = op_kind::write; o.tag = tag; o.ident = static_cast<int>(s.h); o.word = s.h;
    o.buf = const_cast<void*>(buf); o.len = len;
    return submit(q, o);
}

int kal_event_recv(kal_event q, kal_conn c, kal_message* m, kal_u64 tag) {
    if (!m || m->size < sizeof(kal_message)) return kal_err_invalid;
    op o;
    o.kind = op_kind::recv; o.tag = tag; o.ident = okm::unpack(okm::conn_word(c.h)); o.word = c.h; o.msg = m;
    return submit(q, o);
}

int kal_event_send(kal_event q, kal_conn c, const kal_message* m, kal_u64 tag) {
    if (!m || m->size < sizeof(kal_message)) return kal_err_invalid;
    op o;
    o.kind = op_kind::send; o.tag = tag; o.ident = okm::unpack(okm::conn_word(c.h)); o.word = c.h; o.msg = const_cast<kal_message*>(m);
    return submit(q, o);
}

int kal_event_accept(kal_event q, kal_listener l, kal_u64 tag) {
    op o;
    o.kind = op_kind::accept; o.tag = tag; o.ident = okm::unpack(okm::conn_word(l.h)); o.word = l.h;
    return submit(q, o);
}

int kal_event_exit(kal_event q, kal_process p, kal_u64 tag) {
    const int pid = okm::process_pid(p);
    if (pid < 0) return -pid;
    op o;
    o.kind = op_kind::exit; o.tag = tag; o.ident = pid; o.word = p.h;
    return submit(q, o);
}

int kal_event_watch(kal_event q, kal_dir d, kal_u64 tag) {
    if (!of(q)) return kal_err_invalid;
    const okm::directory dir(d.h);
    if (dir < 0) return kal_err_invalid;
    // The volumes whose names this kernel itself keeps (fs.cpp).
    if (!(okm::volume_props_of(dir) & KAL_FS_PROP_REMOVE_OPEN)) return kal_err_not_supported;
    const okm_long own = okm::sys(okm::nr_openat, dir, reinterpret_cast<okm_long>("."), 0x8000 /* O_EVTONLY */ | okm::o_directory | okm::o_cloexec, 0);
    if (own == -okm::e_mfile || own == -okm::e_nfile) return kal_err_no_space;
    if (okm::failed(own)) return okm::translate(own);
    op o;
    o.kind = op_kind::watch; o.tag = tag; o.ident = static_cast<int>(own); o.word = d.h;
    const int e = submit(q, o);
    if (e != kal_ok) okm::sys(okm::nr_close, own);
    return e;
}

int kal_event_post(kal_event qh, kal_u64 tag) {
    queue* q = of(qh);
    if (!q) return kal_err_invalid;
    spin_lock(q->lock);
    const bool ok = finish(q, tag, 0);
    spin_unlock(q->lock);
    if (!ok) return kal_err_no_memory;
    ring(q);
    return kal_ok;
}

int kal_event_cancel(kal_event qh, kal_u64 tag) {
    queue* q = of(qh);
    if (!q) return kal_err_invalid;
    spin_lock(q->lock);
    for (kal_uintptr i = 0; i < q->ops_cap; ++i) {
        op& o = q->ops[i];
        if (!o.used || o.tag != tag) continue;
        cancel(q, o);
        spin_unlock(q->lock);
        ring(q);
        return kal_ok;
    }
    spin_unlock(q->lock);
    return kal_err_not_found;
}

kal_intptr kal_event_wait(kal_event qh, kal_completion* out, kal_uintptr count, kal_u64 timeout_ns) {
    queue* q = of(qh);
    if (!q || (count && !out)) return -kal_err_invalid;
    for (kal_uintptr i = 0; i < count; ++i)
        if (out[i].size < sizeof(kal_completion)) return -kal_err_invalid;
    if (__atomic_exchange_n(&q->waiting, 1, __ATOMIC_ACQUIRE)) return -kal_err_again;
    const kal_u64 began = kal_time_monotonic();
    kal_intptr handed = 0;
    bool looked = false;   // the queue was asked once, which a bound of nothing asks for and no more
    unsigned missed = 0;   // reports in a row after which nothing moved
    for (;;) {
        spin_lock(q->lock);
        if (q->ready_n) {
            const kal_uintptr n = q->ready_n < count ? q->ready_n : count;
            for (kal_uintptr i = 0; i < n; ++i) {
                out[i].tag = q->ready[i].tag;
                out[i].result = q->ready[i].result;
                out[i].word = q->ready[i].word;
                out[i].count = q->ready[i].count;
            }
            for (kal_uintptr i = n; i < q->ready_n; ++i) q->ready[i - n] = q->ready[i];
            q->ready_n -= n;
            handed = static_cast<kal_intptr>(n);
        }
        spin_unlock(q->lock);
        if (handed || count == 0 || (looked && timeout_ns == 0)) break;
        ktimespec bound{ 0, 0 };
        ktimespec* at = nullptr;
        if (timeout_ns != KAL_EVENT_FOREVER) {
            const kal_u64 spent = kal_time_monotonic() - began;
            if (spent >= timeout_ns && timeout_ns != 0) break;
            const kal_u64 left = timeout_ns == 0 ? 0 : timeout_ns - spent;
            bound.sec = static_cast<okm_long>(left / 1000000000ull);
            bound.nsec = static_cast<okm_long>(left % 1000000000ull);
            at = &bound;
        }
        kevent_t evs[16];
        const okm_long r = okm::sys(nr_kevent, q->kq, 0, 0, reinterpret_cast<okm_long>(evs), 16, reinterpret_cast<okm_long>(at));
        if (okm::interrupted(r)) continue;   // with what is left of the bound, read again
        looked = true;
        if (okm::failed(r)) { __atomic_store_n(&q->waiting, 0, __ATOMIC_RELEASE); return -okm::translate(r); }
        bool moved = false, idle = false;
        for (okm_long i = 0; i < r; ++i) {
            const kevent_t& e = evs[i];
            if (e.filter == filt_user || (e.flags & ev_error)) continue;
            int taken = -1;
            spin_lock(q->lock);
            for (kal_uintptr j = 0; j < q->ops_cap; ++j) {
                op& o = q->ops[j];
                if (!o.used || o.ident != static_cast<int>(e.ident) || filter_of(o.kind) != e.filter) continue;
                (perform(q, o, (e.flags & ev_eof) ? ~okm_uptr{0} : e.data > 0 ? static_cast<okm_uptr>(e.data) : 1, taken) ? moved : idle) = true;
                break;
            }
            spin_unlock(q->lock);
            if (taken >= 0) okm::event_taken(taken);
        }
        // What is reported and cannot be had yet is reported again at once: a moment passes first.
        if (idle && !moved) okm::step_back(++missed, timeout_ns == KAL_EVENT_FOREVER ? 0 : began + timeout_ns);
        else missed = 0;
    }
    __atomic_store_n(&q->waiting, 0, __ATOMIC_RELEASE);
    return handed;
}

}  // extern "C"
