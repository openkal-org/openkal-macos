// openkal.conn's message shapes and its stream with handles (openkal 0.27, clause 7.22; the
// channel of 0.26.3), as this kernel does it. conn.cpp dispatches here.
//
// A PAIR OF LOCAL STREAM SOCKETS, AND MESSAGES FRAMED HERE. This system has no
// local socket that keeps message boundaries and also says when its peer has
// gone (`SOCK_SEQPACKET' is not offered for local sockets), so a message is
//
//     <length: u32> <count: u32> <kind: u32> x count <the caller's bytes>
//
// written by one `sendmsg', its descriptors (`SCM_RIGHTS') attached to it. The
// kernel delivers descriptors with the bytes they were sent with, so they are
// received with the header. Nothing is kept in a table here (clause 7.1). A
// directory's kind carries above it the rights the handle was attenuated to
// (openkal 0.27.4), and the receiver's handle has those: an earlier receiver
// finds a kind it does not know.
//
// A DIRECTORY FOR A CONFINED PROGRAM goes with what lets that program use it (sandbox.h, `vouch'). Whether the peer needs that
// is asked of the system, by the program that last used the peer's end. The texts are in a pipe, a descriptor after the
// message's own, and a position of the directory's word says that there is one for it: nothing else of the message differs,
// and a program that is not confined is never sent one.
//
// A MESSAGE MAY BE THERE IN PART, since the socket is a stream: where its peer
// waits for room, or sends it through a queue that keeps its place (event.cpp).
// One whose rest will not come, its sender ended or its send cancelled, is
// kal_err_closed: the peer never sent it.
//
// A MESSAGE THAT DOES NOT FIT STAYS. Its header is read with MSG_PEEK and no
// control buffer, which takes neither the bytes nor the descriptors; only a
// message that fits is taken.
//
// NO SIGNAL FOR A CLOSED PEER: each socket is made with SO_NOSIGPIPE, so a send
// to a peer that has gone reports kal_err_closed instead of ending the program.
#include "sys.h"
#include "handle.h"
#include "internal.h"
#include "rights.h"
#include "lent.h"
#include "sandbox.h"
#include <openkal/conn.h>
#include <openkal/process.h>
#include <openkal/types.h>

namespace {

constexpr okm_long nr_recvmsg = 27, nr_sendmsg = 28, nr_socketpair = 135;
constexpr okm_long af_unix = 1, scm_rights = 1, so_type = 0x1008, so_nosigpipe = 0x1022,
                   so_sndbuf = 0x1001, so_rcvbuf = 0x1002;
constexpr okm_long msg_peek = 0x2, msg_ctrunc = 0x20, msg_waitall = 0x40;

constexpr kal_uintptr kMaxBytes = 65536;
constexpr kal_uintptr kMaxHandles = 64;
constexpr kal_u32 kKindMask = 0xffu, kVouched = 0x100u, kRightsAt = 16;   // in the message's word for a handle

struct kiovec { void* base; okm_uptr len; };
struct kmsghdr {
    void* name; unsigned namelen;
    kiovec* iov; int iovlen;
    void* control; unsigned controllen;
    int flags;
};
struct kcmsghdr { unsigned len; int level; int type; };

constexpr unsigned align4(unsigned n) { return (n + 3u) & ~3u; }
constexpr unsigned cmsg_space(unsigned data) { return align4(sizeof(kcmsghdr)) + align4(data); }
constexpr unsigned cmsg_len(unsigned data) { return align4(sizeof(kcmsghdr)) + data; }

// Whether `fd' is one end of a channel: a local stream socket.
bool is_channel(int fd) {
    int type = 0;
    unsigned len = sizeof type;
    if (okm::failed(okm::sys(okm::nr_getsockopt, fd, okm::sol_socket, so_type,
                             reinterpret_cast<okm_long>(&type), reinterpret_cast<okm_long>(&len))))
        return false;
    if (type != okm::sock_stream) return false;
    unsigned char address[128] = {};
    unsigned alen = sizeof address;
    if (okm::failed(okm::sys(okm::nr_getsockname, fd, reinterpret_cast<okm_long>(address),
                             reinterpret_cast<okm_long>(&alen))))
        return false;
    return alen >= 2 && address[1] == af_unix;   // the first byte is a length, the second the family
}

bool is_directory(int fd) {
    okm::kstat64 st{};
    return !okm::failed(okm::sys(okm::nr_fstat64, fd, reinterpret_cast<okm_long>(&st)))
        && (okm::stat_mode(st) & okm::s_ifmt) == okm::s_ifdir;
}

int descriptor_of(const kal_handle& c, okm::directory& dir) {
    switch (c.kind) {
        case KAL_KIND_STREAM:
        case KAL_KIND_STREAM_OWNED: {
            const okm_long fd = static_cast<okm_long>(c.h);
            return fd >= 0 && fd < okm::kMaxDescriptor ? static_cast<int>(fd) : -1;
        }
        case KAL_KIND_DIR: {
            const int fd = dir.open(c.h);
            return fd >= 0 && is_directory(fd) ? fd : -1;
        }
        case KAL_KIND_FILE: {
            const int fd = okm::unpack(c.h);
            return fd >= 0 && !is_directory(fd) ? fd : -1;
        }
        case KAL_KIND_CONN: {   // a message-shaped connection; a stream-shaped one travels as its stream
            if (!okm::message_conn(c.h)) return -1;
            const int fd = okm::unpack(okm::conn_word(c.h));
            return fd >= 0 && is_channel(fd) ? fd : -1;
        }
        default: return -1;
    }
}

// The kind a received descriptor is, given the kind it was sent as: a stream received is the
// receiver's own (openkal 0.27, clause 7.22).
kal_uintptr kind_received(kal_uintptr kind) {
    return kind == KAL_KIND_STREAM || kind == KAL_KIND_STREAM_OWNED ? KAL_KIND_STREAM_OWNED : kind;
}

// The handle a received descriptor becomes: a stream is a bare descriptor, a connection a message-shaped
// one's word, every other kind a packed handle.
kal_uintptr handle_of(kal_uintptr kind, int fd) {
    if (kind_received(kind) == KAL_KIND_STREAM_OWNED) return static_cast<kal_uintptr>(fd);
    const kal_uintptr h = okm::pack(fd);
    return kind == KAL_KIND_CONN && h != 0 ? h | okm::kMessageConn : h;
}

// The part of `whole' from its byte `from', at most `n' bytes of it, and how many vectors it takes.
int part_of(const kiovec (&whole)[2], okm_uptr from, okm_uptr n, kiovec (&part)[2]) {
    int parts = 0;
    for (const kiovec& v : whole) {
        if (from >= v.len) { from -= v.len; continue; }
        const okm_uptr there = v.len - from, taken = there < n ? there : n;
        if (taken > 0) part[parts++] = { static_cast<char*>(v.base) + from, taken };
        n -= taken;
        from = 0;
    }
    return parts;
}

// Of `n' bytes, those a socket with `room' takes without waiting, beside `control' bytes of descriptors.
okm_uptr within(okm_uptr n, okm_uptr room, okm_uptr control) {
    const okm_uptr most = room > control ? room - control : 1;
    return n < most ? n : most;
}

// The handle a descriptor received with the word `word' becomes; 0 where there is no room
// for it, and it is then still the caller's.
kal_uintptr take(kal_u32 word, int fd) {
    if ((word & kKindMask) != KAL_KIND_DIR || (word >> kRightsAt) == 0) return handle_of(word & kKindMask, fd);
    int own = -1;
    if (okm::rights::attenuate(fd, word >> kRightsAt, -1, &own) != kal_ok) return 0;
    okm::sys(okm::nr_close, fd);
    return handle_of(KAL_KIND_DIR, own);
}

// Each end is close-on-exec and sends no signal; and its buffers hold one message
// of the limit, header and all, so a message the limit admits is taken by an
// empty channel at once, as a packet socket elsewhere takes it: a local stream
// socket here starts with a few kilobytes. A system that grants less keeps what
// it grants; sending then waits for the reader, as it may.
constexpr int kRoom = static_cast<int>(2 * (sizeof(kal_u32) * (2 + kMaxHandles) + kMaxBytes));

// Without a signal for a closed peer. A socket whose peer has gone takes no option any more (EINVAL): one that
// was accepted has its listener's.
bool quiet(int fd) {
    const int one = 1;
    const okm_long r = okm::sys(okm::nr_setsockopt, fd, okm::sol_socket, so_nosigpipe, reinterpret_cast<okm_long>(&one), sizeof one);
    return !okm::failed(r) || r == -okm::e_inval;
}

bool prepare(int fd) {
    const int room = kRoom;
    if (okm::failed(okm::sys(okm::nr_fcntl, fd, okm::f_setfd, okm::fd_cloexec)) || !quiet(fd)) return false;
    okm::sys(okm::nr_setsockopt, fd, okm::sol_socket, so_sndbuf, reinterpret_cast<okm_long>(&room), sizeof room);
    okm::sys(okm::nr_setsockopt, fd, okm::sol_socket, so_rcvbuf, reinterpret_cast<okm_long>(&room), sizeof room);
    return true;
}

// The program at the other end: the last that used it, which a program does when it takes an end over (`used').
int peer(int fd) {
    int pid = 0;
    unsigned n = sizeof pid;
    return okm::failed(okm::sys(okm::nr_getsockopt, fd, 0 /* SOL_LOCAL */, 2 /* LOCAL_PEERPID */, reinterpret_cast<okm_long>(&pid), reinterpret_cast<okm_long>(&n))) ? 0 : pid;
}

// What lets the peer use the directories whose words are marked, in a pipe: its end to read, or -1.
int vouched(int fd, const int* carried, kal_u32* words, kal_uintptr count, bool made) {
    const int pid = peer(fd);
    if (pid <= 0 || pid == static_cast<int>(okm::sys(okm::nr_getpid))) return -1;
    kal_stream in{}, out{};
    bool any = false;
    char text[okm::vouch::kLongest];
    for (kal_uintptr i = 0; i < count; ++i) {
        const bool only_read = (words[i] >> kRightsAt) & okm::rights::read_only;
        if ((words[i] & kKindMask) != KAL_KIND_DIR || !okm::vouch::wanted(pid, carried[i], only_read)) continue;
        if (made) { words[i] |= kVouched; continue; }      // the descriptors have gone with the first part
        const okm_uptr n = okm::vouch::text(carried[i], only_read, text, sizeof text);
        if (n == 0) continue;
        if (!any) {
            if (kal_process_pipe(&in, &out) != kal_ok) return -1;
            okm::sys(okm::nr_fcntl, static_cast<okm_long>(out.h), okm::f_setfl, okm::o_nonblock);
            any = true;
        }
        // What the pipe has no room for is not vouched for. A write of this size is whole or none.
        if (okm::sys(okm::nr_write, static_cast<okm_long>(out.h), reinterpret_cast<okm_long>(text), static_cast<okm_long>(n)) == static_cast<okm_long>(n)) words[i] |= kVouched;
    }
    if (!any) return -1;
    okm::sys(okm::nr_close, static_cast<okm_long>(out.h));
    return static_cast<int>(in.h);
}

// Takes every text there is.
void take_texts(int fd) {
    char text[okm::vouch::kLongest];
    okm_uptr n = 0;
    for (;;) {
        const okm_long r = okm::sys(okm::nr_read, fd, reinterpret_cast<okm_long>(text + n), static_cast<okm_long>(sizeof text - n));
        if (okm::interrupted(r)) continue;
        if (okm::failed(r) || r == 0) break;
        n += static_cast<okm_uptr>(r);
        for (okm_uptr k = 0; k < n; ++k) {
            if (text[k] != '\0') continue;
            okm::vouch::taken(text);
            okm::copy(text, text + k + 1, n - k - 1);
            n -= k + 1;
            k = static_cast<okm_uptr>(-1);
        }
        if (n == sizeof text) break;
    }
    okm::sys(okm::nr_close, fd);
}

}  // namespace

namespace okm {
// To the kernel an end is its last user's, and only what reads or writes is a use.
void used(int fd) {
    char byte;
    sys(29 /* recvfrom */, fd, reinterpret_cast<okm_long>(&byte), 1, msg_peek | 0x80 /* MSG_DONTWAIT */, 0, 0);
}
}  // namespace okm

extern "C" {

int okm_channel_pair(kal_conn* a, kal_conn* b) {
    if (a == nullptr || b == nullptr) return kal_err_invalid;
    int fds[2] = { -1, -1 };
    const okm_long r = okm::sys(nr_socketpair, af_unix, okm::sock_stream, 0, reinterpret_cast<okm_long>(fds));
    if (okm::failed(r)) return okm::translate(r);
    if (!prepare(fds[0]) || !prepare(fds[1])) {
        okm::sys(okm::nr_close, fds[0]);
        okm::sys(okm::nr_close, fds[1]);
        return kal_err_io;
    }
    *a = kal_conn{ okm::pack(fds[0]) };
    *b = kal_conn{ okm::pack(fds[1]) };
    return kal_ok;
}

kal_uintptr okm_channel_size(kal_uintptr len, kal_uintptr count) { return (2 + count) * sizeof(kal_u32) + len; }

int okm_channel_send(kal_conn c, const void* bytes, kal_uintptr len,
                     const kal_handle* handles, kal_uintptr count) {
    kal_uintptr moved = 0;
    int e;
    do e = okm_channel_send_part(c, bytes, len, handles, count, ~kal_uintptr{0}, &moved);
    while (e == kal_ok && moved < okm_channel_size(len, count));
    return e;
}

int okm_channel_send_part(kal_conn c, const void* bytes, kal_uintptr len, const kal_handle* handles, kal_uintptr count,
                          kal_uintptr room, kal_uintptr* moved) {
    const int fd = okm::unpack(c.h);
    if (fd < 0 || (len > 0 && bytes == nullptr) || (count > 0 && handles == nullptr)) return kal_err_invalid;
    if (len > kMaxBytes || count > kMaxHandles) return kal_err_invalid;
    kal_u32 head[2 + kMaxHandles];
    int carried[kMaxHandles + 1];
    okm::directory dirs[kMaxHandles];
    head[0] = static_cast<kal_u32>(len);
    head[1] = static_cast<kal_u32>(count);
    for (kal_uintptr i = 0; i < count; ++i) {
        // A unit is carried where one can be kept (clause 7.26), which this kernel has no set for.
        if (handles[i].kind == KAL_KIND_JOB && handles[i].h != 0) return kal_err_not_supported;
        carried[i] = descriptor_of(handles[i], dirs[i]);
        if (carried[i] < 0) return kal_err_invalid;
        head[2 + i] = static_cast<kal_u32>(handles[i].kind);
        if (handles[i].kind != KAL_KIND_DIR) continue;
        const okm_u32 rights = okm::rights::of(carried[i]);
        // What is reached is recorded in a file of the sender's, which nothing carries.
        if ((rights & okm::rights::recorded) != 0) return kal_err_not_supported;
        head[2 + i] |= rights << kRightsAt;
    }
    const int texts = vouched(fd, carried, head + 2, count, *moved != 0);
    const struct closed { int fd; ~closed() { if (fd >= 0) okm::sys(okm::nr_close, fd); } } after{ texts };
    const kiovec whole[2] = { { head, (2 + count) * sizeof(kal_u32) }, { const_cast<void*>(bytes), len } };
    alignas(8) unsigned char control[cmsg_space((kMaxHandles + 1) * sizeof(int))];
    kmsghdr m{};
    if (count > 0 && *moved == 0) {   // the descriptors go with the first part
        auto* h = reinterpret_cast<kcmsghdr*>(control);
        const kal_uintptr all = count + (texts >= 0 ? 1 : 0);
        carried[count] = texts;
        h->len = cmsg_len(static_cast<unsigned>(all * sizeof(int)));
        h->level = static_cast<int>(okm::sol_socket);
        h->type = static_cast<int>(scm_rights);
        okm::copy(control + align4(sizeof(kcmsghdr)), carried, all * sizeof(int));
        m.control = control;
        m.controllen = cmsg_space(static_cast<unsigned>(all * sizeof(int)));
    }
    // One call for the whole message, or for what there is room for.
    kiovec part[2];
    m.iov = part;
    m.iovlen = part_of(whole, *moved, within(okm_channel_size(len, count) - *moved, room, m.controllen), part);
    okm_long r;
    const okm::quietly without_signal(fd);
    do {
        r = okm::sys(nr_sendmsg, fd, reinterpret_cast<okm_long>(&m), 0);
    } while (okm::interrupted(r));
    if (okm::failed(r)) return okm::translate(r);
    *moved += static_cast<kal_uintptr>(r);
    return kal_ok;
}

kal_uintptr okm_channel_next(kal_conn c, kal_uintptr there) {
    kal_u32 sizes[2] = {};
    if (there < sizeof sizes) return sizeof sizes;
    const int fd = okm::unpack(c.h);
    int held = 0;
    unsigned n = sizeof held;
    okm_long r = okm::sys(okm::nr_getsockopt, fd, okm::sol_socket, so_rcvbuf, reinterpret_cast<okm_long>(&held),
                          reinterpret_cast<okm_long>(&n));
    if (okm::failed(r) || held < kRoom) return 0;
    kiovec iov[1] = { { sizes, sizeof sizes } };
    kmsghdr peek{};
    peek.iov = iov;
    peek.iovlen = 1;
    do {
        r = okm::sys(nr_recvmsg, fd, reinterpret_cast<okm_long>(&peek), msg_peek);
    } while (okm::interrupted(r));
    if (r != sizeof sizes || sizes[0] > kMaxBytes || sizes[1] > kMaxHandles) return 0;
    return okm_channel_size(sizes[0], sizes[1]);
}

int okm_channel_receive(kal_conn c, void* bytes, kal_uintptr room, kal_uintptr* len,
                        kal_handle* handles, kal_uintptr slots, kal_uintptr* count) {
    const int fd = okm::unpack(c.h);
    if (fd < 0 || len == nullptr || count == nullptr || (room > 0 && bytes == nullptr)
        || (slots > 0 && handles == nullptr))
        return kal_err_invalid;
    // The two counts, without taking anything.
    kal_u32 sizes[2] = {};
    kiovec peek_iov[1] = { { sizes, sizeof sizes } };
    kmsghdr peek{};
    peek.iov = peek_iov;
    peek.iovlen = 1;
    okm_long r;
    do {
        r = okm::sys(nr_recvmsg, fd, reinterpret_cast<okm_long>(&peek), msg_peek | msg_waitall);
    } while (okm::interrupted(r));
    if (okm::failed(r)) return okm::translate(r);
    if (r < static_cast<okm_long>(sizeof sizes)) return kal_err_closed;
    if (sizes[1] > kMaxHandles || sizes[0] > kMaxBytes) return kal_err_io;
    const kal_uintptr body = sizes[0], n = sizes[1];
    *len = body;
    *count = n;
    if (body > room || n > slots) return kal_err_no_space;

    // Its descriptors are with its first part, and the rest follows it.
    kal_u32 head[2 + kMaxHandles];
    const kiovec whole[2] = { { head, (2 + n) * sizeof(kal_u32) }, { bytes, body } };
    const okm_uptr total = okm_channel_size(body, n);
    int received[kMaxHandles + 1];
    kal_uintptr got = 0;
    bool cut = false;
    for (okm_uptr have = 0; have < total;) {
        alignas(8) unsigned char control[cmsg_space((kMaxHandles + 1) * sizeof(int))];
        kiovec part[2];
        kmsghdr m{};
        m.iov = part;
        m.iovlen = part_of(whole, have, total - have, part);
        if (n > 0 && have == 0) {
            m.control = control;
            m.controllen = cmsg_space(static_cast<unsigned>((n + 1) * sizeof(int)));
        }
        do {
            r = okm::sys(nr_recvmsg, fd, reinterpret_cast<okm_long>(&m), msg_waitall);
        } while (okm::interrupted(r));
        if (okm::failed(r) || r == 0) {   // the rest will not come
            for (kal_uintptr i = 0; i < got; ++i) okm::sys(okm::nr_close, received[i]);
            return r == 0 ? kal_err_closed : okm::translate(r);
        }
        if (m.controllen >= cmsg_len(0)) {
            const auto* h = reinterpret_cast<const kcmsghdr*>(control);
            if (h->level == okm::sol_socket && h->type == scm_rights) {
                got = (h->len - cmsg_len(0)) / sizeof(int);
                okm::copy(received, control + align4(sizeof(kcmsghdr)), got * sizeof(int));
            }
        }
        cut = cut || (m.flags & msg_ctrunc) != 0;
        have += static_cast<okm_uptr>(r);
    }
    bool texts = false;
    for (kal_uintptr i = 0; i < n; ++i) texts = texts || (head[2 + i] & kVouched) != 0;
    if (got != n + (texts ? 1 : 0) || cut) {
        for (kal_uintptr i = 0; i < got; ++i) okm::sys(okm::nr_close, received[i]);
        return kal_err_io;
    }
    if (texts) take_texts(received[n]);
    for (kal_uintptr i = 0; i < n; ++i) {
        okm::sys(okm::nr_fcntl, received[i], okm::f_setfd, okm::fd_cloexec);
        if ((head[2 + i] & kKindMask) == KAL_KIND_CONN) okm::used(received[i]);
    }
    for (kal_uintptr i = 0; i < n; ++i) {
        const kal_uintptr h = take(head[2 + i], received[i]);
        if (h != 0 || kind_received(head[2 + i] & kKindMask) == KAL_KIND_STREAM_OWNED) {
            handles[i] = kal_handle{ kind_received(head[2 + i] & kKindMask), h };
            continue;
        }
        for (kal_uintptr k = i; k < n; ++k) okm::sys(okm::nr_close, received[k]);
        for (kal_uintptr k = 0; k < i; ++k) okm_release(handles[k]);
        return kal_err_no_memory;
    }
    return kal_ok;
}

int okm_channel_limits(kal_uintptr* bytes, kal_uintptr* handles) {
    if (bytes == nullptr || handles == nullptr) return kal_err_invalid;
    *bytes = kMaxBytes;
    *handles = kMaxHandles;
    return kal_ok;
}

int okm_channel_adopt(kal_stream s, kal_conn* out) {
    if (out == nullptr) return kal_err_invalid;
    const okm_long fd = static_cast<okm_long>(s.h);
    if (fd < 0 || fd >= okm::kMaxDescriptor || !is_channel(static_cast<int>(fd))) return kal_err_invalid;
    *out = kal_conn{ okm::pack(static_cast<int>(fd)) };
    return kal_ok;
}

// A CHANNEL REACHED BY A NAME: the channel is a local stream socket already, so
// the rendezvous is `okm_net_listen_at''s own (net.cpp), each end prepared as a
// pair's is. A connector's framed messages wait in its socket until it is accepted, and are there also
// where it has gone by then.
int okm_channel_listen_at(kal_dir base, const char* name, kal_uintptr len, kal_listener* out) {
    if (out == nullptr) return kal_err_invalid;
    const int e = okm::listen_at(base, name, len, out->h);
    if (e == kal_ok) quiet(okm::unpack(out->h));
    return e;
}

int okm_channel_accept(kal_listener l, kal_conn* out) {
    const int fd = okm::unpack(l.h);
    if (fd < 0 || out == nullptr) return kal_err_invalid;
    for (;;) {
        const okm_long r = okm::sys(okm::nr_accept, fd, 0, 0);
        if (okm::interrupted(r)) continue;
        if (okm::failed(r)) return okm::translate(r);
        if (!prepare(static_cast<int>(r))) {
            okm::sys(okm::nr_close, r);
            return kal_err_io;
        }
        okm::used(static_cast<int>(r));
        out->h = okm::pack(static_cast<int>(r));
        return kal_ok;
    }
}

int okm_channel_connect_at(kal_dir base, const char* name, kal_uintptr len, okm_u64 ns, kal_conn* out) {
    if (out == nullptr) return kal_err_invalid;
    kal_uintptr h = 0;
    if (const int rc = okm::connect_at(base, name, len, ns, h); rc != kal_ok) return rc;
    const int fd = okm::unpack(h);
    if (!prepare(fd)) {
        okm::sys(okm::nr_close, fd);
        return kal_err_io;
    }
    okm::used(fd);
    out->h = h;
    return kal_ok;
}

// A STREAM WITH HANDLES: bytes as written, descriptors beside them (`SCM_RIGHTS', no header) --- the
// convention a protocol of this system's programs uses. The descriptors travel with the first byte of
// the send, all or none, so a send that carries any carries at least one byte. A connection is openkal's own
// and travels only in a message.
int okm_stream_send(int fd, const void* bytes, kal_uintptr len, const kal_handle* handles, kal_uintptr count,
                    kal_uintptr room, kal_uintptr* sent) {
    if (fd < 0 || sent == nullptr || (len > 0 && bytes == nullptr) || (count > 0 && handles == nullptr))
        return kal_err_invalid;
    if (count > kMaxHandles || (count > 0 && len == 0)) return kal_err_invalid;
    int carried[kMaxHandles];
    okm::directory dirs[kMaxHandles];
    for (kal_uintptr i = 0; i < count; ++i) {
        if (handles[i].kind == KAL_KIND_CONN) return kal_err_invalid;
        if (handles[i].kind == KAL_KIND_JOB) return kal_err_not_supported;
        carried[i] = descriptor_of(handles[i], dirs[i]);
        if (carried[i] < 0) return kal_err_invalid;
        // The convention has no place for what a directory may not do.
        if (handles[i].kind == KAL_KIND_DIR && okm::rights::of(carried[i]) != 0) return kal_err_not_supported;
    }
    kiovec iov[1] = { { const_cast<void*>(bytes), len } };
    alignas(8) unsigned char control[cmsg_space(kMaxHandles * sizeof(int))];
    kmsghdr m{};
    m.iov = iov;
    m.iovlen = 1;
    if (count > 0) {
        auto* h = reinterpret_cast<kcmsghdr*>(control);
        h->len = cmsg_len(static_cast<unsigned>(count * sizeof(int)));
        h->level = static_cast<int>(okm::sol_socket);
        h->type = static_cast<int>(scm_rights);
        okm::copy(control + align4(sizeof(kcmsghdr)), carried, count * sizeof(int));
        m.control = control;
        m.controllen = cmsg_space(static_cast<unsigned>(count * sizeof(int)));
    }
    iov[0].len = within(len, room, m.controllen);
    okm_long r;
    const okm::quietly without_signal(fd);
    do {
        r = okm::sys(nr_sendmsg, fd, reinterpret_cast<okm_long>(&m), 0);
    } while (okm::interrupted(r));
    if (okm::failed(r)) return okm::translate(r);
    *sent = static_cast<kal_uintptr>(r);
    return kal_ok;
}

// Bytes, and the descriptors that arrived with them, each received as a file (the peer conveys no
// kind). With no room for handles, what arrives beside the bytes is released here.
int okm_stream_receive(int fd, void* bytes, kal_uintptr room, kal_uintptr* got,
                       kal_handle* handles, kal_uintptr slots, kal_uintptr* count) {
    if (fd < 0 || got == nullptr || count == nullptr || (room > 0 && bytes == nullptr)
        || (slots > 0 && handles == nullptr))
        return kal_err_invalid;
    if (slots > 0 && slots < kMaxHandles) return kal_err_invalid;
    kiovec iov[1] = { { bytes, room } };
    alignas(8) unsigned char control[cmsg_space(kMaxHandles * sizeof(int))];
    kmsghdr m{};
    m.iov = iov;
    m.iovlen = 1;
    m.control = control;
    m.controllen = sizeof control;
    okm_long r;
    do {
        r = okm::sys(nr_recvmsg, fd, reinterpret_cast<okm_long>(&m), 0);
    } while (okm::interrupted(r));
    if (okm::failed(r)) return okm::translate(r);
    *got = static_cast<kal_uintptr>(r);
    *count = 0;
    if (m.controllen >= cmsg_len(0)) {
        const auto* h = reinterpret_cast<const kcmsghdr*>(control);
        if (h->level == okm::sol_socket && h->type == scm_rights) {
            const kal_uintptr n = (h->len - cmsg_len(0)) / sizeof(int);
            int received[kMaxHandles];
            okm::copy(received, control + align4(sizeof(kcmsghdr)), n * sizeof(int));
            for (kal_uintptr i = 0; i < n; ++i) {
                if (slots == 0) { okm::sys(okm::nr_close, received[i]); continue; }
                okm::sys(okm::nr_fcntl, received[i], okm::f_setfd, okm::fd_cloexec);
                handles[i] = kal_handle{ KAL_KIND_FILE, okm::pack(received[i]) };
            }
            if (slots > 0) *count = n;
        }
    }
    return kal_ok;
}

bool okm_is_local_stream(int fd) { return is_channel(fd); }

kal_uintptr okm_conn_max_handles(void) { return kMaxHandles; }

}  // extern "C"
