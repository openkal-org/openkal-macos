// openkal.conn's message shapes and its stream with handles (openkal 0.27, clause 7.22; the
// channel of 0.26.3), as this kernel does it. conn.cpp dispatches here.
//
// A PAIR OF LOCAL STREAM SOCKETS, AND MESSAGES FRAMED HERE. This system has no
// local socket that keeps message boundaries and also says when its peer has
// gone (`SOCK_SEQPACKET' is not offered for local sockets), so a message is
//
//     <length: u32> <count, and above it the texts' length: u32> <kind: u32> x count <the texts> <the caller's bytes>
//
// written by one `sendmsg', its descriptors (`SCM_RIGHTS') attached to it. The
// kernel delivers descriptors with the bytes they were sent with, so they are
// received with the header. Nothing is kept in a table here (clause 7.1). A
// directory's kind carries above it the rights the handle was attenuated to
// (openkal 0.27.4), and the receiver's handle has those: an earlier receiver
// finds a kind it does not know.
//
// A DIRECTORY GOES WITH WHAT LETS A CONFINED PROGRAM USE IT (sandbox.h, `vouch'), whoever the peer is: one that is not confined
// may pass it on to one that is. A message with directories has a text for each in turn, some of them empty. They are among its
// bytes: a socket for them, closed here once it was sent, is read as empty by its receiver now and then, and a pipe is waited
// for, which whoever sends it may leave unwritten.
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
#include "handing.h"
#include <openkal/conn.h>
#include <openkal/memory.h>
#include <openkal/types.h>

namespace {

constexpr okm_long nr_recvmsg = 27, nr_sendmsg = 28, nr_socketpair = 135;
constexpr okm_long af_unix = 1, scm_rights = 1, so_type = 0x1008, so_nosigpipe = 0x1022,
                   so_sndbuf = 0x1001, so_rcvbuf = 0x1002;
constexpr okm_long msg_peek = 0x2, msg_ctrunc = 0x20, msg_waitall = 0x40;
// This system lets a send wait for room though MSG_DONTWAIT asks it not to (measured, 15.5); MSG_NBIO is the
// kernel's own name for one that does not.
constexpr okm_long msg_dontwait = 0x80, msg_no_wait = msg_dontwait | 0x20000;

constexpr kal_uintptr kMaxBytes = 65536;
constexpr kal_uintptr kMaxHandles = 64;
constexpr kal_u32 kKindMask = 0xffu, kRightsAt = 16;   // in the message's word for a handle
constexpr kal_u32 kCountMask = 0xffu, kTextsAt = 8;                    // in the word for how many there are
constexpr kal_uintptr kMaxTexts = kMaxHandles * okm::vouch::kLongest;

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

// Whether a received descriptor is what its sender, who may be anybody, says it is.
bool is_a(kal_uintptr kind, int fd) {
    return kind == KAL_KIND_DIR ? is_directory(fd) : kind == KAL_KIND_CONN ? is_channel(fd) : kind != KAL_KIND_FILE || !is_directory(fd);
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
int part_of(const kiovec (&whole)[3], okm_uptr from, okm_uptr n, kiovec (&part)[3]) {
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
kal_uintptr take(kal_u32 word, int fd, const char* text) {
    if ((word & kKindMask) != KAL_KIND_DIR) return handle_of(word & kKindMask, fd);
    int own = fd;
    if ((word >> kRightsAt) != 0) {
        if (okm::rights::attenuate(fd, word >> kRightsAt, -1, &own) != kal_ok) return 0;
        okm::sys(okm::nr_close, fd);
    }
    okm::vouch::came(own, text);
    return handle_of(KAL_KIND_DIR, own);
}

// Each end is close-on-exec and sends no signal; and its buffers hold one message
// of the limit, header and all, so a message the limit admits is taken by an
// empty channel at once, as a packet socket elsewhere takes it: a local stream
// socket here starts with a few kilobytes. A system that grants less keeps what
// it grants; sending then waits for the reader, as it may.
constexpr int kRoom = static_cast<int>(2 * (sizeof(kal_u32) * (2 + kMaxHandles) + kMaxTexts + kMaxBytes));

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

// Whether the two first words are those of a message.
bool are_sizes(const kal_u32 (&sizes)[2]) { return sizes[0] <= kMaxBytes && (sizes[1] & kCountMask) <= kMaxHandles && sizes[1] >> kTextsAt <= kMaxTexts; }

// The texts for the directories of a message (okm_texts), which its parts have in common.
int texts_for(const int* carried, const kal_u32* words, kal_uintptr count, okm_texts* out) {
    kal_uintptr dirs = 0;
    for (kal_uintptr i = 0; i < count; ++i) dirs += (words[i] & kKindMask) == KAL_KIND_DIR;
    if (dirs == 0) return kal_ok;
    char* const all = static_cast<char*>(kal_alloc(dirs * okm::vouch::kLongest, 1));
    if (all == nullptr) return kal_err_no_memory;
    kal_uintptr n = 0;
    for (kal_uintptr i = 0; i < count; ++i) {
        if ((words[i] & kKindMask) != KAL_KIND_DIR) continue;
        const okm_uptr one = okm::vouch::text(carried[i], ((words[i] >> kRightsAt) & okm::rights::read_only) != 0, all + n, okm::vouch::kLongest);
        if (one == 0) all[n] = '\0';
        n += one == 0 ? 1 : one;
    }
    // Of its own length: that is what it is given back by.
    if ((out->at = static_cast<char*>(kal_alloc(n, 1))) != nullptr) okm::copy(out->at, all, out->len = n);
    kal_free(all, dirs * okm::vouch::kLongest, 1);
    return out->at != nullptr ? kal_ok : kal_err_no_memory;
}

// The text that begins at `at', which is then the place of the next; an empty one where there is none whole.
const char* next_of(const okm_texts& of, kal_uintptr& at) {
    const kal_uintptr from = at;
    while (at < of.len) if (of.at[at++] == '\0') return of.at + from;
    return "";
}

}  // namespace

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

kal_uintptr okm_channel_size(kal_uintptr len, kal_uintptr count, const okm_texts& with) { return (2 + count) * sizeof(kal_u32) + with.len + len; }

void okm_texts_release(okm_texts* with) {
    if (with->at != nullptr) kal_free(with->at, with->len, 1);
    *with = {};
}

int okm_channel_send(kal_conn c, const void* bytes, kal_uintptr len,
                     const kal_handle* handles, kal_uintptr count) {
    kal_uintptr moved = 0;
    okm_texts with;
    int e;
    do e = okm_channel_send_part(c, bytes, len, handles, count, &with, ~kal_uintptr{0}, &moved);
    while (e == kal_ok && moved < okm_channel_size(len, count, with));
    okm_texts_release(&with);
    return e;
}

int okm_channel_send_part(kal_conn c, const void* bytes, kal_uintptr len, const kal_handle* handles, kal_uintptr count,
                          okm_texts* with, kal_uintptr room, kal_uintptr* moved) {
    const int fd = okm::unpack(c.h);
    if (fd < 0 || (len > 0 && bytes == nullptr) || (count > 0 && handles == nullptr)) return kal_err_invalid;
    if (len > kMaxBytes || count > kMaxHandles) return kal_err_invalid;
    kal_u32 head[2 + kMaxHandles];
    int carried[kMaxHandles];
    okm::directory dirs[kMaxHandles];
    head[0] = static_cast<kal_u32>(len);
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
    // Once for a message: one of which nothing went yet is sent with those it has.
    if (*moved == 0 && with->at == nullptr) if (const int e = texts_for(carried, head + 2, count, with); e != kal_ok) return e;
    head[1] = static_cast<kal_u32>(count | with->len << kTextsAt);
    const kiovec whole[3] = { { head, (2 + count) * sizeof(kal_u32) }, { with->at, with->len }, { const_cast<void*>(bytes), len } };
    alignas(8) unsigned char control[cmsg_space(kMaxHandles * sizeof(int))];
    kmsghdr m{};
    if (count > 0 && *moved == 0) {   // the descriptors go with the first part
        auto* h = reinterpret_cast<kcmsghdr*>(control);
        h->len = cmsg_len(static_cast<unsigned>(count * sizeof(int)));
        h->level = static_cast<int>(okm::sol_socket);
        h->type = static_cast<int>(scm_rights);
        okm::copy(control + align4(sizeof(kcmsghdr)), carried, count * sizeof(int));
        m.control = control;
        m.controllen = cmsg_space(static_cast<unsigned>(count * sizeof(int)));
    }
    // One call for the whole message, or for what there is room for.
    kiovec part[3];
    m.iov = part;
    m.iovlen = part_of(whole, *moved, within(okm_channel_size(len, count, *with) - *moved, room, m.controllen), part);
    okm_long r;
    const okm::quietly without_signal(fd);
    if (m.control != nullptr) for (kal_uintptr i = 0; i < count; ++i) okm::handing::goes(carried[i]);
    do {
        r = okm::sys(nr_sendmsg, fd, reinterpret_cast<okm_long>(&m), room != ~kal_uintptr{0} ? msg_no_wait : 0);
    } while (okm::interrupted(r));
    if (okm::failed(r)) {
        if (m.control != nullptr) for (kal_uintptr i = 0; i < count; ++i) okm::handing::stays(carried[i]);
        return okm::translate(r);
    }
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
        r = okm::sys(nr_recvmsg, fd, reinterpret_cast<okm_long>(&peek), msg_peek | msg_dontwait);
    } while (okm::interrupted(r));
    if (r != sizeof sizes || !are_sizes(sizes)) return 0;
    return okm_channel_size(sizes[0], sizes[1] & kCountMask, { nullptr, sizes[1] >> kTextsAt });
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
    if (!are_sizes(sizes)) return kal_err_io;
    const kal_uintptr body = sizes[0], n = sizes[1] & kCountMask;
    *len = body;
    *count = n;
    if (body > room || n > slots) return kal_err_no_space;

    // Its descriptors are with its first part, and the rest follows it.
    kal_u32 head[2 + kMaxHandles];
    struct texts : okm_texts { ~texts() { okm_texts_release(this); } } with;
    if ((with.len = sizes[1] >> kTextsAt) > 0 && (with.at = static_cast<char*>(kal_alloc(with.len, 1))) == nullptr) return kal_err_no_memory;
    const kiovec whole[3] = { { head, (2 + n) * sizeof(kal_u32) }, { with.at, with.len }, { bytes, body } };
    const okm_uptr total = okm_channel_size(body, n, with);
    int received[kMaxHandles];
    kal_uintptr got = 0;
    bool cut = false;
    for (okm_uptr have = 0; have < total;) {
        alignas(8) unsigned char control[cmsg_space(kMaxHandles * sizeof(int))];
        kiovec part[3];
        kmsghdr m{};
        m.iov = part;
        m.iovlen = part_of(whole, have, total - have, part);
        if (n > 0 && have == 0) {
            m.control = control;
            m.controllen = cmsg_space(static_cast<unsigned>(n * sizeof(int)));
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
    bool as_said = got == n && !cut;
    for (kal_uintptr i = 0; as_said && i < n; ++i) as_said = is_a(head[2 + i] & kKindMask, received[i]);
    if (!as_said) {
        for (kal_uintptr i = 0; i < got; ++i) okm::sys(okm::nr_close, received[i]);
        return kal_err_io;
    }
    kal_uintptr read = 0;
    for (kal_uintptr i = 0; i < n; ++i) okm::sys(okm::nr_fcntl, received[i], okm::f_setfd, okm::fd_cloexec), okm::handing::taken(received[i]);
    for (kal_uintptr i = 0; i < n; ++i) {
        const kal_uintptr h = take(head[2 + i], received[i], (head[2 + i] & kKindMask) == KAL_KIND_DIR ? next_of(with, read) : "");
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
    okm_long r;
    do r = okm::sys(okm::nr_accept, fd, 0, 0); while (okm::interrupted(r));
    if (okm::failed(r)) return okm::translate(r);
    // It has its listener's flags, which do not wait (net.cpp).
    okm::sys(okm::nr_fcntl, r, okm::f_setfl, 0);
    if (!prepare(static_cast<int>(r))) {
        okm::sys(okm::nr_close, r);
        return kal_err_io;
    }
    out->h = okm::pack(static_cast<int>(r));
    return kal_ok;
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
    for (kal_uintptr i = 0; i < count; ++i) okm::handing::goes(carried[i]);
    do {
        r = okm::sys(nr_sendmsg, fd, reinterpret_cast<okm_long>(&m), room != ~kal_uintptr{0} ? msg_no_wait : 0);
    } while (okm::interrupted(r));
    if (okm::failed(r)) {
        for (kal_uintptr i = 0; i < count; ++i) okm::handing::stays(carried[i]);
        return okm::translate(r);
    }
    *sent = static_cast<kal_uintptr>(r);
    return kal_ok;
}

// Bytes, and the descriptors that arrived with them, each received as a file (the peer conveys no
// kind). With no room for handles, what arrives beside the bytes is released here.
int okm_stream_receive(int fd, void* bytes, kal_uintptr room, kal_uintptr* got,
                       kal_handle* handles, kal_uintptr slots, kal_uintptr* count, bool wait) {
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
        r = okm::sys(nr_recvmsg, fd, reinterpret_cast<okm_long>(&m), wait ? 0 : msg_dontwait);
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
                okm::handing::taken(received[i]);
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
