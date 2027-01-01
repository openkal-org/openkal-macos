#include "sys.h"
#include "internal.h"
#include "handle.h"
#include "endpoint.h"
#include "lent.h"
#include "rights.h"
#include "ports.h"
#include <openkal/conn.h>
#include <openkal/time.h>

// openkal.net upon this kernel's socket calls.
//
// A CONNECTION IS AN OWNED HANDLE AND THE STREAM IS BORROWED FROM IT, exactly as
// kal_file and okm_fs_stream are here. The owned handle carries a generation so
// that a released one stops being valid, which clause 7.2 requires; the stream
// it yields is the bare descriptor, because that is what openkal.stream's
// transfer operations take.
//
// TWO DIFFERENCES FROM THE OTHER KERNEL, BOTH IN THE SHAPE OF THE CALLS
// RATHER THAN IN WHAT THEY DO.
//
//   There is no `accept4' and no flag upon `socket' that closes a descriptor
//   across a spawn, so close-on-exec is set afterwards with `fcntl'. The two
//   steps are not equivalent to one under a concurrent spawn, and process.cpp
//   already records that this implementation states the difference rather than
//   concealing it.
//
//   A socket address carries its own length in its first byte. endpoint.h
//   writes it; a structure copied from the other kernel would put the family
//   where this one reads a length.

namespace {

int fd_of(kal_conn c)     { return okm::unpack(c.h); }
int fd_of(kal_listener l) { return okm::unpack(l.h); }

void close_on_exec(okm_long fd) {
    okm::sys(okm::nr_fcntl, fd, okm::f_setfd, okm::fd_cloexec);
}
// A LISTENER DOES NOT WAIT (O_NONBLOCK, of an open file that is this module's alone): several contexts may be
// told of one connection, and whoever finds it gone waits for the next report. This kernel gives the flag to
// what is accepted, which waits as a connection does.
okm_long waits_not(okm_long fd) { return okm::sys(okm::nr_fcntl, fd, okm::f_setfl, okm::o_nonblock); }
void waits_again(okm_long fd) { okm::sys(okm::nr_fcntl, fd, okm::f_setfl, 0); }

int report_address(okm_long call, int fd, kal_endpoint* out) {
    if (out == nullptr) return kal_err_invalid;
    if (fd < 0) return kal_err_invalid;
    okm::ksockaddr_storage ss{};
    okm_u32 len = static_cast<okm_u32>(sizeof ss);
    const okm_long r = okm::sys(call, fd, reinterpret_cast<okm_long>(&ss),
                                reinterpret_cast<okm_long>(&len));
    if (okm::failed(r)) return okm::translate(r);
    okm::ports::told(ss, false);
    return okm::from_kernel(ss, *out);
}

}  // namespace

namespace {

constexpr okm_long af_unix = 1, so_error = 0x1007;
using okm::rights::unled;

// What is left of a bound that began at `began'; 0 where it has expired. A bound of zero is none.
okm_u64 left_of(okm_u64 ns, okm_u64 began) {
    if (ns == 0) return ~okm_u64{0};
    const okm_u64 spent = kal_time_monotonic() - began;
    return spent >= ns ? 0 : ns - spent;
}

// A NAME AS A SOCKET'S ADDRESS (0.17). This kernel binds a local socket to a path and
// has no call that binds beneath a descriptor; it does have a working
// directory per THREAD (`__pthread_fchdir'), so the name is used relative to
// the directory the caller holds by entering it on this thread alone and
// leaving it again --- no other context's names change meaning meanwhile. The
// address holds 104 bytes.
struct local_name {
    unsigned char addr[106] = {};
    local_name(const char* name, kal_uintptr len) {
        addr[0] = static_cast<unsigned char>(2 + len + 1);  // sun_len
        addr[1] = static_cast<unsigned char>(af_unix);
        for (kal_uintptr i = 0; i < len; ++i) addr[2 + i] = static_cast<unsigned char>(name[i]);
    }
    okm_long in(int directory, okm_long call, okm_long fd) const {
        okm_long r = okm::sys(okm::nr_pthread_fchdir, directory);
        if (okm::failed(r)) return r;
        do r = okm::sys(call, fd, reinterpret_cast<okm_long>(addr), addr[0]);
        while (call == okm::nr_connect && okm::interrupted(r));
        okm::sys(okm::nr_pthread_fchdir, -1);                // back to the process's directory
        return r;
    }
};
okm_long local_socket(okm_long type) {
    const okm_long fd = okm::sys(okm::nr_socket, af_unix, type, 0);
    if (!okm::failed(fd)) close_on_exec(fd);
    return fd;
}

// What a name in a directory can be used for: one part, within the address, on a volume that stores a socket.
int usable(int dir, const char* name, kal_uintptr len) {
    if (dir < 0 || len == 0 || len > 103 || !okm::acceptable(name, len)) return kal_err_invalid;
    for (kal_uintptr i = 0; i < len; ++i) if (name[i] == '/') return kal_err_invalid;
    return okm::volume_props_of(dir) & KAL_FS_PROP_LOCAL_ENDPOINT ? kal_ok : kal_err_not_supported;
}

// WHETHER ANYBODY LISTENS AT A NAME WHOSE CONNECT WAS REFUSED. This kernel lets no connector wait at a
// listener that has as many as it takes: it refuses the next one as it refuses one at a name a listener left
// behind. A socket of another type tells the two apart, for the kernel finds the one that is there and then
// that it is of another type.
bool somebody_there(int dir, const local_name& at) {
    const okm_long fd = local_socket(okm::sock_dgram);
    if (okm::failed(fd)) return false;
    const okm_long r = at.in(dir, okm::nr_connect, fd);
    okm::sys(okm::nr_close, fd);
    return r == -okm::e_prototype;
}

// A CONNECT THROUGH NO LINK (0.25.9, KAL_DIR_NO_RESOLVE), which this kernel has no call for: it follows a link
// that has the name. A name in a directory does not become another without the directory's time of change
// becoming another, and that time is the kernel's own, to the nanosecond on APFS. So the node is looked at
// between two readings of it, and the connection is one to that node where they are the same. Where they are
// not, nothing has been sent, and it is made again.
okm_long connect_unled(int dir, const char* name, const local_name& at, okm_long& fd) {
    okm::terminated t(name, at.addr[0] - 3u);
    for (int i = 0; i < 64; ++i) {
        okm::kstat64 before{}, node{}, after{};
        okm_long r = okm::sys(okm::nr_fstat64, dir, reinterpret_cast<okm_long>(&before));
        if (!okm::failed(r)) r = okm::sys(okm::nr_fstatat64, dir, reinterpret_cast<okm_long>(t.buf), reinterpret_cast<okm_long>(&node), okm::at_symlink_nofollow);
        if (okm::failed(r)) return r;
        if ((okm::stat_mode(node) & okm::s_ifmt) == okm::s_iflnk) return -okm::e_acces;
        r = at.in(dir, okm::nr_connect, fd);
        const okm_long s = okm::sys(okm::nr_fstat64, dir, reinterpret_cast<okm_long>(&after));
        if (okm::failed(s)) return s;
        if (before.ctime_sec == after.ctime_sec && before.ctime_nsec == after.ctime_nsec) return r;
        okm::sys(okm::nr_close, fd);
        fd = local_socket(okm::sock_stream);
        if (okm::failed(fd)) return fd;
    }
    return -okm::e_acces;   // a name that is never the same for as long as it takes
}

// A CONNECT THAT WAITS AT MOST `ns' (0: as long as it lasts), of a socket that has just been made: the socket
// is asked not to wait, and what waits is `poll'.
okm_long connected(okm_long fd, const void* addr, okm_u32 len, okm_u64 ns) {
    const auto call = [&] {
        okm_long r;
        do r = okm::sys(okm::nr_connect, fd, reinterpret_cast<okm_long>(addr), static_cast<okm_long>(len)); while (okm::interrupted(r));
        return r;
    };
    if (ns == 0) return call();
    const okm_u64 began = kal_time_monotonic();
    okm::sys(okm::nr_fcntl, fd, okm::f_setfl, okm::o_nonblock);
    okm_long r = call();
    while (r == -okm::e_inprogress || okm::interrupted(r)) {
        const okm_u64 left = left_of(ns, began);
        if (left == 0) return -okm::e_again;
        const okm_u64 ms = left / 1000000u + 1;
        okm::kpollfd p{ static_cast<int>(fd), static_cast<short>(okm::poll_out), 0 };
        r = okm::sys(okm::nr_poll, reinterpret_cast<okm_long>(&p), 1, static_cast<okm_long>(ms > 0x7fffffffu ? 0x7fffffffu : ms));
        if (r == 0) { r = -okm::e_inprogress; continue; }
        if (okm::failed(r)) continue;
        int why = 0;
        okm_u32 n = sizeof why;
        r = okm::sys(okm::nr_getsockopt, fd, okm::sol_socket, so_error, reinterpret_cast<okm_long>(&why), reinterpret_cast<okm_long>(&n));
        if (!okm::failed(r)) r = -static_cast<okm_long>(why);
        break;
    }
    okm::sys(okm::nr_fcntl, fd, okm::f_setfl, 0);
    return r;
}

}  // namespace

namespace okm {

// THE KERNEL BINDS THROUGH A LINK THAT LEADS TO NOTHING, and makes the node where it leads. Beneath a handle
// whose names lead nowhere (0.25.9) the socket is bound to a name nobody can guess, listens, and is given its
// own by the rename that replaces nothing and follows nothing.
int listen_at(kal_dir base, const char* name, kal_uintptr len, kal_uintptr& out) {
    const okm::directory dir(base.h);
    if (const int e = usable(dir, name, len); e != kal_ok) return e;
    const bool strict = (rights::of(dir) & unled) != 0;
    char own[] = ".openkal-0123456789abcdef";
    if (strict) {
        unsigned char digit[16];
        if (const okm_long r = sys(nr_getentropy, reinterpret_cast<okm_long>(digit), sizeof digit); failed(r)) return translate(r);
        for (int i = 0; i < 16; ++i) own[9 + i] = "0123456789abcdef"[digit[i] & 15];
    }
    const okm_long fd = local_socket(sock_stream);
    if (failed(fd)) return translate(fd);
    okm_long r = (strict ? local_name(own, sizeof own - 1) : local_name(name, len)).in(dir, nr_bind, fd);
    if (!failed(r)) {
        r = sys(nr_listen, fd, 128);
        if (!failed(r)) r = waits_not(fd);
        if (strict) {
            const terminated t(name, len);
            if (!failed(r)) r = sys(nr_renameatx_np, dir, reinterpret_cast<okm_long>(own), dir, reinterpret_cast<okm_long>(t.buf), rename_excl);
            if (failed(r)) sys(nr_unlinkat, dir, reinterpret_cast<okm_long>(own), 0);
        }
    }
    if (failed(r)) { sys(nr_close, fd); return translate(r); }
    out = pack(static_cast<int>(fd));
    if (out == 0) { sys(nr_close, fd); return kal_err_no_memory; }
    return kal_ok;
}

int connect_at(kal_dir base, const char* name, kal_uintptr len, okm_u64 ns, kal_uintptr& out) {
    const okm::directory dir(base.h);
    if (const int e = usable(dir, name, len); e != kal_ok) return e;
    const bool strict = (rights::of(dir) & unled) != 0;
    // The older format records the second alone.
    if (strict && !(volume_props_of(dir) & KAL_FS_PROP_APART)) return kal_err_not_supported;
    const local_name at(name, len);
    const okm_u64 began = ns == 0 ? 0 : kal_time_monotonic();
    for (okm_u64 pause = 1000000;; pause = pause < 16000000 ? 2 * pause : pause) {
        okm_long fd = local_socket(sock_stream);
        if (failed(fd)) return translate(fd);
        const okm_long r = strict ? connect_unled(dir, name, at, fd) : at.in(dir, nr_connect, fd);
        if (!failed(r)) {
            out = pack(static_cast<int>(fd));
            if (out == 0) { sys(nr_close, fd); return kal_err_no_memory; }
            return kal_ok;
        }
        if (!failed(fd)) sys(nr_close, fd);
        if (r != -e_connrefused || !somebody_there(dir, at)) return translate(r);
        // It has as many connectors as it takes: one more waits here until it has accepted one.
        const okm_u64 left = left_of(ns, began);
        if (left == 0) return kal_err_again;
        kal_time_sleep(pause < left ? pause : left);
    }
}

}  // namespace okm

extern "C" {

int okm_net_listen_at(kal_dir base, const char* name, kal_uintptr len, kal_listener* out) {
    if (out == nullptr) return kal_err_invalid;
    return okm::listen_at(base, name, len, out->h);
}

int okm_net_connect_at(kal_dir base, const char* name, kal_uintptr len, okm_u64 ns, kal_conn* out) {
    if (out == nullptr) return kal_err_invalid;
    return okm::connect_at(base, name, len, ns, out->h);
}

int okm_net_connect(const kal_endpoint* to, okm_u64 ns, kal_conn* out) {
    if (to == nullptr || out == nullptr) return kal_err_invalid;
    const okm_long family = okm::family_of(*to);
    if (family < 0) return kal_err_invalid;

    okm::ksockaddr_storage ss{};
    okm_u32 len = 0;
    if (const int rc = okm::to_kernel(*to, ss, len); rc != kal_ok) return rc;
    if (const okm_long r = okm::ports::lead(ss, false); okm::failed(r)) return okm::translate(r);

    const okm_long fd = okm::sys(okm::nr_socket, family, okm::sock_stream,
                                 okm::ipproto_tcp);
    if (okm::failed(fd)) return okm::translate(fd);
    close_on_exec(fd);
    if (const okm_long r = connected(fd, &ss, len, ns); okm::failed(r)) {
        okm::sys(okm::nr_close, fd);
        return okm::translate(r);
    }

    out->h = okm::pack(static_cast<int>(fd));
    if (out->h == 0) { okm::sys(okm::nr_close, fd); return kal_err_no_memory; }
    return kal_ok;
}

int okm_net_listen(const kal_endpoint* local, kal_listener* out) {
    if (local == nullptr || out == nullptr) return kal_err_invalid;
    const okm_long family = okm::family_of(*local);
    if (family < 0) return kal_err_invalid;

    okm::ksockaddr_storage ss{};
    okm_u32 len = 0;
    if (const int rc = okm::to_kernel(*local, ss, len); rc != kal_ok) return rc;

    const okm_long fd = okm::sys(okm::nr_socket, family, okm::sock_stream,
                                 okm::ipproto_tcp);
    if (okm::failed(fd)) return okm::translate(fd);
    close_on_exec(fd);

    // SO_REUSEADDR, because a listener whose predecessor is in the kernel's
    // lingering state would otherwise be refused for a reason that has nothing
    // to do with the caller. A program restarted within the linger interval is
    // the ordinary case, not an unusual one.
    {
        const int on = 1;
        okm::sys(okm::nr_setsockopt, fd, okm::sol_socket, okm::so_reuseaddr,
                 reinterpret_cast<okm_long>(&on),
                 static_cast<okm_long>(sizeof on));
    }

    if (const okm_long r = okm::ports::bind(fd, ss, len, false); okm::failed(r)) {
        okm::sys(okm::nr_close, fd);
        return okm::bind_error(r);
    }

    // The backlog the kernel is asked for. A number rather than a name, because
    // this interface does not expose one and a caller has no way to state it.
    if (okm_long r = okm::sys(okm::nr_listen, fd, 128); okm::failed(r) || okm::failed(r = waits_not(fd))) {
        okm::sys(okm::nr_close, fd);
        return okm::translate(r);
    }

    out->h = okm::pack(static_cast<int>(fd));
    if (out->h == 0) { okm::sys(okm::nr_close, fd); return kal_err_no_memory; }
    return kal_ok;
}

int okm_net_accept(kal_listener l, kal_conn* out) {
    if (out == nullptr) return kal_err_invalid;
    const int fd = fd_of(l);
    if (fd < 0) return kal_err_invalid;

    okm_long r;
    do r = okm::sys(okm::nr_accept, fd, 0, 0); while (okm::interrupted(r));
    if (okm::failed(r)) return okm::translate(r);
    close_on_exec(r);
    waits_again(r);
    out->h = okm::pack(static_cast<int>(r));
    if (out->h == 0) { okm::sys(okm::nr_close, r); return kal_err_no_memory; }
    return kal_ok;
}

kal_stream okm_net_stream(kal_conn c) {
    // The bare descriptor, for the reason okm_fs_stream gives: openkal.stream's
    // operations take whatever the environment's transfer calls take, and a
    // packed word is not that.
    return kal_stream{ okm::stream_word(c.h) };
}

int okm_net_peer(kal_conn c, kal_endpoint* out) {
    return report_address(okm::nr_getpeername, fd_of(c), out);
}

int okm_net_local(kal_conn c, kal_endpoint* out) {
    return report_address(okm::nr_getsockname, fd_of(c), out);
}

int okm_net_listener_local(kal_listener l, kal_endpoint* out) {
    return report_address(okm::nr_getsockname, fd_of(l), out);
}

int okm_net_shutdown(kal_conn c, int direction) {
    const int fd = fd_of(c);
    if (fd < 0) return kal_err_invalid;

    // The kernel numbers the directions from zero and this interface from one,
    // so the mapping is written out rather than arithmetic upon the argument. A
    // direction this interface does not define is refused rather than passed
    // through, because the kernel would read an unknown number as SHUT_RD.
    okm_long how;
    switch (direction) {
        case KAL_SHUT_READ:  how = 0; break;
        case KAL_SHUT_WRITE: how = 1; break;
        case KAL_SHUT_BOTH:  how = 2; break;
        default: return kal_err_invalid;
    }

    const okm_long r = okm::sys(okm::nr_shutdown, fd, how);
    if (okm::failed(r)) return okm::translate(r);
    return kal_ok;
}

void okm_net_close(kal_conn c) { okm::release(c.h); }

void okm_net_close_listener(kal_listener l) { okm::release(l.h); }

// Both positions hold on this kernel: it speaks IPv6 and its `shutdown' ends
// transfer in one direction while the other continues.
kal_uintptr okm_net_props(void) { return KAL_CONN_PROP_IPV6 | KAL_CONN_PROP_HALFCLOSE; }

}  // extern "C"
