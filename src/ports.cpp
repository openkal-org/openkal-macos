// A NETWORK OF A START'S OWN, WHERE THE SYSTEM HAS ONE LOOPBACK (0.25.10, openkal 0.27.8, clause 7.28).
//
// This system gives no program a network of its own. What it has is a sandbox that names ports. A start
// that asks for a network is given a block of ports nobody else has; its rules (src/confine.cpp) let it
// reach these and no other, of no address but the loopback. That is the boundary, and nothing below is part of it.
//
// What is below makes such a block look like a loopback. A program listens at a port by number, or at any, and
// tells another the number. The number asked for is kept beside the port of the block it has, in a file
// the programs of the start share: who binds writes it, who connects reads it, and who asks for the
// port of a socket is told the number. A program that comes to its sockets by neither openkal nor the
// library that answers for it (names/) is refused every port but those of the block, and reaches nobody.
//
// WHOSE A BLOCK IS stands in a file beside it, which the programs of the start may not write: the program it was taken for, and when
// that one was begun, for a number is used again. A block of a program that is no more is free, unless somebody still listens in it.
#include "ports.h"
#include "internal.h"
#include "handle.h"
#include "lent.h"
#include <openkal/types.h>

namespace okm { char** environment(); }

namespace {

using namespace okm;

constexpr unsigned kLowest = 24576, kBlocks = 256;     // below what the kernel hands out (49152 and up)
constexpr okm_u32  kDatagram = 1u << 16, kAny = 1u << 17, kRefused = 1u << 18;
constexpr okm_long kExclusive = 2, kAtOnce = 4;        // LOCK_EX, LOCK_NB

struct owner { okm_u32 pid, begun; };
struct table {
    okm_u32 asked[ports::kEach];        // the number asked for; kAny where the caller asked for none; kRefused, see `refused'
};

struct record { okm_u32 flags, status, xstatus, pid; okm_u32 rest[26]; okm_u64 start_sec, start_usec; };
static_assert(sizeof(record) == 136);
okm_u32 begun(okm_long pid) {           // 0: there is none
    record b{};
    if (sys(nr_proc_info, 2, pid, 3 /* PROC_PIDTBSDINFO */, 0, reinterpret_cast<okm_long>(&b), sizeof b)
            != static_cast<okm_long>(sizeof b) || b.status == 5 /* SZOMB */)
        return 0;
    return static_cast<okm_u32>(b.start_sec * 1000000u + b.start_usec) | 1u;
}

char* number(char* o, okm_u32 v) {
    char b[12]; int i = 0;
    do { b[i++] = static_cast<char>('0' + v % 10); v /= 10; } while (v != 0);
    while (i) *o++ = b[--i];
    *o = '\0';
    return o;
}
// /private/tmp/openkal-<user>/ports-<first>, and .../whose-<first>
void name_of(char (&out)[64], unsigned first, bool whose = false) {
    ports::directory(out);
    char* o = out + length(out);
    for (const char* s = whose ? "/whose-" : "/ports-"; *s;) *o++ = *s++;
    number(o, first);
}
// The directory of this person's, which nobody else writes in.
bool directory_is_ours() {
    char name[64];
    ports::directory(name);
    sys(nr_mkdirat, at_fdcwd, reinterpret_cast<okm_long>(name), 0700);
    kstat64 st{};
    return !failed(sys(nr_fstatat64, at_fdcwd, reinterpret_cast<okm_long>(name), reinterpret_cast<okm_long>(&st), at_symlink_nofollow))
        && (stat_mode(st) & 0177777) == (s_ifdir | 0700) && st.uid == static_cast<okm_u32>(sys(nr_getuid));
}
okm_long opened(const char* name, okm_long flags) {
    return sys(nr_openat, at_fdcwd, reinterpret_cast<okm_long>(name), flags | o_nofollow | o_cloexec, 0600);
}

ksockaddr_storage loopback(unsigned port) {
    ksockaddr_storage at{};
    auto* v4 = reinterpret_cast<ksockaddr_in*>(&at);
    v4->len = sizeof *v4; v4->family = static_cast<unsigned char>(af_inet); v4->port = to_net_port(port); v4->addr = 0x0100007fu;
    return at;
}
// Whether any program listens at a port of the block, one that outlived the program it was begun by.
bool in_use(unsigned first) {
    for (unsigned p = first; p < first + ports::kEach; ++p) {
        const okm_long fd = sys(nr_socket, af_inet, sock_stream, ipproto_tcp);
        if (failed(fd)) return true;
        const ksockaddr_storage at = loopback(p);
        const okm_long r = sys(nr_bind, fd, reinterpret_cast<okm_long>(&at), sizeof(ksockaddr_in));
        sys(nr_close, fd);
        if (failed(r)) return true;
    }
    return false;
}

// ── in a program that was started so ──────────────────────────────────────
int      g_known;                       // 0 not looked yet, 1 being looked for, 2 there is none, 3 there is
unsigned g_first;
table*   g_table;

bool look() {
    char** e = environment();
    for (; e != nullptr && *e != nullptr; ++e) {
        kal_uintptr i = 0;
        while (ports::kOwn[i] != '\0' && (*e)[i] == ports::kOwn[i]) ++i;
        if (ports::kOwn[i] != '\0') continue;
        unsigned v = 0;
        for (const char* d = *e + i; *d >= '0' && *d <= '9' && v < 65536; ++d) v = v * 10 + static_cast<unsigned>(*d - '0');
        if (v < kLowest || v >= kLowest + kBlocks * ports::kEach || (v - kLowest) % ports::kEach != 0) return false;
        g_first = v;
        break;
    }
    if (g_first == 0) return false;
    char name[64];
    name_of(name, g_first);
    const okm_long fd = opened(name, o_rdwr);
    if (failed(fd)) return true;        // the rules hold all the same: what is not in the table is nowhere
    const okm_long at = sys(nr_mmap, 0, sizeof(table), 3 /* READ | WRITE */, map_shared, fd, 0);
    sys(nr_close, fd);
    if (!failed(at)) g_table = reinterpret_cast<table*>(at);
    return true;
}

// The port of an address, and whether the address is the loopback's or no particular one.
unsigned short* port_of(ksockaddr_storage& at, bool& here, bool& any) {
    here = any = false;
    if (at.pad[1] == af_inet) {
        auto* v4 = reinterpret_cast<ksockaddr_in*>(&at);
        any  = v4->addr == 0;
        here = any || (v4->addr & 0xffu) == 127;
        return &v4->port;
    }
    if (at.pad[1] == af_inet6) {
        auto* v6 = reinterpret_cast<ksockaddr_in6*>(&at);
        const auto* a = reinterpret_cast<const unsigned char*>(v6->addr);
        unsigned sum = 0;
        for (int i = 0; i < 15; ++i) sum |= a[i];
        any  = sum == 0 && a[15] == 0;
        here = sum == 0 && a[15] <= 1;
        // The same by the older family's numbers.
        bool mapped = a[10] == 0xff && a[11] == 0xff;
        for (int i = 0; i < 10; ++i) mapped = mapped && a[i] == 0;
        if (mapped) { any = (a[12] | a[13] | a[14] | a[15]) == 0; here = any || a[12] == 127; }
        return &v6->port;
    }
    return nullptr;
}
void to_the_loopback(ksockaddr_storage& at) {
    if (at.pad[1] == af_inet) reinterpret_cast<ksockaddr_in*>(&at)->addr = 0x0100007fu;
    else reinterpret_cast<unsigned char*>(reinterpret_cast<ksockaddr_in6*>(&at)->addr)[15] = 1;
}

// WHETHER THE SYSTEM LETS NOBODY LISTEN AT A PORT ITS RULES ALLOW. Of the ports a rule of `network-inbound' names, about one in seven is
// refused all the same (EPERM of `listen', and of receiving a datagram): always the same numbers, whatever else the rules say, by either family
// (measured, macOS 15.5). Binding and connecting are not concerned. A rule for every port would be held to, but it lets a program
// listen without binding, at any address. So a port is tried by a socket of its own before it is somebody's.
bool refused(unsigned p) {
    const okm_long fd = sys(nr_socket, af_inet, sock_stream, ipproto_tcp);
    if (failed(fd)) return false;
    const ksockaddr_storage at = loopback(p);
    const bool is = !failed(sys(nr_bind, fd, reinterpret_cast<okm_long>(&at), sizeof(ksockaddr_in))) && sys(nr_listen, fd, 1) == -e_perm;
    sys(nr_close, fd);
    return is;
}

}  // namespace

namespace okm::ports {

void directory(char (&out)[64]) {
    char* o = out;
    for (const char* s = "/private/tmp/openkal-"; *s;) *o++ = *s++;
    number(o, static_cast<okm_u32>(sys(nr_getuid)));
}

int block::take() {
    if (!directory_is_ours()) return kal_err_permission;
    const okm_u32 self = static_cast<okm_u32>(sys(nr_getpid));
    // Begun at a place of this program's own, so that programs that start at one moment seldom meet.
    for (unsigned i = 0; i < kBlocks; ++i) {
        const unsigned at = kLowest + ((self * 31 + i) % kBlocks) * kEach;
        char whose[64];
        name_of(whose, at, true);
        name_of(table, at);
        const okm_long fd = opened(whose, o_rdwr | o_creat);
        if (failed(fd)) continue;
        owner was{};
        bool free = !failed(sys(nr_flock, fd, kExclusive | kAtOnce));
        if (free) {
            sys(nr_pread, fd, reinterpret_cast<okm_long>(&was), sizeof was, 0);
            free = (was.pid == 0 || begun(was.pid) != was.begun) && !in_use(at);
        }
        if (free) {
            const owner mine{ self, begun(self) };
            free = sys(nr_pwrite, fd, reinterpret_cast<okm_long>(&mine), sizeof mine, 0) == static_cast<okm_long>(sizeof mine);
        }
        if (free) {
            // The table is written anew and not emptied: a program that still has it mapped would be ended by a hole.
            const okm_long its = opened(table, o_rdwr | o_creat);
            const ::table none{};
            free = !failed(its) && sys(nr_pwrite, its, reinterpret_cast<okm_long>(&none), sizeof none, 0) == static_cast<okm_long>(sizeof none);
            if (!failed(its)) sys(nr_close, its);
        }
        sys(nr_close, fd);
        if (free) { first = at; return kal_ok; }     // where it is not after all, the block is this program's until it ends
    }
    return kal_err_again;
}
void block::belongs_to(okm_long pid) {
    char whose[64];
    name_of(whose, first, true);
    const okm_long fd = opened(whose, o_rdwr);
    if (failed(fd)) return;
    const owner its{ static_cast<okm_u32>(pid), begun(pid) };
    // One that has ended already leaves it to whoever comes next.
    sys(nr_pwrite, fd, reinterpret_cast<okm_long>(&its), sizeof its, 0);
    sys(nr_close, fd);
}

bool own() {
    for (;;) {
        int state = __atomic_load_n(&g_known, __ATOMIC_ACQUIRE);
        if (state >= 2) return state == 3;
        if (state == 0 && __atomic_compare_exchange_n(&g_known, &state, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            const bool is = look();
            __atomic_store_n(&g_known, is ? 3 : 2, __ATOMIC_RELEASE);
            return is;
        }
    }
}
unsigned first() { return own() ? g_first : 0; }

okm_long bind(okm_long fd, ksockaddr_storage& at, okm_u32 len, bool datagram) {
    const auto call = [&] { return sys(nr_bind, fd, reinterpret_cast<okm_long>(&at), static_cast<okm_long>(len)); };
    bool here = false, any = false;
    unsigned short* const port = own() ? port_of(at, here, any) : nullptr;
    if (port == nullptr || g_table == nullptr) return call();
    if (!here) return -e_addrnotavail;
    if (any) to_the_loopback(at);
    const okm_u32 number = from_net_port(*port), of = datagram ? kDatagram : 0u;
    const okm_u32 wanted = number == 0 ? kAny | of : number | of;
    // The place that has the number already, or one nobody had, or one whose socket is gone.
    for (int round = 0; round < 3; ++round) {
        for (unsigned i = 0; i < kEach; ++i) {
            okm_u32 has = __atomic_load_n(&g_table->asked[i], __ATOMIC_ACQUIRE);
            if (round == 0 ? number == 0 || has != wanted : round == 1 ? has != 0 : false) continue;
            if (has == kRefused) continue;
            if (round == 2 && has != 0 && number != 0 && !(has & kAny) && (has & kDatagram) != of) continue;
            if (has == 0 && refused(g_first + i)) { __atomic_store_n(&g_table->asked[i], kRefused, __ATOMIC_RELEASE); continue; }
            *port = to_net_port(g_first + i);
            const okm_long r = call();
            if (r == -e_addrinuse) { if (round == 0) return r; continue; }
            if (failed(r)) return r;
            __atomic_store_n(&g_table->asked[i], wanted, __ATOMIC_RELEASE);
            return r;
        }
    }
    return -e_addrinuse;
}

okm_long lead(ksockaddr_storage& to, bool datagram) {
    bool here = false, any = false;
    unsigned short* const port = own() ? port_of(to, here, any) : nullptr;
    if (port == nullptr) return 0;
    if (!here) return -e_netunreach;
    if (any) to_the_loopback(to);
    const okm_u32 number = from_net_port(*port);
    if (g_table != nullptr)
        for (unsigned i = 0; i < kEach; ++i)
            if (__atomic_load_n(&g_table->asked[i], __ATOMIC_ACQUIRE) == (number | (datagram ? kDatagram : 0u))) {
                *port = to_net_port(g_first + i);
                return 0;
            }
    return number >= g_first && number < g_first + kEach ? 0 : -e_connrefused;
}

void told(ksockaddr_storage& at, bool datagram) {
    bool here = false, any = false;
    unsigned short* const port = own() ? port_of(at, here, any) : nullptr;
    if (port == nullptr || g_table == nullptr) return;
    const okm_u32 real = from_net_port(*port);
    if (real < g_first || real >= g_first + kEach) return;
    const okm_u32 asked = __atomic_load_n(&g_table->asked[real - g_first], __ATOMIC_ACQUIRE);
    if (asked != 0 && !(asked & kAny) && ((asked & kDatagram) != 0) == datagram) *port = to_net_port(asked & 0xffffu);
}

}  // namespace okm::ports
