// WHAT A CONFINED PROGRAM MAY DO IS WRITTEN HERE, AND ALL ELSE IS REFUSED (0.25.10).
//
// The rules are this system's profile language. Until 0.25.10 they allowed everything
// but the files outside the grants, and a program held to its directories still ended
// the person's other programs, read their variables, and reached the clipboard, the key store
// and the service that starts programs (measured, macOS 15.5). A list of what to refuse
// is as good as what its writer thought of, so the list is now of what is allowed:
//
//   files      its grants, with their rights, and what this system starts a program with: its
//              libraries, the zone's tables, the devices that are nobody's. Of the directories
//              above a grant it is told that they are there, for a path is resolved through them.
//   programs   it starts what it may read; it signals, and looks at, those of its own sandbox. No
//              list is given: the kernel's has everybody's.
//   services   those the system's library asks for a name of a user, a zone, a log. Nothing
//              that shows, keeps, or starts something for the person.
//   network    as the caller's, none, or the ports set aside for the start (src/ports.cpp).
//
// THE LIST OF WHAT THE SYSTEM NEEDS IS MEASURED, not taken from its own `system.sb': that one
// lets every value of the kernel's be read, a program's arguments and variables among them.
#include "confine.h"
#include "internal.h"
#include <openkal/memory.h>
#include "rights.h"
#include "ports.h"

namespace {

constexpr char kHeld[] =
    "(version 1)\n(deny default)\n"
    // `default' leaves these out in this version of the language (measured: each was allowed).
    "(deny process-info*) (deny sysctl-read) (deny file-test-existence)\n"
    // Programs. What it starts is in the same sandbox, whatever it does.
    "(allow process-fork)\n"
    "(allow signal (target same-sandbox))\n"
    "(allow process-info* (target same-sandbox))\n"
    "(deny process-info-listpids)\n"
    // What a program asks the kernel of the machine; not `kern.proc*', which is of programs.
    "(allow sysctl-read (sysctl-name-prefix \"hw.\") (sysctl-name-prefix \"machdep.\") (sysctl-name-prefix \"vm.\")"
    " (sysctl-name-prefix \"kern.os\") (sysctl-name-prefix \"kern.max\") (sysctl-name-prefix \"kern.sched\")"
    " (sysctl-name \"kern.version\") (sysctl-name \"kern.argmax\") (sysctl-name \"kern.hostname\")"
    " (sysctl-name \"kern.ngroups\") (sysctl-name \"kern.clockrate\") (sysctl-name \"kern.boottime\")"
    " (sysctl-name \"kern.usrstack64\") (sysctl-name \"kern.secure_kernel\") (sysctl-name \"kern.bootsessionuuid\")"
    " (sysctl-name \"kern.tcsm_available\") (sysctl-name \"kern.tcsm_enable\") (sysctl-name \"kern.iossupportversion\")"
    " (sysctl-name \"kern.willshutdown\") (sysctl-name \"kern.saved_ids\") (sysctl-name \"kern.job_control\")"
    " (sysctl-name \"security.mac.lockdown_mode_state\"))\n"
    // Services of the system's library.
    "(allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\")"
    " (global-name \"com.apple.system.opendirectoryd.membership\")"
    " (global-name \"com.apple.system.notification_center\") (global-name \"com.apple.system.logger\")"
    " (global-name \"com.apple.logd\") (global-name \"com.apple.bsd.dirhelper\"))\n"
    "(allow ipc-posix-shm-read* (ipc-posix-name \"apple.shm.notification_center\"))\n"
    // Memory and marks between programs of one sandbox have no name outside of it here; these are by a name.
    "(allow ipc-posix-sem) (allow ipc-posix-shm-read* ipc-posix-shm-write* (ipc-posix-name-regex #\"^/openkal[.]\"))\n"
    "(allow system-socket)\n"
    // A terminal it makes, and none that is somebody's: the kernel marks the one that it made.
    "(allow pseudo-tty) (allow file-test-existence file-read-metadata (regex #\"^/dev/ttys[0-9]+$\"))\n"
    "(allow file-read* file-write* file-ioctl file-test-existence (literal \"/dev/ptmx\") (literal \"/dev/tty\")"
    " (require-all (regex #\"^/dev/ttys[0-9]+$\") (extension \"com.apple.sandbox.pty\")))\n"
    "(allow file-ioctl (literal \"/dev/dtracehelper\"))\n"
    "(allow file-read* file-write* file-test-existence (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/dtracehelper\"))\n"
    "(allow file-read* file-test-existence (literal \"/dev/random\") (literal \"/dev/urandom\") (literal \"/dev/autofs_nowait\")"
    " (literal \"/dev\") (subpath \"/dev/fd\"))\n"
    // WHAT A PROGRAM OF THIS SYSTEM READS BEFORE ITS FIRST INSTRUCTION, and its library later. The top's
    // entries are names; refused them, a program is ended at its start (macOS 15: SIGABRT, `deny file-read-data /').
    "(allow file-read* file-test-existence (literal \"/\") (subpath \"/System\") (subpath \"/usr/lib\") (subpath \"/usr/share\")"
    " (subpath \"/Library/Apple\") (subpath \"/private/var/db/dyld\") (subpath \"/private/preboot/Cryptexes\")"
    " (subpath \"/private/var/db/timezone\") (literal \"/private/etc/localtime\") (literal \"/private/etc/passwd\")"
    " (subpath \"/var/db/timezone\") (literal \"/etc/localtime\") (literal \"/etc/passwd\") (literal \"/etc/group\")"
    " (literal \"/etc/protocols\") (literal \"/etc/services\") (subpath \"/etc/ssl\") (subpath \"/var/select\")"
    " (literal \"/private/etc/group\") (literal \"/private/etc/protocols\") (literal \"/private/etc/services\")"
    " (subpath \"/private/etc/ssl\") (subpath \"/private/var/select\"))\n"
    "(allow file-map-executable (subpath \"/System\") (subpath \"/usr/lib\") (subpath \"/Library/Apple\")"
    " (subpath \"/private/preboot/Cryptexes\"))\n"
    "(allow file-read-metadata file-test-existence (literal \"/etc\") (literal \"/tmp\") (literal \"/var\") (literal \"/private\")"
    " (literal \"/private/etc\") (literal \"/private/var\") (literal \"/private/tmp\") (literal \"/usr\") (literal \"/dev\")"
    " (literal \"/private/var/select\") (literal \"/private/var/db\") (literal \"/var/db\"))\n"
    // Where the person's compilers are, by which this system's `git', `clang' and `python3' find what they start.
    "(allow file-read* file-test-existence (literal \"/private/var/db/xcode_select_link\") (literal \"/var/db/xcode_select_link\")"
    " (literal \"/Library/Preferences/com.apple.dt.Xcode.plist\"))\n";

// OFF THE NETWORK (0.27.2): no IP endpoint of either family is reached, bound
// or listened at, the loopback's included; a socket of this system's own
// domain (a named connection, clause 7.22) is left as it is.
constexpr char kNoNetwork[] =
    "(deny network-outbound (remote ip \"*:*\"))\n"
    "(deny network-bind (local ip \"*:*\"))\n"
    "(deny network-inbound (local ip \"*:*\"))\n";

// The services a program on the network asks for a host's address and for the network's settings; and the one that judges a
// certificate. That one fetches what the certificate names, from any address: a program with no network, or one of its own, had
// the network through it (measured: it reached the loopback).
constexpr char kNetwork[] =
    "(allow network-outbound (remote ip \"*:*\")) (allow network-bind (local ip \"*:*\"))"
    " (allow network-inbound (local ip \"*:*\"))\n"
    "(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))\n"
    "(allow file-read* (literal \"/private/etc/resolv.conf\") (literal \"/private/var/run/resolv.conf\")"
    " (literal \"/etc/resolv.conf\") (literal \"/var/run/resolv.conf\"))\n"
    "(allow mach-lookup (global-name \"com.apple.SystemConfiguration.configd\")"
    " (global-name \"com.apple.dnssd.service\") (global-name \"com.apple.networkd\")"
    " (global-name \"com.apple.trustd\") (global-name \"com.apple.trustd.agent\"))\n";

bool same(const char* a, const char* b) { while (*a != '\0' && *a == *b) ++a, ++b; return *a == *b; }
// Whether the directory at `path' is another than `held', and holds anything; then `path' becomes the name the kernel has for it.
bool holds_another(char* path, okm_long held) {
    using namespace okm;
    const okm_long there = sys(nr_openat, at_fdcwd, reinterpret_cast<okm_long>(path), o_directory | o_cloexec, 0);
    if (failed(there)) return false;
    kstat64 a{}, b{};
    bool holds = false;
    if (!failed(sys(nr_fstat64, there, reinterpret_cast<okm_long>(&a))) && !failed(sys(nr_fstat64, held, reinterpret_cast<okm_long>(&b)))
        && (a.dev != b.dev || a.ino != b.ino) && !failed(sys(nr_fcntl, there, f_getpath, reinterpret_cast<okm_long>(path)))) {
        alignas(8) char entries[1024];
        okm_long at = 0;
        const okm_long got = sys(nr_getdirentries64, there, reinterpret_cast<okm_long>(entries), sizeof entries, reinterpret_cast<okm_long>(&at));
        // Two are in every directory. One that cannot be read is taken to hold something.
        int found = 0;
        for (okm_long k = 0; k + 21 <= got; k += *reinterpret_cast<const unsigned short*>(entries + k + 16)) ++found;
        holds = failed(got) || found > 2;
    }
    sys(nr_close, there);
    return holds;
}

}  // namespace

namespace okm {

rules::~rules() { if (text_ != nullptr) kal_free(text_, room_, 1); }

bool rules::grow(okm_uptr more) {
    if (wrong_ != kal_ok) return false;
    if (n_ + more < room_) return true;
    okm_uptr room = room_ == 0 ? 16384 : room_ * 2;
    while (room <= n_ + more) room *= 2;
    char* const wider = static_cast<char*>(kal_alloc(room, 1));
    if (wider == nullptr) { wrong_ = kal_err_no_memory; return false; }
    if (text_ != nullptr) { copy(wider, text_, n_); kal_free(text_, room_, 1); }
    text_ = wider;
    room_ = room;
    return true;
}
void rules::put(const char* s) {
    const okm_uptr len = length(s);
    if (!grow(len + 1)) return;
    copy(text_ + n_, s, len);
    n_ += len;
    text_[n_] = '\0';
}
void rules::quoted(const char* s) {
    if (!grow(2 * length(s) + 3)) return;
    text_[n_++] = '"';
    for (; *s; ++s) {
        if (*s == '"' || *s == '\\') text_[n_++] = '\\';
        text_[n_++] = *s;
    }
    text_[n_++] = '"';
    text_[n_] = '\0';
}
void rules::number(unsigned v) {
    char b[12]; int i = sizeof b;
    b[--i] = '\0';
    do { b[--i] = static_cast<char>('0' + v % 10); v /= 10; } while (v != 0);
    put(b + i);
}
// WHETHER SOMETHING IS THERE is asked by the name as it was written, before a link in it is followed (measured, macOS 15): what
// lies in `/private/etc', `/private/var' and `/private/tmp' has the name without the first part as well, by which it is known.
static const char* as_written(const char* path) {
    static constexpr const char* tops[] = { "/private/etc", "/private/var", "/private/tmp" };
    for (const char* const top : tops) {
        const okm_uptr n = length(top);
        okm_uptr i = 0;
        while (i < n && path[i] == top[i]) ++i;
        if (i == n && (path[n] == '/' || path[n] == '\0')) return path + sizeof "/private" - 1;
    }
    return nullptr;
}
void rules::beneath(const char* path) {
    put(" (subpath "); quoted(path); put(")");
    if (const char* shorter = as_written(path)) { put(" (subpath "); quoted(shorter); put(")"); }
}
// Every directory `path' is in, but those `before' is in too, which the rule has already.
void rules::above(const char* path, const char* before) {
    char part[max_name + 1];
    const bool shared = before != nullptr;
    okm_uptr n = 0, k = 0;
    if (shared) for (; path[k] != '\0' && path[k] == before[k]; ++k) if (path[k] == '/') n = k + 1;
    for (okm_uptr i = 0; path[i] != '\0' && i < max_name; ++i) {
        if (path[i] == '/' && i > 0 && !(shared && i < n)) {
            part[i] = '\0';
            put(" (literal "); quoted(part); put(")");
            if (const char* shorter = as_written(part)) { put(" (literal "); quoted(shorter); put(")"); }
        }
        part[i] = path[i];
    }
}

// WHERE ONE GRANT LIES WITHIN ANOTHER the later rule holds, so they are taken by the length of their places, the shortest first. Three
// things are said again behind the rules for all of them:
//
//   covered   what a grant's name covers of an earlier one (clause 7.27, rule 1) is not found there. No directory is shown at another name here,
//             so a program would find the covered one by its own: that is refused, unless it holds nothing.
//   read      a part of a written directory that is only read
//   given     a grant that lies within either
//
// No directory between the two is moved away from a written one: the rules are about names.
void rules::parts(const asked& of) {
    // Where each grant lies, and what its name covers; empty: nothing that holds anything.
    struct row { char place[max_name + 1], covers[max_name + 1]; okm_uptr n, c; };
    const okm_uptr bytes = of.count * sizeof(row);
    auto* const all = static_cast<row*>(of.count == 0 ? nullptr : kal_alloc(bytes, alignof(row)));
    if (all == nullptr) { if (of.count != 0) wrong_ = kal_err_no_memory; return; }
    for (kal_uintptr i = 0; i < of.count; ++i) {
        all[i].place[0] = all[i].covers[0] = '\0';
        all[i].n = all[i].c = 0;
        if (!failed(sys(nr_fcntl, of.grants[i], f_getpath, reinterpret_cast<okm_long>(all[i].place)))) all[i].n = length(all[i].place);
    }
    const auto within = [](const char* what, const char* in, okm_uptr n) {
        if (n == 0 || what[n] != '/') return false;
        while (n != 0 && what[n - 1] == in[n - 1]) --n;
        return n == 0;
    };
    for (kal_uintptr i = 0; i < of.count; ++i) {
        const kal_preopen& own = of.given[i];
        kal_uintptr above = of.count;     // the grant whose name holds this one's, the longest
        okm_uptr    named = 0;            // that name, without its last `/'
        for (kal_uintptr k = 0; k < of.count; ++k) {
            okm_uptr n = of.given[k].len;
            if (n > 0 && of.given[k].name[n - 1] == '/') --n;
            if (n >= own.len || own.name[n] != '/' || (above != of.count && n <= named)) continue;
            okm_uptr c = 0;
            while (c < n && of.given[k].name[c] == own.name[c]) ++c;
            if (c == n) above = k, named = n;
        }
        if (above == of.count || all[above].n == 0 || all[above].n + own.len - named > max_name) continue;
        char* const at = all[i].covers;
        copy(at, all[above].place, all[above].n);
        copy(at + all[above].n, own.name + named, own.len - named);
        at[all[above].n + own.len - named] = '\0';
        if (holds_another(at, of.grants[i])) all[i].c = length(at);
        else at[0] = '\0';
    }
    const auto writes = [&](kal_uintptr k) { return (of.rights[k] & rights::read_only) == 0; };
    // No directory on the way to `path' from the longest written one that holds it is moved away. False: none is written.
    const auto stays = [&](char* path, okm_uptr length_of_it) {
        okm_uptr most = 0;
        for (kal_uintptr k = 0; k < of.count; ++k)
            if (writes(k) && all[k].n > most && all[k].n < length_of_it && within(path, all[k].place, all[k].n)) most = all[k].n;
        if (most == 0) return false;
        for (okm_uptr n = most + 1; n < length_of_it; ++n)
            if (path[n] == '/') { path[n] = '\0'; put("(deny file-write-unlink (literal "); quoted(path); put("))\n"); path[n] = '/'; }
        return true;
    };
    for (okm_uptr last = 0;;) {
        okm_uptr next = max_name + 1;
        for (kal_uintptr i = 0; i < of.count; ++i) {
            if (all[i].n > last && all[i].n < next) next = all[i].n;
            if (all[i].c > last && all[i].c < next) next = all[i].c;
        }
        if (next > max_name) break;
        last = next;
        for (kal_uintptr i = 0; i < of.count; ++i) {
            if (all[i].c != next) continue;
            // Each by its name: `file*' here leaves standing what an earlier rule allowed by a narrower one (measured).
            put("(deny file-read* file-write* file-test-existence file-map-executable file-ioctl file-link process-exec* network*"); beneath(all[i].covers); put(")\n");
            stays(all[i].covers, next);
        }
        for (kal_uintptr i = 0; i < of.count; ++i) {
            if (all[i].n != next) continue;
            char* const path = all[i].place;
            bool hidden = false, differs = false;
            for (kal_uintptr k = 0; k < of.count; ++k) {
                hidden  = hidden || (all[k].c != 0 && all[k].c <= next && (within(path, all[k].covers, all[k].c) || same(path, all[k].covers)));
                differs = differs || (writes(k) != writes(i) && all[k].n < next && within(path, all[k].place, all[k].n));
            }
            if (hidden) {
                put("(allow file-read* file-test-existence file-map-executable process-exec* network*"); beneath(path); put(")\n");
                put("(allow file-read-metadata file-test-existence"); above(path, nullptr); put(")\n");
            }
            if (writes(i) && (hidden || differs)) { put("(allow file-write* file-ioctl"); beneath(path); put(")\n"); }
            if (!writes(i) && differs) { put("(deny file-write* file-link"); beneath(path); put(")\n"); stays(path, next); }
        }
    }
    kal_free(all, bytes, alignof(row));
}

void rules::confine(const asked& of) {
    char path[max_name + 1];
    const auto each = [&](bool only_written, auto&& does) {
        for (kal_uintptr i = 0; i < of.count; ++i) {
            if (only_written && (of.rights[i] & rights::read_only)) continue;
            if (failed(sys(nr_fcntl, of.grants[i], f_getpath, reinterpret_cast<okm_long>(path)))) continue;
            does(path);
        }
    };
    put(kHeld);
    put("(allow file-read* file-test-existence file-map-executable process-exec* (literal "); quoted(of.program); put(")");
    each(false, [&](const char* p) { beneath(p); });
    put(")\n(allow file-read-metadata file-test-existence (literal \"/\")"); above(of.program, nullptr);
    {
        char last[max_name + 1];
        copy(last, of.program, length(of.program) + 1);
        each(false, [&](const char* p) { above(p, last); copy(last, p, length(p) + 1); });
    }
    put(")\n");
    bool any = false;
    each(true, [&](const char*) { any = true; });
    if (any) {
        put("(allow file-write* file-ioctl");
        each(true, [&](const char* p) { beneath(p); });
        put(")\n");
    }
    // And by what it is vouched for later (sandbox.h, `vouch').
    put("(allow file-read* file-test-existence file-map-executable process-exec* (extension \"com.apple.app-sandbox.read\" \"com.apple.app-sandbox.read-write\"))\n"
        "(allow file-write* file-ioctl network-outbound network-bind network-inbound (extension \"com.apple.app-sandbox.read-write\"))\n");
    // The terminal it is started at. It has it open; the rules ask at each change of its mode all the same, by the terminal's name.
    for (int i = 0; of.streams != nullptr && i < 3; ++i) {
        alignas(8) unsigned char mode[72];       // a `struct termios', which a terminal alone gives (TIOCGETA)
        if (of.streams[i] < 0 || failed(sys(nr_ioctl, of.streams[i], 0x40487413, reinterpret_cast<okm_long>(mode)))
            || failed(sys(nr_fcntl, of.streams[i], f_getpath, reinterpret_cast<okm_long>(path))))
            continue;
        put("(allow file-read* file-write-data file-ioctl file-test-existence (literal "); quoted(path); put("))\n");
    }
    // A connection at a name (clause 7.22) in a directory it was given.
    if (of.count > 0) {
        put("(allow network-outbound network-bind network-inbound");
        each(false, [&](const char* p) { beneath(p); });
        put(")\n");
        parts(of);
    }
}

// Every program of the start reaches these ports of the loopback, and listens at them, and at nothing else.
void rules::only_ports(unsigned first) {
    const auto all = [&](const char* what, const char* which) {
        put(what);
        for (unsigned p = first; p < first + ports::kEach; ++p) { put(which); number(p); put("\")"); }
        put(")\n");
    };
    all("(allow network-outbound", " (remote ip \"localhost:");
    all("(allow network-bind network-inbound", " (local ip \"localhost:");
}

int rules::write(const asked& of) {
    if (of.confined) confine(of);
    else put("(version 1)\n(allow default)\n");
    // Whatever else it may do at a terminal: what is typed there is for whoever reads it next, the person's shell.
    if (of.confined) put("(deny file-ioctl (ioctl-command TIOCSTI))\n");
    if (of.confined) {
        char ours[64];
        ports::directory(ours);
        put("(deny file-write* file-link (subpath "); quoted(ours); put("))\n");
    }
    if (of.library != nullptr) { put("(allow file-read* file-test-existence file-map-executable (literal "); quoted(of.library); put("))\n"); }
    if (of.table != nullptr)   { put("(allow file-read* file-write-data file-test-existence (literal "); quoted(of.table); put("))\n"); }
    if (of.no_network) put(kNoNetwork);
    else if (of.ports != 0) { put(kNoNetwork); only_ports(of.ports); }
    else if (of.confined) put(kNetwork);
    return wrong_;
}

}  // namespace okm
