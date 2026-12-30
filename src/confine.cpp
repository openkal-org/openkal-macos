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
    " (global-name \"com.apple.logd\") (global-name \"com.apple.bsd.dirhelper\")"
    " (global-name \"com.apple.trustd\") (global-name \"com.apple.trustd.agent\"))\n"
    "(allow ipc-posix-shm-read* (ipc-posix-name \"apple.shm.notification_center\"))\n"
    // Memory and marks between programs of one sandbox have no name outside of it here; these are by a name.
    "(allow ipc-posix-sem) (allow ipc-posix-shm-read* ipc-posix-shm-write* (ipc-posix-name-regex #\"^/openkal-\"))\n"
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
    " (literal \"/private/etc/group\") (literal \"/private/etc/protocols\") (literal \"/private/etc/services\")"
    " (subpath \"/private/etc/ssl\"))\n"
    "(allow file-map-executable (subpath \"/System\") (subpath \"/usr/lib\") (subpath \"/Library/Apple\")"
    " (subpath \"/private/preboot/Cryptexes\"))\n"
    "(allow file-read-metadata file-test-existence (literal \"/etc\") (literal \"/tmp\") (literal \"/var\") (literal \"/private\")"
    " (literal \"/private/etc\") (literal \"/private/var\") (literal \"/private/tmp\") (literal \"/usr\") (literal \"/dev\")"
    " (literal \"/private/var/select\") (literal \"/private/var/db\"))\n";

// OFF THE NETWORK (0.27.2): no IP endpoint of either family is reached, bound
// or listened at, the loopback's included; a socket of this system's own
// domain (a named connection, clause 7.22) is left as it is.
constexpr char kNoNetwork[] =
    "(deny network-outbound (remote ip \"*:*\"))\n"
    "(deny network-bind (local ip \"*:*\"))\n"
    "(deny network-inbound (local ip \"*:*\"))\n";

// The services a program on the network asks for a host's address and for the network's settings.
constexpr char kNetwork[] =
    "(allow network-outbound (remote ip \"*:*\")) (allow network-bind (local ip \"*:*\"))"
    " (allow network-inbound (local ip \"*:*\"))\n"
    "(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))\n"
    "(allow file-read* (literal \"/private/etc/resolv.conf\") (literal \"/private/var/run/resolv.conf\"))\n"
    "(allow mach-lookup (global-name \"com.apple.SystemConfiguration.configd\")"
    " (global-name \"com.apple.dnssd.service\") (global-name \"com.apple.networkd\"))\n";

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
void rules::beneath(const char* path) { put(" (subpath "); quoted(path); put(")"); }
void rules::above(const char* path) {
    char part[max_name + 1];
    for (okm_uptr i = 0; path[i] != '\0' && i < max_name; ++i) {
        if (path[i] == '/' && i > 0) { part[i] = '\0'; put(" (literal "); quoted(part); put(")"); }
        part[i] = path[i];
    }
}

// A PART THAT IS ONLY READ, within a directory that is written. The later rule holds: what is written within that part again comes behind
// it, and so the parts are taken by the length of their names. No directory between the two is moved away, for the rules are about names.
void rules::parts(const asked& of) {
    char path[max_name + 1], whole[max_name + 1];
    const auto place = [&](kal_uintptr i, char* out) { return !failed(sys(nr_fcntl, of.grants[i], f_getpath, reinterpret_cast<okm_long>(out))); };
    const auto begins = [&](const char* with, okm_uptr n) { while (n != 0 && path[n - 1] == with[n - 1]) --n; return n == 0; };
    okm_uptr last = 0;
    for (;;) {
        okm_uptr next = max_name + 1;
        for (kal_uintptr i = 0; i < of.count; ++i)
            if (place(i, path)) if (const okm_uptr n = length(path); n > last && n < next) next = n;
        if (next > max_name) return;
        last = next;
        for (kal_uintptr i = 0; i < of.count; ++i) {
            if (!place(i, path) || length(path) != next) continue;
            okm_uptr within = 0;          // the longest written directory above it
            for (kal_uintptr k = 0; k < of.count; ++k) {
                if ((of.rights[k] & rights::read_only) || !place(k, whole)) continue;
                const okm_uptr n = length(whole);
                if (n < next && n > within && path[n] == '/' && begins(whole, n)) within = n;
            }
            if (within == 0) continue;
            if ((of.rights[i] & rights::read_only) == 0) { put("(allow file-write* file-ioctl"); beneath(path); put(")\n"); continue; }
            put("(deny file-write* file-link"); beneath(path); put(")\n");
            for (okm_uptr n = within + 1; n < next; ++n)
                if (path[n] == '/') { path[n] = '\0'; put("(deny file-write-unlink (literal "); quoted(path); put("))\n"); path[n] = '/'; }
        }
    }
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
    put(")\n(allow file-read-metadata file-test-existence (literal \"/\")"); above(of.program);
    each(false, [&](const char* p) { above(p); });
    put(")\n");
    bool any = false;
    each(true, [&](const char*) { any = true; });
    if (any) {
        put("(allow file-write* file-ioctl");
        each(true, [&](const char* p) { beneath(p); });
        put(")\n");
        parts(of);
    }
    // A connection at a name (clause 7.22) in a directory it was given.
    if (of.count > 0) {
        put("(allow network-outbound network-bind network-inbound");
        each(false, [&](const char* p) { beneath(p); });
        put(")\n");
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
    if (of.library != nullptr) { put("(allow file-read* file-test-existence file-map-executable (literal "); quoted(of.library); put("))\n"); }
    if (of.table != nullptr)   { put("(allow file-read* file-write* file-test-existence (literal "); quoted(of.table); put("))\n"); }
    if (of.no_network) put(kNoNetwork);
    else if (of.ports != 0) { put(kNoNetwork); only_ports(of.ports); }
    else if (of.confined) put(kNetwork);
    return wrong_;
}

}  // namespace okm
