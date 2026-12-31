#include "sys.h"
#include "internal.h"
#include "names.h"
#include "handle.h"
#include "lent.h"
#include "rights.h"
#include "sandbox.h"
#include <openkal/fs.h>
#include <openkal/memory.h>

namespace okm { extern char** g_envp; void ensure_recorded(); }

namespace {

using okm::rights::last_part;
using okm::rights::refused;
using okm::rights::refused_write;
using okm::rights::wrote;
using okm::rights::asked;

// The directories this implementation supplies. A hosted system does not
// confine an ordinary program, so it supplies both the directory it was started
// in and the whole file system; an implementation that confined a program would
// supply fewer, and the program could not tell the difference except by finding
// that a directory it wanted was absent.
//
// The working directory is reported under the name the environment knows it by,
// which is its absolute path rather than ".". A C library above openkal must
// both resolve an absolute name and report one, and a name of "." leaves it
// able to do only the first.
struct preopen { const char* name; kal_uintptr len; okm_uptr handle; };

char g_cwd[1024];

using okm::kMaxGrants;

// THE DIRECTORIES A STARTER GRANTED, WHEN THE PROGRAM WAS STARTED WITH GRANTS.
//
// They arrive as descriptors at 3 and upward, and their names in the variable
// `kal_process_spawn' writes (see `vector::build_env' in process.cpp):
//
//     KAL_PREOPENS=<pid>{;<fd>,<len>,<name>}
//
// The value is read only when `<pid>' is this process, so one inherited through
// a program that does not read it is not mistaken for a grant. A descriptor that
// is not a directory is reported as a preopen this program may not use, which is
// how an entry that could not be opened is reported anyway. Each descriptor is
// marked to close on replacement as it is taken over, so that a grant reaches
// the program it was made to and not that program's own children (SPEC.md
// clause 7.13). The names point into the environment, which lives as long as
// the program does.
//
// Answers false when there is no such value, which leaves the directories this
// implementation supplies by default.
// WHAT A GRANT CARRIES (0.23), in a second variable a start writes beside the
// first (openkal-linux's arrangement, read the same way):
//
//     KAL_GRANT_RIGHTS=<pid>{;<index>,<flags>,<record fd or -1>,<len>,<path>}
void adopt_rights(const preopen* t, kal_uintptr count) {
    constexpr char key[] = "KAL_GRANT_RIGHTS=";
    constexpr okm_uptr key_len = sizeof key - 1;
    okm::ensure_recorded();
    const char* v = nullptr;
    for (char** e = okm::g_envp; e && *e; ++e) {
        okm_uptr i = 0;
        while (i < key_len && (*e)[i] == key[i]) ++i;
        if (i == key_len) { v = *e + key_len; break; }
    }
    if (v == nullptr) return;
    auto number = [&](long& out) {
        bool neg = false;
        if (*v == '-') { neg = true; ++v; }
        if (*v < '0' || *v > '9') return false;
        out = 0;
        while (*v >= '0' && *v <= '9') out = out * 10 + (*v++ - '0');
        if (neg) out = -out;
        return true;
    };
    long pid = 0;
    if (!number(pid) || pid != okm::sys(okm::nr_getpid)) return;
    while (*v == ';') {
        ++v;
        long index = 0, flags = 0, record = -1, len = 0;
        if (!number(index) || *v++ != ',' || !number(flags) || *v++ != ',' || !number(record)
            || *v++ != ',' || !number(len) || *v++ != ',' || len < 0)
            return;
        for (long i = 0; i < len; ++i) if (v[i] == '\0') return;
        if (index >= 0 && static_cast<kal_uintptr>(index) < count && t[index].handle != 0)
            okm::rights::adopt(okm::unpack(t[index].handle), static_cast<okm_u32>(flags),
                               static_cast<int>(record), v, static_cast<okm_uptr>(len));
        v += len;
    }
}

bool granted(preopen* t, kal_uintptr* n) {
    constexpr char key[] = "KAL_PREOPENS=";
    constexpr okm_uptr key_len = sizeof key - 1;
    okm::ensure_recorded();
    const char* v = nullptr;
    for (char** e = okm::g_envp; e && *e; ++e) {
        okm_uptr i = 0;
        while (i < key_len && (*e)[i] == key[i]) ++i;
        if (i == key_len) { v = *e + key_len; break; }
    }
    if (v == nullptr) return false;

    auto number = [&](okm_uptr& out) {
        if (*v < '0' || *v > '9') return false;
        out = 0;
        while (*v >= '0' && *v <= '9') out = out * 10 + static_cast<okm_uptr>(*v++ - '0');
        return true;
    };
    okm_uptr pid = 0;
    if (!number(pid) || static_cast<okm_long>(pid) != okm::sys(okm::nr_getpid)) return false;

    kal_uintptr k = 0;
    while (*v == ';' && k < kMaxGrants) {
        ++v;
        okm_uptr fd = 0, len = 0;
        if (!number(fd) || *v++ != ',' || !number(len) || *v++ != ',') return false;
        for (okm_uptr i = 0; i < len; ++i) if (v[i] == '\0') return false;

        okm::kstat64 st{};
        const bool dir = !okm::failed(okm::sys(okm::nr_fstat64, static_cast<okm_long>(fd),
                                               reinterpret_cast<okm_long>(&st)))
                      && (okm::stat_mode(st) & okm::s_ifmt) == okm::s_ifdir;
        if (dir) okm::sys(okm::nr_fcntl, static_cast<okm_long>(fd), okm::f_setfd, okm::fd_cloexec);
        t[k++] = { v, len, dir ? okm::pack(static_cast<int>(fd)) : 0u };
        v += len;
    }
    if (*v != '\0') return false;
    *n = k;
    adopt_rights(t, k);
    return true;
}

// The name of the working directory, and its length; 0 where it has none. This kernel
// has no call that reports it: the directory is opened and asked what name it was
// reached by, which is the operation this system supplies instead and is what its own
// C library uses.
okm_uptr working_directory(char (&name)[1024]) {
    const okm_long fd = okm::sys(okm::nr_openat, okm::at_fdcwd, reinterpret_cast<okm_long>("."),
                                 okm::o_rdonly | okm::o_directory | okm::o_cloexec, 0);
    if (okm::failed(fd)) return 0;
    const okm_long r = okm::sys(okm::nr_fcntl, fd, okm::f_getpath, reinterpret_cast<okm_long>(name));
    okm::sys(okm::nr_close, fd);
    return okm::failed(r) ? 0 : okm::length(name);
}

// A PROGRAM OF A CONFINED START THAT WAS GIVEN NOTHING BY WHOEVER STARTED IT (0.25.10): what the start was given is what there is here, and
// the names are in a variable all of its programs have (src/names.cpp). The first is the directory it is in, by the name that
// has under them. Without this it would look for a grant at its name from the top, where nothing is.
bool named(preopen* t, kal_uintptr* n) {
    const char* v = okm::names::own(okm::names::kNames);
    if (v != nullptr) v += sizeof okm::names::kNames - 1;
    if (v == nullptr || *v != ';') return false;
    const auto counted = [&](okm_uptr& len, const char*& text) {
        if (*v < '0' || *v > '9') return false;
        for (len = 0; *v >= '0' && *v <= '9' && len < 65536; ++v) len = len * 10 + static_cast<okm_uptr>(*v - '0');
        if (*v++ != ',') return false;
        text = v;
        for (okm_uptr i = 0; i < len; ++i, ++v) if (*v == '\0') return false;
        return true;
    };
    char place[okm::max_name + 1], here[1024];
    const okm_uptr here_len = working_directory(here);
    okm_uptr within = 0;      // the longest place that holds the directory it is in
    kal_uintptr k = 1;
    while (*v == ';' && k < kMaxGrants) {
        ++v;
        okm_uptr name_len = 0, m = 0;
        const char *name = nullptr, *at = nullptr;
        if (!counted(name_len, name) || *v++ != ',' || !counted(m, at) || m > okm::max_name) return false;
        okm::copy(place, at, m);
        place[m] = '\0';
        const okm_long fd = okm::sys(okm::nr_openat, okm::at_fdcwd, reinterpret_cast<okm_long>(place), okm::o_rdonly | okm::o_directory | okm::o_cloexec, 0);
        t[k++] = { name, name_len, okm::failed(fd) ? 0u : okm::pack(static_cast<int>(fd)) };
        bool holds = m > within && m <= here_len && (here[m] == '/' || here[m] == '\0');
        for (okm_uptr i = 0; holds && i < m; ++i) holds = here[i] == at[i];
        if (!holds || name_len + here_len - m >= sizeof g_cwd) continue;
        within = m;
        okm::copy(g_cwd, name, name_len);
        okm::copy(g_cwd + name_len, here + m, here_len - m);
        g_cwd[name_len + here_len - m] = '\0';
    }
    if (*v != '\0' || within == 0) return false;
    const okm_long fd = okm::sys(okm::nr_openat, okm::at_fdcwd, reinterpret_cast<okm_long>("."), okm::o_rdonly | okm::o_directory | okm::o_cloexec, 0);
    t[0] = { g_cwd, okm::length(g_cwd), okm::failed(fd) ? 0u : okm::pack(static_cast<int>(fd)) };
    *n = k;
    return true;
}

preopen* table(kal_uintptr* count) {
    static preopen t[kMaxGrants];
    static kal_uintptr n = 2;
    static bool opened = false;
    if (!opened) {
        opened = true;
        if (granted(t, &n) || named(t, &n)) { if (count) *count = n; return t; }
        n = 2;
        okm_uptr cwd_len = working_directory(g_cwd);
        if (cwd_len == 0) { g_cwd[0] = '.'; g_cwd[1] = '\0'; cwd_len = 1; }

        const okm_long fd0 = okm::sys(okm::nr_openat, okm::at_fdcwd,
                                      reinterpret_cast<okm_long>("."),
                                      okm::o_rdonly | okm::o_directory | okm::o_cloexec, 0);
        const okm_long fd1 = okm::sys(okm::nr_openat, okm::at_fdcwd,
                                      reinterpret_cast<okm_long>("/"),
                                      okm::o_rdonly | okm::o_directory | okm::o_cloexec, 0);
        t[0] = { g_cwd, cwd_len, okm::failed(fd0) ? 0u : okm::pack(static_cast<int>(fd0)) };
        t[1] = { "/",   1,       okm::failed(fd1) ? 0u : okm::pack(static_cast<int>(fd1)) };
        // Started in `/', as a service is, a program has one directory and not two of one
        // name (fs.h: the names are distinct).
        if (cwd_len == 1 && g_cwd[0] == '/') { if (!okm::failed(fd1)) okm::sys(okm::nr_close, fd1); n = 1; }
    }
    if (count) *count = n;
    return t;
}

int kind_of(okm_u32 mode) {
    switch (mode & okm::s_ifmt) {
        case okm::s_ifreg: return kal_node_file;
        case okm::s_ifdir: return kal_node_directory;
        case okm::s_iflnk: return kal_node_link;
        default:           return kal_node_other;
    }
}

// The properties of the volume a descriptor is on. kal_fs_props answers with
// this, and so does the one field of an enquiry that is a volume's property
// rather than a node's.
//
// AN ENQUIRY TAKING THE RESOURCE, BECAUSE EVERY POSITION IS A PROPERTY OF THE
// FORMAT. This kernel names the format in words rather than by a number, so
// that is what is consulted. For a format it does not recognise, what is
// claimed is the set that cannot be wrong: a modification time is reported for
// every volume it mounts, and `renameat' within one directory is atomic by
// POSIX.
kal_uintptr volume_props(int fd) {
    // Locks and capacity are answered by this system's VFS for every format
    // beneath it, so they are in the conservative set rather than switched on
    // by name below.
    const kal_uintptr conservative =
        KAL_FS_PROP_MODIFIED_TIME | KAL_FS_PROP_ATOMIC_RENAME
        | KAL_FS_PROP_LOCKS | KAL_FS_PROP_LOCK_ASK | KAL_FS_PROP_CAPACITY;
    // A NAME HELD OPEN IS REMOVED AT ONCE (0.17, clause 7.14) on the formats
    // whose names this kernel keeps: `unlink' drops the entry and the file
    // lives on until its last descriptor closes. A network volume's client
    // renames a held file to a hidden name instead, so the directory that held
    // it is not empty until the close, and the position is not claimed there.
    const kal_uintptr local = conservative | KAL_FS_PROP_REMOVE_OPEN;
    if (fd < 0) return 0;

    okm::kstatfs64 sf{};
    const okm_long r = okm::sys(okm::nr_fstatfs64, fd, reinterpret_cast<okm_long>(&sf));
    if (okm::failed(r)) return conservative;

    const auto named = [&](const char* w) {
        for (int i = 0; i < 16; ++i) {
            if (sf.f_fstypename[i] != w[i]) return false;
            if (w[i] == '\0') return true;
        }
        return false;
    };

    // Nodes whose content is another name, on a format that stores a mode.
    // This is the ordinary volume of this system.
    //
    // Both implement `renameatx_np' with RENAME_EXCL (0.17), and both store a
    // socket bound to a name.
    if (named("apfs") || named("hfs"))
        return local | KAL_FS_PROP_LINKS | KAL_FS_PROP_MAKE_LINKS | KAL_FS_PROP_HARD_LINKS
             | KAL_FS_PROP_EXECUTABLE
             | KAL_FS_PROP_RENAME_NO_REPLACE | KAL_FS_PROP_LOCAL_ENDPOINT
             // From 0.27.4: what a flush promises (stream.cpp), and copies that share
             // what does not change (apart.cpp), which the older format has not.
             | KAL_FS_PROP_DURABLE_FLUSH | KAL_FS_PROP_DURABLE_NAMES | KAL_FS_PROP_RENAME_KEEP_ACCESS | KAL_FS_PROP_WRITABLE
             | (sf.f_fstypename[0] == 'a' ? KAL_FS_PROP_APART : 0u);

    // The automounter's own namespace: links, and no mode of its own.
    if (named("autofs"))
        return conservative | KAL_FS_PROP_LINKS | KAL_FS_PROP_MAKE_LINKS;

    // A case-sensitive volume with such nodes: a disk image formatted that
    // way, or a network volume presenting one. What a mode means there depends
    // on a server this implementation does not control, so it is not claimed.
    if (named("nfs") || named("smbfs") || named("webdav"))
        return conservative | KAL_FS_PROP_LINKS | KAL_FS_PROP_MAKE_LINKS;

    // The FAT family stores neither a case distinction nor a node that names
    // another, nor a mode. `symlinkat' on such a volume reports a refusal, and
    // this is where a caller learns it before it tries.
    if (named("msdos") || named("exfat")) return local;

    return conservative;
}

// THE PROPERTIES OF A VOLUME, ONCE PER VOLUME (0.18). An enquiry that wants
// whether a file may be started asks its volume, and asked `fstatfs64' once per
// enquiry, one beside every `stat'. A volume's format does not change under a
// device number while it is mounted, so the answer is kept by the device the
// kernel reports for the node; a slot a later device needs is taken over
// (eight are kept).
struct volume_answer { okm_u64 dev; kal_uintptr props; bool known; };
volume_answer g_volumes[8];
unsigned g_volume_next = 0;
volatile int g_volume_lock = 0;

kal_uintptr volume_props_on(okm_u64 dev, int fd) {
    while (__atomic_exchange_n(&g_volume_lock, 1, __ATOMIC_ACQUIRE)) okm::relax();
    for (auto const& v : g_volumes)
        if (v.known && v.dev == dev) {
            const kal_uintptr props = v.props;
            __atomic_store_n(&g_volume_lock, 0, __ATOMIC_RELEASE);
            return props;
        }
    __atomic_store_n(&g_volume_lock, 0, __ATOMIC_RELEASE);
    const kal_uintptr props = volume_props(fd);
    while (__atomic_exchange_n(&g_volume_lock, 1, __ATOMIC_ACQUIRE)) okm::relax();
    g_volumes[g_volume_next++ % 8] = volume_answer{ dev, props, true };
    __atomic_store_n(&g_volume_lock, 0, __ATOMIC_RELEASE);
    return props;
}

// Writes no more of the structure than the caller says exists on its side, and
// reports which fields it filled. Every field but `executable' is filled
// unconditionally: one call answers all of them on this kernel, so selecting
// would cost a branch and save nothing.
//
// `executable' is the exception, because it is a property of the volume as
// well as of the node: a format that stores no mode has nothing honest to
// report, and reporting the mount's own choice of bits would be answering for
// the volume rather than the node. The volume is consulted only when the
// caller wants the field, and only for a file, and once per volume ---
// kal_fs_props already answers whether it is worth asking.
void fill_info(const okm::kstat64& st, kal_u32 wanted, kal_node_info* out,
              int volume_fd) {
    const kal_u32 self = out->self_size;
    kal_node_info v{};
    v.self_size   = self;
    v.present     = KAL_INFO_ALL & ~KAL_INFO_EXECUTABLE;
    v.size        = static_cast<kal_u64>(st.size);
    v.modified_ns = static_cast<kal_u64>(st.mtime_sec) * 1000000000u
                  + static_cast<kal_u64>(st.mtime_nsec);
    // Opaque to a caller, which may compare it and may not read it. The device
    // and the inode are this kernel's answer and not the interface's shape.
    v.identity[0] = st.dev;
    v.identity[1] = st.ino;
    v.kind        = kind_of(okm::stat_mode(st));
    v.writable    = (okm::stat_mode(st) & 0200u) != 0 ? 1 : 0;

    // A caller whose structure ends before the field is not given the
    // position, and is not written to beyond what it stated (clause 4.2).
    const kal_u32 reaches = static_cast<kal_u32>(
        __builtin_offsetof(kal_node_info, executable) + sizeof v.executable);
    if ((wanted & KAL_INFO_EXECUTABLE) != 0 && self >= reaches
        && v.kind == kal_node_file
        && (volume_props_on(st.dev, volume_fd) & KAL_FS_PROP_EXECUTABLE) != 0) {
        v.present    |= KAL_INFO_EXECUTABLE;
        v.executable  = (okm::stat_mode(st) & 0111u) != 0 ? 1 : 0;
    }

    // When the kernel changed the node (openkal 0.27.4), for a caller that knows it.
    if ((wanted & KAL_INFO_CHANGED) != 0 && self >= sizeof v) {
        v.present   |= KAL_INFO_CHANGED;
        v.changed_ns = static_cast<kal_u64>(st.ctime_sec) * 1000000000u + static_cast<kal_u64>(st.ctime_nsec);
    }

    const kal_u32 n = self < sizeof v ? self : (kal_u32)sizeof v;
    okm::copy(out, &v, n);
}

void fill_absent(kal_node_info* out) {
    const kal_u32 self = out->self_size;
    kal_node_info v{};
    v.self_size = self;
    v.present   = KAL_INFO_KIND;
    v.kind      = kal_node_absent;
    const kal_u32 n = self < sizeof v ? self : (kal_u32)sizeof v;
    okm::copy(out, &v, n);
}

// The caller must state how much of the structure exists on its side.
bool info_ok(const kal_node_info* out) {
    return out != nullptr && out->self_size >= sizeof(kal_u32) * 2;
}

// Copies a name into a caller's buffer and reports the length it HAS.
kal_uintptr put_name(const char* src, kal_uintptr n,
                     char* out, kal_uintptr cap, kal_uintptr* len) {
    if (out != nullptr && cap != 0) okm::copy(out, src, n < cap ? n : cap);
    if (len) *len = n;
    return n;
}

// Enumeration reads the kernel's own directory records. It holds a descriptor
// of its own, obtained by opening the directory through itself: a duplicate
// would share the position with the handle the caller holds, so two
// enumerations of one directory would consume each other's entries.
struct listing {
    int      fd;
    okm_uptr dir;      // the handle of the directory it was begun upon
    listing* next;
    int      busy;     // a context is inside kal_fs_list_next with it
    int      doomed;   // its directory was closed while it was busy
    okm_i64  position;
    okm_uptr used;
    okm_uptr at;
    // A LISTING WITH ATTRIBUTES (0.23): begun by kal_fs_list_next_info, the
    // whole enumeration is read with getattrlistbulk, which returns a batch of
    // entries with their attributes; `left' entries of it remain at `at'.
    int      bulk;
    okm_uptr left;
    alignas(8) char buf[16384];
};

// THE ENUMERATIONS NOT YET READ TO THE END, BECAUSE CLOSING THE DIRECTORY MUST
// END THEM. fs.h releases an iterator "by reading past the end or by closing
// the directory that produced it", and the descriptor a listing holds is its
// own, so closing the directory's descriptor does not reach it. Measured on the
// Linux implementation, which had the same shape (mcpplibs/openkal-linux#34): a
// C library above that stopped reading a directory early kept a descriptor for
// every directory it closed. This system's default limit is 256 descriptors,
// so the same program ran out four times sooner here.
//
// The lock spins rather than suspends, because suspending would make
// openkal.fs depend upon openkal.task, as src/memory.cpp says of its own.
listing*     g_listings = nullptr;
volatile int g_listings_held = 0;

void listings_lock() {
    while (__atomic_exchange_n(&g_listings_held, 1, __ATOMIC_ACQUIRE)) okm::relax();
}
void listings_unlock() { __atomic_store_n(&g_listings_held, 0, __ATOMIC_RELEASE); }

void listing_release(listing* s) {
    okm::sys(okm::nr_close, s->fd);
    kal_free(s, sizeof(listing), alignof(listing));
}

// Ends every listing begun upon `dir'. A listing another context is reading is
// marked rather than released, and that context releases it on its way out:
// clause 6.6 requires that concurrent operations upon one handle not damage
// this implementation's state, and freeing a buffer the kernel is writing into
// would.
void listings_end(okm_uptr dir) {
    listing* done = nullptr;
    listings_lock();
    for (listing** p = &g_listings; *p != nullptr;) {
        listing* s = *p;
        if (s->dir != dir || s->doomed) { p = &s->next; continue; }
        if (s->busy) { s->doomed = 1; p = &s->next; continue; }
        *p = s->next; s->next = done; done = s;
    }
    listings_unlock();
    while (done != nullptr) { listing* s = done; done = s->next; listing_release(s); }
}

// Takes `s' for the calling context, or reports that it is not an open listing
// of `dir'. The word is found among the open listings rather than read through,
// so a stale iterator is refused rather than followed.
bool listing_take(listing* s, okm_uptr dir) {
    for (;;) {
        listings_lock();
        listing* p = g_listings;
        while (p != nullptr && p != s) p = p->next;
        if (p == nullptr || p->dir != dir || p->doomed) { listings_unlock(); return false; }
        if (!p->busy) { p->busy = 1; listings_unlock(); return true; }
        listings_unlock();
        okm::relax();
    }
}

void listing_give(listing* s, bool ended) {
    listings_lock();
    s->busy = 0;
    const bool release = ended || s->doomed;
    if (release) {
        for (listing** p = &g_listings; *p != nullptr; p = &(*p)->next)
            if (*p == s) { *p = s->next; break; }
    }
    listings_unlock();
    if (release) listing_release(s);
}

}  // namespace

namespace okm {
// A FILE WITH NO NAME (openkal 0.27, clause 7.23): a shared memory object whose name is removed as soon
// as it is made, so nothing reaches it but a handle to it. The name is this program's and a count, so
// two contexts never make the same one, and it is no longer than this system's 31 bytes. This system's
// object is reached by mapping only: reading and writing it fail, and its length is given once.
int anonymous_file(kal_uintptr len, kal_file* out) {
    if (out == nullptr || len != 0) return kal_err_invalid;
    static unsigned made = 0;
    const unsigned n = __atomic_fetch_add(&made, 1u, __ATOMIC_RELAXED);
    char name[32] = "/openkal.";
    kal_uintptr at = 9;
    auto put = [&](unsigned long v) {
        char d[20]; int k = 0;
        do { d[k++] = static_cast<char>('0' + v % 10); v /= 10; } while (v != 0 && k < 20);
        while (k > 0 && at < sizeof name - 1) name[at++] = d[--k];
    };
    put(static_cast<unsigned long>(sys(nr_getpid)));
    if (at < sizeof name - 1) name[at++] = '.';
    put(n);
    name[at] = 0;
    const okm_long fd = sys(266 /* shm_open */, reinterpret_cast<okm_long>(name), o_rdwr | o_creat | o_excl, 0600);
    if (failed(fd)) return translate(fd);
    sys(267 /* shm_unlink */, reinterpret_cast<okm_long>(name));
    sys(nr_fcntl, fd, f_setfd, fd_cloexec);
    out->h = pack(static_cast<int>(fd));
    if (out->h == 0) { sys(nr_close, fd); return kal_err_no_memory; }
    return kal_ok;
}
}  // namespace okm

namespace {

// A NAME THAT LEADS NOWHERE ELSE (0.25.9, KAL_DIR_NO_RESOLVE) rests on the kernel's own form of opening
// (O_NOFOLLOW_ANY). One before macOS 11 passes over the flag and follows: `/var' is a link on every
// one, so what opens it so does not know it.
bool walks_unled() {
    static int known = -1;
    int k = __atomic_load_n(&known, __ATOMIC_RELAXED);
    if (k < 0) {
        const okm_long fd = okm::openat_unled(okm::at_fdcwd, "/var", okm::o_rdonly | okm::o_directory | okm::o_cloexec);
        if (!okm::failed(fd)) okm::sys(okm::nr_close, fd);
        k = okm::failed(fd) ? 1 : 0;
        __atomic_store_n(&known, k, __ATOMIC_RELAXED);
    }
    return k == 1;
}

// Nothing but a file or a directory, and nothing waited for: a pipe is opened without its other end and
// closed again. The flag that sees to it means nothing to a file and is taken off, so that a descriptor
// handed on is as any other.
okm_long open_unled(int base, const char* name, okm_long flags) {
    const okm_long fd = okm::openat_unled(base, name, flags | okm::o_nonblock);
    // A pipe nobody reads, a socket: what is there and is not opened.
    if (fd == -okm::e_nxio || fd == -okm::e_opnotsupp) return -okm::e_acces;
    if (okm::failed(fd)) return fd;
    okm::kstat64 st{};
    const okm_long r = okm::sys(okm::nr_fstat64, fd, reinterpret_cast<okm_long>(&st));
    const int kind = okm::failed(r) ? kal_node_other : kind_of(okm::stat_mode(st));
    if (kind != kal_node_file && kind != kal_node_directory) { okm::sys(okm::nr_close, fd); return -okm::e_acces; }
    okm::sys(okm::nr_fcntl, fd, okm::f_setfl, flags & okm::o_append);
    return fd;
}

// THE DIRECTORIES OF ANOTHER'S PROCESS (0.25.7, clause 10.2): the one the program works in and
// its root, named and not held (lent.h). What a starter granted is not read: the descriptors it
// numbered are that program's, which may have closed them and given their numbers to others.
//
// There are two whichever the program works in, for it may work in another at the next request.
// Where it works in the root the first is named `/.', which is the same directory: names are
// distinct, and one that begins at the root is found beneath the second.
int directory_of_the_program(kal_uintptr index, kal_dir* out, char* name_out, kal_uintptr name_cap, kal_uintptr* name_len) {
    if (index > 1) return kal_err_invalid;
    if (index == 1) {
        *out = kal_dir{ okm::kRootDirectory };
        put_name("/", 1, name_out, name_cap, name_len);
        return kal_ok;
    }
    char at[1024];
    const okm_uptr n = working_directory(at);
    // Removed: the directory is still there to be used, and has no name.
    const char* const name = n == 0 || at[0] != '/' ? "." : n == 1 ? "/." : at;
    *out = kal_dir{ okm::kWorkingDirectory };
    put_name(name, okm::length(name), name_out, name_cap, name_len);
    return kal_ok;
}

}  // namespace

extern "C" {

kal_uintptr kal_fs_preopen_count(void) {
    if (okm::lent()) return 2;
    kal_uintptr n = 0; table(&n); return n;
}

int kal_fs_preopen(kal_uintptr index, kal_dir* out,
                   char* name_out, kal_uintptr name_cap, kal_uintptr* name_len) {
    if (okm::lent()) return out == nullptr ? kal_err_invalid : directory_of_the_program(index, out, name_out, name_cap, name_len);
    kal_uintptr n = 0;
    preopen* t = table(&n);
    if (index >= n || out == nullptr) return kal_err_invalid;
    if (t[index].handle == 0) return kal_err_permission;
    *out = kal_dir{ t[index].handle };
    put_name(t[index].name, t[index].len, name_out, name_cap, name_len);
    return kal_ok;
}

int kal_fs_open_dir(kal_dir base, const char* name, kal_uintptr len, kal_dir* out) {
    const okm::directory b(base.h);
    if (b < 0 || out == nullptr || !okm::acceptable(name, len)) return kal_err_invalid;
    okm::terminated t(name, len); if (!t.ok) return kal_err_invalid;
    const okm_u32 rights = okm::rights::of(b);
    if ((rights & okm::rights::unchanging) && okm::rights::known_absent(b, name, len)) {
        asked(b, false, name, len);
        return kal_err_not_found;
    }
    constexpr okm_long how = okm::o_rdonly | okm::o_directory | okm::o_cloexec;
    const okm_long fd = rights & okm::rights::unled ? okm::openat_unled(b, t.buf, how)
                                                    : okm::sys(okm::nr_openat, b, reinterpret_cast<okm_long>(t.buf), how, 0);
    if (okm::failed(fd)) {
        if (rights && (fd == -okm::e_noent || fd == -okm::e_notdir)) asked(b, false, name, len);
        return refused(fd, rights);
    }
    if (rights && !okm::rights::derive(b, static_cast<int>(fd), name, len)) {
        okm::sys(okm::nr_close, fd);
        return kal_err_no_memory;
    }
    okm::vouch::derived(b, static_cast<int>(fd));
    if (rights) asked(b, true, name, len);
    *out = kal_dir{ okm::pack(static_cast<int>(fd)) };
    return kal_ok;
}

int kal_fs_open(kal_dir base, const char* name, kal_uintptr len,
                kal_uintptr flags, kal_file* out) {
    if (flags & KAL_OPEN_ANONYMOUS) return okm::anonymous_file(len, out);
    const okm::directory b(base.h);
    if (b < 0 || out == nullptr || !okm::acceptable(name, len)) return kal_err_invalid;
    okm::terminated t(name, len); if (!t.ok) return kal_err_invalid;

    const bool r = (flags & KAL_OPEN_READ)  != 0;
    const bool w = (flags & KAL_OPEN_WRITE) != 0;
    okm_long f = w ? (r ? okm::o_rdwr : okm::o_wronly) : okm::o_rdonly;
    f |= okm::o_cloexec;
    if (flags & KAL_OPEN_CREATE)    f |= okm::o_creat;
    if (flags & KAL_OPEN_EXCLUSIVE) f |= okm::o_excl;
    if (flags & KAL_OPEN_TRUNCATE)  f |= okm::o_trunc;
    if (flags & KAL_OPEN_APPEND)    f |= okm::o_append;

    const okm_u32 rights = okm::rights::of(b);
    const bool changes = (flags & (KAL_OPEN_WRITE | KAL_OPEN_CREATE | KAL_OPEN_TRUNCATE | KAL_OPEN_APPEND)) != 0;
    if (changes && (rights & okm::rights::read_only)) return kal_err_permission;
    if (!(flags & KAL_OPEN_CREATE) && (rights & okm::rights::unchanging)
        && okm::rights::known_absent(b, name, len)) {
        asked(b, false, name, len);
        return kal_err_not_found;
    }
    const auto asks = [&] {
        return rights & okm::rights::unled ? open_unled(b, t.buf, f)
                                           : okm::sys(okm::nr_openat, b, reinterpret_cast<okm_long>(t.buf), f, 0666);
    };
    okm_long fd = asks();
    // A file opened to be created is there afterwards, so "not found" speaks of its directory. This kernel's `openat'
    // says it of a directory that is there as well, to one of two programs that create one name at one moment: 2,589
    // of 10,000 such opens on macOS 27.0.1, every one of them made when asked again (`open' says it to none). And of a
    // directory being removed it says "invalid argument" as often as "not found". Asked again, both end in what is the
    // case: the file, or a directory that is gone.
    for (int again = 0; again < 8 && (flags & KAL_OPEN_CREATE) && (fd == -okm::e_noent || fd == -okm::e_inval); ++again)
        fd = asks();
    if (okm::failed(fd)) {
        if (rights && (fd == -okm::e_noent || fd == -okm::e_notdir)) asked(b, false, name, len);
        return refused(fd, rights);
    }
    if (rights) {
        if (changes) wrote(b, name, len);
        else okm::rights::note(b, 'r', name, len);
    }
    *out = kal_file{ okm::pack(static_cast<int>(fd)) };
    return kal_ok;
}

void okm_fs_close_dir(kal_dir d) {
    const int fd = okm::unpack(d.h);
    if (fd < 0) return;
    listings_end(d.h);
    okm::rights::forget(fd);
    okm::vouch::forget(fd);
    okm::release(d.h);
}

void okm_fs_close_file(kal_file f) { okm::release(f.h); }

kal_uintptr kal_fs_max_name(void) { return okm::max_name; }

kal_stream okm_fs_stream(kal_file f) {
    return kal_stream{ okm::stream_word(f.h) };
}

int kal_fs_seek(kal_file f, kal_i64 offset, int whence, kal_u64* result) {
    const int fd = okm::unpack(f.h);
    if (fd < 0) return kal_err_invalid;
    int w = 0;
    if (whence == KAL_SEEK_CURRENT) w = 1;
    else if (whence == KAL_SEEK_END) w = 2;
    const okm_long r = okm::sys(okm::nr_lseek, fd, static_cast<okm_long>(offset), w);
    if (okm::failed(r)) return okm::translate(r);
    if (result) *result = static_cast<kal_u64>(r);
    return kal_ok;
}

int kal_fs_truncate(kal_file f, kal_u64 size) {
    const int fd = okm::unpack(f.h);
    if (fd < 0) return kal_err_invalid;
    const okm_long r = okm::sys(okm::nr_ftruncate, fd, static_cast<okm_long>(size));
    return okm::failed(r) ? okm::translate(r) : kal_ok;
}

// TRANSFERS AT AN OFFSET (openkal 0.20): the kernel's `pread' and `pwrite',
// which neither use nor move the position. Where a write at an offset to a file
// opened for appending lands is this kernel's, which the specification leaves
// open. The write is completed as a stream's is.
kal_intptr kal_fs_read_at(kal_file f, void* buf, kal_uintptr len, kal_u64 offset) {
    const int fd = okm::unpack(f.h);
    if (fd < 0) return -kal_err_invalid;
    for (;;) {
        const okm_long r = okm::sys(okm::nr_pread, fd, reinterpret_cast<okm_long>(buf),
                                    static_cast<okm_long>(len), static_cast<okm_long>(offset));
        if (okm::interrupted(r)) continue;
        if (okm::failed(r)) return -okm::translate(r);
        return static_cast<kal_intptr>(r);
    }
}

kal_intptr kal_fs_write_at(kal_file f, const void* buf, kal_uintptr len, kal_u64 offset) {
    const int fd = okm::unpack(f.h);
    if (fd < 0) return -kal_err_invalid;
    const auto* p = static_cast<const unsigned char*>(buf);
    kal_uintptr done = 0;
    while (done < len) {
        const okm_long r = okm::sys(okm::nr_pwrite, fd, reinterpret_cast<okm_long>(p + done),
                                    static_cast<okm_long>(len - done),
                                    static_cast<okm_long>(offset + done));
        if (okm::interrupted(r)) continue;
        if (okm::failed(r)) {
            if (done != 0) return static_cast<kal_intptr>(done);
            return -okm::translate(r);
        }
        if (r == 0) break;
        done += static_cast<kal_uintptr>(r);
    }
    return static_cast<kal_intptr>(done);
}

int kal_fs_info(kal_dir base, const char* name, kal_uintptr len,
                kal_uintptr flags, kal_u32 wanted, kal_node_info* out) {
    const okm::directory b(base.h);
    if (b < 0 || !info_ok(out) || !okm::acceptable(name, len)) return kal_err_invalid;
    okm::terminated t(name, len); if (!t.ok) return kal_err_invalid;
    const okm_u32 rights = okm::rights::of(b);
    if ((rights & okm::rights::unchanging) && okm::rights::known_absent(b, name, len)) {
        asked(b, false, name, len);
        fill_absent(out);
        return kal_ok;
    }
    okm::kstat64 st{};
    // RESOLVES BY DEFAULT, SO THAT ASKING AND OPENING ANSWER THE SAME QUESTION.
    // This implementation asked with AT_SYMLINK_NOFOLLOW always while
    // `kal_fs_open' resolved, so a name referring to a node whose content is
    // another name was reported as that node while opening it reached a file.
    const okm_long at = (flags & KAL_FS_NO_RESOLVE) || (rights & okm::rights::unled) ? okm::at_symlink_nofollow : 0;
    const last_part l(b, rights, t.buf);
    const okm_long r = okm::failed(l.dir) ? l.dir : okm::sys(okm::nr_fstatat64, l.dir, reinterpret_cast<okm_long>(l.name),
                                                             reinterpret_cast<okm_long>(&st), at);
    // Asked what the link leads to, beneath a handle whose names lead nowhere.
    const bool leads = !okm::failed(r) && !(flags & KAL_FS_NO_RESOLVE) && kind_of(okm::stat_mode(st)) == kal_node_link;
    if ((rights & okm::rights::unled) && (leads || r == -okm::e_loop)) return kal_err_permission;
    if (okm::failed(r)) {
        // Clause 7.7: enquiry about a name that does not exist is answered, not
        // refused. A component of the name that is not a directory is the same
        // answer, and so is a node whose content names something absent when
        // the enquiry resolves.
        if (r == -okm::e_noent || r == -okm::e_notdir || r == -okm::e_loop) {
            if (rights) asked(b, false, name, len);
            fill_absent(out);
            return kal_ok;
        }
        return okm::translate(r);
    }
    if (rights) asked(b, true, name, len);
    fill_info(st, wanted, out, b);
    return kal_ok;
}

int kal_fs_file_info(kal_file f, kal_u32 wanted, kal_node_info* out) {
    const int fd = okm::unpack(f.h);
    if (fd < 0 || !info_ok(out)) return kal_err_invalid;
    okm::kstat64 st{};
    const okm_long r = okm::sys(okm::nr_fstat64, fd, reinterpret_cast<okm_long>(&st));
    if (okm::failed(r)) return okm::translate(r);
    fill_info(st, wanted, out, fd);
    return kal_ok;
}

// The modification time and nothing beside it, to the nanosecond. Where a volume
// takes no attributes this way the system's older call does it, which takes both
// times and in microseconds: the access time is then written back as it was read,
// and what is below a microsecond is lost, as the conformance suite allows (it
// compares whole seconds).
static okm_long set_modified(okm_long fd, kal_u64 modified_ns) {
    constexpr okm_u32 cmn_modtime = 0x00000400;
    const okm::attrlist only{ 5, 0, cmn_modtime, 0, 0, 0, 0 };
    const okm_i64 at[2] = { static_cast<okm_i64>(modified_ns / 1000000000u), static_cast<okm_i64>(modified_ns % 1000000000u) };
    okm_long r = okm::sys(okm::nr_fsetattrlist, fd, reinterpret_cast<okm_long>(&only), reinterpret_cast<okm_long>(at), sizeof at, 0);
    if (!okm::failed(r)) return r;

    okm::kstat64 st{};
    r = okm::sys(okm::nr_fstat64, fd, reinterpret_cast<okm_long>(&st));
    if (okm::failed(r)) return r;
    const okm::ktimeval times[2] = { { st.atime_sec, static_cast<int>(st.atime_nsec / 1000), 0 },
                                     { at[0], static_cast<int>(at[1] / 1000), 0 } };
    return okm::sys(okm::nr_futimes, fd, reinterpret_cast<okm_long>(times));
}

int kal_fs_set_modified(kal_file f, kal_u64 modified_ns) {
    const int fd = okm::unpack(f.h);
    if (fd < 0) return kal_err_invalid;
    const okm_long r = set_modified(fd, modified_ns);
    return okm::failed(r) ? okm::translate(r) : kal_ok;
}

// The modification time of a NAME, including a directory. Version 0.10.
//
// Expressed as opening the name and using the operation above's own call,
// because this system's time-setting call takes a descriptor. Opening for
// READING is enough for it and is what lets a DIRECTORY be reached --- which is
// the whole reason this declaration exists: the file-taking form takes a
// `kal_file' and a directory is a `kal_dir', so this interface had no route to
// a directory's time at all.
int kal_fs_set_modified_at(kal_dir base, const char* name, kal_uintptr len,
                           kal_u64 modified_ns) {
    const okm::directory b(base.h);
    if (b < 0 || !okm::acceptable(name, len)) return kal_err_invalid;
    okm::terminated t(name, len); if (!t.ok) return kal_err_invalid;
    if (refused_write(b)) return kal_err_permission;

    const okm_u32 rights = okm::rights::of(b);
    constexpr okm_long how = okm::o_rdonly | okm::o_cloexec;
    const okm_long fd = rights & okm::rights::unled ? open_unled(b, t.buf, how)
                                                    : okm::sys(okm::nr_openat, b, reinterpret_cast<okm_long>(t.buf), how, 0);
    if (okm::failed(fd)) return refused(fd, rights);

    const okm_long r = set_modified(fd, modified_ns);
    okm::sys(okm::nr_close, fd);
    if (okm::failed(r)) return okm::translate(r);
    wrote(b, name, len);
    return kal_ok;
}

// What a volume records of a NAME's node as bits of its mode: `next' tells the mode from the node's kind and the mode it
// has, or the refusal, negated. A volume that stores no mode is refused rather than reported as changed.
static int record_mode(kal_dir base, const char* name, kal_uintptr len, bool on, int (*next)(int kind, int mode, bool on)) {
    const okm::directory b(base.h);
    if (b < 0 || !okm::acceptable(name, len)) return kal_err_invalid;
    okm::terminated t(name, len); if (!t.ok) return kal_err_invalid;
    if ((volume_props(b) & KAL_FS_PROP_EXECUTABLE) == 0) return kal_err_not_supported;
    if (refused_write(b)) return kal_err_permission;

    // Resolves, as the enquiry does by default, so the node changed is the
    // node an ordinary caller would have been told about. Beneath a handle whose
    // names lead nowhere neither call follows.
    const okm_u32 rights = okm::rights::of(b);
    const okm_long at = (rights & okm::rights::unled) ? okm::at_symlink_nofollow : 0;
    const last_part l(b, rights, t.buf);
    okm::kstat64 st{};
    okm_long r = okm::failed(l.dir) ? l.dir : okm::sys(okm::nr_fstatat64, l.dir, reinterpret_cast<okm_long>(l.name),
                                                       reinterpret_cast<okm_long>(&st), at);
    if (okm::failed(r)) return refused(r, rights);
    const int kind = kind_of(okm::stat_mode(st));
    if (kind == kal_node_link) return kal_err_permission;
    const int mode = static_cast<int>(okm::stat_mode(st) & 07777u);
    const int to = next(kind, mode, on);
    if (to < 0) return -to;
    if (to == mode) return kal_ok;
    r = okm::sys(okm::nr_fchmodat, l.dir, reinterpret_cast<okm_long>(l.name), static_cast<okm_long>(to), at);
    if (okm::failed(r)) return okm::translate(r);
    wrote(b, name, len);
    return kal_ok;
}

// Whether a node may be started as a program. Version 0.13.
//
// Recorded as the mode's execute bits, which is what this system's own tools
// read to decide the same question. The interface states one property and not
// a permission: setting it grants every class of caller that may already read
// the node, and clearing it clears all three classes at once.
int kal_fs_set_executable_at(kal_dir base, const char* name, kal_uintptr len, int executable) {
    return record_mode(base, name, len, executable != 0, [](int kind, int mode, bool on) {
        if (kind != kal_node_file) return kind == kal_node_directory ? -kal_err_is_directory : -kal_err_invalid;
        return on ? mode | ((mode & 0444) >> 2) : mode & ~0111;
    });
}

// Whether it may be written, version 0.27.6: by its owner, or by nobody. The owner of a directory looks into it as
// well, for a name is removed by whoever may write the directory and find names in it, and is found by listing it.
int kal_fs_set_writable_at(kal_dir base, const char* name, kal_uintptr len, int writable) {
    return record_mode(base, name, len, writable != 0, [](int kind, int mode, bool on) {
        if (kind != kal_node_file && kind != kal_node_directory) return -kal_err_invalid;
        return on ? mode | (kind == kal_node_directory ? 0700 : 0200) : mode & ~0222;
    });
}

// --- exclusion upon a range of a file ---------------------------------------
//
// THE OPEN-FILE FORM. This system's oldest record lock is held by the process
// and is released when that process closes any descriptor for the node; openkal
// states the holder as the `kal_file', and `F_OFD_*' is exactly that.
static int lock_range(kal_file f, kal_u64 start, kal_u64 len,
                      short type, bool wait) {
    const int fd = okm::unpack(f.h);
    if (fd < 0) return kal_err_invalid;

    okm::kflock fl{};
    fl.l_start  = static_cast<okm_i64>(start);
    fl.l_len    = static_cast<okm_i64>(len);   // zero means to the end, as here
    fl.l_pid    = 0;
    fl.l_type   = type;
    fl.l_whence = okm::seek_set;

    const okm_long cmd = wait ? okm::f_ofd_setlkw : okm::f_ofd_setlk;
    okm_long r;
    do {
        r = okm::sys(okm::nr_fcntl, fd, cmd, reinterpret_cast<okm_long>(&fl));
    } while (r == -okm::e_intr);
    if (!okm::failed(r)) return kal_ok;

    // TWO VALUES MEAN ONE THING HERE, AND openkal NAMES ONE OF THEM. The
    // standard this call comes from reports a range another holder has as
    // EITHER of two values and leaves the choice to the system. openkal says
    // `kal_err_again', which a caller polls upon; the other translates to
    // `permission', which a caller reads as "asking again will not help".
    // Narrowed to the attempt that does not wait, where alone the two carry
    // this meaning.
    if (!wait && (-r == okm::e_acces || -r == okm::e_again)) return kal_err_again;
    return okm::translate(r);
}

// Whether the lock would be granted now, and nothing is taken (openkal 0.27.5): the kernel has the question.
static int lock_asked(kal_file f, kal_u64 start, kal_u64 len, short type) {
    const int fd = okm::unpack(f.h);
    if (fd < 0) return kal_err_invalid;
    okm::kflock fl{};
    fl.l_start  = static_cast<okm_i64>(start);
    fl.l_len    = static_cast<okm_i64>(len);
    fl.l_type   = type;
    fl.l_whence = okm::seek_set;
    const okm_long r = okm::sys(okm::nr_fcntl, fd, okm::f_ofd_getlk, reinterpret_cast<okm_long>(&fl));
    if (okm::failed(r)) return okm::translate(r);
    return fl.l_type == okm::lock_unlock ? kal_ok : kal_err_again;
}

int kal_fs_lock(kal_file f, kal_u64 start, kal_u64 len, kal_uintptr mode) {
    const bool shared    = (mode & KAL_LOCK_SHARED)    != 0;
    const bool exclusive = (mode & KAL_LOCK_EXCLUSIVE) != 0;
    if (shared == exclusive) return kal_err_invalid;
    if (mode & KAL_LOCK_ASK) return mode & KAL_LOCK_WAIT ? kal_err_invalid : lock_asked(f, start, len, shared ? okm::lock_read : okm::lock_write);
    return lock_range(f, start, len,
                      shared ? okm::lock_read : okm::lock_write,
                      (mode & KAL_LOCK_WAIT) != 0);
}

int kal_fs_unlock(kal_file f, kal_u64 start, kal_u64 len) {
    return lock_range(f, start, len, okm::lock_unlock, false);
}

// The names a directory holds, committed: as a file is (stream.cpp), and of the directory.
// The handle was opened for reading, which is what this kernel asks for.
int kal_fs_flush_dir(kal_dir d) {
    const okm::directory fd(d.h);
    if (fd < 0) return kal_err_invalid;
    if (!okm::failed(okm::sys(okm::nr_fcntl, fd, okm::f_fullfsync, 0))) return kal_ok;
    const okm_long r = okm::sys(okm::nr_fsync, fd);
    // A volume that has nothing to commit says so of every one of its directories.
    return !okm::failed(r) || r == -okm::e_inval || r == -okm::e_opnotsupp || r == -okm::e_notsup ? kal_ok : okm::translate(r);
}

// How much the volume holds, in bytes. `f_bavail' rather than `f_bfree': the
// question is what THIS program could use.
int kal_fs_capacity(kal_dir d, kal_u64* total, kal_u64* available) {
    const okm::directory fd(d.h);
    if (fd < 0) return kal_err_invalid;
    okm::kstatfs64 sf{};
    const okm_long r = okm::sys(okm::nr_fstatfs64, fd, reinterpret_cast<okm_long>(&sf));
    if (okm::failed(r)) return okm::translate(r);
    const kal_u64 unit = static_cast<kal_u64>(sf.f_bsize);
    if (total)     *total     = static_cast<kal_u64>(sf.f_blocks) * unit;
    if (available) *available = static_cast<kal_u64>(sf.f_bavail) * unit;
    return kal_ok;
}

int kal_fs_mkdir(kal_dir base, const char* name, kal_uintptr len) {
    const okm::directory b(base.h);
    if (b < 0 || !okm::acceptable(name, len)) return kal_err_invalid;
    okm::terminated t(name, len); if (!t.ok) return kal_err_invalid;
    if (refused_write(b)) return kal_err_permission;
    const okm_u32 rights = okm::rights::of(b);
    const last_part l(b, rights, t.buf);
    const okm_long r = okm::failed(l.dir) ? l.dir : okm::sys(okm::nr_mkdirat, l.dir, reinterpret_cast<okm_long>(l.name), 0777);
    if (okm::failed(r)) return refused(r, rights);
    wrote(b, name, len);
    return kal_ok;
}

int kal_fs_remove(kal_dir base, const char* name, kal_uintptr len) {
    const okm::directory b(base.h);
    if (b < 0 || !okm::acceptable(name, len)) return kal_err_invalid;
    okm::terminated t(name, len); if (!t.ok) return kal_err_invalid;
    if (refused_write(b)) return kal_err_permission;
    const okm_u32 rights = okm::rights::of(b);
    const last_part l(b, rights, t.buf);
    if (okm::failed(l.dir)) return refused(l.dir, rights);
    okm_long r = okm::sys(okm::nr_unlinkat, l.dir, reinterpret_cast<okm_long>(l.name), 0);
    if (!okm::failed(r)) { wrote(b, name, len); return kal_ok; }
    // One operation removes a name, and the kernel distinguishes two kinds of
    // name where this interface does not.
    if (r == -okm::e_isdir || r == -okm::e_perm) {
        const okm_long d = okm::sys(okm::nr_unlinkat, l.dir, reinterpret_cast<okm_long>(l.name),
                                    okm::at_removedir);
        if (!okm::failed(d)) { wrote(b, name, len); return kal_ok; }
        r = d;
    }
    return okm::translate(r);
}

int kal_fs_list_begin(kal_dir d, kal_uintptr* iter) {
    const okm::directory fd(d.h);
    if (fd < 0 || iter == nullptr) return kal_err_invalid;
    const okm_long own = okm::sys(okm::nr_openat, fd, reinterpret_cast<okm_long>("."),
                                  okm::o_rdonly | okm::o_directory | okm::o_cloexec, 0);
    if (okm::failed(own)) return okm::translate(own);
    auto* s = static_cast<listing*>(kal_alloc(sizeof(listing), alignof(listing)));
    if (s == nullptr) { okm::sys(okm::nr_close, own); return kal_err_no_memory; }
    s->fd = static_cast<int>(own); s->dir = d.h; s->busy = 0; s->doomed = 0;
    s->position = 0; s->used = 0; s->at = 0; s->bulk = 0; s->left = 0;
    listings_lock(); s->next = g_listings; g_listings = s; listings_unlock();
    *iter = reinterpret_cast<kal_uintptr>(s);
    if (okm::rights::g_any) okm::rights::note(fd, 'l', "", 0);
    return kal_ok;
}

}  // extern "C" (reopened below)

namespace {
// THE ATTRIBUTES A BATCH CARRIES: the name, the device and the kind, the time of
// the last change of its contents and of the node (0.27.4), the file's number, and a file's length --- in the order of
// their positions, each four-byte aligned, after the entry's length and the set
// of attributes the entry actually has.
using okm::attrlist;
constexpr okm_u32 cmn_returned = 0x80000000u, cmn_name = 0x1u, cmn_devid = 0x2u, cmn_objtype = 0x8u,
                  cmn_modtime = 0x400u, cmn_changed = 0x800u, cmn_fileid = 0x2000000u, file_datalength = 0x200u;

// The next entry of a listing read in batches; false at the end.
bool bulk_next(listing* s, const char*& name, okm_uptr& nlen, int& kind, kal_node_info& v) {
    for (;;) {
        if (s->left == 0) {
            attrlist al{ 5, 0, cmn_returned | cmn_name | cmn_devid | cmn_objtype | cmn_modtime | cmn_changed | cmn_fileid,
                         0, 0, file_datalength, 0 };
            okm_long r;
            do r = okm::sys(okm::nr_getattrlistbulk, s->fd, reinterpret_cast<okm_long>(&al),
                            reinterpret_cast<okm_long>(s->buf), sizeof s->buf, 0);
            while (okm::interrupted(r));
            if (okm::failed(r) || r == 0) return false;
            s->left = static_cast<okm_uptr>(r);
            s->at = 0;
        }
        const char* e = s->buf + s->at;
        okm_u32 length = 0;
        okm::copy(&length, e, 4);
        s->at += length;
        --s->left;
        okm_u32 returned[5] = {};
        okm::copy(returned, e + 4, sizeof returned);
        const char* p = e + 4 + sizeof returned;
        name = nullptr; nlen = 0; kind = kal_node_other;
        v.present = 0;
        if (returned[0] & cmn_name) {
            int off = 0; okm_u32 len = 0;
            okm::copy(&off, p, 4); okm::copy(&len, p + 4, 4);
            name = p + off;
            nlen = len > 0 ? len - 1 : 0;            // the length counts the terminator
            p += 8;
        }
        okm_u32 dev = 0;
        if (returned[0] & cmn_devid) { okm::copy(&dev, p, 4); p += 4; }
        if (returned[0] & cmn_objtype) {
            okm_u32 t = 0; okm::copy(&t, p, 4); p += 4;
            kind = t == 1 ? kal_node_file : t == 2 ? kal_node_directory : t == 5 ? kal_node_link : kal_node_other;
            v.present |= KAL_INFO_KIND;
        }
        if (returned[0] & cmn_modtime) {
            okm_i64 sec = 0, nsec = 0; okm::copy(&sec, p, 8); okm::copy(&nsec, p + 8, 8); p += 16;
            v.modified_ns = static_cast<kal_u64>(sec) * 1000000000ull + static_cast<kal_u64>(nsec);
            v.present |= KAL_INFO_MODIFIED;
        }
        if (returned[0] & cmn_changed) {
            okm_i64 sec = 0, nsec = 0; okm::copy(&sec, p, 8); okm::copy(&nsec, p + 8, 8); p += 16;
            v.changed_ns = static_cast<kal_u64>(sec) * 1000000000ull + static_cast<kal_u64>(nsec);
            if (v.self_size >= sizeof v) v.present |= KAL_INFO_CHANGED;
        }
        if (returned[0] & cmn_fileid) {
            okm_u64 id = 0; okm::copy(&id, p, 8); p += 8;
            if (returned[0] & cmn_devid) {
                v.identity[0] = dev; v.identity[1] = id;
                v.present |= KAL_INFO_IDENTITY;
            }
        }
        v.size = 0;
        if (returned[3] & file_datalength) {
            okm_i64 size = 0; okm::copy(&size, p, 8); p += 8;
            v.size = static_cast<kal_u64>(size);
            v.present |= KAL_INFO_SIZE;
        } else if (kind != kal_node_file) {
            v.present |= KAL_INFO_SIZE;   // a node that is not a file has no length to state
        }
        v.kind = kind;
        if (name == nullptr) continue;
        if (name[0] == '.' && (nlen == 1 || (nlen == 2 && name[1] == '.'))) continue;
        return true;
    }
}
}  // namespace

extern "C" {

int kal_fs_list_next(kal_dir d, kal_uintptr* iter,
                     char* name_out, kal_uintptr name_cap,
                     kal_uintptr* name_len, int* kind) {
    // A closed directory is a released handle (clause 6.7), and closing it
    // released the iterator too, which fs.h states.
    if (!okm::is_open_directory(d.h) || iter == nullptr || *iter == 0) return kal_err_invalid;
    auto* s = reinterpret_cast<listing*>(*iter);
    if (!listing_take(s, d.h)) return kal_err_invalid;
    if (s->bulk) {
        const char* n = nullptr; okm_uptr nl = 0; int k = 0; kal_node_info v{};
        if (!bulk_next(s, n, nl, k, v)) {
            listing_give(s, true);
            *iter = 0;
            if (name_len) *name_len = 0;
            return kal_ok;
        }
        put_name(n, nl, name_out, name_cap, name_len);
        if (kind) *kind = k;
        listing_give(s, false);
        return kal_ok;
    }
    for (;;) {
        if (s->at >= s->used) {
            const okm_long r = okm::sys(okm::nr_getdirentries64, s->fd,
                                        reinterpret_cast<okm_long>(s->buf),
                                        static_cast<okm_long>(sizeof s->buf),
                                        reinterpret_cast<okm_long>(&s->position));
            if (okm::interrupted(r)) continue;
            if (okm::failed(r) || r == 0) {
                listing_give(s, true);
                *iter = 0;
                if (name_len) *name_len = 0;
                return okm::failed(r) ? okm::translate(r) : kal_ok;
            }
            s->used = static_cast<okm_uptr>(r);
            s->at = 0;
        }
        auto* e = reinterpret_cast<okm::kdirent64*>(s->buf + s->at);
        s->at += e->reclen;
        // The two entries that name the directory and its parent are omitted.
        // They exist to support ascent, which this interface does not offer.
        if (e->name[0] == '.' && (e->name[1] == '\0'
            || (e->name[1] == '.' && e->name[2] == '\0'))) continue;
        put_name(e->name, e->namlen, name_out, name_cap, name_len);
        if (kind) *kind = e->type == okm::dt_dir ? kal_node_directory
                        : e->type == okm::dt_reg ? kal_node_file
                        : e->type == okm::dt_lnk ? kal_node_link : kal_node_other;
        listing_give(s, false);
        return kal_ok;
    }
}

// Names on this system are compared without regard to case on the file system
// it is ordinarily installed on. A program that creates two names differing
// only in case succeeds on the Linux implementation and not on this one, and
// the position reports it in advance, which no operation could.
// A name with every link followed is answered on every volume (0.23): the
// kernel names an open descriptor (F_GETPATH) whatever holds it.
kal_uintptr kal_fs_props(kal_dir d) {
    const okm::directory fd(d.h);
    if (fd < 0) return 0;
    const okm_u32 rights = okm::rights::of(fd);
    return (volume_props(fd) & ~((rights & okm::rights::read_only) ? KAL_FS_PROP_APART : kal_uintptr{0}))
         | KAL_FS_PROP_RESOLVED_NAME | KAL_FS_PROP_ATTENUATE | KAL_FS_PROP_LIST_INFO
         | ((rights & okm::rights::read_only) ? KAL_FS_PROP_READ_ONLY : 0u)
         | ((rights & okm::rights::unchanging) ? KAL_FS_PROP_UNCHANGING : 0u)
         | ((rights & okm::rights::unled) ? KAL_FS_PROP_NO_RESOLVE : 0u);
}

}  // extern "C" (reopened below)

namespace okm {
// For openkal.net's rendezvous at a name.
kal_uintptr volume_props_of(int fd) { return volume_props(fd); }
}  // namespace okm

extern "C" {

// Nodes whose content is another name.
int kal_fs_link_create(kal_dir base, const char* name, kal_uintptr len,
                       const char* target, kal_uintptr target_len,
                       kal_uintptr flags) {
    // The target is content rather than a name this interface resolves, so it
    // is not passed through `acceptable' --- which would refuse one that
    // ascends, and one that ascends is the ordinary case for a relative target.
    (void)flags;   // this kernel does not distinguish a link to a directory
    const okm::directory b(base.h);
    if (b < 0 || !okm::acceptable(name, len) || target == nullptr) return kal_err_invalid;
    okm::terminated n(name, len);            if (!n.ok) return kal_err_invalid;
    okm::terminated tgt(target, target_len); if (!tgt.ok) return kal_err_invalid;
    if (refused_write(b)) return kal_err_permission;
    const okm_u32 rights = okm::rights::of(b);
    const last_part l(b, rights, n.buf);
    const okm_long r = okm::failed(l.dir) ? l.dir : okm::sys(okm::nr_symlinkat, reinterpret_cast<okm_long>(tgt.buf),
                                                             l.dir, reinterpret_cast<okm_long>(l.name));
    if (okm::failed(r)) return refused(r, rights);
    wrote(b, name, len);
    return kal_ok;
}

// A SECOND NAME FOR A FILE (0.25) is `linkat' with no flags, which gives the
// node the name denotes another name and does not follow a final link. Claimed
// on the system's own formats (APFS, HFS+), which store several names for one
// file; a network volume's answer depends on its server and is not claimed. A
// directory is refused before the call, because the kernel refuses its second
// name with EPERM, which reads as a permission. Two volumes are refused by the
// kernel with EXDEV, which is reported as kal_err_not_supported: an operation
// the pair cannot perform.
int kal_fs_hard_link(kal_dir from, const char* a, kal_uintptr alen,
                     kal_dir to,   const char* b, kal_uintptr blen) {
    const okm::directory f(from.h), t2(to.h);
    if (f < 0 || t2 < 0 || !okm::acceptable(a, alen) || !okm::acceptable(b, blen)) return kal_err_invalid;
    if ((volume_props(t2) & KAL_FS_PROP_HARD_LINKS) == 0) return kal_err_not_supported;
    okm::terminated ta(a, alen), tb(b, blen);
    if (!ta.ok || !tb.ok) return kal_err_invalid;
    if (refused_write(t2)) return kal_err_permission;
    okm::kstat64 st{};
    const okm_u32 rf = okm::rights::of(f), rt = okm::rights::of(t2);
    const last_part la(f, rf, ta.buf), lb(t2, rt, tb.buf);
    if (okm::failed(la.dir)) return refused(la.dir, rf);
    if (okm::failed(lb.dir)) return refused(lb.dir, rt);
    const okm_long s = okm::sys(okm::nr_fstatat64, la.dir, reinterpret_cast<okm_long>(la.name),
                                reinterpret_cast<okm_long>(&st), okm::at_symlink_nofollow);
    if (okm::failed(s)) return okm::translate(s);
    if ((okm::stat_mode(st) & okm::s_ifmt) == okm::s_ifdir) return kal_err_is_directory;
    const okm_long r = okm::sys(okm::nr_linkat, la.dir, reinterpret_cast<okm_long>(la.name),
                                lb.dir, reinterpret_cast<okm_long>(lb.name), 0);
    if (okm::failed(r)) return okm::translate(r);
    wrote(t2, b, blen);
    return kal_ok;
}

// THE NAME WITH EVERY LINK FOLLOWED (0.23): the node opened for events only
// (O_EVTONLY, which needs no permission to read it and follows every link), and
// the kernel's name for that descriptor taken (F_GETPATH), as this system's own
// C library answers `realpath' of an open file.
kal_intptr kal_fs_resolved_name(kal_dir base, const char* name, kal_uintptr len,
                                char* out, kal_uintptr cap) {
    const okm::directory b(base.h);
    if (b < 0 || !okm::acceptable(name, len)) return -kal_err_invalid;
    okm::terminated t(name, len); if (!t.ok) return -kal_err_invalid;
    const okm_u32 rights = okm::rights::of(b);
    if ((rights & okm::rights::unchanging) && okm::rights::known_absent(b, name, len)) {
        asked(b, false, name, len);
        return -kal_err_not_found;
    }
    constexpr okm_long how = 0x8000 /* O_EVTONLY */ | okm::o_cloexec;
    const okm_long fd = rights & okm::rights::unled ? okm::openat_unled(b, t.buf, how | okm::o_nonblock)
                                                    : okm::sys(okm::nr_openat, b, reinterpret_cast<okm_long>(t.buf), how, 0);
    if (okm::failed(fd)) {
        if (rights && (fd == -okm::e_noent || fd == -okm::e_notdir)) asked(b, false, name, len);
        return -refused(fd, rights);
    }
    if (rights) asked(b, true, name, len);
    char own[okm::max_name + 1] = {};
    const okm_long r = okm::sys(okm::nr_fcntl, fd, okm::f_getpath, reinterpret_cast<okm_long>(own));
    okm::sys(okm::nr_close, fd);
    if (okm::failed(r)) return -okm::translate(r);
    okm_uptr n = 0;
    while (n < sizeof own && own[n]) ++n;
    if (out != nullptr)
        for (okm_uptr i = 0; i < n && i < cap; ++i) out[i] = own[i];
    return static_cast<kal_intptr>(n);
}

kal_intptr kal_fs_link_read(kal_dir base, const char* name, kal_uintptr len,
                            char* out, kal_uintptr cap) {
    const okm::directory b(base.h);
    if (b < 0 || !okm::acceptable(name, len)) return -kal_err_invalid;
    okm::terminated t(name, len); if (!t.ok) return -kal_err_invalid;

    const okm_u32 rights = okm::rights::of(b);
    const last_part l(b, rights, t.buf);
    if (okm::failed(l.dir)) return -refused(l.dir, rights);

    // The kernel truncates into the buffer it is given and does not report the
    // length the content has, so a caller asking for the length --- a capacity
    // of zero --- is served from a buffer of this implementation's own.
    char own[okm::max_name + 1];
    char* dst = (out != nullptr && cap != 0) ? out : own;
    okm_uptr room = (out != nullptr && cap != 0) ? cap : sizeof own;
    okm_long r = okm::sys(okm::nr_readlinkat, l.dir, reinterpret_cast<okm_long>(l.name),
                          reinterpret_cast<okm_long>(dst), static_cast<okm_long>(room));
    if (okm::failed(r)) return -okm::translate(r);

    if (static_cast<okm_uptr>(r) == room && room < sizeof own) {
        const okm_long full = okm::sys(okm::nr_readlinkat, l.dir,
                                       reinterpret_cast<okm_long>(l.name),
                                       reinterpret_cast<okm_long>(own),
                                       static_cast<okm_long>(sizeof own));
        if (!okm::failed(full)) r = full;
    }
    return static_cast<kal_intptr>(r);
}

// THE LISTING WITH WHAT IT TOLD OF THE ENTRY (0.23): getattrlistbulk, a batch
// of entries with the attributes asked for; a field it does not carry --- whether
// the node may be written, or started --- is asked of the entry.
int kal_fs_list_next_info(kal_dir d, kal_uintptr* iter, char* name_out, kal_uintptr name_cap,
                          kal_uintptr* name_len, kal_u32 wanted, kal_node_info* info) {
    if (!info_ok(info)) return kal_err_invalid;
    const okm::directory fd(d.h);
    if (fd < 0 || iter == nullptr || *iter == 0) return kal_err_invalid;
    auto* s = reinterpret_cast<listing*>(*iter);
    if (!listing_take(s, d.h)) return kal_err_invalid;
    if (!s->bulk && s->used == 0 && s->at == 0) s->bulk = 1;
    const kal_u32 self = info->self_size;
    kal_node_info v{};
    v.self_size = self;
    if (s->bulk) {
        const char* n = nullptr; okm_uptr nl = 0; int k = 0;
        if (!bulk_next(s, n, nl, k, v)) {
            listing_give(s, true);
            *iter = 0;
            if (name_len) *name_len = 0;
            fill_absent(info);
            return kal_ok;
        }
        put_name(n, nl, name_out, name_cap, name_len);
        char own[okm::max_name + 1];
        const okm_uptr c = nl < okm::max_name ? nl : okm::max_name;
        okm::copy(own, n, c); own[c] = '\0';
        listing_give(s, false);
        v.present &= (wanted | KAL_INFO_KIND);
        if ((wanted & (KAL_INFO_WRITABLE | KAL_INFO_EXECUTABLE)) != 0) {
            okm::kstat64 st{};
            if (!okm::failed(okm::sys(okm::nr_fstatat64, fd, reinterpret_cast<okm_long>(own),
                                      reinterpret_cast<okm_long>(&st), okm::at_symlink_nofollow))) {
                kal_node_info w{};
                w.self_size = sizeof w;
                fill_info(st, wanted, &w, fd);
                if (w.present & KAL_INFO_WRITABLE) { v.writable = w.writable; v.present |= KAL_INFO_WRITABLE & wanted; }
                if (w.present & KAL_INFO_EXECUTABLE) { v.executable = w.executable; v.present |= KAL_INFO_EXECUTABLE & wanted; }
            }
        }
    } else {
        // Begun as a plain listing: the entry, then the enquiry.
        listing_give(s, false);
        char own[okm::max_name + 1];
        kal_uintptr nl = 0; int k = 0;
        const int e = kal_fs_list_next(d, iter, own, sizeof own - 1, &nl, &k);
        if (e != kal_ok) return e;
        if (name_len) *name_len = nl;
        if (name_out && name_cap) okm::copy(name_out, own, nl < name_cap ? nl : name_cap);
        if (*iter == 0 && nl == 0) { fill_absent(info); return kal_ok; }
        own[nl] = '\0';
        v.kind = k; v.present = KAL_INFO_KIND;
        okm::kstat64 st{};
        if ((wanted & ~KAL_INFO_KIND) != 0
            && !okm::failed(okm::sys(okm::nr_fstatat64, fd, reinterpret_cast<okm_long>(own),
                                     reinterpret_cast<okm_long>(&st), okm::at_symlink_nofollow))) {
            v.self_size = self;
            fill_info(st, wanted, &v, fd);
            v.kind = k;
            v.present &= (wanted | KAL_INFO_KIND);
        }
    }
    if (self >= sizeof v) { *info = v; info->self_size = self; }
    else okm::copy(reinterpret_cast<char*>(info), reinterpret_cast<const char*>(&v), self);
    return kal_ok;
}

// A HANDLE WITH LESS (0.23, rights.h).
int kal_fs_dir_attenuate(kal_dir d, const kal_dir_rights* rights, kal_dir* out) {
    const okm::directory fd(d.h);
    if (fd < 0 || rights == nullptr || out == nullptr) return kal_err_invalid;
    if (rights->self_size < __builtin_offsetof(kal_dir_rights, record)) return kal_err_invalid;
    constexpr kal_uintptr known = KAL_DIR_READ_ONLY | KAL_DIR_UNCHANGING | KAL_DIR_RECORDED | KAL_DIR_NO_RESOLVE;
    if ((rights->flags & ~known) != 0) return kal_err_invalid;
    if ((rights->flags & KAL_DIR_NO_RESOLVE) != 0 && !walks_unled()) return kal_err_not_supported;
    int record = -1;
    if (rights->flags & KAL_DIR_RECORDED) {
        if (rights->self_size < sizeof(kal_dir_rights)) return kal_err_invalid;
        record = okm::unpack(rights->record.h);
        if (record < 0) return kal_err_invalid;
        const okm_long fl = okm::sys(okm::nr_fcntl, record, 3 /* F_GETFL */);
        if (okm::failed(fl) || (fl & 3) == okm::o_rdonly) return kal_err_invalid;
    }
    int nfd = -1;
    const int e = okm::rights::attenuate(fd, static_cast<okm_u32>(rights->flags), record, &nfd);
    if (e != kal_ok) return e;
    okm::vouch::derived(fd, nfd);
    *out = kal_dir{ okm::pack(nfd) };
    return kal_ok;
}

}
