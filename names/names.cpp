// THE PATHS AND PORTS A PROGRAM WAS WRITTEN WITH, LED TO THOSE ITS START WAS GIVEN (../src/names.cpp, ../src/ports.cpp).
//
// The loader binds a program's calls of this system's library to the functions of this one, and the system's own
// libraries' calls of one another too. Each finds the place of a path, calls what it stands for, and answers as that does. A path
// that is relative, or beneath no name, is left as it is.
//
// IT HOLDS NOBODY. The sandbox does, which knows places alone, so nothing here has to be careful of a program that means
// ill: one that goes around it finds less, not more.
//
// A PROGRAM STARTED FROM HERE HAS IT AS WELL: the variables that say so are added where a caller left them out. The kernel would
// read a script's first line itself, and look for the program it names as the path stands; so that line is read here.
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <stddef.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/clonefile.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <crt_externs.h>
#include "native.h"
#include "ports.h"

namespace okm {
char** environment() { return *_NSGetEnviron(); }
bool lent() { return true; }
}  // namespace okm

namespace {

struct Pair { const char* name; size_t name_len; const char* place; size_t place_len; };
Pair   g_pairs[256];
size_t g_count;
char   g_text[65536];                   // the value of KAL_NAMES, kept: a program may change its variables
char   g_kept[3][PATH_MAX + 64];        // the variables a started program is to have, whole
char*  g_names_variable;

constexpr const char* kCarried[] = {"DYLD_INSERT_LIBRARIES=", "KAL_NAMES=", "KAL_OWN_PORTS="};

bool number(const char*& s, size_t& out) {
    out = 0;
    if (*s < '0' || *s > '9') return false;
    while (*s >= '0' && *s <= '9') out = out * 10 + static_cast<size_t>(*s++ - '0');
    return *s++ == ',';
}
[[gnu::constructor(101)]] void begin() {
    for (char** e = *_NSGetEnviron(); e && *e; ++e)
        for (int i = 0; i < 3; ++i) {
            const size_t k = strlen(kCarried[i]);
            if (strncmp(*e, kCarried[i], k) != 0) continue;
            if (i == 1) { if (strlen(*e) < sizeof g_text) g_names_variable = strcpy(g_text, *e); }
            else if (strlen(*e) < sizeof g_kept[i]) strcpy(g_kept[i], *e);
        }
    if (!g_names_variable) return;
    const char* s = g_names_variable + strlen(kCarried[1]);
    while (*s == ';' && g_count < sizeof g_pairs / sizeof *g_pairs) {
        ++s;
        Pair p{};
        const char* const end = g_names_variable + strlen(g_names_variable);
        if (!number(s, p.name_len) || p.name_len > static_cast<size_t>(end - s)) return;
        p.name = s;
        s += p.name_len;
        if (*s++ != ',' || !number(s, p.place_len) || p.place_len > static_cast<size_t>(end - s)) return;
        p.place = s;
        s += p.place_len;
        g_pairs[g_count++] = p;
    }
}

// `path' without its parts `.', `..' and empty ones, by its words alone.
void plain(const char* path, char* out) {
    size_t n = 0;
    while (*path) {
        while (*path == '/') ++path;
        const char* const part = path;
        while (*path && *path != '/') ++path;
        const size_t len = static_cast<size_t>(path - part);
        if (len == 0 || (len == 1 && part[0] == '.')) continue;
        if (len == 2 && part[0] == '.' && part[1] == '.') { while (n > 0 && out[--n] != '/') {} continue; }
        out[n++] = '/';
        memcpy(out + n, part, len);
        n += len;
    }
    if (n == 0) out[n++] = '/';
    out[n] = '\0';
}

// The longest name that holds `path', or null. By place where `back'.
const Pair* holds(const char* path, bool back) {
    const Pair* best = nullptr;
    size_t most = 0;
    for (size_t i = 0; i < g_count; ++i) {
        const Pair& p = g_pairs[i];
        const char* const at = back ? p.place : p.name;
        const size_t len = back ? p.place_len : p.name_len;
        const bool top = len == 1;
        if (len < most || strncmp(path, at, len) != 0 || !(top || path[len] == '/' || path[len] == '\0')) continue;
        best = &p;
        most = len;
    }
    return best;
}

class At {
public:
    explicit At(const char* path) : at_{path} { lead(false); }
    At(const char* path, bool back) : at_{path} { lead(back); }
    operator const char*() const { return at_; }
    bool led() const { return at_ == room_; }
private:
    void lead(bool back) {
        if (g_count == 0 || !at_ || at_[0] != '/' || strlen(at_) >= PATH_MAX) return;
        char words[PATH_MAX + 2];
        const char* path = at_;
        if (strstr(path, "/..")) { plain(path, words); path = words; }
        const Pair* const p = holds(path, back);
        if (!p) return;
        const char* const to = back ? p->name : p->place;
        const size_t to_len = back ? p->name_len : p->place_len, from = back ? p->place_len : p->name_len;
        const char* rest = path + from;
        // Beneath the top a path begins without the separator the top's name is.
        const bool top = from == 1, to_top = to_len == 1;
        const size_t rest_len = strlen(rest), head = to_top ? 0 : to_len;
        if (head + rest_len + 2 > sizeof room_) return;
        memcpy(room_, to, head);
        size_t n = head;
        if (top && *rest) room_[n++] = '/';
        memcpy(room_ + n, rest, rest_len + 1);
        if (n + rest_len == 0) strcpy(room_, "/");
        at_ = room_;
    }
    const char* at_;
    char        room_[PATH_MAX + 2];
};

// A name made up: the letters it was given are written where the caller has its own.
template <typename Make> auto made_up(char* pattern, Make make) {
    const At place{pattern};
    if (!place.led()) return make(pattern);
    char at[PATH_MAX + 2];
    strcpy(at, place);
    const auto made = make(at);
    const size_t n = strlen(pattern), m = strlen(at);
    for (size_t i = 1; i <= n && i <= m && pattern[n - i] != '/'; ++i) pattern[n - i] = at[m - i];
    return made;
}

}  // namespace

#define ANSWERS(ours, theirs) \
    __attribute__((used, section("__DATA,__interpose"))) static const struct { const void* a; const void* b; } \
    stands_##ours = {reinterpret_cast<const void*>(&ours), reinterpret_cast<const void*>(&theirs)};

// One path, and whatever else.
#define ONE(R, name, args, call) static R of_##name args { return name call; } ANSWERS(of_##name, name)

extern "C" {
int open_nocancel(const char*, int, ...) __asm("_open$NOCANCEL");
int openat_nocancel(int, const char*, int, ...) __asm("_openat$NOCANCEL");
int renameatx_np(int, const char*, int, const char*, unsigned);
int renamex_np(const char*, const char*, unsigned);

#define MODE va_list more; va_start(more, how); const int mode = va_arg(more, int); va_end(more)
static int of_open(const char* p, int how, ...) { MODE; return open(At{p}, how, mode); }
static int of_open_nc(const char* p, int how, ...) { MODE; return open_nocancel(At{p}, how, mode); }
static int of_openat(int d, const char* p, int how, ...) { MODE; return openat(d, At{p}, how, mode); }
static int of_openat_nc(int d, const char* p, int how, ...) { MODE; return openat_nocancel(d, At{p}, how, mode); }
ANSWERS(of_open, open) ANSWERS(of_open_nc, open_nocancel) ANSWERS(of_openat, openat) ANSWERS(of_openat_nc, openat_nocancel)

ONE(int, creat, (const char* p, mode_t m), (At{p}, m))
ONE(int, access, (const char* p, int m), (At{p}, m))
ONE(int, faccessat, (int d, const char* p, int m, int f), (d, At{p}, m, f))
ONE(int, stat, (const char* p, struct stat* s), (At{p}, s))
ONE(int, lstat, (const char* p, struct stat* s), (At{p}, s))
ONE(int, fstatat, (int d, const char* p, struct stat* s, int f), (d, At{p}, s, f))
ONE(int, chmod, (const char* p, mode_t m), (At{p}, m))
ONE(int, lchmod, (const char* p, mode_t m), (At{p}, m))
ONE(int, fchmodat, (int d, const char* p, mode_t m, int f), (d, At{p}, m, f))
ONE(int, chflags, (const char* p, unsigned f), (At{p}, f))
ONE(int, chown, (const char* p, uid_t u, gid_t g), (At{p}, u, g))
ONE(int, lchown, (const char* p, uid_t u, gid_t g), (At{p}, u, g))
ONE(int, fchownat, (int d, const char* p, uid_t u, gid_t g, int f), (d, At{p}, u, g, f))
ONE(int, unlink, (const char* p), (At{p}))
ONE(int, unlinkat, (int d, const char* p, int f), (d, At{p}, f))
ONE(int, rmdir, (const char* p), (At{p}))
ONE(int, mkdir, (const char* p, mode_t m), (At{p}, m))
ONE(int, mkdirat, (int d, const char* p, mode_t m), (d, At{p}, m))
ONE(int, mkfifo, (const char* p, mode_t m), (At{p}, m))
ONE(int, truncate, (const char* p, off_t n), (At{p}, n))
ONE(int, utimes, (const char* p, const struct timeval* t), (At{p}, t))
ONE(int, lutimes, (const char* p, const struct timeval* t), (At{p}, t))
ONE(int, utimensat, (int d, const char* p, const struct timespec* t, int f), (d, At{p}, t, f))
ONE(int, chdir, (const char* p), (At{p}))
ONE(int, statfs, (const char* p, struct statfs* s), (At{p}, s))
ONE(long, pathconf, (const char* p, int n), (At{p}, n))
ONE(ssize_t, readlink, (const char* p, char* o, size_t n), (At{p}, o, n))
ONE(ssize_t, readlinkat, (int d, const char* p, char* o, size_t n), (d, At{p}, o, n))
ONE(int, link, (const char* a, const char* b), (At{a}, At{b}))
ONE(int, linkat, (int c, const char* a, int d, const char* b, int f), (c, At{a}, d, At{b}, f))
ONE(int, rename, (const char* a, const char* b), (At{a}, At{b}))
ONE(int, renameat, (int c, const char* a, int d, const char* b), (c, At{a}, d, At{b}))
ONE(int, renamex_np, (const char* a, const char* b, unsigned f), (At{a}, At{b}, f))
ONE(int, renameatx_np, (int c, const char* a, int d, const char* b, unsigned f), (c, At{a}, d, At{b}, f))
ONE(int, clonefile, (const char* a, const char* b, uint32_t f), (At{a}, At{b}, f))
ONE(int, clonefileat, (int c, const char* a, int d, const char* b, uint32_t f), (c, At{a}, d, At{b}, f))
ONE(int, fclonefileat, (int s, int d, const char* b, uint32_t f), (s, d, At{b}, f))
ONE(int, exchangedata, (const char* a, const char* b, unsigned f), (At{a}, At{b}, f))
ONE(int, getattrlist, (const char* p, void* l, void* b, size_t n, unsigned f), (At{p}, l, b, n, f))
ONE(int, setattrlist, (const char* p, void* l, void* b, size_t n, unsigned f), (At{p}, l, b, n, f))
ONE(int, getattrlistat, (int d, const char* p, void* l, void* b, size_t n, unsigned long f), (d, At{p}, l, b, n, f))
ONE(ssize_t, getxattr, (const char* p, const char* k, void* v, size_t n, uint32_t at, int f), (At{p}, k, v, n, at, f))
ONE(int, setxattr, (const char* p, const char* k, const void* v, size_t n, uint32_t at, int f), (At{p}, k, v, n, at, f))
ONE(ssize_t, listxattr, (const char* p, char* o, size_t n, int f), (At{p}, o, n, f))
ONE(int, removexattr, (const char* p, const char* k, int f), (At{p}, k, f))
ONE(void*, dlopen, (const char* p, int f), (At{p}, f))

// A link leads the kernel, which knows places: what an absolute one names is written as its place, and told as its name.
static int of_symlink(const char* to, const char* at) { return symlink(At{to}, At{at}); }
static int of_symlinkat(const char* to, int d, const char* at) { return symlinkat(At{to}, d, At{at}); }
ANSWERS(of_symlink, symlink) ANSWERS(of_symlinkat, symlinkat)

// What a program is told of where it is, by the name it knows.
static char* of_getcwd(char* out, size_t n) {
    char at[PATH_MAX];
    if (!getcwd(at, sizeof at)) return nullptr;
    const At named{at, true};
    const size_t len = strlen(named) + 1;
    if (!out) { if (n == 0) n = len; if (n < len) return errno = ERANGE, nullptr; out = static_cast<char*>(malloc(n)); if (!out) return nullptr; }
    else if (n < len) return errno = ERANGE, nullptr;
    return static_cast<char*>(memcpy(out, named, len));
}
static char* of_realpath(const char* path, char* out) {
    char at[PATH_MAX];
    if (!realpath(At{path}, at)) { if (out) strlcpy(out, at, PATH_MAX); return nullptr; }
    const At named{at, true};
    if (!out && !(out = static_cast<char*>(malloc(PATH_MAX)))) return nullptr;
    strlcpy(out, named, PATH_MAX);
    return out;
}
char* realpath_extended(const char*, char*) __asm("_realpath$DARWIN_EXTSN");
ANSWERS(of_getcwd, getcwd) ANSWERS(of_realpath, realpath)
static char* of_realpath_extended(const char* path, char* out) { return of_realpath(path, out); }
ANSWERS(of_realpath_extended, realpath_extended)

static int   of_mkstemp(char* p) { return made_up(p, [](char* at) { return mkstemp(at); }); }
static int   of_mkostemp(char* p, int f) { return made_up(p, [f](char* at) { return mkostemp(at, f); }); }
static int   of_mkstemps(char* p, int n) { return made_up(p, [n](char* at) { return mkstemps(at, n); }); }
static int   of_mkostemps(char* p, int n, int f) { return made_up(p, [n, f](char* at) { return mkostemps(at, n, f); }); }
static char* of_mkdtemp(char* p) { return made_up(p, [](char* at) -> char* { return mkdtemp(at); }) ? p : nullptr; }
ANSWERS(of_mkstemp, mkstemp) ANSWERS(of_mkostemp, mkostemp) ANSWERS(of_mkstemps, mkstemps) ANSWERS(of_mkostemps, mkostemps) ANSWERS(of_mkdtemp, mkdtemp)

// ── programs ────────────────────────────────────────────────────────────

// Whether the program at this place takes this library (native.h).
bool takes(const char* place, int through = 0) {
    unsigned char head[1024];
    const int fd = open(place, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return true;
    const ssize_t n = read(fd, head, sizeof head);
    close(fd);
    // Scripts that name each other in a ring are the system's to refuse.
    if (char* const program = n > 0 ? okm::named_by_script(reinterpret_cast<char*>(head), static_cast<unsigned long>(n)) : nullptr) return through == 8 || takes(program, through + 1);
    return n <= 0 || okm::takes_library(head, static_cast<unsigned long>(n));
}

// The variables, with those that carry this library where they are missing, or without the one that brings it in.
struct Variables {
    char** all;
    char** own = nullptr;
    Variables(char* const* from, bool library) : all{const_cast<char**>(from)} {
        char** const now = from ? const_cast<char**>(from) : *_NSGetEnviron();
        size_t n = 0;
        bool has[3] = {};
        for (; now && now[n]; ++n)
            for (int i = 0; i < 3; ++i) has[i] = has[i] || strncmp(now[n], kCarried[i], strlen(kCarried[i])) == 0;
        char* const kept[3] = {g_kept[0], g_names_variable ? g_names_variable : g_kept[1], g_kept[2]};
        size_t more = 0;
        for (int i = library ? 0 : 1; i < 3; ++i) more += !has[i] && kept[i][0];
        if (more == 0 && (library || !has[0])) return;
        own = static_cast<char**>(malloc((n + more + 1) * sizeof(char*)));
        if (!own) return;
        size_t k = 0;
        for (size_t i = 0; i < n; ++i)
            if (library || strncmp(now[i], kCarried[0], strlen(kCarried[0])) != 0) own[k++] = now[i];
        for (int i = library ? 0 : 1; i < 3; ++i) if (!has[i] && kept[i][0]) own[k++] = kept[i];
        own[k] = nullptr;
        all = own;
    }
    ~Variables() { free(own); }
};

// A script's first line, where the program it names is found at another place than the kernel would look at. That program is told
// the script by its name, or by its place where it has no library to find the name with.
struct Script {
    char  line[1024];
    bool  library = true;
    char* program = nullptr;
    char* word = nullptr;
    char** arguments = nullptr;
    Script(const char* place, const char* named, char* const* argv) {
        const int fd = open(place, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return;
        const ssize_t n = read(fd, line, sizeof line - 1);
        close(fd);
        if (n < 3 || line[0] != '#' || line[1] != '!') return;
        line[n] = '\0';
        char* const end = strchr(line, '\n');
        if (!end) return;
        *end = '\0';
        char* s = line + 2 + strspn(line + 2, " \t");
        program = s;
        s += strcspn(s, " \t");
        if (*s) { *s++ = '\0'; s += strspn(s, " \t"); }
        for (size_t k = strlen(s); k > 0 && strchr(" \t\r", s[k - 1]); --k) s[k - 1] = '\0';
        if (*s) word = s;
        if (!At{program}.led()) { program = nullptr; return; }
        library = takes(At{program});
        size_t count = 0;
        while (argv && argv[count]) ++count;
        arguments = static_cast<char**>(malloc((count + 4) * sizeof(char*)));
        if (!arguments) { program = nullptr; return; }
        size_t k = 0;
        arguments[k++] = program;
        if (word) arguments[k++] = word;
        arguments[k++] = const_cast<char*>(library ? named : place);
        for (size_t i = 1; i < count; ++i) arguments[k++] = argv[i];
        arguments[k] = nullptr;
    }
    ~Script() { free(arguments); }
};

static int of_execve(const char* path, char* const* argv, char* const* envp) {
    if (g_count == 0 && !g_kept[0][0]) return execve(path, argv, envp);
    const At place{path};
    const Script script{place, path, argv};
    const Variables with{envp, script.program ? script.library : takes(place)};
    return script.program ? execve(At{script.program}, script.arguments, with.all) : execve(place, argv, with.all);
}
static int of_posix_spawn(pid_t* pid, const char* path, const posix_spawn_file_actions_t* acts, const posix_spawnattr_t* how,
                          char* const* argv, char* const* envp) {
    const At place{path};
    const Script script{place, path, argv};
    const Variables with{envp, script.program ? script.library : takes(place)};
    return script.program ? posix_spawn(pid, At{script.program}, acts, how, script.arguments, with.all)
                          : posix_spawn(pid, place, acts, how, argv, with.all);
}
ANSWERS(of_execve, execve) ANSWERS(of_posix_spawn, posix_spawn)

ONE(int, posix_spawn_file_actions_addopen, (posix_spawn_file_actions_t* a, int fd, const char* p, int f, mode_t m), (a, fd, At{p}, f, m))
ONE(int, posix_spawn_file_actions_addchdir_np, (posix_spawn_file_actions_t* a, const char* p), (a, At{p}))

// ── ports and names of sockets ────────────────────────────────────────────

static bool datagram(int fd) {
    int kind = 0;
    socklen_t n = sizeof kind;
    return getsockopt(fd, SOL_SOCKET, SO_TYPE, &kind, &n) == 0 && kind == SOCK_DGRAM;
}
static int answered(long r) { return r < 0 ? (errno = static_cast<int>(-r), -1) : 0; }

// The address as the kernel is to have it.
struct Place {
    okm::ksockaddr_storage at{};
    socklen_t len = 0;
    bool of_a_port = false, whole = false;
    Place(const sockaddr* a, socklen_t n) {
        if (!a || n > sizeof at) return;
        memcpy(&at, a, n);
        len = n;
        of_a_port = a->sa_family == AF_INET || a->sa_family == AF_INET6;
        whole = of_a_port;
        if (a->sa_family != AF_UNIX) return;
        char path[sizeof(sockaddr_un)] = {};
        const size_t head = offsetof(sockaddr_un, sun_path);
        if (n <= head) return;
        memcpy(path, reinterpret_cast<const sockaddr_un*>(a)->sun_path, n - head < sizeof path - 1 ? n - head : sizeof path - 1);
        const At place{path};
        auto* const un = reinterpret_cast<sockaddr_un*>(&at);
        if (!place.led() || strlen(place) >= sizeof un->sun_path) return;
        strcpy(un->sun_path, place);
        len = un->sun_len = static_cast<unsigned char>(head + strlen(place) + 1);
        whole = true;
    }
    const sockaddr* address() const { return reinterpret_cast<const sockaddr*>(&at); }
};
static void name_it(int fd, sockaddr* a, const socklen_t* n) {
    if (!a || !n || *n < sizeof(sockaddr_in) || (a->sa_family != AF_INET && a->sa_family != AF_INET6)) return;
    okm::ksockaddr_storage at{};
    const socklen_t len = *n < sizeof at ? *n : static_cast<socklen_t>(sizeof at);
    memcpy(&at, a, len);
    okm::ports::told(at, datagram(fd));
    memcpy(a, &at, len);
}

static int of_bind(int fd, const sockaddr* a, socklen_t n) {
    Place p{a, n};
    if (!p.whole) return bind(fd, a, n);
    return p.of_a_port ? answered(okm::ports::bind(fd, p.at, p.len, datagram(fd))) : bind(fd, p.address(), p.len);
}
static int of_connect(int fd, const sockaddr* a, socklen_t n) {
    Place p{a, n};
    if (!p.whole) return connect(fd, a, n);
    if (p.of_a_port) if (const long r = okm::ports::lead(p.at, datagram(fd)); r < 0) return answered(r);
    return connect(fd, p.address(), p.len);
}
static int of_connectx(int fd, const sa_endpoints_t* to, sae_associd_t id, unsigned f, const iovec* v, unsigned c, size_t* done, sae_connid_t* made) {
    if (!to || !to->sae_dstaddr) return connectx(fd, to, id, f, v, c, done, made);
    Place p{to->sae_dstaddr, to->sae_dstaddrlen};
    if (p.of_a_port) if (const long r = okm::ports::lead(p.at, false); r < 0) return answered(r);
    sa_endpoints_t led = *to;
    if (p.whole) led.sae_dstaddr = p.address(), led.sae_dstaddrlen = p.len;
    return connectx(fd, &led, id, f, v, c, done, made);
}
static ssize_t of_sendto(int fd, const void* b, size_t n, int f, const sockaddr* a, socklen_t len) {
    Place p{a, len};
    if (!a || !p.whole) return sendto(fd, b, n, f, a, len);
    if (p.of_a_port) if (const long r = okm::ports::lead(p.at, true); r < 0) return answered(r);
    return sendto(fd, b, n, f, p.address(), p.len);
}
static ssize_t of_sendmsg(int fd, const msghdr* m, int f) {
    if (!m || !m->msg_name) return sendmsg(fd, m, f);
    Place p{static_cast<const sockaddr*>(m->msg_name), m->msg_namelen};
    if (!p.whole) return sendmsg(fd, m, f);
    if (p.of_a_port) if (const long r = okm::ports::lead(p.at, true); r < 0) return answered(r);
    msghdr led = *m;
    led.msg_name = &p.at;
    led.msg_namelen = p.len;
    return sendmsg(fd, &led, f);
}
static ssize_t of_recvfrom(int fd, void* b, size_t n, int f, sockaddr* a, socklen_t* len) {
    const ssize_t r = recvfrom(fd, b, n, f, a, len);
    if (r >= 0) name_it(fd, a, len);
    return r;
}
static int of_getsockname(int fd, sockaddr* a, socklen_t* n) { const int r = getsockname(fd, a, n); if (r == 0) name_it(fd, a, n); return r; }
static int of_getpeername(int fd, sockaddr* a, socklen_t* n) { const int r = getpeername(fd, a, n); if (r == 0) name_it(fd, a, n); return r; }
ANSWERS(of_bind, bind) ANSWERS(of_connect, connect) ANSWERS(of_connectx, connectx) ANSWERS(of_sendto, sendto) ANSWERS(of_sendmsg, sendmsg)
ANSWERS(of_recvfrom, recvfrom) ANSWERS(of_getsockname, getsockname) ANSWERS(of_getpeername, getpeername)
}
