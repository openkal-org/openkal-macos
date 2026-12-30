#include "sys.h"
#include "lent.h"
#include <openkal/env.h>

namespace okm { int resource_preference(); }
namespace okm {

// The vectors this system passes to a program's entry point. They are recorded
// by whichever of the two entrances the program has: this implementation's own
// entry, when the program carries no other runtime, and otherwise an
// initialiser, which this system calls with the same three arguments.
int    g_argc = 0;
char** g_argv = nullptr;
char** g_envp = nullptr;
// The vector the kernel passes after the environment, where this program was handed it.
char** g_apple = nullptr;
// Whether SIGPIPE was ignored HERE, at the default this program was started
// with: a program it starts is given the default back (process.cpp).
bool   g_pipe_ignored_here = false;

// HOW MANY DESCRIPTORS A PROGRAM MAY HAVE IS NO CONDITION OF THE INTERFACE, so what bounds it is what the system lets
// this user have and not what a program is begun with: 256 here, for the sake of programs that call `select', which
// knows no number above 1,024. A program started from here is begun with what this one was, for it may be one of those.
// `open_max' is as many as this kernel takes for a bound without being asked for more by its administrator.
namespace {
struct bound { okm_u64 now, most; };
bound g_begun_with{};          // of 0: it was left as it is
}
void take_descriptors() {
    bound b{};
    if (lent() || failed(sys(nr_getrlimit, rlimit_nofile, reinterpret_cast<okm_long>(&b)))) return;
    const okm_u64 enough = b.most < static_cast<okm_u64>(open_max) ? b.most : static_cast<okm_u64>(open_max);
    const bound to{ enough, b.most };
    if (b.now < enough && !failed(sys(nr_setrlimit, rlimit_nofile, reinterpret_cast<okm_long>(&to)))) g_begun_with = b;
}
// In an image that is about to be replaced.
void give_descriptors_back() {
    if (g_begun_with.now != 0) sys(nr_setrlimit, rlimit_nofile, reinterpret_cast<okm_long>(&g_begun_with));
}

void record(int argc, char** argv, char** envp) {
    g_argc = argc; g_argv = argv; g_envp = envp;
}

}  // namespace okm

// THE LOADER'S OWN RECORD OF THEM (0.21.3), for a question asked before this
// implementation's initialiser ran. This format runs an image's initialisers in
// link order, and an initialiser of an object linked before this package asks
// first: openkal-musl's, which brings the C library up and reads the program's
// directories (kal_fs_preopen) when it is linked ahead of this package, as the
// hosted arrangement links it. It was answered as though the program had been
// given none: the directories a starter granted, with their rights, were
// replaced by this implementation's defaults, the whole file system writable
// (mcpplibs/os's process test, a program granted a directory read-only that
// created a file in it). The loader keeps the three where `_NSGetArgc',
// `_NSGetArgv' and `_NSGetEnviron' answer, set before any initialiser of a
// program runs; the names are left for the loader to find among the images it
// has loaded (mcpp.toml's `-U'), as the names `fork' needs are.
extern "C" {
int*    _NSGetArgc(void)    __attribute__((weak_import));
char*** _NSGetArgv(void)    __attribute__((weak_import));
char*** _NSGetEnviron(void) __attribute__((weak_import));
}

namespace okm {
void ensure_recorded() {
    if (g_argv != nullptr) return;
    if (_NSGetArgc == nullptr || _NSGetArgv == nullptr || _NSGetEnviron == nullptr) return;
    record(*_NSGetArgc(), *_NSGetArgv(), *_NSGetEnviron());
}

// THE VECTOR AS IT IS, IN ANOTHER'S PROCESS (0.25.7): the program changes its named values
// through its C library, which moves the vector when it grows, and an image it opened
// afterwards --- or asked of again --- is told what they are then.
char** environment() {
    ensure_recorded();
    return lent() && _NSGetEnviron != nullptr ? *_NSGetEnviron() : g_envp;
}
}  // namespace okm

namespace {

// A PROGRAM ABOVE openkal SHALL NOT BE ENDED BY SOMETHING openkal NEVER TOLD
// IT ABOUT. openkal defines no signals, and `kal_stream_write' is required to
// REPORT that the far end of a stream is gone --- while this kernel delivers
// SIGPIPE, whose default action ends the program instead.
//
// A C library above answers `signal(SIGPIPE, SIG_IGN)' truthfully, because
// openkal has no signals and there is nothing for it to set; the program is then
// killed anyway, by a mechanism no layer between it and here can name. Ignored
// at this level because this is the only level that can. Found on the other
// implementation, fixed on both --- a divergence here would be the same defect
// with a different exit status.
//
// Not a policy about signals in general: this is the one an ordinary openkal
// operation provokes.
//
// AND IT IS NOT FIXED HERE YET, WHICH IS RECORDED RATHER THAN LEFT TO BE
// DISCOVERED. openkal-linux ignores it in one call. This kernel's `sigaction'
// takes a `struct __sigaction' carrying a TRAMPOLINE that its C library
// supplies, and a disposition installed with the wrong shape is the kind of
// mistake that shows up as a program dying in a way nobody can trace --- which is
// the defect this note is about, arrived at from the other side.
//
// ⇒ MEASURED SINCE (0.15): the stop word installs a handler through this
// kernel's `sigaction' with this implementation's own trampoline, and the
// conformance suite raises the signal and returns from it. Ignoring needs no
// trampoline at all --- the kernel never enters one for an ignored signal ---
// so the shape is the measured one and the trampoline field is left empty.
//
// ONLY WHERE NOTHING ELSE HAS CHOSEN. A program whose own runtime installed a
// handler for SIGPIPE keeps it; a disposition still at its default is the one
// that ends the program without telling it, and that is the one replaced.
//
// AND IT IS THIS PROGRAM'S, NOT PASSED ON. An ignored disposition survives
// `execve', so a program started from here would begin with SIGPIPE ignored and
// a shell it runs could not undo it. `kal_process_spawn' gives the default back
// to the program it starts when the ignore was made here (process.cpp).
//
// IN ANOTHER'S PROCESS IT IS NOT DONE (0.25.7): how the signal is treated is that
// program's, and each write sees to its own (lent.cpp).
void ignore_sigpipe() {
    if (okm::lent()) return;
    struct { void (*handler)(int); void* tramp; unsigned int mask; int flags; } act{};
    struct { void (*handler)(int); unsigned int mask; int flags; } old{};
    if (okm::failed(okm::sys(46 /* sigaction */, 13 /* SIGPIPE */, 0, reinterpret_cast<okm_long>(&old))))
        return;
    if (old.handler != nullptr) return;                 // not SIG_DFL
    act.handler = reinterpret_cast<void (*)(int)>(1);   // SIG_IGN
    if (!okm::failed(okm::sys(46 /* sigaction */, 13, reinterpret_cast<okm_long>(&act), 0)))
        okm::g_pipe_ignored_here = true;
}
[[gnu::constructor(101)]] void capture(int argc, char** argv, char** envp, char** apple) {
    okm::g_apple = apple;
    if (okm::g_argv == nullptr) okm::record(argc, argv, envp);
    ignore_sigpipe();
    okm::take_descriptors();
}
}  // namespace

extern "C" {

kal_uintptr kal_env_arg_count(void) { okm::ensure_recorded(); return static_cast<kal_uintptr>(okm::g_argc); }

// EVERY VALUE IS COPIED INTO THE CALLER'S BUFFER. These answered with a pointer
// into this implementation's own storage, which is meaningful only while the
// implementation shares the caller's address space. Each reports the length the
// value HAS, so a caller with a large enough buffer is done in one call and one
// that wants to size first passes a capacity of zero.
namespace {
kal_intptr give(const char* v, kal_uintptr n, char* out, kal_uintptr cap) {
    if (out != nullptr && cap != 0) okm::copy(out, v, n < cap ? n : cap);
    return static_cast<kal_intptr>(n);
}

// `executable_path=' from the vector this kernel passes after the environment: the name it was given to start
// this program, or null.
//
// THE LOADER HANDS IT TO AN INITIALISER, BY ITSELF (0.25.10). It was looked for behind the environment, which is where the
// kernel lays it, and `environ' is not: a program's library moves that vector when it adds a variable, and an
// initialiser that ran before this one's and asked openkal had recorded the moved one. The search then read
// what lay behind it, and ended the program or did not as the memory happened to be. Before
// this package's initialiser ran it is found from the arguments, which nobody moves; whether the
// environment behind them still ends where it did is not known, so a word is looked at only where the stack is.
const char* given_name() {
    okm::ensure_recorded();
    char** a = okm::g_apple;
    if (a == nullptr) {
        if (okm::g_argv == nullptr) return nullptr;
        a = okm::g_argv + okm::g_argc + 1;
        while (*a) ++a;
        ++a;
    }
    const auto on_the_stack = [&](const char* s) {
        const auto at = reinterpret_cast<okm_uptr>(s), from = reinterpret_cast<okm_uptr>(okm::g_argv);
        return at > from && at - from < (okm_uptr{1} << 21);     // ARG_MAX and room to spare
    };
    for (; *a && on_the_stack(*a); ++a) {
        const char key[] = "executable_path=";
        kal_uintptr i = 0;
        while (key[i] != '\0' && (*a)[i] == key[i]) ++i;
        if (key[i] == '\0') return *a + i;
    }
    return nullptr;
}

bool node(const char* path, okm::kstat64& st) {
    return !okm::failed(okm::sys(okm::nr_fstatat64, okm::at_fdcwd, reinterpret_cast<okm_long>(path),
                                 reinterpret_cast<okm_long>(&st), 0));
}

// `path' with its links followed. The kernel names the directory, which has one
// name; the last part is read here, because the kernel's name for a file is any
// of the file's.
bool followed(const char* path, char (&out)[2 * (okm::max_name + 1)]) {
    char at[okm::max_name + 1], target[okm::max_name + 1];
    okm_uptr len = okm::length(path);
    if (len == 0 || len >= sizeof at) return false;
    for (okm_uptr i = 0; i <= len; ++i) at[i] = path[i];
    okm_uptr last = 0;   // where the last part begins
    for (int hops = 0; ; ++hops) {
        last = len;
        while (last > 0 && at[last - 1] != '/') --last;
        const okm_long n = okm::sys(okm::nr_readlinkat, okm::at_fdcwd, reinterpret_cast<okm_long>(at),
                                    reinterpret_cast<okm_long>(target), sizeof target);
        if (okm::failed(n)) break;   // no link
        const okm_uptr from = target[0] == '/' ? 0 : last;
        if (hops == 32 || n <= 0 || from + static_cast<okm_uptr>(n) >= sizeof at) return false;
        for (okm_long i = 0; i < n; ++i) at[from + static_cast<okm_uptr>(i)] = target[i];
        len = from + static_cast<okm_uptr>(n);
        at[len] = '\0';
    }
    char part[okm::max_name + 1];
    const okm_uptr size = len - last;
    for (okm_uptr i = 0; i <= size; ++i) part[i] = at[last + i];
    if (last == 0) at[last++] = '.';
    at[last] = '\0';
    const okm_long dir = okm::sys(okm::nr_openat, okm::at_fdcwd, reinterpret_cast<okm_long>(at),
                                  0x8000 /* O_EVTONLY */ | okm::o_directory | okm::o_cloexec, 0);
    if (okm::failed(dir)) return false;
    out[0] = '\0';
    const okm_long r = okm::sys(okm::nr_fcntl, dir, okm::f_getpath, reinterpret_cast<okm_long>(out));
    okm::sys(okm::nr_close, dir);
    if (okm::failed(r) || out[0] != '/') return false;
    okm_uptr end = okm::length(out);
    if (out[end - 1] != '/') out[end++] = '/';
    for (okm_uptr i = 0; i <= size; ++i) out[end + i] = part[i];
    return true;
}
}  // namespace

kal_intptr kal_env_arg(kal_uintptr index, char* out, kal_uintptr cap) {
    okm::ensure_recorded();
    if (index >= static_cast<kal_uintptr>(okm::g_argc)) return -kal_err_not_found;
    const char* s = okm::g_argv[index];
    return give(s, okm::length(s), out, cap);
}

kal_intptr kal_env_var(const char* name, kal_uintptr name_len,
                       char* out, kal_uintptr cap) {
    if (name == nullptr) return -kal_err_invalid;
    for (char** e = okm::environment(); e && *e; ++e) {
        const char* entry = *e;
        kal_uintptr i = 0;
        while (i < name_len && entry[i] != '\0' && entry[i] == name[i]) ++i;
        if (i == name_len && entry[i] == '=') {
            const char* v = entry + name_len + 1;
            return give(v, okm::length(v), out, cap);
        }
    }
    // A name that is not there is distinct from one whose value is empty.
    return -kal_err_not_found;
}

kal_uintptr kal_env_var_count(void) {
    kal_uintptr n = 0; for (char** e = okm::environment(); e && *e; ++e) ++n; return n;
}

// The NAME at a position. The value is then obtained by kal_env_var: an
// operation answering both needs two buffers, two capacities and two lengths,
// and its second half is kal_env_var written again.
kal_intptr kal_env_var_at(kal_uintptr index, char* out, kal_uintptr cap) {
    kal_uintptr n = 0;
    for (char** e = okm::environment(); e && *e; ++e, ++n) {
        if (n != index) continue;
        const char* entry = *e;
        kal_uintptr i = 0; while (entry[i] != '\0' && entry[i] != '=') ++i;
        return give(entry, i, out, cap);
    }
    return -kal_err_not_found;
}

// THE IMAGE THE KERNEL STARTED (0.17): what `proc_pidpath' answers, the
// kernel's record of the file it mapped (`proc_info', PROC_PIDPATHINFO), which
// is the file a link leads to; where that is refused, the name the kernel was
// given. This call answers 0 and writes the name, as `proc_pidpath' reads it;
// before 0.25.3 the 0 was taken for a refusal, and a program started by a link
// was told the link.
//
// A FILE OF SEVERAL NAMES (hard links) is one record to the kernel, which
// answers the name last looked up: a program was told another of its file's
// names once anything had started that one, so its answer changed as it ran
// (0.25.4; mcpp, whose build directories hold links to it). The name such a
// program was started by is the one it was given, its links followed.
// A program built for its environment was loaded by nothing the interface
// names (clause 12: only an image has a loader to name).
kal_intptr kal_env_loader(char* out, kal_uintptr cap) {
    (void)out; (void)cap;
    return -kal_err_not_found;
}

kal_intptr kal_env_image(char* out, kal_uintptr cap) {
    char kernel[4096];
    kernel[0] = '\0';
    (void)okm::sys(okm::nr_proc_info, 2 /* PROC_INFO_CALL_PIDINFO */, okm::sys(okm::nr_getpid),
                   11 /* PROC_PIDPATHINFO */, 0, reinterpret_cast<okm_long>(kernel), sizeof kernel);
    kernel[sizeof kernel - 1] = '\0';
    const char* given = given_name();
    if (kernel[0] == '\0') return given ? give(given, okm::length(given), out, cap) : -kal_err_not_found;
    okm::kstat64 file{}, other{};
    char named[2 * (okm::max_name + 1)];
    const bool several = node(kernel, file) && okm::stat_nlink(file) > 1;
    if (several && given && followed(given, named) && node(named, other) && other.dev == file.dev && other.ino == file.ino)
        return give(named, okm::length(named), out, cap);
    return give(kernel, okm::length(kernel), out, cap);
}

// For conventions only, as the declaration restricts it.
kal_intptr kal_env_system(char* out, kal_uintptr cap) {
    return give("macos", 5, out, cap);
}

// THE RESOURCE PREFERENCE (0.23), which a start conveys in KAL_RESOURCES
// (process.cpp) and a person sets the same way. This system has no transparent
// huge pages to turn off; the preference sizes what this implementation keeps.
int kal_env_resources(void) { return okm::resource_preference(); }

}

namespace okm {
int resource_preference() {
    static int known = -1;
    int v = __atomic_load_n(&known, __ATOMIC_RELAXED);
    if (v >= 0) return v;
    v = 0;
    constexpr char key[] = "KAL_RESOURCES=";
    constexpr okm_uptr key_len = sizeof key - 1;
    for (char** e = okm::environment(); e && *e; ++e) {
        okm_uptr i = 0;
        while (i < key_len && (*e)[i] == key[i]) ++i;
        if (i != key_len) continue;
        const char* val = *e + key_len;
        auto is = [&](const char* w) {
            okm_uptr k = 0;
            while (w[k] && val[k] == w[k]) ++k;
            return w[k] == '\0' && val[k] == '\0';
        };
        v = is("performance") ? 1 : is("economy") ? 2 : 0;
        break;
    }
    __atomic_store_n(&known, v, __ATOMIC_RELAXED);
    return v;
}
}  // namespace okm
