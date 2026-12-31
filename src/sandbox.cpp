// THIS SYSTEM'S SANDBOX IN TWO STEPS: THE CALLER COMPILES, THE DUPLICATE APPLIES.
//
// `sandbox_init_with_parameters' does both at once, and until 0.25.6 the
// duplicate called it. The compiler of the rules is an interpreter, and one that
// writes to the system's log (`sb_warn', `_os_log_impl'). Once a program has a
// graphics device the log keeps its records in a part of memory a duplicate does
// not receive. A duplicate made by this system's own `fork' writes to it all the
// same (measured); one made here, with the parts of `fork' space.cpp calls, was
// ended by a signal in the log, each time, before it was replaced (macOS 15).
//
// The library offers the steps apart (`sandbox_compile_string',
// `sandbox_apply'). The first runs in the caller, where every library works;
// what is left in the duplicate is the kernel call, so the duplicate needs no
// part of this system's `fork' either.
#include "sys.h"
#include "internal.h"
#include "loader.h"
#include "sandbox.h"
#include "handle.h"
#include <openkal/memory.h>
#include <openkal/types.h>
#include <openkal/time.h>

namespace {

struct library {
    void* (*compile)(const char* rules, void* parameters, char** error);
    int   (*apply)(void* compiled);
    void  (*release)(void* compiled);
};
library g_library;
int     g_reached;     // 0 not yet, 1 being reached, 2 reached, 3 not reachable
int     g_compiling;   // the interpreter of the rules is one for the process

// Reached once, by the first context that asks; another waits for it.
const library* reach() {
    for (;;) {
        int state = __atomic_load_n(&g_reached, __ATOMIC_ACQUIRE);
        if (state == 2) return &g_library;
        if (state == 3) return nullptr;
        if (state == 0 && __atomic_compare_exchange_n(&g_reached, &state, 1, false, __ATOMIC_ACQ_REL,
                                                      __ATOMIC_ACQUIRE)) {
            const mach_header* found = okm::image("/usr/lib/libsandbox.1.dylib");
            g_library.compile = okm::named<decltype(library::compile)>(found, "_sandbox_compile_string");
            g_library.apply   = okm::named<decltype(library::apply)>(found, "_sandbox_apply");
            g_library.release = okm::named<decltype(library::release)>(found, "_sandbox_free_profile");
            const bool whole = g_library.compile && g_library.apply && g_library.release;
            __atomic_store_n(&g_reached, whole ? 2 : 3, __ATOMIC_RELEASE);
            return whole ? &g_library : nullptr;
        }
        kal_time_sleep(1000000u);
    }
}

}  // namespace

namespace okm {

sandbox::~sandbox() { if (compiled_ != nullptr) g_library.release(compiled_); }

int sandbox::compile(const char* rules) {
    const library* its = reach();
    if (its == nullptr) return kal_err_not_supported;
    // One at a time: whether two may compile at once is not documented.
    while (__atomic_exchange_n(&g_compiling, 1, __ATOMIC_ACQUIRE)) kal_time_sleep(100000u);
    char* error = nullptr;   // what a refusal says is not freed: the library that frees it is another
    compiled_ = its->compile(rules, nullptr, &error);
    __atomic_store_n(&g_compiling, 0, __ATOMIC_RELEASE);
    return compiled_ != nullptr ? kal_ok : kal_err_invalid;
}

bool sandbox::apply() { return g_library.apply(compiled_) == 0; }

namespace vouch {

namespace {

struct library {
    int       (*check)(int pid, const char* operation, int filter, ...);
    char*     (*issue)(const char* kind, const char* path, unsigned flags);
    long long (*consume)(const char* text);
    void      (*release)(void* text);      // the text is of the system's allocator
};
constexpr const char* kReads = "com.apple.app-sandbox.read";
constexpr const char* kWrites = "com.apple.app-sandbox.read-write";

const library* reach() {
    static library its;
    static int state;                      // 0 not yet, 1 being reached, 2 reached, 3 not reachable
    for (;;) {
        int now = __atomic_load_n(&state, __ATOMIC_ACQUIRE);
        if (now >= 2) return now == 2 ? &its : nullptr;
        if (now == 0 && __atomic_compare_exchange_n(&state, &now, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            const mach_header* const sandboxes = image("/usr/lib/system/libsystem_sandbox.dylib");
            its.check   = named<decltype(library::check)>(sandboxes, "_sandbox_check");
            its.issue   = named<decltype(library::issue)>(sandboxes, "_sandbox_extension_issue_file");
            its.consume = named<decltype(library::consume)>(sandboxes, "_sandbox_extension_consume");
            its.release = named<decltype(library::release)>(image("/usr/lib/system/libsystem_malloc.dylib"), "_free");
            const bool whole = its.check && its.issue && its.consume && its.release;
            __atomic_store_n(&state, whole ? 2 : 3, __ATOMIC_RELEASE);
            continue;
        }
        kal_time_sleep(100000u);
    }
}
bool place(int fd, char (&path)[max_name + 1]) { return !failed(sys(nr_fcntl, fd, f_getpath, reinterpret_cast<okm_long>(path))); }

}  // namespace

namespace {

// WHOSE A DIRECTORY IS, by its descriptor: 0, this program's, which opened it; 1, another's, and no text came with it; otherwise
// another's, and its text is at that place less two.
constexpr int kTexts = 1024;
unsigned short g_whose[kMaxDescriptor];
char*          g_texts[kTexts];
volatile bool  g_any = false;          // whether there is one of another's: until then every operation pays this test
volatile int   g_held = 0;
struct lock {
    lock() { while (__atomic_exchange_n(&g_held, 1, __ATOMIC_ACQUIRE)) relax(); }
    ~lock() { __atomic_store_n(&g_held, 0, __ATOMIC_RELEASE); }
};
bool within(int fd) { return fd >= 0 && fd < kMaxDescriptor; }

void none_left(int fd) {
    if (const int at = g_whose[fd] - 2; at >= 0) {
        kal_free(g_texts[at], length(g_texts[at]) + 1, 1);
        g_texts[at] = nullptr;
    }
    g_whose[fd] = 0;
}

// Whether this program is itself held by rules, which it is from its start or never.
bool confined(const library* its) {
    static int known;                      // 0 not asked yet, 1 it is not, 2 it is
    int now = __atomic_load_n(&known, __ATOMIC_ACQUIRE);
    if (now == 0) __atomic_store_n(&known, now = its->check(static_cast<int>(sys(nr_getpid)), nullptr, 0) != 0 ? 2 : 1, __ATOMIC_RELEASE);
    return now == 2;
}

}  // namespace

okm_uptr text(int fd, bool only_read, char* out, okm_uptr cap) {
    if (g_any && within(fd)) {
        const lock one;
        if (g_whose[fd] != 0) {
            const char* const its = g_whose[fd] >= 2 ? g_texts[g_whose[fd] - 2] : nullptr;
            const okm_uptr n = its != nullptr ? length(its) + 1 : 0;
            if (n == 0 || n > cap) return 0;
            copy(out, its, n);
            return n;
        }
    }
    const library* const its = reach();
    char path[max_name + 1];
    char* const issued = its != nullptr && place(fd, path) ? its->issue(only_read ? kReads : kWrites, path, 0) : nullptr;
    if (issued == nullptr) return 0;       // this program is itself held off it
    const okm_uptr n = length(issued) + 1;
    if (n <= cap) copy(out, issued, n);
    its->release(issued);
    return n <= cap ? n : 0;
}

void came(int fd, const char* text) {
    if (!within(fd)) return;
    const okm_uptr n = length(text) + 1;
    if (n > 1) if (const library* const its = reach(); its != nullptr && confined(its)) its->consume(text);
    char* const kept = n > 1 ? static_cast<char*>(kal_alloc(n, 1)) : nullptr;
    if (kept != nullptr) copy(kept, text, n);
    int at = -1;
    {
        const lock one;
        none_left(fd);
        g_whose[fd] = 1;
        for (int i = 0; kept != nullptr && i < kTexts && at < 0; ++i) if (g_texts[i] == nullptr) at = i;
        if (at >= 0) g_texts[at] = kept, g_whose[fd] = static_cast<unsigned short>(at + 2);
        g_any = true;
    }
    if (kept != nullptr && at < 0) kal_free(kept, n, 1);
}

void derived(int from, int to) {
    if (!g_any || !within(from) || !within(to)) return;
    const lock one;
    none_left(to);
    if (g_whose[from] != 0) g_whose[to] = 1;
}

void forget(int fd) {
    if (!g_any || !within(fd)) return;
    const lock one;
    none_left(fd);
}

}  // namespace vouch

}  // namespace okm
