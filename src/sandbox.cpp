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

}  // namespace okm
