// A function in another context (openkal 0.27.12, kal_task_interrupt).
//
// A SIGNAL TO ONE CONTEXT, WHICH IS WHAT THIS KERNEL HAS FOR IT. Its handler runs on the context's own stack, beneath the part a function
// may use without saying so, and its return has every register as it was.
//
// IT IS SIGURG, which this system ignores where nobody has arranged anything for it, and which a debugger lets by. One that comes from
// elsewhere finds nothing that is for the context, and is over.
//
// THIS KERNEL KEEPS A SIGNAL ONCE, however often it was sent before it is taken. So one that is taken runs one function, and where more
// are there for the context it asks for itself again first (`taken'): a function that leaves without returning leaves no other behind.
// For the same reason nothing is held back while one runs (SA_NODEFER).
//
// A CONTEXT IS NAMED BY A NUMBER AND SIGNALLED BY A PORT. Nothing of this system leads from one to the other but to look at each of the
// program's contexts. That is a conversation with the kernel, of which a context has one at a time: this signal waits until it is over,
// for what it would run may begin another (`port_of').
#include "sys.h"
#include "interface.h"
#include "lent.h"
#include <openkal/task.h>

#if defined(__aarch64__)

extern "C" {
// The kernel's own, as its library spells them: none is a name a C library in this ecosystem defines.
extern unsigned mach_task_self_;
int task_threads(unsigned task, unsigned** list, unsigned* count);
int thread_info(unsigned thread, unsigned flavor, unsigned* out, unsigned* count);
int mach_port_deallocate(unsigned task, unsigned port);
int vm_deallocate(unsigned task, unsigned long at, unsigned long bytes);
unsigned mach_thread_self(void);
void okm_sigtramp(void);    // process.cpp
}

namespace {

constexpr okm_long nr_sigaction = 46, nr_pthread_kill = 328;
constexpr int      kSigurg = 16, kRestart = 0x2, kNotHeld = 0x10, kTold = 0x40;

// The port of the context that has this number, which the caller gives back; 0 where there is none.
unsigned port_of(okm_u64 number) {
    const unsigned ours = 1u << (kSigurg - 1);
    unsigned       before = 0;
    okm::sys(okm::nr_pthread_sigmask, 1 /* SIG_BLOCK */, reinterpret_cast<okm_long>(&ours), reinterpret_cast<okm_long>(&before));
    unsigned* all = nullptr;
    unsigned  count = 0, found = 0;
    if (task_threads(mach_task_self_, &all, &count) != 0) count = 0;
    for (unsigned i = 0; i < count; ++i) {
        okm_u64  who[3] = { 0, 0, 0 };    // THREAD_IDENTIFIER_INFO: the number first
        unsigned words = sizeof who / sizeof(unsigned);
        if (found == 0 && thread_info(all[i], 4, reinterpret_cast<unsigned*>(who), &words) == 0 && who[0] == number) found = all[i];
        else mach_port_deallocate(mach_task_self_, all[i]);
    }
    if (count != 0) vm_deallocate(mach_task_self_, reinterpret_cast<unsigned long>(all), count * sizeof(unsigned));
    okm::sys(okm::nr_pthread_sigmask, 3 /* SIG_SETMASK */, reinterpret_cast<okm_long>(&before), 0);
    return found;
}

struct place {
    okm_u64 of;           // whose it is; 0 nobody's, ~0 while it is written or read
    void  (*fn)(void*);
    void*   arg;
};
constexpr okm_u64 kHeld = ~okm_u64{0};
constexpr int     kPlaces = 64;
place g_places[kPlaces];

bool take(place& p, okm_u64 of) { return __atomic_compare_exchange_n(&p.of, &of, kHeld, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED); }

void taken(int, void*, void*) {
    const okm_u64 self = okm::current_context();
    for (place& p : g_places) {
        if (!take(p, self)) continue;
        void (*const fn)(void*) = p.fn;
        void* const arg = p.arg;
        __atomic_store_n(&p.of, okm_u64{0}, __ATOMIC_RELEASE);
        for (const place& other : g_places) {
            if (__atomic_load_n(&other.of, __ATOMIC_ACQUIRE) != self) continue;
            const unsigned here = mach_thread_self();
            okm::sys(nr_pthread_kill, here, kSigurg);
            mach_port_deallocate(mach_task_self_, here);
            break;
        }
        fn(arg);
        return;
    }
}

// Free, or that of a context that ended before it took what was for it.
place* one_to_write() {
    for (place& p : g_places) if (take(p, 0)) return &p;
    for (place& p : g_places) {
        const okm_u64 of = __atomic_load_n(&p.of, __ATOMIC_RELAXED);
        if (of == 0 || of == kHeld) continue;
        if (const unsigned there = port_of(of); there != 0) mach_port_deallocate(mach_task_self_, there);
        else if (take(p, of)) return &p;
    }
    return nullptr;
}

// 0 not yet, 1 arranged, -1 refused.
int g_arranged = 0;
bool arranged() {
    if (const int is = __atomic_load_n(&g_arranged, __ATOMIC_ACQUIRE); is != 0) return is > 0;
    struct { void (*handler)(int, void*, void*); void (*tramp)(void); unsigned int mask; int flags; } act{ &taken, &okm_sigtramp, 0, kRestart | kNotHeld | kTold };
    const bool well = !okm::failed(okm::sys(nr_sigaction, kSigurg, reinterpret_cast<okm_long>(&act), 0));
    __atomic_store_n(&g_arranged, well ? 1 : -1, __ATOMIC_RELEASE);
    return well;
}

}  // namespace

extern "C" int kal_task_interrupt(kal_uintptr task, void (*fn)(void*), void* arg) {
    // In a process that is another's its signals are (clause 10.2).
    if (okm::lent()) return kal_err_not_supported;
    if (fn == nullptr || task == 0 || task == kHeld) return kal_err_invalid;
    if (!arranged()) return kal_err_not_supported;
    const unsigned there = port_of(task);
    if (there == 0) return kal_err_invalid;
    place* const p = one_to_write();
    if (p == nullptr) {
        mach_port_deallocate(mach_task_self_, there);
        return kal_err_again;
    }
    p->fn  = fn;
    p->arg = arg;
    __atomic_store_n(&p->of, static_cast<okm_u64>(task), __ATOMIC_RELEASE);
    const okm_long r = okm::sys(nr_pthread_kill, there, kSigurg);
    mach_port_deallocate(mach_task_self_, there);
    // Refused only where the context has ended since: what was for it is for nobody, unless it took it before.
    return !okm::failed(r) || !take(*p, task) ? kal_ok : (__atomic_store_n(&p->of, okm_u64{0}, __ATOMIC_RELEASE), kal_err_invalid);
}

#else

extern "C" int kal_task_interrupt(kal_uintptr, void (*)(void*), void*) { return kal_err_not_supported; }

#endif
