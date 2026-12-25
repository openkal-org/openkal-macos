#include "lent.h"

namespace okm {

// WHOEVER WRITES TO A PIPE OR A SOCKET THAT NOBODY READS CAUSES SIGPIPE, whose default ends
// the program; `kal_stream_write' reports the condition instead. In a process of its own the
// signal is ignored once, before the program begins (env.cpp). In another's the treatment is
// that program's, and withholding the signal from the writing context does not help here: this
// kernel sends it to the process, and any other context would take it. What the kernel has is
// a mark on the open description, F_SETNOSIGPIPE, which it looks at when the write fails.
//
// THE MARK IS THE PROGRAM'S TOO, for a description is shared by every descriptor of it: the
// program's standard output among them, whose own writes shall raise the signal as they did.
// So a description is marked for the length of a write and unmarked after it. Two descriptors
// may be of one description and nothing here can tell, so what was marked is unmarked when no
// write of this implementation is in progress, and not by the first that ends; one already
// marked, by the program or by a write that has not ended, is left as it is.
namespace {
constexpr okm_long f_setnosigpipe = 73, f_getnosigpipe = 74;
constexpr int kMarked = 1024;       // one more stays marked, which ends no program
volatile int g_lock = 0;
int g_writes = 0, g_marked_count = 0;
int g_marked[kMarked];
struct held {
    held()  { while (__atomic_exchange_n(&g_lock, 1, __ATOMIC_ACQUIRE)) relax(); }
    ~held() { __atomic_store_n(&g_lock, 0, __ATOMIC_RELEASE); }
};
}  // namespace

quietly::quietly(okm_long fd) {
    if (!lent()) return;
    const held h;
    ++g_writes;
    if (sys(nr_fcntl, fd, f_getnosigpipe, 0) != 0) return;    // marked already, or no descriptor
    if (!failed(sys(nr_fcntl, fd, f_setnosigpipe, 1)) && g_marked_count < kMarked) g_marked[g_marked_count++] = static_cast<int>(fd);
}

quietly::~quietly() {
    if (!lent()) return;
    const held h;
    if (--g_writes != 0) return;
    while (g_marked_count > 0) sys(nr_fcntl, g_marked[--g_marked_count], f_setnosigpipe, 0);
}

}  // namespace okm
