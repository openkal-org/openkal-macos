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
// So the write that finds a description unmarked marks it, and takes the mark off when it
// ends. One already marked, by the program or by a write that has not ended, is left as it is.
//
// WHERE ANOTHER WRITE TO THE SAME PIPE OR SOCKET IS STILL IN PROGRESS, the mark is left to
// that one, with a descriptor of its own to take it off by: the program may close the one it
// wrote to as soon as that write returns. What the descriptor holds open is held by the other
// write as well, so no reader waits longer for an end.
namespace {
constexpr okm_long f_setnosigpipe = 73, f_getnosigpipe = 74;
volatile int g_lock = 0;
quietly* g_writes = nullptr;        // those in progress, each on its context's stack
struct held {
    held()  { while (__atomic_exchange_n(&g_lock, 1, __ATOMIC_ACQUIRE)) relax(); }
    ~held() { __atomic_store_n(&g_lock, 0, __ATOMIC_RELEASE); }
};

// What a descriptor is of. A pipe, a file and a socket of this machine have a number in their
// record; a socket of a network has none there, and the kernel's record of the descriptor
// (`proc_info', PROC_PIDFDSOCKETINFO) names it.
struct node {
    okm_u64 volume = 0, number = 0;
    bool operator==(const node&) const = default;
};
node node_of(okm_long fd) {
    kstat64 st{};
    if (failed(sys(nr_fstat64, fd, reinterpret_cast<okm_long>(&st)))) return {};
    if (st.ino != 0) return { okm_u64{ stat_mode(st) & s_ifmt } << 32 | st.dev, st.ino };
    constexpr okm_long before_the_name = 24 + 136;      // `proc_fileinfo', `vinfo_stat'
    alignas(8) unsigned char record[1024];
    const okm_long r = sys(nr_proc_info, 3 /* PROC_INFO_CALL_PIDFDINFO */, sys(nr_getpid), 3 /* PROC_PIDFDSOCKETINFO */,
                           fd, reinterpret_cast<okm_long>(record), sizeof record);
    if (failed(r) || r < before_the_name + 8) return {};
    return { 0, *reinterpret_cast<const okm_u64*>(record + before_the_name) };
}
bool same_node(okm_long a, okm_long b) {
    if (a == b) return true;
    const node n = node_of(a);
    return n.number != 0 && n == node_of(b);
}
}  // namespace

quietly::quietly(okm_long fd) : fd_(fd) {
    if (!lent()) return;
    const held h;
    next_ = g_writes;
    g_writes = this;
    if (sys(nr_fcntl, fd, f_getnosigpipe, 0) == 0) marked_ = !failed(sys(nr_fcntl, fd, f_setnosigpipe, 1));
}

quietly::~quietly() {
    if (!lent()) return;
    const held h;
    quietly** at = &g_writes;
    while (*at != this) at = &(*at)->next_;
    *at = next_;
    if (marked_) unmark(fd_, false);
    for (const int fd : left_) if (fd >= 0) unmark(fd, true);
}

// One that marked its own description is on another than this, which was marked before it.
void quietly::unmark(okm_long fd, bool a_descriptor_of_ours) {
    for (quietly* w = g_writes; w != nullptr; w = w->next_)
        if (!w->marked_ && same_node(w->fd_, fd) && w->take(fd, a_descriptor_of_ours)) return;
    sys(nr_fcntl, fd, f_setnosigpipe, 0);
    if (a_descriptor_of_ours) sys(nr_close, fd);
}

bool quietly::take(okm_long fd, bool a_descriptor_of_ours) {
    int* free = nullptr;
    for (int& l : left_) if (l < 0) free = &l;
    if (free == nullptr) return false;
    const okm_long r = a_descriptor_of_ours ? fd : sys(nr_fcntl, fd, f_dupfd_cloexec, 3);
    if (failed(r)) return false;
    *free = static_cast<int>(r);
    return true;
}

}  // namespace okm
