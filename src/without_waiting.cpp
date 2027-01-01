// Transfers that do not wait, upon what this kernel gives (without_waiting.h).
//
// WHAT EACH KIND OF DESCRIPTOR HAS:
//
//   a socket            recv(2) with MSG_DONTWAIT, and send(2) with this kernel's MSG_NBIO beside
//                       it: MSG_DONTWAIT alone lets a send wait for room (measured, 15.5)
//   a file of a volume  the ordinary call: it waits for the device or for who holds the volume,
//                       which a report of readiness never covered and no flag shortens
//   a terminal          the same terminal opened once more, without waiting, by its name
//                       (F_GETPATH)
//   a pipe, a named pipe, a terminal's master side and the rest
//                       the contexts of this program take turns: one looks again and makes the
//                       ordinary call, the others wait out their bounds. A read takes what is
//                       there, so after the look it does not wait; a write is made in pieces of
//                       no more than PIPE_BUF, the room a report of a pipe stands for
//
// kal_stream_read and kal_stream_write wait inside the call and say so (waiting_inside): while one
// of them is at a descriptor, whoever has a bound takes nothing there, and the call has what comes.
//
// WHAT REMAINS, WHERE THE TURNS ARE: another program that holds the same end of a pipe, and this
// program where it reads or writes by the kernel's calls beside openkal, can take what was seen
// between the look and the call, and the call then waits past the bound. A terminal's master side
// may report room for less than a piece.
#include "without_waiting.h"
#include "handle.h"
#include "internal.h"
#include "lent.h"
#include <openkal/time.h>

namespace {

constexpr okm_long msg_dontwait = 0x80, msg_nbio = 0x20000;
constexpr okm_long o_noctty = 0x20000;
constexpr okm_long tiocgeta = 0x40000000L | (72L << 16) | ('t' << 8) | 19;
constexpr okm_long tiocptygname = 0x40000000L | (128L << 16) | ('t' << 8) | 83;   // a master side alone
constexpr int e_notsock = 38;
constexpr short poll_hup = 0x10;
constexpr okm_uptr kRoomOfAPipe = 512, kRoomOfATerminal = 128;   // PIPE_BUF, and less than a queue's

okm_long stat_of(int fd, okm::kstat64& st) {
    return okm::sys(okm::nr_fstat64, fd, reinterpret_cast<okm_long>(&st));
}
constexpr okm_u32 s_ifchr = 0020000, s_ifblk = 0060000;
bool of_a_volume(okm_u32 kind) { return kind == okm::s_ifreg || kind == okm::s_ifdir || kind == s_ifblk; }
bool does_not_wait(int fd) {
    const okm_long f = okm::sys(okm::nr_fcntl, fd, okm::f_getfl);
    return !okm::failed(f) && (f & okm::o_nonblock) != 0;
}

// What `struct termios' says of how a read waits: the local flags, and the least count.
struct terminal_words {
    alignas(8) unsigned char raw[72] = {};
    bool read_from(int fd) { return !okm::failed(okm::sys(okm::nr_ioctl, fd, tiocgeta, reinterpret_cast<okm_long>(raw))); }
    bool gives_nothing_at_once() const {      // neither ICANON nor a least count
        const auto lflag = *reinterpret_cast<const okm_u64*>(raw + 24);
        return (lflag & 0x100u) == 0 && raw[32 + 16] == 0;
    }
};

// What poll reports of `fd' at this moment.
short now_of(int fd, short events) {
    okm::kpollfd p{ fd, events, 0 };
    const okm_long r = okm::sys(okm::nr_poll, reinterpret_cast<okm_long>(&p), 1, 0);
    return r > 0 ? p.revents : short{0};
}

okm_long read_of(int fd, void* buf, okm_uptr len) {
    return okm::sys(okm::nr_read, fd, reinterpret_cast<okm_long>(buf), static_cast<okm_long>(len));
}
okm_long write_of(int fd, const void* bytes, okm_uptr len) {
    const okm::quietly without_signal(fd);
    return okm::sys(okm::nr_write, fd, reinterpret_cast<okm_long>(bytes), static_cast<okm_long>(len));
}

// THE SAME TERMINAL OPENED ONCE MORE has flags of its own. Never a master side, whose name opens
// another pair; and only where the name is of the same device.
okm_long opened_again(int fd, okm_long access, okm_u32 device) {
    char name[1024];
    if (!okm::failed(okm::sys(okm::nr_ioctl, fd, tiocptygname, reinterpret_cast<okm_long>(name)))) return -1;
    if (okm::failed(okm::sys(okm::nr_fcntl, fd, okm::f_getpath, reinterpret_cast<okm_long>(name)))) return -1;
    const okm_long again = okm::sys(okm::nr_openat, okm::at_fdcwd, reinterpret_cast<okm_long>(name),
                                    access | okm::o_nonblock | o_noctty | okm::o_cloexec, 0);
    if (okm::failed(again)) return -1;
    okm::kstat64 its{};
    if (okm::failed(stat_of(static_cast<int>(again), its)) || its.rdev != device) {
        okm::sys(okm::nr_close, again);
        return -1;
    }
    return again;
}

okm_long take_in_turn(int fd, void* buf, okm_uptr len) {
    if (!okm::claim(fd, okm::way::in)) return -okm::e_again;
    const okm_long r = now_of(fd, okm::poll_in) != 0 ? read_of(fd, buf, len) : -okm::e_again;
    okm::unclaim(fd, okm::way::in);
    return r;
}
okm_long give_in_turn(int fd, const void* bytes, okm_uptr len, okm_uptr piece) {
    if (!okm::claim(fd, okm::way::out)) return -okm::e_again;
    const okm_long r = now_of(fd, okm::poll_out) != 0 ? write_of(fd, bytes, len < piece ? len : piece) : -okm::e_again;
    okm::unclaim(fd, okm::way::out);
    return r;
}

okm_u32 g_claimed[2][okm::kMaxDescriptor / 32];
okm_u32 g_inside[2][okm::kMaxDescriptor];

okm_u32 bit(int fd) { return okm_u32{1} << (static_cast<unsigned>(fd) % 32); }
okm_u32& claimed(int fd, okm::way w) { return g_claimed[static_cast<unsigned>(w)][fd / 32]; }
bool held(int fd) { return fd >= 0 && fd < okm::kMaxDescriptor; }

}  // namespace

namespace okm {

okm_u64 deadline(okm_u64 ns) {
    if (ns == 0) return 0;
    const okm_u64 now = kal_time_monotonic();
    return now + ns < now ? ~okm_u64{0} : now + ns;
}

bool over(okm_u64 until) { return until != 0 && kal_time_monotonic() >= until; }

int await(int fd, short events, okm_u64 until) {
    kpollfd p{ fd, events, 0 };
    for (;;) {
        // This kernel's poll takes milliseconds: what is left is rounded up, so that no bound is over early.
        okm_long ms = -1;
        if (until != 0) {
            const okm_u64 now = kal_time_monotonic();
            const okm_u64 left = now < until ? until - now : 0;
            const okm_u64 up = left / 1000000u + (left % 1000000u != 0);
            ms = static_cast<okm_long>(up > 0x7fffffffu ? 0x7fffffffu : up);
        }
        const okm_long r = sys(nr_poll, reinterpret_cast<okm_long>(&p), 1, ms);
        // What an interrupted wait is left with is read from the clock, so no signal begins the bound again.
        if (interrupted(r)) continue;
        if (failed(r)) return translate(r);
        if (r > 0) return kal_ok;
        if (over(until)) return kal_err_again;
    }
}

void step_back(unsigned missed, okm_u64 until) {
    if (missed < 4) return;
    okm_u64 ns = 1000000;
    if (until != 0) {
        const okm_u64 now = kal_time_monotonic();
        const okm_u64 left = now < until ? until - now : 0;
        if (left < ns) ns = left;
    }
    kal_time_sleep(ns);
}

// EACH SAYS ITS PART BEFORE IT READS THE OTHER'S, in one order for all contexts, so that of a call
// that waits and a look that begins at one moment at least one sees the other. The turn is held over
// calls that do not wait; where one waits after all (above), the call without a bound goes on.
waiting_inside::waiting_inside(okm_long fd, way w) : fd_(fd >= 0 && fd < kMaxDescriptor ? static_cast<int>(fd) : -1), way_(w) {
    if (fd_ < 0) return;
    __atomic_fetch_add(&g_inside[static_cast<unsigned>(way_)][fd_], 1u, __ATOMIC_SEQ_CST);
    for (unsigned n = 0; n < 200 && (__atomic_load_n(&claimed(fd_, way_), __ATOMIC_SEQ_CST) & bit(fd_)) != 0; ++n) {
        if (n < 100) relax();
        else kal_time_sleep(20000);
    }
}
waiting_inside::~waiting_inside() {
    if (fd_ >= 0) __atomic_fetch_sub(&g_inside[static_cast<unsigned>(way_)][fd_], 1u, __ATOMIC_SEQ_CST);
}

bool claim_alone(int fd, way w) {
    return !held(fd) || (__atomic_fetch_or(&claimed(fd, w), bit(fd), __ATOMIC_SEQ_CST) & bit(fd)) == 0;
}
void unclaim(int fd, way w) {
    if (held(fd)) __atomic_fetch_and(&claimed(fd, w), ~bit(fd), __ATOMIC_SEQ_CST);
}
bool claim(int fd, way w) {
    if (!held(fd)) return true;
    if (!claim_alone(fd, w)) return false;
    if (__atomic_load_n(&g_inside[static_cast<unsigned>(w)][fd], __ATOMIC_SEQ_CST) == 0) return true;
    unclaim(fd, w);
    return false;
}

void forget_turns() {
    // Only what is set is written: the tables are untouched pages otherwise.
    for (auto& words : g_claimed) for (auto& w : words) if (w != 0) w = 0;
    for (auto& counts : g_inside) for (auto& n : counts) if (n != 0) n = 0;
}

okm_long take_now(int fd, void* buf, okm_uptr len) {
    okm_long r = sys(nr_recvfrom, fd, reinterpret_cast<okm_long>(buf), static_cast<okm_long>(len), msg_dontwait, 0, 0);
    if (r != -e_notsock) return r;
    kstat64 st{};
    if (const okm_long s = stat_of(fd, st); failed(s)) return s;
    const okm_u32 kind = stat_mode(st) & s_ifmt;
    if (of_a_volume(kind) || does_not_wait(fd)) return read_of(fd, buf, len);
    terminal_words t;
    if (kind != s_ifchr || !t.read_from(fd)) return take_in_turn(fd, buf, len);
    const okm_long again = opened_again(fd, o_rdonly, st.rdev);
    if (again < 0) return take_in_turn(fd, buf, len);
    r = read_of(static_cast<int>(again), buf, len);
    sys(nr_close, again);
    // A terminal that was left to give what there is (VMIN 0) answers nothing with 0, which is its
    // end only where it was hung up.
    if (r == 0 && t.gives_nothing_at_once() && (now_of(fd, poll_in) & poll_hup) == 0) return -e_again;
    return r;
}

okm_long give_now(int fd, const void* bytes, okm_uptr len) {
    {
        const quietly without_signal(fd);
        const okm_long r = sys(nr_sendto, fd, reinterpret_cast<okm_long>(bytes), static_cast<okm_long>(len),
                               msg_dontwait | msg_nbio, 0, 0);
        if (r != -e_notsock) return r;
    }
    kstat64 st{};
    if (const okm_long s = stat_of(fd, st); failed(s)) return s;
    const okm_u32 kind = stat_mode(st) & s_ifmt;
    if (of_a_volume(kind) || does_not_wait(fd)) return write_of(fd, bytes, len);
    terminal_words t;
    if (kind != s_ifchr || !t.read_from(fd)) return give_in_turn(fd, bytes, len, kRoomOfAPipe);
    const okm_long again = opened_again(fd, o_wronly, st.rdev);
    if (again < 0) return give_in_turn(fd, bytes, len, kRoomOfATerminal);
    const okm_long r = write_of(static_cast<int>(again), bytes, len);
    sys(nr_close, again);
    return r;
}

}  // namespace okm
