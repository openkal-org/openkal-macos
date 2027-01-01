// A socket on its way to another program: handing.h says what this is for.
#include "handing.h"
#include "sys.h"
#include "handle.h"
#include <openkal/time.h>

namespace okm::handing {

namespace {

constexpr okm_long so_linger = 0x0080;
constexpr int kOnItsWay = 0x4b4c;                       // no time anybody asks for: lingering is off
constexpr kal_duration kPatience = 20'000'000;          // that a close waits; who receives takes it within a few microseconds
constexpr kal_duration kLongest  = 1'000'000'000;       // that one is kept afterwards, for a receiver that is busy or says nothing
constexpr unsigned kSlots = 64;

struct linger { int on, time; };

bool on_its_way(int fd) {
    linger l{};
    unsigned n = sizeof l;
    return !failed(sys(nr_getsockopt, fd, sol_socket, so_linger, reinterpret_cast<okm_long>(&l), reinterpret_cast<okm_long>(&n)))
        && l.on == 0 && l.time == kOnItsWay;
}
bool says(int fd, int time) {
    linger l{};
    unsigned n = sizeof l;
    if (failed(sys(nr_getsockopt, fd, sol_socket, so_linger, reinterpret_cast<okm_long>(&l), reinterpret_cast<okm_long>(&n))) || l.on != 0) return false;
    l.time = time;
    return !failed(sys(nr_setsockopt, fd, sol_socket, so_linger, reinterpret_cast<okm_long>(&l), sizeof l));
}

// Those that were sent from here, until it is known that they were received: a descriptor and one, and whether nobody here has it any more, which
// leaves it to be closed by whoever comes past. Nothing waits for another context: a slot is somebody's by exchanging its word.
constexpr okm_u64 kClosing = okm_u64{1} << 32, kNumber = kClosing - 1;
struct slot { okm_u64 word; kal_duration until; };
slot     slots[kSlots];
unsigned held = 0;                                       // slots that are not empty, or more
bool     used = false;                                   // one was sent from here

okm_u64 read(const slot& s) { return __atomic_load_n(&s.word, __ATOMIC_ACQUIRE); }
bool takes(slot& s, okm_u64 is) {
    if (!__atomic_compare_exchange_n(&s.word, &is, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return false;
    __atomic_fetch_sub(&held, 1, __ATOMIC_RELAXED);
    return true;
}
bool keeps(okm_u64 word, kal_duration until) {
    __atomic_fetch_add(&held, 1, __ATOMIC_RELAXED);
    for (slot& s : slots) {
        okm_u64 none = 0;
        // What `until' says is read by whoever has the word: it is written before that is seen.
        if (read(s) != 0) continue;
        __atomic_store_n(&s.until, until, __ATOMIC_RELAXED);
        if (__atomic_compare_exchange_n(&s.word, &none, word, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return true;
    }
    __atomic_fetch_sub(&held, 1, __ATOMIC_RELAXED);
    return false;
}
void sweeps() {
    if (__atomic_load_n(&held, __ATOMIC_RELAXED) == 0) return;
    const kal_duration now = kal_time_monotonic();
    for (slot& s : slots) {
        const okm_u64 w = read(s);
        if (w == 0) continue;
        const int fd = static_cast<int>(w & kNumber) - 1;
        const bool closing = (w & kClosing) != 0;
        if (on_its_way(fd) && !(closing && now >= __atomic_load_n(&s.until, __ATOMIC_RELAXED))) continue;
        if (takes(s, w) && closing) sys(nr_close, fd);
    }
}
bool received(int fd, kal_duration within) {
    const kal_duration until = kal_time_monotonic() + within;
    for (unsigned turn = 0; on_its_way(fd); ++turn) {
        if (kal_time_monotonic() >= until) return false;
        if (turn < 64) relax();
        else kal_time_sleep(20'000);
    }
    return true;
}

}  // namespace

void goes(int fd) {
    sweeps();
    if (!says(fd, kOnItsWay)) return;    // no socket
    __atomic_store_n(&used, true, __ATOMIC_RELEASE);
    static_cast<void>(keeps(static_cast<okm_u64>(fd) + 1, 0));
}
void stays(int fd) {
    if (on_its_way(fd)) says(fd, 0);
}
void taken(int fd) {
    if (on_its_way(fd)) says(fd, 0);
}

void close(int fd) {
    if (!__atomic_load_n(&used, __ATOMIC_ACQUIRE)) { sys(nr_close, fd); return; }
    // Its number is another's once it is closed: what is kept of it goes first.
    for (slot& s : slots) if (read(s) == static_cast<okm_u64>(fd) + 1) takes(s, static_cast<okm_u64>(fd) + 1);
    if (!received(fd, kPatience) && keeps((static_cast<okm_u64>(fd) + 1) | kClosing, kal_time_monotonic() + kLongest)) return;
    sys(nr_close, fd);
    sweeps();
}

void settle() {
    if (__atomic_load_n(&held, __ATOMIC_RELAXED) == 0) return;
    const kal_duration until = kal_time_monotonic() + kPatience;
    for (slot& s : slots) {
        const okm_u64 w = read(s);
        const kal_duration now = kal_time_monotonic();
        if (w == 0) continue;
        if (now >= until) return;
        static_cast<void>(received(static_cast<int>(w & kNumber) - 1, until - now));
    }
}

}  // namespace okm::handing
