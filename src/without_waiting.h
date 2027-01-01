// Waiting and transferring apart (openkal 0.27.9, clause 6.6).
//
// SEVERAL CONTEXTS MAY WAIT FOR ONE THING, AND A REPORT OF READINESS IS MADE TO EACH OF THEM. What
// is there is had by one; a transfer that another then begins waits for what comes next, and has no
// bound to wait within. So whoever has a bound waits for the report and then makes a transfer that
// does not wait, and where that finds nothing it waits again for what is left of its bound.
//
// NOTHING OF THE OPEN FILE IS CHANGED. O_NONBLOCK belongs to the open file description, which every
// holder of the descriptor shares, in this program and in others.
#pragma once
#include "sys.h"
#include <openkal/conn.h>

namespace okm {

// The monotonic clock's reading at which a bound of `ns' from now is over; 0 where `ns' states none.
okm_u64 deadline(okm_u64 ns);
// Whether it is over. No bound never is.
bool over(okm_u64 until);

// Waits for a report upon `fd', no later than `until'. kal_ok, kal_err_again where the bound is
// over, or what the kernel said. A report already there is taken though the bound is over.
int await(int fd, short events, okm_u64 until);

// A report was followed by nothing, for the `missed'th time in a row: another context had it, or
// the report promised nothing about this transfer. After a few, a moment passes before the next.
void step_back(unsigned missed, okm_u64 until);

// ONE TRANSFER THAT DOES NOT WAIT: what moved, or the kernel's negated reason, -e_again where
// nothing could move now. A file of a volume is read and written as ever: it waits for no program.
okm_long take_now(int fd, void* buf, okm_uptr len);
okm_long give_now(int fd, const void* bytes, okm_uptr len);

// The next connection at a listener of this module, which does not wait, taken from a word as
// kal_conn_accept takes it (conn.cpp).
int accept_now(kal_listener l, kal_conn* out);

// THIS KERNEL HAS NO TRANSFER THAT DOES NOT WAIT UPON A PIPE, so a context with a bound looks and
// then makes the ordinary call, and the contexts of this program take turns at that. One without a
// bound waits inside the call: it says so, and whoever has a bound leaves what comes to it.
enum class way : unsigned { in = 0, out = 1 };

// For the length of a call that may wait (kal_stream_read, kal_stream_write).
class waiting_inside {
public:
    waiting_inside(okm_long fd, way w);
    ~waiting_inside();
    waiting_inside(const waiting_inside&) = delete;
    waiting_inside& operator=(const waiting_inside&) = delete;
private:
    int fd_;
    way way_;
};

// A turn at a descriptor. `claim' is false where another context has it, or one waits inside a
// call upon it; `claim_alone' is false only where another context has it.
bool claim(int fd, way w);
bool claim_alone(int fd, way w);
void unclaim(int fd, way w);
// In a copy of this program (space.cpp): the contexts that had one, or waited, are not in it.
void forget_turns();

}  // namespace okm
