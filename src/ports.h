// A network of a start's own on this system's one loopback (src/ports.cpp, clause 7.28).
#pragma once
#include "sys.h"
#include "endpoint.h"

namespace okm::ports {

constexpr unsigned kEach = 32;          // how many ports a start has
constexpr char     kOwn[] = "KAL_OWN_PORTS=";

// The ports of one start, in the program that starts it.
struct block {
    unsigned first = 0;
    char     table[64] = {};            // the file that says which port is which; the started programs write it, and no other there
    // kal_ok, or kal_err_again where every block is another start's.
    int  take();
    void belongs_to(okm_long pid);      // until then it is the caller's
};

void directory(char (&out)[64]);        // where these files are

// In a program that was started so. Each is as the kernel's own answer: 0, or the negated reason.
bool     own();                         // whether this program has such a network
unsigned first();
okm_long bind(okm_long fd, ksockaddr_storage& at, okm_u32 len, bool datagram);
okm_long lead(ksockaddr_storage& to, bool datagram);        // where a connect or a message to `to' goes
void     told(ksockaddr_storage& at, bool datagram);        // the port as the programs of the start know it

}  // namespace okm::ports
