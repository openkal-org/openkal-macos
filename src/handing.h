// A socket on its way to another program.
//
// THIS KERNEL MAY EMPTY ONE THAT IS CLOSED HERE BEFORE IT WAS RECEIVED THERE. It looks now and then, at the close of any local socket of
// any program, for descriptors that are in messages alone, which nobody can receive any more, and ends those: what was written to them is
// gone, and their receiver finds the end of input. One that somebody is about to receive is among them for a moment. Measured on 15.5, beside
// programs that make and close sockets: of 20,000 that were sent and closed at once 12,343 came empty; of those whose sender closed
// them once they were received, none. So a socket that was sent is closed here when it was received, or a moment later.
//
// WHOEVER RECEIVES IT SAYS SO ON THE SOCKET ITSELF, which both have: a time to linger, of which nothing comes while lingering is off. It is no
// part of the message, so an implementation that does not know of it sends and receives as before; for its sake nothing waits long.
#pragma once

namespace okm::handing {

void goes(int fd);       // it is about to be sent
void stays(int fd);      // and was not
void taken(int fd);      // received here
// In the place of the system's close, for what may be a socket: of one that was sent and not received yet, in its time.
void close(int fd);
// Before this program ends: what it sent is received first, or a moment passes.
void settle();

}  // namespace okm::handing
