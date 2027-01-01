// What one unit of this implementation defines for another: the operations each interface's unit
// implements for one kind of resource, which the general operations of openkal 0.27 --- kal_close,
// kal_stream_of, kal_props, and openkal.conn --- dispatch to. None begins with `kal_', so none is part
// of the surface (clause 9).
#pragma once
#include "sys.h"
#include <openkal.h>

namespace okm {

// THE SHAPE OF A CONNECTION IS IN ITS WORD. A message shape here is a local stream socket that frames what
// it carries (channel.cpp), the same kind of socket a stream shape is, so the socket cannot say which it
// is. The word does: a packed handle holds a descriptor below 65536 plus one in its low half
// (handle.h), so this position is never part of it. Every operation on a connection takes the position off
// before it unpacks the word, and nothing is kept in a table (clause 7.1).
inline constexpr okm_uptr kMessageConn = okm_uptr{1} << 31;
inline bool message_conn(okm_uptr h) { return (h & kMessageConn) != 0; }
inline okm_uptr conn_word(okm_uptr h) { return h & ~kMessageConn; }

// The most directories one start gives, and the most a program takes over (process.cpp, fs.cpp).
inline constexpr kal_uintptr kMaxGrants = 128;

// fs.cpp: the properties of the volume a descriptor is on.
kal_uintptr volume_props_of(int fd);

// net.cpp: a local socket that listens at a name in a directory, or is connected to whoever listens there, as
// a packed word. A connect waits at most `ns' (0: as long as it lasts), and answers kal_err_again after it.
int listen_at(kal_dir base, const char* name, kal_uintptr len, kal_uintptr& out);
int connect_at(kal_dir base, const char* name, kal_uintptr len, okm_u64 ns, kal_uintptr& out);

// event.cpp: a source released completes what is submitted upon it, in every queue. `fd' is a stream's, a
// file's, a connection's or a listener's descriptor; for a program and a directory `word' is the handle.
void event_forget(kal_uintptr kind, kal_uintptr word, int fd);
// A message was received from the connection `fd' (conn.cpp): the queues look at it again.
void event_taken(int fd);

// process.cpp: how a started program ended, where it has (`ended').
int child_outcome(okm_long pid, bool block, int* status, int* terminated, bool& ended);

// process.cpp: while a copy of the program is made the requests to end that were taken over wait, and in the copy
// they are taken over no more. `hold_requests': whether `before' holds what `let_requests' is given.
bool hold_requests(unsigned int& before);
void let_requests(const unsigned int& before);
void forget_requests();

}  // namespace okm

extern "C" {

// fs.cpp
void okm_fs_close_dir(kal_dir d);
void okm_fs_close_file(kal_file f);
kal_stream okm_fs_stream(kal_file f);
// process.cpp
void okm_process_close(kal_process p);
void okm_job_close(kal_job j);
void okm_pipe_close(kal_stream s);
// secret.cpp, datagram.cpp
void okm_secret_close(kal_secret_store s);
void okm_datagram_close(kal_datagram d);
// kal_datagram_recv_from; where `wait' is false, -kal_err_again for what has not arrived
kal_intptr okm_datagram_recv(kal_datagram d, void* buf, kal_uintptr len, kal_endpoint* from, bool wait);

// net.cpp: the stream shape
// The three that connect wait at most `ns' (0: as long as it lasts), and answer kal_err_again after it.
int okm_net_connect(const kal_endpoint* to, okm_u64 ns, kal_conn* out);
int okm_net_listen(const kal_endpoint* local, kal_listener* out);
int okm_net_accept(kal_listener l, kal_conn* out);
int okm_net_listen_at(kal_dir base, const char* name, kal_uintptr len, kal_listener* out);
int okm_net_connect_at(kal_dir base, const char* name, kal_uintptr len, okm_u64 ns, kal_conn* out);
kal_stream okm_net_stream(kal_conn c);
int okm_net_peer(kal_conn c, kal_endpoint* out);
int okm_net_local(kal_conn c, kal_endpoint* out);
int okm_net_listener_local(kal_listener l, kal_endpoint* out);
int okm_net_shutdown(kal_conn c, int direction);
void okm_net_close(kal_conn c);
void okm_net_close_listener(kal_listener l);

// channel.cpp: the message shapes, and the stream with handles. Each takes a word without
// kMessageConn and gives one without it.
int okm_channel_pair(kal_conn* a, kal_conn* b);
int okm_channel_send(kal_conn c, const void* bytes, kal_uintptr len, const kal_handle* handles, kal_uintptr count);
// For the queue (event.cpp), which waits in no call: what it sends and receives with `wait' false, or within a
// `room', is kal_err_again where nothing moves now. The bytes a message is on the socket; what follows the
// first `moved' of them, at most `room' bytes with its descriptors; and what the next message to receive
// is of which `there' bytes have come, 0 where that is to be found out by receiving it.
// What goes with its directories (sandbox.h) is made with the first part, and is the caller's to release.
struct okm_texts { char* at = nullptr; kal_uintptr len = 0; };
void okm_texts_release(okm_texts* with);
kal_uintptr okm_channel_size(kal_uintptr len, kal_uintptr count, const okm_texts& with);
int okm_channel_send_part(kal_conn c, const void* bytes, kal_uintptr len, const kal_handle* handles, kal_uintptr count,
                          okm_texts* with, kal_uintptr room, kal_uintptr* moved);
kal_uintptr okm_channel_next(kal_conn c, kal_uintptr there);
// ONE RECEIVE AT A TIME takes a message of a connection, from its sizes to its last byte: the caller holds the
// turn (without_waiting.h) over okm_channel_next and this.
int okm_channel_receive(kal_conn c, void* bytes, kal_uintptr room, kal_uintptr* len,
                        kal_handle* handles, kal_uintptr slots, kal_uintptr* count);
int okm_channel_limits(kal_uintptr* bytes, kal_uintptr* handles);
int okm_channel_adopt(kal_stream s, kal_conn* out);
int okm_channel_listen_at(kal_dir base, const char* name, kal_uintptr len, kal_listener* out);
int okm_channel_accept(kal_listener l, kal_conn* out);
int okm_channel_connect_at(kal_dir base, const char* name, kal_uintptr len, okm_u64 ns, kal_conn* out);
int okm_stream_send(int fd, const void* bytes, kal_uintptr len, const kal_handle* handles, kal_uintptr count,
                    kal_uintptr room, kal_uintptr* sent);
int okm_stream_receive(int fd, void* bytes, kal_uintptr room, kal_uintptr* got,
                       kal_handle* handles, kal_uintptr slots, kal_uintptr* count, bool wait);
bool okm_is_local_stream(int fd);
kal_uintptr okm_conn_max_handles(void);

// conn.cpp: kal_conn_recv, where `wait' is false kal_err_again for what the peer has not sent; kal_conn_open
// within a bound
int okm_conn_recv(kal_conn c, kal_message* m, bool wait);
int okm_conn_open(kal_uintptr shape, const kal_place* at, okm_u64 ns, kal_conn* out);

// handle.cpp: kal_close of a handle no queue can hold an operation upon, as one just received is; a queue
// performs a receive with its lock held (event.cpp)
void okm_release(kal_handle h);

// Each interface's properties (kal_props).
kal_uintptr okm_random_props(void);
kal_uintptr okm_time_props(void);
kal_uintptr okm_process_props(void);
kal_uintptr okm_task_props(void);
kal_uintptr okm_exec_props(void);
kal_uintptr okm_space_props(void);
kal_uintptr okm_region_props(void);
kal_uintptr okm_prof_props(void);
kal_uintptr okm_debug_props(void);
kal_uintptr okm_datagram_props(void);
kal_uintptr okm_net_props(void);

}
