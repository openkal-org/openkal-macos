// A REGRESSION TEST: a connection that is sent to another program and closed here at once arrives with what was written to it, also while other
// programs make and close sockets (src/handing.h). Until 0.25.10 more than half of them came empty beside that, and luban's runs lost what a
// host had answered now and then.
#include <atomic>
#include <chrono>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>
#include <openkal/conn.h>
#include <openkal/stream.h>
#include <openkal/types.h>
import mcpplibs.mtest;

using namespace mcpplibs::mtest;
using namespace std::chrono_literals;

namespace {

// Somebody who makes the kernel look for descriptors that nobody can receive any more: it does at the close of any local socket.
struct Others {
    std::atomic<bool>        over{false};
    std::vector<std::thread> threads;
    Others() {
        for (int i = 0; i < 4; ++i) threads.emplace_back([this] { while (!over) if (int p[2]; ::socketpair(AF_UNIX, SOCK_STREAM, 0, p) == 0) ::close(p[0]), ::close(p[1]); });
    }
    ~Others() { over = true; for (auto& t : threads) t.join(); }
};

struct Pair {
    kal_conn one{}, other{};
    explicit Pair(kal_uintptr shape) { expect(fatal(kal_conn_pair(shape, &one, &other) == kal_ok)); }
};
void ends(kal_conn c) { kal_close(kal_handle{KAL_KIND_CONN, c.h}); }

kal_stream stream_of(kal_conn c) { return kal_stream_of(kal_handle{KAL_KIND_CONN, c.h}); }

// One whose shape is a stream travels as its stream.
bool sends(kal_conn way, kal_conn what) {
    char          byte = 1;
    kal_handle    h{KAL_KIND_STREAM, stream_of(what).h};
    kal_message   m{sizeof m, &byte, 1, &h, 1};
    kal_uintptr   sent = 0;
    return kal_conn_send(way, &m, &sent) == kal_ok;
}
kal_handle takes(kal_conn way) {
    char        byte = 0;
    kal_handle  h[4]{};
    kal_message m{sizeof m, &byte, 1, h, 4};
    return kal_conn_recv(way, &m) == kal_ok && m.count == 1 ? h[0] : kal_handle{};
}
bool is_whole(kal_handle h) {
    char said[8] = {};
    return kal_stream_read(kal_stream_of(h), said, 5) == 5 && said[0] == 'h' && said[4] == 'o';
}

constexpr kal_uintptr kMessages = KAL_CONN_MESSAGE | KAL_CONN_HANDLES, kStream = 0;

// How many of `times' came empty to a receiver that takes each after `late'.
int empty(int times, std::chrono::microseconds late) {
    Pair              way{kMessages};
    std::atomic<int>  lost{0};
    std::thread       there{[&] {
        for (int i = 0; i < times; ++i) {
            if (late.count()) std::this_thread::sleep_for(late);
            const kal_handle h = takes(way.other);
            if (h.kind == 0 || !is_whole(h)) ++lost;
            if (h.kind != 0) kal_close(h);
        }
    }};
    for (int i = 0; i < times; ++i) {
        Pair one{kStream};
        expect(fatal(kal_stream_write(stream_of(one.other), "hello", 5) == 5));
        expect(fatal(sends(way.one, one.one)));
        ends(one.one);
        ends(one.other);
    }
    there.join();
    ends(way.one), ends(way.other);
    return lost;
}

}  // namespace

UTest SentAndClosed__ItArrivesWhole{"SentAndClosed.ItArrivesWhole", tag{"conn"}, [] {
    const Others others;
    expect(eq(empty(3000, 0us), 0));
}};

UTest SentAndClosed__AlsoToOneThatIsBusy{"SentAndClosed.AlsoToOneThatIsBusy", tag{"conn"}, [] {
    const Others others;
    expect(eq(empty(20, 30ms), 0));
}};

// What is kept here for the receiver is gone once it has it: whoever is at the other end is told of the end as soon as that one closes.
UTest SentAndClosed__ItsEndIsToldAtOnce{"SentAndClosed.ItsEndIsToldAtOnce", tag{"conn"}, [] {
    Pair way{kMessages};
    for (int i = 0; i < 50; ++i) {
        Pair one{kStream};
        expect(fatal(sends(way.one, one.one)));
        std::thread there{[&] { kal_close(takes(way.other)); }};
        ends(one.one);
        const auto from = std::chrono::steady_clock::now();
        char       none = 0;
        expect(eq(kal_stream_read(stream_of(one.other), &none, 1), kal_intptr{0}));
        expect(std::chrono::steady_clock::now() - from < 15ms);
        there.join();
        ends(one.other);
    }
    ends(way.one), ends(way.other);
}};
