// What openkal-macos 0.25.9 does for openkal 0.27.6, as this kernel does it, beside other programs of it.
//
// A NAME THAT LEADS NOWHERE (clause 7.16) while another thread puts a link in its place again and again, for a file and
// for whoever listens at one; and a pipe in the place of a file, which opening waits for elsewhere.
//
// WHO MAY USE A FILE (KAL_RENAME_KEEP_ACCESS) are its mode's nine bits, its owner and group, and its list of others.
//
// WHETHER A NODE MAY BE WRITTEN (clause 7.11) is its owner's bit of the mode, and all three of a directory's.
//
// A CONNECT WITHIN A BOUND at a listener that takes no more: this kernel refuses such a connector at a name, and
// lets it wait at an address.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/acl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
import openkal.types;
import openkal.conn;
import openkal.event;
import openkal.fs;
import openkal.process;
import openkal.stream;
import openkal.time;
import openkal.timeout;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;
namespace fs = std::filesystem;

namespace {

constexpr kal_u64 kMillisecond = 1000000, kBound = 200 * kMillisecond;

kal_dir root() {
    for (kal_uintptr i = 0; i < kal_fs_preopen_count(); ++i) {
        kal_dir d{}; char n[8]; kal_uintptr l = 0;
        if (kal_fs_preopen(i, &d, n, sizeof n, &l) == kal_ok && l == 1 && n[0] == '/') return d;
    }
    return kal_dir{};
}
struct directory {
    kal_dir d{};
    explicit directory(const fs::path& at) { const auto rest = at.string().substr(1); kal_fs_open_dir(root(), rest.data(), rest.size(), &d); }
    ~directory() { kal::fs::close(d); }
};
// A handle of the same directory, whose names lead nowhere.
struct strict {
    kal_dir d{};
    explicit strict(kal_dir of) {
        kal_dir_rights r{};
        r.self_size = sizeof r;
        r.flags = kal::fs::dir_no_resolve.bits;
        kal_fs_dir_attenuate(of, &r, &d);
    }
    ~strict() { if (d.h != 0) kal::fs::close(d); }
};

std::string text_of(const fs::path& p) { std::ifstream f(p); std::stringstream s; s << f.rdbuf(); return s.str(); }
void put(const fs::path& p, const std::string& text) { std::ofstream(p) << text; }
unsigned mode_of(const fs::path& p) { struct stat st{}; ::stat(p.c_str(), &st); return st.st_mode & 07777; }

struct scratch {
    fs::path at;
    scratch() { char t[] = "/tmp/openkal-0-27-6-XXXXXX"; at = fs::canonical(::mkdtemp(t)); }
    ~scratch() { std::error_code e; fs::remove_all(at, e); }
};

std::string read_all(kal_file f) {
    char b[64];
    const kal_intptr n = kal_stream_read(kal::fs::stream_of(f), b, sizeof b);
    return n < 0 ? "failed" : std::string(b, static_cast<std::size_t>(n));
}
int renamed(kal_dir d, std::string_view a, std::string_view b) {
    return kal_fs_rename_flags(d, a.data(), a.size(), d, b.data(), b.size(), kal::fs::keep_access.bits);
}
kal_place place(kal_dir d, std::string_view name) { return kal_place{ sizeof(kal_place), d, name.data(), name.size(), nullptr }; }
void close(kal_conn c) { if (c.h != 0) kal::conn::close(c); }

// Whether the volume keeps its names in this kernel and its rights with the file (the runner's own does).
bool usual_volume(kal_dir d) { return (kal_fs_props(d) & kal::fs::rename_keep_access.bits) != 0; }

// A listener of the system's own at a path, which takes few and accepts nobody by itself.
int listens(const fs::path& at) {
    const int l = ::socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    std::strncpy(a.sun_path, at.c_str(), sizeof a.sun_path - 1);
    return ::bind(l, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0 && ::listen(l, 1) == 0 ? l : -1;
}

}  // namespace

// Who fetched something for a program closes its directory, as a language's cache does, or everybody's way into it.
UTest a_directory_its_owner_closed_is_the_owners_again{"a_directory_its_owner_closed_is_the_owners_again", [] {
    scratch s;
    const directory d(s.at);
    const auto set = [&](std::string_view name, int writable) { return kal_fs_set_writable_at(d.d, name.data(), name.size(), writable); };
    const auto removed = [&](std::string_view name) { return kal_fs_remove(d.d, name.data(), name.size()); };
    fs::create_directories(s.at / "kept/in");
    put(s.at / "kept/in/file", "x");
    ::chmod((s.at / "kept/in/file").c_str(), 0444);
    ::chmod((s.at / "kept/in").c_str(), 0);
    ::chmod((s.at / "kept").c_str(), 0555);
    expect(eq(set("kept", 1), kal_ok) && eq(set("kept/in", 1), kal_ok));
    expect(eq(mode_of(s.at / "kept"), 0755u) && eq(mode_of(s.at / "kept/in"), 0700u)) << "nobody else gains anything";
    expect(eq(set("kept/in/file", 1), kal_ok) && eq(mode_of(s.at / "kept/in/file"), 0644u));
    ::chmod((s.at / "kept/in/file").c_str(), 0666);
    expect(eq(set("kept/in/file", 0), kal_ok) && eq(mode_of(s.at / "kept/in/file"), 0444u)) << "and nobody writes it then";
    expect(eq(removed("kept/in/file"), kal_ok) && eq(removed("kept/in"), kal_ok) && eq(removed("kept"), kal_ok));
}};

UTest whoever_changes_a_name_meanwhile_leads_nobody_out{"whoever_changes_a_name_meanwhile_leads_nobody_out", [] {
    scratch s;
    fs::create_directories(s.at / "in/dir");
    fs::create_directories(s.at / "out");
    put(s.at / "out/file", "secret");
    put(s.at / "in/dir/file", "plain");
    const directory in{ s.at / "in" };
    const strict d{ in.d };
    expect(fatal(d.d.h != 0)) << "this kernel has a form of opening that follows no link";
    std::atomic<bool> over{ false };
    std::thread other([&] {
        const auto dir = s.at / "in/dir", aside = s.at / "in/aside";
        while (!over) {
            ::rename(dir.c_str(), aside.c_str());
            ::symlink("../out", dir.c_str());
            ::unlink(dir.c_str());
            ::rename(aside.c_str(), dir.c_str());
        }
    });
    int opened = 0, refused = 0, led = 0, wrote_out = 0;
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (std::chrono::steady_clock::now() < until) {
        kal_file f{};
        const int e = kal::fs::open_file(d.d, "dir/file", 8, kal::fs::open::read, &f);
        refused += e == kal_err_permission;
        if (e == kal_ok) { ++opened; led += read_all(f) != "plain"; kal::fs::close(f); }
        kal_fs_mkdir(d.d, "dir/made", 8);
        wrote_out += fs::exists(s.at / "out/made");
        kal_fs_remove(d.d, "dir/made", 8);
    }
    over = true;
    other.join();
    expect(opened > 0 && refused > 0) << opened << " opened, " << refused << " refused: both were met";
    expect(eq(led, 0) && eq(wrote_out, 0));
}};

UTest a_pipe_in_the_place_of_a_file_holds_nobody{"a_pipe_in_the_place_of_a_file_holds_nobody", [] {
    scratch s;
    ::mkfifo((s.at / "pipe").c_str(), 0600);
    put(s.at / "file", "");
    const directory in{ s.at };
    const strict d{ in.d };
    expect(fatal(d.d.h != 0));
    kal_file f{};
    // Each would wait for the pipe's other end for ever.
    expect(eq(kal::fs::open_file(d.d, "pipe", 4, kal::fs::open::read, &f), kal_err_permission));
    expect(eq(kal::fs::open_file(d.d, "pipe", 4, kal::fs::open::write, &f), kal_err_permission));
    expect(eq(kal::fs::open_file(d.d, "pipe", 4, kal::fs::open::write | kal::fs::open::create | kal::fs::open::truncate, &f), kal_err_permission));
    // What is a file is opened as anywhere: it waits, and appends where it is asked to.
    expect(fatal(kal::fs::open_file(d.d, "file", 4, kal::fs::open::write | kal::fs::open::append, &f) == kal_ok));
    const int flags = ::fcntl(static_cast<int>(kal::fs::stream_of(f).h), F_GETFL);
    expect((flags & O_NONBLOCK) == 0 && (flags & O_APPEND) != 0) << flags;
    kal::fs::close(f);
}};

UTest a_listener_is_reached_and_made_through_no_link{"a_listener_is_reached_and_made_through_no_link", [] {
    scratch s;
    fs::create_directories(s.at / "in");
    const int inside = listens(s.at / "in/at"), outside = listens(s.at / "at");
    expect(fatal(inside >= 0 && outside >= 0));
    const directory in{ s.at / "in" };
    const strict d{ in.d };
    if (!(kal_fs_props(in.d) & kal::fs::apart.bits)) { skip("the volume records a change to the second alone"); return; }
    std::atomic<bool> over{ false };
    std::atomic<int> reached_out{ 0 };
    std::thread other([&] {
        const auto at = s.at / "in/at", aside = s.at / "in/aside";
        while (!over) {
            ::rename(at.c_str(), aside.c_str());
            ::symlink("../at", at.c_str());
            ::unlink(at.c_str());
            ::rename(aside.c_str(), at.c_str());
            std::this_thread::sleep_for(std::chrono::microseconds(200));
        }
    });
    // Each listener takes what comes and says which it is.
    const auto answers = [&](int l, char who) {
        return std::thread([&over, l, who] {
            ::fcntl(l, F_SETFL, O_NONBLOCK);
            while (!over) {
                const int c = ::accept(l, nullptr, nullptr);
                if (c < 0) { std::this_thread::sleep_for(std::chrono::microseconds(100)); continue; }
                const int one = 1;
                ::setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
                ::write(c, &who, 1);
                ::close(c);
            }
        });
    };
    std::thread a = answers(inside, 'i'), b = answers(outside, 'o');
    int reached = 0, led = 0;
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    const kal_place at = place(d.d, "at");
    while (std::chrono::steady_clock::now() < until) {
        kal_conn c{};
        if (kal_timeout_conn_open(0, &at, kBound, &c) != kal_ok) continue;
        char who = 0;
        if (kal_stream_read(kal::conn::stream_of(c), &who, 1) == 1) { ++reached; led += who != 'i'; }
        close(c);
    }
    over = true;
    for (std::thread* t : { &other, &a, &b }) t->join();
    expect(reached > 0) << "whoever listens at the name is reached";
    expect(eq(led, 0)) << "of " << reached;

    // A listener is made at the name and not where a link leads that has it.
    fs::create_symlink("../made", s.at / "in/link");
    kal_listener l{};
    const kal_place through = place(d.d, "link"), made = place(d.d, "mine");
    expect(kal_conn_listen(0, &through, &l) != kal_ok && !fs::exists(fs::symlink_status(s.at / "made")));
    expect(fatal(kal_conn_listen(0, &made, &l) == kal_ok));
    expect(fs::is_socket(s.at / "in/mine"));
    kal_conn c{};
    expect(eq(kal_conn_open(0, &made, &c), kal_ok));
    close(c);
    kal_listener second{};
    expect(eq(kal_conn_listen(0, &made, &second), kal_err_exists));
    kal_close(kal_handle{ kal::kind::listener, l.h });
    int others = 0;
    for (const auto& e : fs::directory_iterator(s.at / "in")) others += e.path().filename().string().starts_with(".openkal-");
    expect(eq(others, 0)) << "no name but the listener's is left";
    ::close(inside);
    ::close(outside);
}};

UTest no_program_is_started_where_no_name_may_lead{"no_program_is_started_where_no_name_may_lead", [] {
    scratch s;
    fs::copy_file("/bin/echo", s.at / "runs");
    const directory in{ s.at };
    const strict d{ in.d };
    const kal_spawn how{ d.d, d.d, nullptr, nullptr, 0, 0 };
    const char* argv[1] = { "x" };
    const kal_uintptr len[1] = { 1 };
    kal_process p{};
    // This kernel starts a program by its name and follows a link that has it.
    expect(eq(kal_process_spawn(&how, "runs", 4, argv, len, 1, nullptr, nullptr, 0, nullptr, &p), kal_err_not_supported));
}};

UTest who_may_use_a_file_goes_to_the_one_that_replaces_it{"who_may_use_a_file_goes_to_the_one_that_replaces_it", [] {
    scratch s;
    const directory in{ s.at };
    if (!usual_volume(in.d)) { skip("the volume of /tmp records no rights"); return; }
    for (const unsigned mode : { 0600u, 0400u, 0755u, 0640u, 0000u }) {
        put(s.at / "old", "old");
        put(s.at / "new", "new");
        ::chmod((s.at / "old").c_str(), mode);
        ::chmod((s.at / "new").c_str(), 0666);
        expect(eq(renamed(in.d, "new", "old"), kal_ok)) << std::format("{:o}", mode);
        expect(eq(mode_of(s.at / "old"), mode)) << std::format("{:o}", mode);
        fs::remove(s.at / "old");
    }
    // The bits that make a program another person's are of the old content.
    put(s.at / "old", "old");
    put(s.at / "new", "new");
    ::chmod((s.at / "old").c_str(), 04755);
    expect(eq(renamed(in.d, "new", "old"), kal_ok) && eq(mode_of(s.at / "old"), 0755u));
    // A link that is replaced is no file: nothing is carried, and what it leads to is as it was.
    fs::create_symlink("old", s.at / "link");
    put(s.at / "new", "newer");
    ::chmod((s.at / "new").c_str(), 0600);
    expect(eq(renamed(in.d, "new", "link"), kal_ok) && eq(mode_of(s.at / "link"), 0600u) && eq(text_of(s.at / "old"), "new"));
}};

UTest the_list_of_others_goes_with_it{"the_list_of_others_goes_with_it", [] {
    scratch s;
    const directory in{ s.at };
    if (!usual_volume(in.d)) { skip("the volume of /tmp records no rights"); return; }
    const auto list_of = [](const fs::path& p) {
        acl_t a = ::acl_get_file(p.c_str(), ACL_TYPE_EXTENDED);
        if (a == nullptr) return std::string{};
        char* t = ::acl_to_text(a, nullptr);
        const std::string text = t ? t : "";
        ::acl_free(t);
        ::acl_free(a);
        return text;
    };
    const auto give = [](const fs::path& p, const char* entry) { return std::system(("/bin/chmod +a '" + std::string(entry) + "' '" + p.string() + "'").c_str()) == 0; };
    put(s.at / "old", "old");
    put(s.at / "new", "new");
    ::chmod((s.at / "old").c_str(), 0600);
    expect(fatal(give(s.at / "old", "everyone deny write") && give(s.at / "old", "nobody allow read")));
    const std::string had = list_of(s.at / "old");
    expect(fatal(had.find("deny") != std::string::npos)) << had;
    expect(eq(renamed(in.d, "new", "old"), kal_ok));
    expect(eq(list_of(s.at / "old"), had) && eq(mode_of(s.at / "old"), 0600u) && eq(text_of(s.at / "old"), "new"));
    // And one the new file has goes, where the old one had none.
    put(s.at / "plain", "plain");
    put(s.at / "new", "new");
    expect(fatal(give(s.at / "new", "everyone allow read")));
    expect(eq(renamed(in.d, "new", "plain"), kal_ok));
    expect(eq(list_of(s.at / "plain"), std::string{}));
}};

UTest a_watch_tells_of_names_and_holds_nothing{"a_watch_tells_of_names_and_holds_nothing", [] {
    scratch s;
    fs::create_directories(s.at / "in");
    const auto held = [] { int n = 0; for (int fd = 0; fd < 256; ++fd) n += ::fcntl(fd, F_GETFD) >= 0; return n; };
    kal_event q{};
    expect(fatal(kal_event_open(&q) == kal_ok));
    const auto waits = [&](kal_u64 ns) {
        kal_completion c = kal::event::blank();
        const kal_intptr n = kal_event_wait(q, &c, 1, ns);
        return n == 1 ? static_cast<long>(c.result) : 1L;   // 1: none came
    };
    {
        const directory in{ s.at / "in" };
        const int before = held();
        // By a program that knows nothing of this one, in the ways a name changes.
        expect(eq(kal_event_watch(q, in.d, 1), kal_ok));
        expect(eq(waits(50 * kMillisecond), 1L)) << "nothing has changed";
        put(s.at / "in/a", "a");
        expect(eq(waits(4000 * kMillisecond), 0L)) << "a name made";
        expect(eq(kal_event_watch(q, in.d, 1), kal_ok));
        put(s.at / "b", "b");
        fs::rename(s.at / "b", s.at / "in/a");
        expect(eq(waits(4000 * kMillisecond), 0L)) << "a name that came to name another file";
        expect(eq(kal_event_watch(q, in.d, 1), kal_ok));
        fs::remove(s.at / "in/a");
        expect(eq(waits(4000 * kMillisecond), 0L)) << "a name removed";
        expect(eq(kal_event_watch(q, in.d, 1), kal_ok));
        fs::create_directory(s.at / "in/d");
        expect(eq(waits(4000 * kMillisecond), 0L)) << "a directory made";
        fs::remove(s.at / "in/d");
        expect(eq(kal_event_watch(q, in.d, 1), kal_ok));
        fs::remove(s.at / "in");
        expect(eq(waits(4000 * kMillisecond), 0L)) << "the directory itself removed";
        expect(eq(held(), before)) << "no descriptor is left of a watch that completed";
    }
    fs::create_directories(s.at / "in");
    const directory in{ s.at / "in" };
    const int before = held();
    for (kal_u64 i = 0; i < 3; ++i) { kal_event_watch(q, in.d, i); kal_event_cancel(q, i); }
    kal_event_watch(q, in.d, 9);
    kal::event::close(q);
    expect(eq(held(), before - 1)) << "nor of one that was cancelled, or whose queue was closed";
}};

UTest a_connect_waits_for_the_bound_and_no_longer{"a_connect_waits_for_the_bound_and_no_longer", [] {
    scratch s;
    const directory in{ s.at };
    const int l = listens(s.at / "at");
    expect(fatal(l >= 0));
    const kal_place at = place(in.d, "at");
    std::vector<kal_conn> waiting;
    const auto fill = [&](const kal_place& p) {
        int e = kal_ok;
        kal_u64 took = 0;
        while (e == kal_ok && waiting.size() < 64) {
            kal_conn c{};
            const kal_u64 t0 = kal_time_monotonic();
            e = kal_timeout_conn_open(0, &p, kBound, &c);
            took = kal_time_monotonic() - t0;
            if (e == kal_ok) waiting.push_back(c);
        }
        expect(eq(e, kal_err_again)) << "one more than it takes, of " << waiting.size();
        expect(took >= kBound / 2 && took < 20 * kBound) << took;
    };
    fill(at);
    // One that waits is connected once there is room.
    std::thread accepts([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        for (std::size_t i = 0; i < waiting.size(); ++i) ::close(::accept(l, nullptr, nullptr));
    });
    kal_conn c{};
    expect(eq(kal_timeout_conn_open(0, &at, 10000 * kMillisecond, &c), kal_ok)) << "within its bound";
    accepts.join();
    close(c);
    for (const kal_conn w : waiting) close(w);
    waiting.clear();
    ::close(l);
    // A name a listener left behind has nobody, and is not waited at.
    const kal_u64 t0 = kal_time_monotonic();
    expect(eq(kal_timeout_conn_open(0, &at, 10000 * kMillisecond, &c), kal_err_not_found));
    expect(kal_time_monotonic() - t0 < 5000 * kMillisecond);

    // At an address: the kernel lets a connector wait, and its own bound is minutes.
    const int t = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t n = sizeof a;
    expect(fatal(::bind(t, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0 && ::listen(t, 1) == 0 && ::getsockname(t, reinterpret_cast<sockaddr*>(&a), &n) == 0));
    kal_endpoint to{};
    to.addr[0] = 127; to.addr[3] = 1; to.addr_len = 4; to.port = ntohs(a.sin_port);
    const kal_place there{ sizeof(kal_place), kal_dir{}, nullptr, 0, &to };
    expect(fatal(kal_timeout_conn_open(0, &there, kBound, &c) == kal_ok));
    // The connection is one that waits, as any other's.
    expect((::fcntl(static_cast<int>(kal::conn::stream_of(c).h), F_GETFL) & O_NONBLOCK) == 0);
    close(c);
    fill(there);
    for (const kal_conn w : waiting) close(w);
    ::close(t);
    expect(eq(kal_timeout_conn_open(0, &there, kBound, &c), kal_err_not_found)) << "nobody listens at the address any more";
}};

// That names outlast the loss of power is seen where the power is taken, in a machine (luban's tests/nets). Here: what is
// claimed is done, of a directory that is empty, of one whose name was changed, and beneath a handle with less; and one
// that may not be read is refused and not passed over.
UTest the_names_of_a_directory_are_committed{"the_names_of_a_directory_are_committed", [] {
    scratch s;
    fs::create_directories(s.at / "in/deep");
    const directory d{ s.at / "in" }, deep{ s.at / "in/deep" };
    if (!(kal_fs_props(d.d) & kal::fs::durable_names.bits)) { skip("this volume does not say that its names last"); return; }
    expect(eq(kal_fs_flush_dir(deep.d), kal_ok));
    put(s.at / "in/a", "a");
    fs::rename(s.at / "in/a", s.at / "in/b");
    expect(eq(kal_fs_flush_dir(d.d), kal_ok));
    kal_dir less{};
    kal_dir_rights rights{};
    rights.self_size = sizeof rights;
    rights.flags     = kal::fs::dir_read_only.bits;
    expect(fatal(kal_fs_dir_attenuate(d.d, &rights, &less) == kal_ok));
    expect(eq(kal_fs_flush_dir(less), kal_ok)) << "it changes nothing";
    kal::fs::close(less);
    expect(eq(kal_fs_flush_dir(kal_dir{}), kal_err_invalid));
}};
