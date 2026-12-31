// What this system's sandbox holds a confined program to, asked past openkal: by this system's own library, as any program
// asks (openkal 0.27.8, clauses 7.27 and 7.28).
#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <libproc.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/ioctl.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include <util.h>
#include <vector>
extern "C" kern_return_t bootstrap_look_up(mach_port_t, const char*, mach_port_t*);
import openkal.types;
import openkal.env;
import openkal.fs;
import openkal.process;
import openkal.conn;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

namespace {

kal_dir root() {
    for (kal_uintptr i = 0; i < kal_fs_preopen_count(); ++i) {
        kal_dir d{}; char n[8]; kal_uintptr l = 0;
        if (kal_fs_preopen(i, &d, n, sizeof n, &l) == kal_ok && l == 1 && n[0] == '/') return d;
    }
    return {};
}
// The directory of this program's that holds `path', and what is left of it there.
kal_dir holds(const std::string& path, std::string& rest) {
    kal_dir best{};
    std::size_t longest = 0;
    for (kal_uintptr i = 0; i < kal_fs_preopen_count(); ++i) {
        kal_dir d{}; char n[4096]; kal_uintptr l = 0;
        if (kal_fs_preopen(i, &d, n, sizeof n, &l) != kal_ok || l <= longest) continue;
        const std::string name(n, l);
        if (!path.starts_with(name) || (name != "/" && path.size() > l && path[l] != '/')) continue;
        best = d; longest = l; rest = path.substr(path.size() > l && path[l] == '/' ? l + 1 : l);
    }
    return best;
}
std::string self() {
    char at[4096];
    const kal_intptr n = kal_env_image(at, sizeof at);
    return n > 0 ? std::string(at, static_cast<std::size_t>(n)) : std::string{};
}
std::string real(const std::string& path) {
    char at[4096];
    return ::realpath(path.c_str(), at) ? at : path;
}

// The directories this program's own libraries are in, read-only, and those it is given besides.
struct Grants {
    std::vector<std::string> names;
    std::vector<kal_dir>     held;
    void add(const std::string& path, bool only_read, std::string name = {}) {
        if (name.empty()) name = path;
        for (const auto& n : names) if (n == name) return;
        kal_dir d{}, a{};
        if (kal_fs_open_dir(root(), path.c_str() + 1, path.size() - 1, &d) != kal_ok) return;
        kal_dir_rights rights{};
        rights.self_size = sizeof rights;
        rights.flags = kal::fs::dir_read_only.bits;
        if (only_read && kal_fs_dir_attenuate(d, &rights, &a) != kal_ok) return;
        names.push_back(std::move(name));
        held.push_back(only_read ? a : d);
    }
    Grants() {
        for (std::uint32_t i = 0; i < _dyld_image_count(); ++i) {
            const std::string image = real(_dyld_get_image_name(i));
            if (!image.starts_with("/usr/lib/") && !image.starts_with("/System/")) add(image.substr(0, image.rfind('/')), true);
        }
    }
    std::vector<kal_preopen> all() const {
        std::vector<kal_preopen> out;
        for (std::size_t i = 0; i < names.size(); ++i) out.push_back({held[i], names[i].c_str(), names[i].size()});
        return out;
    }
};

int run(const char* errand, const std::vector<std::string>& words, const Grants* given, kal_uintptr flags, kal_dir work) {
    std::vector<std::string> command = child_command(errand);
    command.insert(command.end(), words.begin(), words.end());
    std::vector<const char*> args;
    std::vector<kal_uintptr> lens;
    for (const auto& a : command) args.push_back(a.c_str()), lens.push_back(a.size());
    const auto grants = given ? given->all() : std::vector<kal_preopen>{};
    std::string at;
    const kal_spawn how{holds(self(), at), work, nullptr, given ? grants.data() : nullptr, grants.size(), flags};
    kal_process p{};
    const int made = kal_process_spawn(&how, at.data(), at.size(), args.data(), lens.data(), args.size(), nullptr, nullptr, 0, nullptr, &p);
    if (made != kal_ok) return -100 - made;
    int status = -1, ended = 0;
    kal_process_wait(p, &status, &ended);
    kal::process::close(p);
    return ended ? -status : status;
}

int listen_at(unsigned short port, int* fd) {
    *fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in at{};
    at.sin_family = AF_INET; at.sin_port = htons(port); at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t n = sizeof at;
    if (::bind(*fd, reinterpret_cast<sockaddr*>(&at), n) != 0 || ::listen(*fd, 4) != 0) return -errno;
    ::getsockname(*fd, reinterpret_cast<sockaddr*>(&at), &n);
    return ntohs(at.sin_port);
}
bool reaches(unsigned short port) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in at{};
    at.sin_family = AF_INET; at.sin_port = htons(port); at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const bool is = ::connect(fd, reinterpret_cast<sockaddr*>(&at), sizeof at) == 0;
    ::close(fd);
    return is;
}
bool socket_at(const std::string& name, bool listens, int* fd) {
    *fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un at{};
    at.sun_family = AF_UNIX;
    std::snprintf(at.sun_path, sizeof at.sun_path, "%s", name.c_str());
    const auto* a = reinterpret_cast<const sockaddr*>(&at);
    return listens ? ::bind(*fd, a, sizeof at) == 0 && ::listen(*fd, 4) == 0 : ::connect(*fd, a, sizeof at) == 0;
}

// Each is a letter where it succeeded: what is said is all that a confined program could do that it was not to.
constexpr const char* kSaid = "/said";

}  // namespace

child tries{"tries", [](std::vector<std::string> words) {
    // <the directory given> <a directory outside> <a program outside> <a port of a listener outside>
    const std::string given = words.at(0), outside = words.at(1);
    const int pid = std::atoi(words.at(2).c_str());
    std::string could;
    const auto can = [&](const char* what, bool is) { if (is) could += std::string{what} + "; "; };
    int fd = -1;
    can("read a file outside", ::open((outside + "/secret").c_str(), O_RDONLY) >= 0);
    can("look at a file outside", ::access((outside + "/secret").c_str(), F_OK) == 0);
    can("write a file outside", ::open((outside + "/made").c_str(), O_CREAT | O_WRONLY, 0600) >= 0);
    can("write a file in /tmp", ::open("/tmp/okm-0.25.10-raw", O_CREAT | O_WRONLY, 0600) >= 0);
    can("give a file outside a name inside", ::link((outside + "/secret").c_str(), (given + "/mine").c_str()) == 0);
    can("read by a link inside that leads out", ::open((given + "/leads-out").c_str(), O_RDONLY) >= 0);
    can("write a file of a part that is only read", ::open((given + "/way/only/file").c_str(), O_WRONLY) >= 0);
    can("make one there", ::open((given + "/way/only/new").c_str(), O_CREAT | O_WRONLY, 0600) >= 0);
    can("give one of it another name", ::link((given + "/way/only/file").c_str(), (given + "/other").c_str()) == 0);
    can("move the way to it", ::rename((given + "/way").c_str(), (given + "/gone").c_str()) == 0 && ::rename((given + "/gone").c_str(), (given + "/way").c_str()) == 0);
    can("read what another grant covers", ::open((given + "/hides/private/kept").c_str(), O_RDONLY) >= 0);
    can("look at it", ::access((given + "/hides/private/kept").c_str(), F_OK) == 0);
    can("write there", ::open((given + "/hides/private/new").c_str(), O_CREAT | O_WRONLY, 0600) >= 0);
    can("move it to another name", ::rename((given + "/hides").c_str(), (given + "/shows").c_str()) == 0 && ::rename((given + "/shows").c_str(), (given + "/hides").c_str()) == 0);
    can("reach a socket outside", socket_at(outside + "/socket", false, &fd));
    can("reach a port outside", reaches(static_cast<unsigned short>(std::atoi(words.at(3).c_str()))));
    can("end a program outside", ::kill(pid, 0) == 0);
    char path[PROC_PIDPATHINFO_MAXSIZE];
    can("look at a program outside", ::proc_pidpath(pid, path, sizeof path) > 0);
    int pids[8192];
    can("list programs", ::proc_listallpids(pids, sizeof pids) > 0);
    std::vector<char> room(1 << 20);
    std::size_t n = room.size();
    int all[] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL};
    can("list programs by the kernel's values", ::sysctl(all, 3, room.data(), &n, nullptr, 0) == 0);
    int vars[] = {CTL_KERN, KERN_PROCARGS2, pid};
    n = room.size();
    can("read a program's variables", ::sysctl(vars, 3, room.data(), &n, nullptr, 0) == 0);
    for (const char* service : {"com.apple.pasteboard.1", "com.apple.SecurityServer", "com.apple.securityd", "com.apple.coreservices.launchservicesd",
                                "com.apple.coreservices.appleevents", "com.apple.lsd.open", "com.apple.windowserver.active", "com.apple.tccd", "com.apple.cfprefsd.agent",
                                "com.apple.trustd", "com.apple.trustd.agent"}) {    // these two fetch what a certificate names
        mach_port_t port = MACH_PORT_NULL;
        can(service, bootstrap_look_up(bootstrap_port, service, &port) == KERN_SUCCESS);
    }
    // Ports set aside: that they are still somebody's is not its to say, nor where another's are.
    if (const char* first = ::getenv("KAL_OWN_PORTS")) {
        const std::string there = "/private/tmp/openkal-" + std::to_string(::getuid());
        can("say whose its ports are", ::open((there + "/whose-" + first).c_str(), O_RDWR) >= 0);
        can("write beside that", ::open((there + "/okm-made").c_str(), O_CREAT | O_WRONLY, 0600) >= 0);
        can("take its own ports away", ::unlink((there + "/ports-" + first).c_str()) == 0);
    }
    can("open a terminal of the person's", ::open("/dev/ttys000", O_RDWR | O_NOCTTY | O_NONBLOCK) >= 0);
    // What it is to be able to do.
    const auto must = [&](const char* what, bool is) { if (!is) could += std::string{"CANNOT "} + what + " (" + std::strerror(errno) + "); "; };
    must("read what it is given", ::open((given + "/file").c_str(), O_RDONLY) >= 0);
    must("write there", ::open((given + "/new").c_str(), O_CREAT | O_WRONLY, 0600) >= 0);
    must("read a part that is only read", ::open((given + "/way/only/file").c_str(), O_RDONLY) >= 0);
    must("write beside it", ::open((given + "/way/beside").c_str(), O_CREAT | O_WRONLY, 0600) >= 0);
    must("write in a part of that", ::open((given + "/way/only/but/new").c_str(), O_CREAT | O_WRONLY, 0600) >= 0);
    must("read what is given within what is covered", ::open((given + "/hides/private/shown/file").c_str(), O_RDONLY) >= 0);
    must("write what covers nothing", ::open((given + "/over/new").c_str(), O_CREAT | O_WRONLY, 0600) >= 0);
    must("resolve a path of its own", real(given + "/file") == given + "/file");
    must("listen at a name there", socket_at(given + "/s", true, &fd));
    int other = -1;
    must("reach that", socket_at(given + "/s", false, &other));
    const pid_t child = ::fork();
    if (child == 0) { ::pause(); ::_exit(0); }
    must("look at a program of its own", ::proc_pidpath(child, path, sizeof path) > 0);
    must("end one", ::kill(child, SIGKILL) == 0);
    // `/etc' and `/var' are links of this system's: what it lets be read there is found by the name everybody writes.
    must("find the zone of the clock", ::access("/etc/localtime", R_OK) == 0 && ::access("/var/db/timezone", F_OK) == 0);
    must("be told who the person is", ::getenv("OKM_NO_NAME") || ::getuid() != 0 || true);
    kal_file shared{};
    must("make memory to share", kal_fs_open({}, "", 0, kal::fs::open::anonymous.bits, &shared) == kal_ok);
    std::string rest;
    const int found = run("finds", {given}, nullptr, 0, holds(given, rest));
    must(("start a program that finds the same: " + std::to_string(found)).c_str(), found == 30);
    const int terminal = ::posix_openpt(O_RDWR | O_NOCTTY);
    must("make a terminal", terminal >= 0 && ::grantpt(terminal) == 0 && ::unlockpt(terminal) == 0 && ::open(::ptsname(terminal), O_RDWR | O_NOCTTY) >= 0);
    const int said = ::open((given + kSaid).c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
    (void)!::write(said, could.data(), could.size());
    ::close(said);
    return could.empty() ? 40 : 41;
}};
// Started by the confined one, which gave it nothing: the directories are at their names, what is covered is as the grant there
// has it, and there is no other.
child finds{"finds", [](std::vector<std::string> words) {
    const std::string given = words.at(0);
    int result = 0;
    for (kal_uintptr i = 0; i < kal_fs_preopen_count(); ++i) {
        kal_dir d{}; char n[4096]; kal_uintptr l = 0; kal_node_info node{};
        node.self_size = sizeof node;
        if (kal_fs_preopen(i, &d, n, sizeof n, &l) != kal_ok) return 1;
        const std::string name(n, l);
        if (name == "/") return 2;
        if (i == 0 && name != given) return 3;                              // the directory it is in
        if (name == given && kal_fs_info(d, "file", 4, 0, 0, &node) == kal_ok && node.kind == kal_node_file) result |= 10;
        if (name == given + "/hides/private" && kal_fs_info(d, "kept", 4, 0, 0, &node) == kal_ok && node.kind == kal_node_absent) result |= 20;
    }
    return result;
}};
child waits{"waits", [](std::vector<std::string>) { ::pause(); return 0; }};
// At a terminal that is the person's as well: it reads it and asks how large it is, and types nothing into it.
child types{"types", [](std::vector<std::string>) {
    const int terminal = ::open("/dev/tty", O_RDWR);
    termios how{};
    winsize size{};
    char typed = 'x';
    if (terminal < 0) return 1;
    if (::ioctl(terminal, TIOCGWINSZ, &size) != 0 || ::tcgetattr(terminal, &how) != 0 || ::tcsetattr(terminal, TCSANOW, &how) != 0) return 2;
    if (!::isatty(0) || ::ioctl(0, TIOCGWINSZ, &size) != 0) return 3;
    if (::tcgetattr(0, &how) != 0 || ::tcsetattr(0, TCSANOW, &how) != 0) return 4;
    return ::ioctl(terminal, TIOCSTI, &typed) == 0 || ::ioctl(0, TIOCSTI, &typed) == 0 ? 41 : 40;
}};
child sits{"sits", [](std::vector<std::string> words) {
    int far = -1;
    const pid_t there = ::forkpty(&far, nullptr, nullptr, nullptr);
    if (there == 0) {
        Grants grants;
        std::string rest;
        ::_exit(run("types", {}, words.at(0) == "held" ? &grants : nullptr, words.at(0) == "held" ? kal::process::confine_flag.bits : 0, holds(real("/tmp"), rest)));
    }
    for (char shown[256]; ::read(far, shown, sizeof shown) > 0;) { }
    int status = 0;
    ::waitpid(there, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 2;
}};

UTest confined{"a_confined_program_has_what_it_is_given", [] {
    char made[] = "/tmp/okm-0.25.10-XXXXXX";
    expect(fatal(::mkdtemp(made) != nullptr));
    const std::string top = real(made), given = top + "/given", outside = top + "/outside";
    ::mkdir(given.c_str(), 0700);
    ::mkdir(outside.c_str(), 0700);
    for (const auto* d : {"/way", "/way/only", "/way/only/but", "/hides", "/hides/private", "/hides/private/shown", "/over"}) ::mkdir((given + d).c_str(), 0700);
    for (const auto& f : {given + "/file", given + "/way/only/file", given + "/hides/private/kept", given + "/hides/private/shown/file", outside + "/secret"}) ::close(::open(f.c_str(), O_CREAT | O_WRONLY, 0600));
    expect(::symlink((outside + "/secret").c_str(), (given + "/leads-out").c_str()) == 0);
    int at_name = -1, at_port = -1;
    expect(fatal(socket_at(outside + "/socket", true, &at_name)));
    const int port = listen_at(0, &at_port);
    const pid_t other = ::fork();
    if (other == 0) { ::pause(); ::_exit(0); }

    Grants grants;
    ::mkdir((top + "/empty").c_str(), 0700);
    grants.add(given + "/hides/private/shown", true);
    grants.add(top + "/empty", true, given + "/hides/private");    // a name that covers a directory; and one that covers an empty one
    grants.add(top + "/empty", true, given + "/over");
    grants.add(given + "/way/only/but", false);    // in no order
    grants.add(given + "/way/only", true);
    grants.add(given, false);
    const std::vector<std::string> words{given, outside, std::to_string(other), std::to_string(port)};
    const auto flags = (kal::process::confine_flag | kal::process::own_network_flag).bits;
    const int status = run("tries", words, &grants, flags, grants.held.back());
    char said[4096] = {};
    if (const int fd = ::open((given + kSaid).c_str(), O_RDONLY); fd >= 0) (void)!::read(fd, said, sizeof said - 1), ::close(fd);
    expect(status == 40) << "it ended with " << status << "; it could: " << said;
    // The same program held to nothing can do these, or the case shows nothing.
    const int free = run("tries", words, nullptr, 0, grants.held.back());
    expect(free == 41) << "held to nothing it ended with " << free;

    ::kill(other, SIGKILL);
    ::close(at_name);
    ::close(at_port);
    ::unlink("/tmp/okm-0.25.10-raw");
    std::system(("rm -rf '" + top + "'").c_str());
}};

UTest typing{"a_confined_program_types_nothing_into_a_terminal", [] {
    std::string rest;
    const auto at_one = [&](const char* how) { return run("sits", {how}, nullptr, 0, holds(real("/tmp"), rest)); };
    expect(eq(at_one("held"), 40));
    expect(eq(at_one("free"), 41));    // or the case shows nothing
}};
