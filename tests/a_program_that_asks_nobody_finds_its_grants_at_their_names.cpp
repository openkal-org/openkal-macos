// The library beside the program (names/): paths and ports as a program was written with, in this system's own calls. The
// library is built by itself: `mcpp build' in names/. Without it the cases are skipped.
#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <mach-o/dyld.h>
#include <netinet/in.h>
#include <spawn.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>
extern char** environ;
import openkal.types;
import openkal.env;
import openkal.fs;
import openkal.process;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;
namespace fs = std::filesystem;

namespace {

kal_dir root() {
    for (kal_uintptr i = 0; i < kal_fs_preopen_count(); ++i) {
        kal_dir d{}; char n[8]; kal_uintptr l = 0;
        if (kal_fs_preopen(i, &d, n, sizeof n, &l) == kal_ok && l == 1 && n[0] == '/') return d;
    }
    return {};
}
std::string self() {
    char at[4096];
    const kal_intptr n = kal_env_image(at, sizeof at);
    return n > 0 ? std::string(at, static_cast<std::size_t>(n)) : std::string{};
}
struct Given { std::string name, place; };

int run(const char* errand, const std::vector<std::string>& words, std::vector<Given> given, kal_uintptr flags) {
    for (std::uint32_t i = 0; i < _dyld_image_count(); ++i) {
        const std::string image = fs::weakly_canonical(_dyld_get_image_name(i)).string();
        if (!image.starts_with("/usr/lib/") && !image.starts_with("/System/")) given.push_back({fs::path{image}.parent_path().string(), fs::path{image}.parent_path().string()});
    }
    std::vector<kal_preopen> grants;
    std::vector<kal_dir> held;
    for (const auto& g : given) {
        kal_dir d{};
        if (kal_fs_open_dir(root(), g.place.c_str() + 1, g.place.size() - 1, &d) == kal_ok) grants.push_back({d, g.name.c_str(), g.name.size()}), held.push_back(d);
    }
    std::vector<std::string> command = child_command(errand);
    command.insert(command.end(), words.begin(), words.end());
    std::vector<const char*> args;
    std::vector<kal_uintptr> lens;
    for (const auto& a : command) args.push_back(a.c_str()), lens.push_back(a.size());
    const std::string mine = "MINE=1";
    const char* env[] = {mine.c_str()};
    const kal_uintptr env_lens[] = {mine.size()};
    const kal_spawn how{root(), grants.front().dir, nullptr, grants.data(), grants.size(), flags};
    const std::string at = self();
    kal_process p{};
    const int made = kal_process_spawn(&how, at.c_str() + 1, at.size() - 1, args.data(), lens.data(), args.size(), env, env_lens, 1, nullptr, &p);
    if (made != kal_ok) return -100 - made;
    int status = -1, ended = 0;
    kal_process_wait(p, &status, &ended);
    kal::process::close(p);
    for (const auto d : held) kal::fs::close(d);
    return ended ? -status : status;
}

// The library, where names/ was built.
fs::path library() {
    std::error_code none;
    for (fs::path at = fs::current_path(); at != at.parent_path(); at = at.parent_path())
        if (fs::is_directory(at / "names/target", none))
            for (const auto& e : fs::recursive_directory_iterator(at / "names/target", none))
                if (e.path().extension() == ".dylib" && e.path().filename().string().contains("openkal-names")) return e.path();
    return {};
}

sockaddr_in loopback(int port) {
    sockaddr_in at{};
    at.sin_len = sizeof at; at.sin_family = AF_INET; at.sin_port = htons(static_cast<unsigned short>(port)); at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return at;
}
int listening(int port, int* got = nullptr) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    auto at = loopback(port);
    socklen_t n = sizeof at;
    if (::bind(fd, reinterpret_cast<sockaddr*>(&at), n) != 0 || ::listen(fd, 4) != 0) { ::close(fd); return -1; }
    if (got) ::getsockname(fd, reinterpret_cast<sockaddr*>(&at), &n), *got = ntohs(at.sin_port);
    return fd;
}
bool reaches(int port) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    const auto at = loopback(port);
    const bool is = ::connect(fd, reinterpret_cast<const sockaddr*>(&at), sizeof at) == 0;
    ::close(fd);
    return is;
}

}  // namespace

// <where what is wrong is written, by its name>
child looks{"looks", [](std::vector<std::string> words) {
    std::string wrong;
    const auto must = [&](const char* what, bool is) { if (!is) wrong += std::string{what} + " (" + std::strerror(errno) + "); "; };
    // In this system's calls and in its library's calls of itself.
    int fd = ::open("/work/file", O_RDONLY);
    must("open", fd >= 0);
    FILE* const f = std::fopen("/tmp/by-fopen", "w");
    must("fopen", f != nullptr);
    if (f) std::fclose(f);
    char pattern[] = "/tmp/made-XXXXXX", directory[] = "/tmp/dir-XXXXXX";
    must("mkstemp", ::mkstemp(pattern) >= 0 && std::string{pattern}.starts_with("/tmp/made-") && ::access(pattern, F_OK) == 0);
    must("mkdtemp", ::mkdtemp(directory) != nullptr && ::access(directory, F_OK) == 0);
    must("fs::exists", fs::exists("/work/file"));
    must("rename", ::rename("/tmp/by-fopen", "/tmp/renamed") == 0 && ::access("/tmp/renamed", F_OK) == 0);
    must("symlink to a name", ::symlink("/work/file", "/tmp/link") == 0 && ::open("/tmp/link", O_RDONLY) >= 0);
    int listed = 0;
    if (DIR* const d = ::opendir("/tmp")) { while (::readdir(d)) ++listed; ::closedir(d); }
    must("opendir", listed >= 5);
    must("chdir and getcwd", ::chdir("/work") == 0 && fs::current_path() == "/work");
    char real[4096] = {};
    must("realpath", ::realpath("/work/./file", real) && std::string{real} == "/work/file");
    must("the words `..'", ::open("/tmp/../work/file", O_RDONLY) >= 0);
    // A program it starts, with no variables of its caller's, has it as well; one that a script's first line names is found.
    char* const none[] = {nullptr};
    const std::string script = "/work/script";
    std::string one = script, two = "word";
    char* argv[] = {one.data(), two.data(), nullptr};
    pid_t pid = 0;
    int status = -1;
    must("a script", ::posix_spawn(&pid, script.c_str(), nullptr, nullptr, argv, none) == 0 && ::waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 43);
    // The system's own programs take no library of an ordinary one: they are started without it, and are not ended by it.
    const auto ends = [&](const char* program, const char* first, const char* second) {
        std::string a = program, b = first, c = second;
        char* words[] = {a.data(), b.data(), c.data(), nullptr};
        int as = -1;
        pid_t one = 0;
        return ::posix_spawn(&one, program, nullptr, nullptr, words, environ) == 0 && ::waitpid(one, &as, 0) == one && WIFEXITED(as) ? WEXITSTATUS(as) : -1;
    };
    must("the system's shell", ends("/bin/sh", "-c", "exit 7") == 7);
    must("a script of the system's shell", ends("/work/shell", "8", "") == 8);
    // One that names itself starts nothing, and whoever started it goes on.
    must("a script that names itself", ends("/work/ring", "", "") != 0);
    // Ports.
    int given = 0;
    const int three = listening(3000);
    must("listen at 3000, which somebody outside has", three >= 0);
    must("reach it", reaches(3000));
    must("listen at any", listening(0, &given) >= 0 && given > 0);
    // The system refuses one port in seven that its rules allow: no program meets such a one.
    bool many = true;
    for (int i = 0; i < 20; ++i) {
        int one = 0;
        many = listening(0, &one) >= 0 && reaches(one) && many;
    }
    must("listen at twenty more, and reach each", many);
    must("reach that", reaches(given));
    int named = 0;
    sockaddr_in at{};
    socklen_t n = sizeof at;
    ::getsockname(three, reinterpret_cast<sockaddr*>(&at), &n);
    named = ntohs(at.sin_port);
    must("be told 3000", named == 3000);
    must("not reach what is listened at outside", !reaches(std::atoi(words.at(0).c_str())));
    const int said = ::open("/tmp/said", O_CREAT | O_WRONLY | O_TRUNC, 0600);
    (void)!::write(said, wrong.data(), wrong.size());
    return wrong.empty() ? 40 : 41;
}};
// What the script's first line names: started without a variable, by a program that was started so. A line has room for one word,
// so the program knows itself by the name it is started under, before anything reads its arguments.
[[gnu::constructor]] void interprets(int argc, char** argv) {
    if (argc < 1 || std::strcmp(argv[0], "/tools/tool") != 0) return;
    ::_exit(::getenv("MINE") == nullptr && ::access("/work/file", F_OK) == 0 && argc == 4 && std::strcmp(argv[1], "one word") == 0
            && std::strcmp(argv[2], "/work/script") == 0 && std::strcmp(argv[3], "word") == 0 ? 43 : 44);
}

// Started from a directory with the library beside it: `looks' is started as a confined program. <what lies at the names> <a port>
child begins{"begins", [](std::vector<std::string> words) {
    const auto flags = (kal::process::confine_flag | kal::process::own_network_flag).bits;
    const auto& top = words.at(0);
    return run("looks", {words.at(1)}, {{"/work", top + "/work"}, {"/tmp", top + "/tmp"}, {"/tools", top + "/bin"}, {"/bin", "/bin"}}, flags);
}};

UTest names{"a_program_that_asks_nobody_finds_its_grants_at_their_names", [] {
    const fs::path built = library();
    if (built.empty()) skip("the library is not built: mcpp build, in names/");
    char made[] = "/tmp/okm-names-XXXXXX";
    expect(fatal(::mkdtemp(made) != nullptr));
    const fs::path top = fs::canonical(made), work = top / "work", tmp = top / "tmp", bin = top / "bin";
    for (const auto& d : {work, tmp, bin}) fs::create_directory(d);
    ::close(::open((work / "file").c_str(), O_CREAT | O_WRONLY, 0600));
    // The first line names a program at a name.
    fs::copy_file(self(), bin / "tool");
    const int script = ::open((work / "script").c_str(), O_CREAT | O_WRONLY, 0700);
    const std::string line = "#!/tools/tool one word\n";
    (void)!::write(script, line.data(), line.size());
    ::close(script);
    const int shell = ::open((work / "shell").c_str(), O_CREAT | O_WRONLY, 0700);
    (void)!::write(shell, "#!/bin/sh\nexit $1\n", 18);
    ::close(shell);
    const int ring = ::open((work / "ring").c_str(), O_CREAT | O_WRONLY, 0700);
    (void)!::write(ring, "#!/work/ring\n", 13);
    ::close(ring);
    int outside = 0;
    const int three = listening(3000), other = listening(0, &outside);

    // A program has the library that is beside its own file, so this one is that program from a place of its own: the cases that
    // run at the same time are in the directory this one is in, and are not to have it.
    const fs::path with = top / "with";
    fs::create_directory(with);
    fs::copy_file(self(), with / "begins");
    fs::create_symlink(built, with / "libopenkal-names.dylib");
    std::vector<std::string> command = child_command("begins");
    command.front() = (with / "begins").string();
    command.insert(command.end(), {top.string(), std::to_string(outside)});
    std::vector<char*> args;
    for (auto& a : command) args.push_back(a.data());
    args.push_back(nullptr);
    pid_t pid = 0;
    int ended = 0;
    expect(fatal(::posix_spawn(&pid, args[0], nullptr, nullptr, args.data(), environ) == 0 && ::waitpid(pid, &ended, 0) == pid));
    const int status = WIFEXITED(ended) ? WEXITSTATUS(ended) : -WTERMSIG(ended);
    char said[4096] = {};
    if (const int fd = ::open((tmp / "said").c_str(), O_RDONLY); fd >= 0) (void)!::read(fd, said, sizeof said - 1), ::close(fd);
    expect(status == 40) << "it ended with " << status << "; wrong: " << said;
    if (three >= 0) ::close(three);
    ::close(other);
    fs::remove_all(top);
}};
