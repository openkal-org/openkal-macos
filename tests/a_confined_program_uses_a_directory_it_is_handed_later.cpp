// A REGRESSION TEST: what a confined program is handed while it runs is of use to it as it is to any other (openkal 0.27.8,
// clause 7.27). This system's rules ask at each name who may reach it, and not who opened the directory, so until 0.25.10 a
// directory that came in a message could be named and not looked into.
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>
#include <mach-o/dyld.h>
import openkal.types;
import openkal.conn;
import openkal.env;
import openkal.fs;
import openkal.process;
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
std::string real(const std::string& path) {
    char at[4096];
    return ::realpath(path.c_str(), at) ? at : path;
}
kal_dir opened(const std::string& path, bool only_read) {
    kal_dir d{}, a{};
    if (kal_fs_open_dir(root(), path.c_str() + 1, path.size() - 1, &d) != kal_ok || !only_read) return d;
    kal_dir_rights rights{};
    rights.self_size = sizeof rights;
    rights.flags = kal::fs::dir_read_only.bits;
    return kal_fs_dir_attenuate(d, &rights, &a) == kal_ok ? a : kal_dir{};
}
bool reads(kal_dir d, const char* name) {
    kal_file f{};
    char b[8] = {};
    const bool is = kal::fs::open_file(d, name, std::strlen(name), kal::fs::open::read, &f) == kal_ok && kal_fs_read_at(f, b, 4, 0) == 4 && std::string{b} == "here";
    if (f.h) kal::fs::close(f);
    return is;
}
bool writes(kal_dir d, const char* name) {
    kal_file f{};
    const bool is = kal::fs::open_file(d, name, std::strlen(name), kal::fs::open::write | kal::fs::open::create, &f) == kal_ok;
    if (f.h) kal::fs::close(f);
    return is;
}
void file(const std::string& path) {
    const int fd = ::open(path.c_str(), O_CREAT | O_WRONLY, 0600);
    (void)!::write(fd, "here", 4);
    ::close(fd);
}

constexpr kal_uintptr kShape = kal::conn::messages_with_handles.bits;
bool sends(kal_conn c, std::vector<kal_handle> handles) {
    char bytes[] = "take";
    const kal_message m{sizeof m, bytes, 4, handles.data(), handles.size()};
    kal_uintptr sent = 0;
    return kal_conn_send(c, &m, &sent) == kal_ok;
}
std::vector<kal_handle> takes(kal_conn c) {
    char bytes[16];
    std::vector<kal_handle> out(4);
    kal_message m{sizeof m, bytes, sizeof bytes, out.data(), out.size()};
    out.resize(kal_conn_recv(c, &m) == kal_ok ? m.count : 0);
    return out;
}

}  // namespace

// Its input is a connection; what it is handed: one to write, one to read, the first again, and a connection with one of each.
child uses{"uses", [](std::vector<std::string> words) {
    kal_conn mine{};
    if (kal_conn_adopt(kal_stdin(), kShape, &mine) != kal_ok) return 1;
    const auto got = takes(mine);
    if (got.size() != 3 || got[0].kind != kal::kind::dir) return 2;
    const kal_dir to_write{got[0].h}, to_read{got[1].h};
    if (!reads(to_write, "file")) return 3;
    if (!writes(to_write, "new")) return 4;
    kal_dir beneath{};
    if (kal_fs_open_dir(to_write, "in", 2, &beneath) != kal_ok || !reads(beneath, "file") || !writes(beneath, "new")) return 5;
    if (!reads(to_read, "file")) return 6;
    if (writes(to_read, "new")) return 7;
    // The names of what it was not handed stay where they were, by whatever way.
    if (::open(words.at(0).c_str(), O_RDONLY) >= 0) return 8;
    if (reads(to_write, "../other/file")) return 9;
    // What came over a connection that came with a message is of use as well.
    const kal_conn next{got[2].h};
    const auto more = takes(next);
    if (more.size() != 1) return 10;
    if (!reads(kal_dir{more[0].h}, "file")) return 11;
    return 40;
}};

UTest later{"a_confined_program_uses_a_directory_it_is_handed_later", [] {
    char made[] = "/tmp/okm-later-XXXXXX";
    expect(fatal(::mkdtemp(made) != nullptr));
    const std::string top = real(made);
    for (const auto* d : {"/work", "/write", "/write/in", "/read", "/other", "/third"}) ::mkdir((top + d).c_str(), 0700);
    for (const auto* f : {"/write/file", "/write/in/file", "/read/file", "/other/file", "/third/file"}) file(top + f);

    std::vector<std::string> names{top + "/work"};
    std::vector<kal_dir> dirs{opened(top + "/work", false)};
    for (std::uint32_t i = 0; i < _dyld_image_count(); ++i) {
        const std::string image = real(_dyld_get_image_name(i)), in = image.substr(0, image.rfind('/'));
        if (!image.starts_with("/usr/lib/") && !image.starts_with("/System/")) names.push_back(in), dirs.push_back(opened(in, true));
    }
    std::vector<kal_preopen> grants;
    for (std::size_t i = 0; i < names.size(); ++i) grants.push_back({dirs[i], names[i].c_str(), names[i].size()});
    std::vector<std::string> command = child_command("uses");
    command.push_back(top + "/other/file");
    std::vector<const char*> args;
    std::vector<kal_uintptr> lens;
    for (const auto& a : command) args.push_back(a.c_str()), lens.push_back(a.size());

    kal_conn ours{}, theirs{}, one{}, two{};
    expect(fatal(kal_conn_pair(kShape, &ours, &theirs) == kal_ok && kal_conn_pair(kShape, &one, &two) == kal_ok));
    char at[4096];
    const std::string self(at, static_cast<std::size_t>(kal_env_image(at, sizeof at)));
    const kal_spawn how{root(), dirs[0], nullptr, grants.data(), grants.size(), kal::process::confine_flag.bits};
    const kal_spawn_streams streams{kal::conn::stream_of(theirs), {}, {}};
    kal_process p{};
    expect(fatal(kal_process_spawn(&how, self.c_str() + 1, self.size() - 1, args.data(), lens.data(), args.size(), nullptr, nullptr, 0, &streams, &p) == kal_ok));
    kal::conn::close(theirs);

    expect(sends(ours, {{kal::kind::dir, opened(top + "/write", false).h}, {kal::kind::dir, opened(top + "/read", true).h}, {kal::kind::conn, two.h}}));
    // The kernel names whoever used an end last: the program has it once it took the message.
    ::usleep(100000);
    expect(sends(one, {{kal::kind::dir, opened(top + "/third", true).h}}));
    int status = -1, ended = 0;
    kal_process_wait(p, &status, &ended);
    expect(status == 40 && !ended) << "it ended with " << status;
    kal::process::close(p);
}};
