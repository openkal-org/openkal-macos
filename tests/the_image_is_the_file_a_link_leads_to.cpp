// A program started by a link is told the file the link leads to (0.25.3): what
// lies beside a program is found beside its file, and a runner that is started
// under many names (openkal-image, docs/names.md) tells a name that is a link to
// it from one that is a copy of it by this answer.
#include <climits>
#include <cstdlib>
#include <string>
#include <vector>
#include <sys/wait.h>
#include <unistd.h>
import openkal.types;
import openkal.env;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

namespace {

std::string image() {
    char name[4096];
    const kal_intptr n = kal_env_image(name, sizeof name);
    return n > 0 && n <= static_cast<kal_intptr>(sizeof name) ? std::string(name, static_cast<std::size_t>(n)) : std::string();
}

std::string resolved(const std::string& path) {
    char out[PATH_MAX];
    return ::realpath(path.c_str(), out) ? std::string(out) : std::string();
}

}  // namespace

// What a start of this program by another name is told, on its standard output.
child told{"told", [](std::vector<std::string>) {
    const std::string name = image();
    return ::write(1, name.data(), name.size()) == static_cast<ssize_t>(name.size()) ? 0 : 1;
}};

UTest the_image_is_the_file_a_link_leads_to_test{"the_image_is_the_file_a_link_leads_to", [] {
    const std::string own = image();
    expect(fatal(!own.empty() && own == resolved(own))) << "this program's own file, in full: " << own;

    char directory[] = "/tmp/openkal-image-XXXXXX";
    expect(fatal(::mkdtemp(directory) != nullptr)) << "a directory for the link";
    const std::string link = std::string(directory) + "/another-name";
    expect(fatal(::symlink(own.c_str(), link.c_str()) == 0)) << "the link";

    int pipe[2];
    expect(fatal(::pipe(pipe) == 0)) << "a pipe";
    const std::vector<std::string> command = child_command("told");
    std::vector<char*> argv;
    for (const auto& word : command) argv.push_back(const_cast<char*>(word.c_str()));
    argv.push_back(nullptr);
    const pid_t child = ::fork();
    if (child == 0) {
        ::dup2(pipe[1], 1);
        ::close(pipe[0]);
        ::close(pipe[1]);
        ::execv(link.c_str(), argv.data());
        ::_exit(126);
    }
    ::close(pipe[1]);
    std::string answer;
    char part[512];
    for (ssize_t n; (n = ::read(pipe[0], part, sizeof part)) > 0;) answer.append(part, static_cast<std::size_t>(n));
    ::close(pipe[0]);
    int status = -1;
    ::waitpid(child, &status, 0);
    ::unlink(link.c_str());
    ::rmdir(directory);

    expect(WIFEXITED(status) && WEXITSTATUS(status) == 0) << "the program started by the link ended with " << status;
    expect(answer == own) << "started by " << link << ", it is told " << answer << ", and its file is " << own;
}};
