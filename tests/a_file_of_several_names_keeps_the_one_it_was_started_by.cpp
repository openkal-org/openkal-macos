// A program whose file has several names (hard links) is told the one it was
// started by, for as long as it runs (0.25.4). The kernel's record of a file
// answers the name last looked up, so a program was told another of the names
// once anything had started that one: mcpp starts a link to itself for the steps
// of a build, and recorded the link as its own place.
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

struct ended {
    int         status = -1;
    std::string output;
};

// `program` run as the child case `name` of this suite, in `directory`.
ended run(const std::string& program, const char* name, const std::string& directory) {
    const std::vector<std::string> command = child_command(name);
    std::vector<char*> argv;
    for (const auto& word : command) argv.push_back(const_cast<char*>(word.c_str()));
    argv.push_back(nullptr);
    ended e;
    int pipe[2];
    if (::pipe(pipe) != 0) return e;
    const pid_t child = ::fork();
    if (child == 0) {
        ::dup2(pipe[1], 1);
        ::close(pipe[0]);
        ::close(pipe[1]);
        if (::chdir(directory.c_str()) == 0) ::execv(program.c_str(), argv.data());
        ::_exit(126);
    }
    ::close(pipe[1]);
    char part[512];
    for (ssize_t n; (n = ::read(pipe[0], part, sizeof part)) > 0;) e.output.append(part, static_cast<std::size_t>(n));
    ::close(pipe[0]);
    ::waitpid(child, &e.status, 0);
    return e;
}

}  // namespace

child nothing{"nothing", [](std::vector<std::string>) { return 0; }};

// Its name before and after another name of its file is started.
child before_and_after{"before-and-after", [](std::vector<std::string>) {
    const std::string before = image();
    const auto other = run(before.substr(0, before.rfind('/')) + "/two", "nothing", "/");
    const std::string answer = before + "\n" + image() + "\n";
    const bool written = ::write(1, answer.data(), answer.size()) == static_cast<ssize_t>(answer.size());
    return other.status == 0 && written ? 0 : 1;
}};

UTest a_file_of_several_names_test{"a_file_of_several_names_keeps_the_one_it_was_started_by", [] {
    const std::string own = image();
    std::string directory = own.substr(0, own.rfind('/')) + "/names-XXXXXX";
    expect(fatal(::mkdtemp(directory.data()) != nullptr)) << "a directory beside this program for its other names";
    const std::string one = directory + "/one", two = directory + "/two", link = directory + "/link";
    const bool made = ::link(own.c_str(), one.c_str()) == 0 && ::link(own.c_str(), two.c_str()) == 0
                   && ::symlink("one", link.c_str()) == 0;

    const std::string expected = one + "\n" + one + "\n";
    const auto full = run(one, "before-and-after", "/");
    const auto relative = run("./one", "before-and-after", directory);
    const auto linked = run(link, "before-and-after", "/");
    for (const auto& name : {one, two, link}) ::unlink(name.c_str());
    ::rmdir(directory.c_str());

    expect(fatal(made)) << "two names and a link to the first";
    expect(full.status == 0 && full.output == expected) << "started in full, it is told:\n" << full.output;
    expect(relative.status == 0 && relative.output == expected) << "started from its directory, it is told:\n" << relative.output;
    expect(linked.status == 0 && linked.output == expected) << "started by a link to a name, it is told:\n" << linked.output;
}};
