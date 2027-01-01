// Two contexts make copies of the program at once, and each has the requests to end wait meanwhile (0.25.12). What waits is that context's
// alone: a call of this kernel's that has it wait in every context of the program let each restore what the other had held, and the program
// was never asked again (0.25.13).
#include <csignal>
#include <unistd.h>
#include <sys/wait.h>
import std;
import openkal.types;
import openkal.process;
import openkal.space;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

UTest copies_made_at_once_leave_the_program_to_be_asked{"copies_made_at_once_leave_the_program_to_be_asked", [] {
    const kal_u32* word = kal_process_stop_requested();
    expect(fatal(word != nullptr));
    const auto held = [] { sigset_t now; ::pthread_sigmask(SIG_BLOCK, nullptr, &now); return sigismember(&now, SIGTERM) || sigismember(&now, SIGINT); };
    std::atomic<bool> enough{false};
    std::atomic<int>  found{0};
    // One that makes no copies has nothing held at any time.
    std::jthread stands_by {[&] { while (!enough) if (held()) ++found; }};
    {
        std::vector<std::jthread> copying;
        for (int c = 0; c < 2; ++c)
            copying.emplace_back([] {
                alignas(16) std::byte stack[1 << 15];
                for (int i = 0; i < 200; ++i) {
                    kal_process copy {};
                    expect(fatal(eq(kal_space_start([](void*) { ::_exit(0); }, nullptr, stack + sizeof stack, &copy), kal_ok)));
                    int status = 0;
                    ::waitpid(static_cast<pid_t>(copy.h), &status, 0);
                }
            });
    }
    enough = true;
    stands_by.join();
    expect(eq(found.load(), 0)) << "a context that makes no copies has a request wait";
    expect(!held()) << "nothing is held once the copies are made";
    const kal_u32 had = *word;
    ::kill(::getpid(), SIGINT);
    for (int i = 0; i < 2000 && *word == had; ++i) ::usleep(1000);
    expect(ne(*word, had)) << "the program is asked as before";
}};
