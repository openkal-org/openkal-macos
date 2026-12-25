// A program that draws and runs threads starts another in this system's
// sandbox, again and again: the start happens, and the started program runs.
//
// WHY THIS PROGRAM AND NOT A SMALL ONE. What a duplicate may call of this
// system's libraries depends on what the original has loaded and which threads
// it runs. With a graphics device and threads that allocate, a duplicate that
// compiled its sandbox's rules was ended by the system before the replacement;
// the small programs of the other tests never were.
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <string>
#include <thread>
#include <vector>
import openkal.types;
import openkal.env;
import openkal.fs;
import openkal.process;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

child started{"started", [](std::vector<std::string>) { return 70; }};

UTest sandboxed_start_beside_a_graphics_device{"a_sandboxed_start_beside_a_graphics_device", [] {
    char self[4096];
    const kal_intptr length = kal_env_image(self, sizeof self - 1);
    if (length <= 0 || self[0] != '/') { fail("the program's own image is named"); return; }
    self[length] = 0;

    kal_dir root{};
    for (kal_uintptr i = 0; i < kal_fs_preopen_count(); ++i) {
        char name[8]; kal_uintptr used = 0;
        if (kal_fs_preopen(i, &root, name, sizeof name, &used) == kal_ok && used == 1 && name[0] == '/') break;
    }

    // The device, where the machine has one; the threads are there either way.
    if (void* metal = ::dlopen("/System/Library/Frameworks/Metal.framework/Metal", RTLD_NOW)) {
        if (auto* create = reinterpret_cast<void* (*)()>(::dlsym(metal, "MTLCreateSystemDefaultDevice")))
            std::printf("  a graphics device: %s\n", create() ? "made" : "none here");
    }
    std::atomic<bool> over{false};
    std::vector<std::thread> threads;
    for (int i = 0; i < 4; ++i)
        threads.emplace_back([&over] {
            while (!over) { void* volatile block = std::malloc(4096); std::free(block); }
        });

    const std::vector<std::string> command = child_command("started");
    std::vector<const char*> args;
    std::vector<kal_uintptr> lens;
    for (const auto& a : command) { args.push_back(a.c_str()); lens.push_back(a.size()); }
    for (int turn = 0; turn < 20; ++turn) {
        const kal_spawn how{ root, root, nullptr, nullptr, 0, kal::process::no_network_flag.bits };
        kal_process process{};
        const int made = kal_process_spawn(&how, self + 1, std::strlen(self + 1), args.data(), lens.data(), args.size(),
                                           nullptr, nullptr, 0, nullptr, &process);
        expect(made == kal_ok) << "start " << turn << " answers " << made;
        if (made != kal_ok) continue;
        int status = -1, ended = 0;
        kal_process_wait(process, &status, &ended);
        kal::process::close(process);
        expect(!ended && status == 70) << "start " << turn << (ended ? " was ended by " : " reports ") << status;
    }
    over = true;
    for (auto& t : threads) t.join();
}};
