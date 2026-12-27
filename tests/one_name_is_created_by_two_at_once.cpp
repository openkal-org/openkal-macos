// A regression test: a name two create at one moment is created, and both have it.
//
// `openat` with `O_CREAT` answers ENOENT on this system to one of two that create one name together, the directory
// being there: about one open in four on macOS 27.0.1, none when asked again, and none through `open`. Until 0.25.9
// that answer was passed on, and a build that took a lock file beside another ended because "the file does not exist".
#include <atomic>
#include <barrier>
#include <thread>
import openkal.types;
import openkal.fs;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

namespace {

constexpr char kDir[] = "okm-two-at-once.dir";
constexpr char kName[] = "okm-two-at-once.dir/one";
constexpr kal_uintptr kDirLen = sizeof kDir - 1, kNameLen = sizeof kName - 1;

}  // namespace

UTest one_name_is_created_by_two_at_once_test{"one_name_is_created_by_two_at_once", [] {
    const kal_dir here = kal::fs::working();
    const auto how = kal::fs::open::read | kal::fs::open::write | kal::fs::open::create;
    kal_fs_mkdir(here, kDir, kDirLen);
    constexpr int kRounds = 3000;
    std::atomic<int> refused{0}, not_found{0};
    std::barrier start(2, [&]() noexcept { kal_fs_remove(here, kName, kNameLen); });
    const auto creates = [&] {
        for (int i = 0; i < kRounds; ++i) {
            start.arrive_and_wait();
            kal_file f{};
            const int rc = kal_fs_open(here, kName, kNameLen, how.bits, &f);
            if (rc == kal_ok) { kal::fs::close(f); continue; }
            ++refused;
            not_found += rc == kal_err_not_found;
        }
    };
    std::thread one(creates), two(creates);
    one.join();
    two.join();
    expect(refused == 0) << "both have the file: " << refused.load() << " of " << 2 * kRounds << " opens refused, "
                         << not_found.load() << " of them as not found";
    kal_fs_remove(here, kName, kNameLen);

    // A directory that is not there is still said not to be.
    kal_fs_remove(here, kDir, kDirLen);
    kal_file f{};
    expect(kal_fs_open(here, kName, kNameLen, how.bits, &f) == kal_err_not_found) << "in a directory that is gone nothing is created";
}};
