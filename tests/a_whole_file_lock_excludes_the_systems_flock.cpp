// A lock taken by openkal excludes the programs that lock with `flock', in both
// orders (src/fs.cpp, `kal_fs_lock').
//
// Linux keeps `flock' and the record locks apart, and neither excludes the
// other; openkal-linux therefore takes `flock' as well over the whole file.
// This system keeps one family: a `flock' and an open-file record lock are
// entries of one list of the node and conflict by range and holder alike, so
// the record lock is the whole answer and a range excludes `flock' too. The
// other side of each case is a descriptor of this process opened without
// openkal: both forms are held by the open file description, so one process
// stands for two programs.
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
import openkal.types;
import openkal.fs;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

namespace {

constexpr char kName[] = "okm_whole_file_lock";
constexpr kal_uintptr kNameLen = sizeof kName - 1;

kal_file open_kal() {
    kal_file f{};
    const auto how = kal::fs::open::read | kal::fs::open::write | kal::fs::open::create;
    expect(fatal(kal_fs_open(kal::fs::working(), kName, kNameLen, how.bits, &f) == kal_ok)) << "the file opens";
    return f;
}

// Whether a descriptor of its own, opened without openkal, takes `flock' now.
bool host_flock_taken(int op) {
    const int fd = ::open(kName, O_RDWR);
    expect(fatal(fd >= 0)) << "the system opens the file";
    const bool taken = ::flock(fd, op | LOCK_NB) == 0;
    ::close(fd);
    return taken;
}

}  // namespace

UTest a_whole_file_lock_excludes_the_systems_flock_test{"a_whole_file_lock_excludes_the_systems_flock", [] {
    const kal_file f = open_kal();

    expect(fatal(kal_fs_lock(f, 0, 0, kal::fs::lock::exclusive.bits) == kal_ok)) << "the whole file is locked";
    expect(!host_flock_taken(LOCK_EX)) << "an exclusive whole-file lock excludes an exclusive flock";
    expect(!host_flock_taken(LOCK_SH)) << "and a shared one";
    expect(kal_fs_unlock(f, 0, 0) == kal_ok) << "the lock is released";
    expect(host_flock_taken(LOCK_EX)) << "releasing the whole file admits flock";

    expect(fatal(kal_fs_lock(f, 0, 0, kal::fs::lock::shared.bits) == kal_ok)) << "the whole file is locked shared";
    expect(host_flock_taken(LOCK_SH)) << "a shared whole-file lock admits a shared flock";
    expect(!host_flock_taken(LOCK_EX)) << "and excludes an exclusive one";
    expect(kal_fs_unlock(f, 0, 0) == kal_ok);

    expect(fatal(kal_fs_lock(f, 16, 8, kal::fs::lock::exclusive.bits) == kal_ok)) << "a range is locked";
    expect(!host_flock_taken(LOCK_EX)) << "one family: a range meets the whole file flock locks";
    expect(kal_fs_unlock(f, 16, 8) == kal_ok);

    // The other order: a program holds flock first.
    const int held = ::open(kName, O_RDWR);
    expect(fatal(held >= 0 && ::flock(held, LOCK_EX | LOCK_NB) == 0)) << "the system holds the file by flock";
    expect(kal_fs_lock(f, 0, 0, kal::fs::lock::exclusive.bits) == kal_err_again)
        << "a whole-file lock is refused while another program holds flock";
    ::close(held);
    expect(kal_fs_lock(f, 0, 0, kal::fs::lock::exclusive.bits) == kal_ok) << "taken once the holder ends";

    kal::fs::close(f);
    expect(host_flock_taken(LOCK_EX)) << "closing the file releases the lock";
    expect(kal_fs_remove(kal::fs::working(), kName, kNameLen) == kal_ok);
}};
