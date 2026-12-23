// A modification time is what it was set to, to the nanosecond, on the volume this runs on (APFS); a directory's
// too, and the access time is left alone. The older call of this system knows microseconds and sets both.
#include <openkal/fs.h>
#include <openkal/types.h>
#include <sys/stat.h>
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

namespace {
constexpr kal_u64 kAt = 1'000'000'000'123'456'789;
constexpr char kFile[] = "okm-nanosecond.tmp", kDir[] = "okm-nanosecond.dir";
constexpr kal_uintptr kFileLen = sizeof kFile - 1, kDirLen = sizeof kDir - 1;

kal_dir here() {
    kal_dir d{}; char name[1]; kal_uintptr len = 0;
    kal_fs_preopen(0, &d, name, 0, &len);
    return d;
}
kal_u64 modified(const char* name, kal_uintptr len) {
    kal_node_info i{}; i.self_size = sizeof i;
    return kal_fs_info(here(), name, len, 0, KAL_INFO_MODIFIED, &i) == kal_ok ? i.modified_ns : 0;
}
}  // namespace

UTest nanosecond{"a_modification_time_is_set_to_the_nanosecond", [] {
    kal_file f{};
    expect(fatal(kal_fs_open(here(), kFile, kFileLen, KAL_OPEN_WRITE | KAL_OPEN_CREATE | KAL_OPEN_TRUNCATE, &f) == kal_ok));
    struct stat before{}, after{};
    ::stat(kFile, &before);
    expect(kal_fs_set_modified(f, kAt) == kal_ok);
    expect(modified(kFile, kFileLen) == kAt) << modified(kFile, kFileLen);
    ::stat(kFile, &after);
    expect(before.st_atimespec.tv_sec == after.st_atimespec.tv_sec && before.st_atimespec.tv_nsec == after.st_atimespec.tv_nsec)
        << "the access time is left alone";
    kal_close(kal_handle{ KAL_KIND_FILE, f.h });
    expect(kal_fs_mkdir(here(), kDir, kDirLen) == kal_ok);
    expect(kal_fs_set_modified_at(here(), kDir, kDirLen, kAt) == kal_ok && modified(kDir, kDirLen) == kAt) << modified(kDir, kDirLen);
    kal_fs_remove(here(), kDir, kDirLen);
    kal_fs_remove(here(), kFile, kFileLen);
}};
