// A DIRECTORY WHOSE CHANGES ARE KEPT APART IS A COPY THAT SHARES WHAT DOES NOT CHANGE (openkal 0.27.4, clause
// 7.30). This kernel clones a directory with everything beneath it (`clonefileat', on the system's own
// format): a file's blocks are shared until one of the two is written. The copy and the directory it was
// made of are then two, so nothing done through the one is seen in the other.
//
// `kept' HOLDS THE COPY, under one name. The first use makes it, in the time its entries take and not its
// contents; a later one finds it as its last holder left it.
//
// ONE AT A TIME is a lock of the copy's directory, taken with the handle (`flock'). Such a lock belongs to the
// directory as it was opened and not to a program, so a handle granted at a start or received in a message
// holds it as well, and the last to be released ends it. A directory opened beneath the handle does not.
#include "sys.h"
#include "handle.h"
#include "internal.h"
#include "rights.h"
#include "lent.h"
#include <openkal/fs.h>

namespace {
constexpr okm_long kExclusive = 2, kAtOnce = 4;   // LOCK_EX, LOCK_NB

okm_long open_directory(int at, const char* name) {
    return okm::sys(okm::nr_openat, at, reinterpret_cast<okm_long>(name), okm::o_rdonly | okm::o_directory | okm::o_cloexec, 0);
}
okm_long lock(okm_long fd, okm_long how) {
    okm_long r;
    do r = okm::sys(okm::nr_flock, fd, how); while (okm::interrupted(r));
    return r;
}
}  // namespace

extern "C" int kal_fs_dir_apart(kal_dir base, kal_dir kept, kal_dir* out) {
    const okm::directory b(base.h), k(kept.h);
    if (b < 0 || k < 0 || out == nullptr) return kal_err_invalid;
    if ((okm::rights::of(k) & okm::rights::read_only) != 0) return kal_err_permission;
    if ((okm::volume_props_of(k) & KAL_FS_PROP_APART) == 0) return kal_err_not_supported;
    static constexpr char name[] = "changes";

    // Two callers at once: the second waits until the first has made the copy.
    const okm_long making = open_directory(k, ".");
    if (okm::failed(making)) return okm::translate(making);
    okm_long r = lock(making, kExclusive);
    okm_long fd = okm::failed(r) ? r : open_directory(k, name);
    if (fd == -okm::e_noent) {
        r = okm::sys(okm::nr_clonefileat, b, reinterpret_cast<okm_long>("."), k, reinterpret_cast<okm_long>(name), 0);
        fd = okm::failed(r) ? r : open_directory(k, name);
    }
    if (!okm::failed(fd)) {
        r = lock(fd, kExclusive | kAtOnce);
        if (okm::failed(r)) { okm::sys(okm::nr_close, fd); fd = r; }
    }
    okm::sys(okm::nr_close, making);
    // Two volumes, or a format that shares nothing, is `not supported'; another
    // holder (EWOULDBLOCK) is `again'.
    if (okm::failed(fd)) return okm::translate(fd);
    if (fd >= okm::kMaxDescriptor) { okm::sys(okm::nr_close, fd); return kal_err_no_memory; }
    *out = kal_dir{ okm::pack(static_cast<int>(fd)) };
    return kal_ok;
}

// A copy keeps no account of what became of it: the caller compares (KAL_FS_PROP_APART_NAMES is not stated).
extern "C" int kal_fs_apart_begin(kal_dir kept, const char* at, kal_uintptr len, kal_uintptr* iter) {
    const okm::directory k(kept.h);
    if (k < 0 || iter == nullptr || (len != 0 && !okm::acceptable(at, len))) return kal_err_invalid;
    return kal_err_not_supported;
}
extern "C" int kal_fs_apart_next(kal_dir, kal_uintptr*, char*, kal_uintptr, kal_uintptr*, int*) { return kal_err_invalid; }
