// Giving a node another name (openkal.fs), and what goes with it.
#include "sys.h"
#include "handle.h"
#include "internal.h"
#include "lent.h"
#include "rights.h"
#include <openkal/fs.h>

namespace {

using okm::rights::last_part;
using okm::rights::refused;
using okm::rights::refused_write;
using okm::rights::wrote;

template <class T> okm_long as(T* p) { return reinterpret_cast<okm_long>(p); }

// --- who may use the file that takes another's name (0.25.9, KAL_RENAME_KEEP_ACCESS) ---------
//
// This kernel records it in four attributes of a node: its owner, its group, the nine bits of its mode and
// a list of others (an access control list). They are read in one call and given in one, by the node's
// name and through no link; who may not read a file may still be asked about, and may own it.

constexpr okm_u32 cmn_objtype = 0x8u, cmn_owner = 0x8000u, cmn_group = 0x10000u, cmn_mode = 0x20000u, cmn_list = 0x400000u;
constexpr okm_long no_follow = 1;            // FSOPT_NOFOLLOW
constexpr okm_u32 regular = 1;               // VREG

// `struct kauth_filesec': a magic number, two identities nobody reads here, the number of entries and their
// flags, and the entries, at most 128 of 24 bytes.
constexpr okm_uptr kListHead = 44, kListMost = kListHead + 128 * 24;

// In the order of the attributes' positions; the list is where its reference says, counted from the reference.
struct access {
    okm_u32 length, type, owner, group, mode;
    int     at;
    okm_u32 n;                               // of the list, 0 for none
    char    rest[kListMost + 64];

    const char* list() const { return reinterpret_cast<const char*>(&at) + at; }
};
static_assert(__builtin_offsetof(access, rest) == 28);

okm_long access_of(const last_part& of, access& out) {
    const okm::attrlist what{ 5, 0, cmn_objtype | cmn_owner | cmn_group | cmn_mode | cmn_list, 0, 0, 0, 0 };
    return okm::sys(okm::nr_getattrlistat, of.dir, as(of.name), as(&what), as(&out), sizeof out, no_follow);
}

// `a' in `from' as `b' in `to' was, where `b' is a file that is there. In one call, so that at no moment has
// the node a part of it; a list the directory gave the new file goes where the old one had none.
okm_long keep_access(const last_part& from, const last_part& to) {
    access had, has;
    if (const okm_long r = access_of(to, had); okm::failed(r)) return r == -okm::e_noent ? 0 : r;
    if (had.type != regular) return 0;
    if (const okm_long r = access_of(from, has); okm::failed(r)) return r;
    // A link that takes a file's name is no file that anybody may use or not.
    if (has.type != regular) return 0;
    if (had.n > kListMost || (had.n != 0 && had.n < kListHead)) return -okm::e_acces;

    struct { okm_u32 word[5]; char list[kListMost]; } give;
    okm::attrlist what{ 5, 0, 0, 0, 0, 0, 0 };
    okm_uptr k = 0;
    if (had.owner != has.owner) { what.common |= cmn_owner; give.word[k++] = had.owner; }
    if (had.group != has.group) { what.common |= cmn_group; give.word[k++] = had.group; }
    what.common |= cmn_mode;
    give.word[k++] = had.mode & 0777u;
    okm_uptr size = k * sizeof(okm_u32);
    if (had.n != 0 || has.n != 0) {
        what.common |= cmn_list;
        const okm_u32 n = had.n != 0 ? had.n : static_cast<okm_u32>(kListHead);
        give.word[k++] = 2 * sizeof(okm_u32);          // right behind the reference
        give.word[k++] = n;
        char* const list = reinterpret_cast<char*>(give.word + k);
        if (had.n != 0) {
            okm::copy(list, had.list(), n);
        } else {                                       // none: a list whose number of entries says so
            constexpr okm_u32 magic = 0x012cc16du, none = ~okm_u32{0};
            okm::fill(list, 0, n);
            okm::copy(list, &magic, sizeof magic);
            okm::copy(list + 36, &none, sizeof none);
        }
        size = k * sizeof(okm_u32) + n;
    }
    return okm::sys(okm::nr_setattrlistat, from.dir, as(from.name), as(&what), as(&give), static_cast<okm_long>(size), no_follow);
}

// A RENAME THAT DOES NOT REPLACE (0.17) is the kernel's own test-and-rename, `renameatx_np' with
// RENAME_EXCL. A format that does not implement the flag answers ENOTSUP, which is a volume that cannot.
int renamed(kal_dir from, const char* a, kal_uintptr alen, kal_dir to, const char* b, kal_uintptr blen, kal_uintptr flags) {
    const okm::directory f(from.h), t2(to.h);
    if (f < 0 || t2 < 0 || !okm::acceptable(a, alen) || !okm::acceptable(b, blen)) return kal_err_invalid;
    const bool alone = flags == KAL_RENAME_NO_REPLACE, keeps = flags == KAL_RENAME_KEEP_ACCESS;
    if (alone && (okm::volume_props_of(t2) & KAL_FS_PROP_RENAME_NO_REPLACE) == 0) return kal_err_not_supported;
    if (keeps && (okm::volume_props_of(t2) & KAL_FS_PROP_RENAME_KEEP_ACCESS) == 0) return kal_err_not_supported;
    okm::terminated ta(a, alen), tb(b, blen);
    if (!ta.ok || !tb.ok) return kal_err_invalid;
    if (refused_write(f) || refused_write(t2)) return kal_err_permission;
    const okm_u32 rf = okm::rights::of(f), rt = okm::rights::of(t2);
    const last_part la(f, rf, ta.buf), lb(t2, rt, tb.buf);
    if (okm::failed(la.dir)) return refused(la.dir, rf);
    if (okm::failed(lb.dir)) return refused(lb.dir, rt);
    if (keeps) if (const okm_long r = keep_access(la, lb); okm::failed(r)) return okm::translate(r);
    const okm_long r = alone ? okm::sys(okm::nr_renameatx_np, la.dir, as(la.name), lb.dir, as(lb.name), okm::rename_excl)
                             : okm::sys(okm::nr_renameat, la.dir, as(la.name), lb.dir, as(lb.name));
    if (alone && r == -okm::e_notsup) return kal_err_not_supported;
    if (okm::failed(r)) return okm::translate(r);
    wrote(f, a, alen);
    wrote(t2, b, blen);
    return kal_ok;
}

}  // namespace

extern "C" {

int kal_fs_rename(kal_dir from, const char* a, kal_uintptr alen,
                  kal_dir to,   const char* b, kal_uintptr blen) {
    return renamed(from, a, alen, to, b, blen, 0);
}

int kal_fs_rename_flags(kal_dir from, const char* a, kal_uintptr alen,
                        kal_dir to,   const char* b, kal_uintptr blen,
                        kal_uintptr flags) {
    if (flags != 0 && flags != KAL_RENAME_NO_REPLACE && flags != KAL_RENAME_KEEP_ACCESS) return kal_err_invalid;
    return renamed(from, a, alen, to, b, blen, flags);
}

}  // extern "C"
