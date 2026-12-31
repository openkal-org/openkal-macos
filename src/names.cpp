// A GRANT AT ITS NAME, WHERE THE SYSTEM SHOWS NO DIRECTORY AT ANOTHER (0.25.10, clause 7.27).
//
// A path means one thing to every program of this system. A program that asks openkal finds its
// grants at their names all the same; another opens the path it was written with. Most of those come to
// the kernel through this system's library, whose calls a library beside the program can answer first: it
// is handed the names and the places, and leads each call from the one to the other.
//
// NOTHING IS CLAIMED BY IT, and KAL_SPAWN_GRANT_NAMES stays refused: a program signed so that it takes no
// library finds the path as it is. What holds a program to its grants is the sandbox, which knows nothing of names.
#include "names.h"
#include "internal.h"
#include "native.h"
#include <openkal/env.h>

namespace okm { extern char** g_envp; void ensure_recorded(); }

namespace {

char g_library[okm::max_name + 1];
int  g_looked;      // 0 not yet, 1 being looked for, 2 there is none, 3 there is

bool found(const char* directory, okm_uptr n, const char* rest) {
    char at[okm::max_name + 1];
    const okm_uptr m = okm::length(rest);
    if (n + m > okm::max_name) return false;
    okm::copy(at, directory, n);
    okm::copy(at + n, rest, m + 1);
    okm::kstat64 st{};
    if (okm::failed(okm::sys(okm::nr_fstatat64, okm::at_fdcwd, reinterpret_cast<okm_long>(at), reinterpret_cast<okm_long>(&st), 0))
        || (okm::stat_mode(st) & okm::s_ifmt) != okm::s_ifreg)
        return false;
    // The sandbox's rules are about the file as the kernel names it.
    const okm_long fd = okm::sys(okm::nr_openat, okm::at_fdcwd, reinterpret_cast<okm_long>(at), okm::o_cloexec, 0);
    if (okm::failed(fd)) return false;
    const okm_long r = okm::sys(okm::nr_fcntl, fd, okm::f_getpath, reinterpret_cast<okm_long>(g_library));
    okm::sys(okm::nr_close, fd);
    return !okm::failed(r);
}

char* number(char* o, okm_uptr v) {
    char b[24]; int i = 0;
    do { b[i++] = static_cast<char>('0' + v % 10); v /= 10; } while (v != 0);
    while (i) *o++ = b[--i];
    return o;
}

}  // namespace

namespace okm::names {

const char* library() {
    int state = __atomic_load_n(&g_looked, __ATOMIC_ACQUIRE);
    if (state == 0 && __atomic_compare_exchange_n(&g_looked, &state, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        char image[max_name + 1];
        const kal_intptr n = kal_env_image(image, max_name);
        okm_uptr end = n > 0 && n < static_cast<kal_intptr>(max_name) ? static_cast<okm_uptr>(n) : 0;
        while (end > 0 && image[end - 1] != '/') --end;
        const bool is = end > 0 && (found(image, end, "libopenkal-names.dylib") || found(image, end, "../lib/libopenkal-names.dylib"));
        __atomic_store_n(&g_looked, is ? 3 : 2, __ATOMIC_RELEASE);
        return is ? g_library : nullptr;
    }
    while (state == 1) state = __atomic_load_n(&g_looked, __ATOMIC_ACQUIRE);
    return state == 3 ? g_library : nullptr;
}

is written(const kal_preopen* grants, const okm_long* fds, kal_uintptr count, char* out, okm_uptr cap) {
    char place[max_name + 1];
    okm_uptr n = sizeof kNames - 1;
    copy(out, kNames, n);
    is what = is::nothing;
    for (kal_uintptr i = 0; i < count; ++i) {
        const kal_preopen& g = grants[i];
        if (g.len == 0 || g.name[0] != '/' || failed(sys(nr_fcntl, fds[i], f_getpath, reinterpret_cast<okm_long>(place)))) continue;
        const okm_uptr m = length(place);
        bool same = m == g.len;
        for (okm_uptr k = 0; same && k < m; ++k) same = place[k] == g.name[k];
        if (!same) what = is::elsewhere;
        else if (what == is::nothing) what = is::where_it_lies;
        // One that is where it is said to be is written too: it stands above a wider grant that is not.
        if (n + g.len + m + 48 >= cap) return is::nothing;
        char* o = out + n;
        *o++ = ';'; o = number(o, g.len); *o++ = ',';
        copy(o, g.name, g.len); o += g.len;
        *o++ = ','; o = number(o, m); *o++ = ',';
        copy(o, place, m); o += m;
        n = static_cast<okm_uptr>(o - out);
    }
    out[n] = '\0';
    return what;
}

bool taken_by(okm_long base, const char* path) {
    char head[1024];
    const auto begins = [&](okm_long from, const char* file) -> okm_uptr {
        const okm_long fd = sys(nr_openat, from, reinterpret_cast<okm_long>(file), o_cloexec, 0);
        if (failed(fd)) return 0;    // it is the start's to say what is wrong with it
        const okm_long n = sys(nr_read, fd, reinterpret_cast<okm_long>(head), sizeof head);
        sys(nr_close, fd);
        return failed(n) ? 0 : static_cast<okm_uptr>(n);
    };
    okm_uptr n = begins(base, path);
    if (const char* const program = named_by_script(head, n)) {
        char named[sizeof head];
        copy(named, program, length(program) + 1);
        n = begins(at_fdcwd, named);
    }
    return takes_library(reinterpret_cast<const unsigned char*>(head), n);
}

const char* own(const char* key) {
    ensure_recorded();
    for (char** e = g_envp; e && *e; ++e) {
        okm_uptr i = 0;
        while (key[i] != '\0' && (*e)[i] == key[i]) ++i;
        if (key[i] == '\0') return *e;
    }
    return nullptr;
}

}  // namespace okm::names
