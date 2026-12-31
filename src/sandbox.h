// The rules a started program is held to by this system's sandbox: compiled in
// the caller, applied in the duplicate (src/sandbox.cpp).
#pragma once
namespace okm {
class sandbox {
public:
    sandbox() = default;
    sandbox(const sandbox&) = delete;
    sandbox& operator=(const sandbox&) = delete;
    ~sandbox();
    // kal_ok, kal_err_not_supported where this system has no compiler of rules,
    // kal_err_invalid where it refuses these.
    int compile(const char* rules);
    // Called in the duplicate: holds it, and what it becomes, to the rules.
    bool apply();
private:
    void* compiled_ = nullptr;
};

// WHAT A PROGRAM MAY DO BY A DIRECTORY IT IS HANDED LATER. The rules ask at each name beneath a directory whether the program may
// reach that name, whoever opened the directory, so a handle alone is of no use to a confined program. This system lets whoever
// may reach a place vouch for another: a text (an extension of the sandbox) that the other gives to its own rules. The system's
// panel that asks a person for a file does it so. A file needs none: it is not asked about once it is open.
namespace vouch {
constexpr okm_uptr kLongest = max_name + 512;
// Whether the program `pid' may not reach the directory `fd' as the handle would let it.
bool wanted(int pid, int fd, bool only_read);
// The text for that directory in `out', with its end; its length with that, or 0 where there is none.
okm_uptr text(int fd, bool only_read, char* out, okm_uptr cap);
// This program may from now on, until it ends.
void taken(const char* text);
}  // namespace vouch
}  // namespace okm
