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
//
// ONLY WHOEVER OPENED A DIRECTORY VOUCHES FOR IT. A program held off a place can still open the directory there and send it; were
// a program that passes it on to vouch for it, whoever sent it would have the place through that program, which is free to reach
// it. So a directory that came in a message is known here for one, with the text that came with it: that text goes on, signed by
// the system for whoever made it, and none is made here, nor for what is opened beneath it.
namespace vouch {
constexpr okm_uptr kLongest = max_name + 512;
// The text to send with that directory in `out', with its end; its length with that, or 0 where there is none.
okm_uptr text(int fd, bool only_read, char* out, okm_uptr cap);
// The directory `fd' came in a message, with this text or an empty one. Where this program is confined itself, it may use it
// from now on, until it ends.
void came(int fd, const char* text);
// `to' was opened beneath `from', or is the same directory with fewer rights.
void derived(int from, int to);
// The descriptor is being closed.
void forget(int fd);
}  // namespace vouch
}  // namespace okm
