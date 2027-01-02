// Whose process this is (openkal 0.27.5, SPEC.md clause 10.2).
//
// A program written above openkal has a process of its own, and this implementation arranges
// it before the program begins. A program of this system that opens an image has one that is
// that program's: how a signal is treated, the directory it works in, its root and its named
// values are what the program made them, and it changes them when it likes. Such a program
// defines `openkal_process_lent' (process.h), or what it is composed with does for every
// program it is put in; one written above openkal says then that its process is its own by
// `openkal_process_own', which stands over it. Whatever is arranged for a process asks here
// first.
#pragma once
#include "handle.h"
#include "interface.h"

namespace okm {

inline bool lent() { return openkal_process_lent != 0 && openkal_process_own == 0; }

// The named values: those the program was started with, or, in another's process, those that
// program has now (env.cpp).
char** environment();

// Where a program that ends itself was, for whoever keeps its reports (observe.cpp).
void report_abort(const char* msg, okm_uptr len, void* frame);

// For the length of a write, or of a message sent: without the signal this kernel raises where
// nobody reads (lent.cpp).
class quietly {
public:
    explicit quietly(okm_long fd);
    ~quietly();
    quietly(const quietly&) = delete;
    quietly& operator=(const quietly&) = delete;

private:
    static void unmark(okm_long fd, bool a_descriptor_of_ours);
    bool take(okm_long fd, bool a_descriptor_of_ours);

    okm_long fd_;
    bool     marked_ = false;                   // the mark on its description is its own
    int      left_[4] = { -1, -1, -1, -1 };     // descriptions whose mark others left to it
    quietly* next_ = nullptr;
};

// THE TWO DIRECTORIES OF ANOTHER'S PROCESS ARE NAMED AND NOT HELD. The one the program works
// in and its root are what they are whenever a name beneath them is used. A descriptor kept
// of either would go on naming the one the program has left, keep its volume from being
// unmounted, lead past a `chroot', and end when the program closes what it did not open. Two
// words that no descriptor has stand for them.
inline constexpr okm_uptr kWorkingDirectory = kMaxDescriptor + 1, kRootDirectory = kMaxDescriptor + 2;

inline const char* directory_named(okm_uptr h) {
    if (h != kWorkingDirectory && h != kRootDirectory) return nullptr;
    return !lent() ? nullptr : h == kWorkingDirectory ? "." : "/";
}

// Whether a handle is a directory's that is open, or one of the two.
inline bool is_open_directory(okm_uptr h) { return unpack(h) >= 0 || directory_named(h) != nullptr; }

// The descriptor of a directory handle for the length of an operation: the handle's own, or
// one opened for the operation and closed after it. Negative where the handle names none, as
// `unpack' answers.
class directory {
public:
    directory() = default;
    explicit directory(okm_uptr h) { open(h); }
    directory(const directory&) = delete;
    directory& operator=(const directory&) = delete;
    ~directory() { if (opened_) sys(nr_close, fd_); }

    int open(okm_uptr h) {
        fd_ = unpack(h);
        if (const char* name = directory_named(h); name != nullptr) {
            const okm_long r = sys(nr_openat, at_fdcwd, reinterpret_cast<okm_long>(name), o_rdonly | o_directory | o_cloexec, 0);
            opened_ = !failed(r);
            fd_ = opened_ ? static_cast<int>(r) : -1;
        }
        return fd_;
    }
    operator int() const { return fd_; }

private:
    int  fd_ = -1;
    bool opened_ = false;
};

}  // namespace okm
