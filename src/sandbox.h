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
}  // namespace okm
