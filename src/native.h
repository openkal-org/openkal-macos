// Whether a program takes a library that is loaded into it beside its own (names/), by how its file begins.
//
// The system's own programs are built for an interface of their own, arm64e, and a loader that is told to bring in a library of the
// ordinary one ENDS THEM. Where the system protects itself it takes that word from them first, and nobody sees this; where its
// protection is off, as on machines that are rented for builds, it does not. So a program of another interface is not told.
#pragma once

namespace okm {

// `head': the first bytes of the file, a kilobyte or as many as it has. What is no program of this system is the caller's to follow.
constexpr bool takes_library(const unsigned char* head, unsigned long n) {
    const auto little = [&](unsigned long at) { return static_cast<unsigned>(head[at]) | static_cast<unsigned>(head[at + 1]) << 8 | static_cast<unsigned>(head[at + 2]) << 16 | static_cast<unsigned>(head[at + 3]) << 24; };
    const auto big    = [&](unsigned long at) { return static_cast<unsigned>(head[at]) << 24 | static_cast<unsigned>(head[at + 1]) << 16 | static_cast<unsigned>(head[at + 2]) << 8 | static_cast<unsigned>(head[at + 3]); };
#if defined(__aarch64__)
    constexpr unsigned mine = 0x0100000c;
#else
    constexpr unsigned mine = 0x01000007;
#endif
    constexpr unsigned of_the_systems_own = 2;    // arm64e, in the low byte of what it is a kind of
    const auto is_mine = [](unsigned type) { return type == mine; };
    const auto is_e    = [](unsigned type, unsigned kind) { return type == 0x0100000c && (kind & 0xff) == of_the_systems_own; };
    if (n < 12) return true;
    if (little(0) == 0xfeedfacf) return is_mine(little(4)) && !is_e(little(4), little(8));
    const bool wide = big(0) == 0xcafebabf;
    if (big(0) != 0xcafebabe && !wide) return true;
    // One file for several processors: a part for each. Another format begins so too, whose count is no number of processors.
    const unsigned long size = wide ? 32 : 20, count = big(4);
    if (count > 32) return true;
    bool there = false;
    for (unsigned long i = 0; i < count && 8 + (i + 1) * size <= n; ++i) {
        const unsigned type = big(8 + i * size), kind = big(12 + i * size);
        if (is_e(type, kind)) return false;
        there = there || is_mine(type);
    }
    return there;
}

// The program a script's first line names, in place; null where the file is no script.
constexpr char* named_by_script(char* head, unsigned long n) {
    if (n < 4 || head[0] != '#' || head[1] != '!') return nullptr;
    unsigned long at = 2;
    while (at < n && (head[at] == ' ' || head[at] == '\t')) ++at;
    char* const program = head + at;
    while (at < n && head[at] != ' ' && head[at] != '\t' && head[at] != '\n' && head[at] != '\r') ++at;
    if (at >= n || head + at == program) return nullptr;
    head[at] = '\0';
    return program;
}

}  // namespace okm
