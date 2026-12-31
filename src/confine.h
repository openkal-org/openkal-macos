// The rules this system's sandbox holds a confined program to (src/confine.cpp).
#pragma once
#include "sys.h"
#include <openkal/types.h>
#include <openkal/process.h>

namespace okm {

class rules {
public:
    rules() = default;
    rules(const rules&) = delete;
    rules& operator=(const rules&) = delete;
    ~rules();

    // What one start asks of the rules. `ports' is the first of the ports set aside for it, 0 where it has none.
    struct asked {
        const kal_preopen* given = nullptr;    // the names; the directories themselves, as descriptors, are `grants'
        const okm_long* grants = nullptr;
        const okm_u32*  rights = nullptr;
        kal_uintptr     count = 0;
        const char*     program = nullptr;
        const char*     library = nullptr;     // read and mapped by what it starts (src/names.cpp)
        const char*     table = nullptr;       // written by what it starts (src/ports.cpp)
        bool            confined = false, no_network = false;
        unsigned        ports = 0;
        const okm_long* streams = nullptr;     // the three it is started with, negative where it has none
    };
    // kal_ok, kal_err_no_memory, or what the kernel answers of a grant's name.
    int write(const asked& of);
    const char* text() const { return text_; }

private:
    bool grow(okm_uptr more);
    void put(const char* s);
    void quoted(const char* s);
    void number(unsigned n);
    void beneath(const char* path);          // the filter `(subpath "...")'
    void above(const char* path, const char* before);            // `(literal "...")' for every directory above it
    void confine(const asked& of);
    void parts(const asked& of);
    void only_ports(unsigned first);

    char*    text_ = nullptr;
    okm_uptr room_ = 0, n_ = 0;
    int      wrong_ = kal_ok;
};

}  // namespace okm
