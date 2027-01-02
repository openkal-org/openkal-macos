// Which instructions a program may use (openkal 0.27.13, clause 7.33).
//
// THIS SYSTEM NAMES EACH PART OF THE ARCHITECTURE and says of each whether a program may use it (`hw.optional.arm.*'): a
// program that reads a register of the processor's itself is ended. What it says is written into the fields the architecture
// has for it, and where several names are of one field the greatest stands. A name this system does not have yet is a part it
// says nothing of.
//
// NOT SAID HERE: the instructions upon a matrix (SME), whose size is stated by a register of its own and which this system
// lets a program use in a mode it enters; what a program would begin with, without knowing that size, is less than the
// answer promised. And the signing of pointers, which a program of this system's ordinary kind is not given keys for.
#include "sys.h"
#include "internal.h"
#include "interface.h"
#include <openkal/task.h>

#if defined(__aarch64__)
namespace {

enum : unsigned char { pfr0 = 0x20, pfr1 = 0x21, isar0 = 0x30, isar1 = 0x31, isar2 = 0x32, mmfr2 = 0x3a };
struct part { const char* name; unsigned char word, at, value; };
constexpr part kParts[] = {
    { "FEAT_FP16", pfr0, 16, 1 },   { "FEAT_FP16", pfr0, 20, 1 },   { "FEAT_DIT", pfr0, 48, 1 },
    { "FEAT_CSV2", pfr0, 56, 1 },   { "FEAT_CSV3", pfr0, 60, 1 },
    { "FEAT_BTI", pfr1, 0, 1 },     { "FEAT_SSBS", pfr1, 4, 1 },
    { "FEAT_AES", isar0, 4, 1 },    { "FEAT_PMULL", isar0, 4, 2 },  { "FEAT_SHA1", isar0, 8, 1 },
    { "FEAT_SHA256", isar0, 12, 1 },{ "FEAT_SHA512", isar0, 12, 2 },{ "FEAT_CRC32", isar0, 16, 1 },
    { "FEAT_LSE", isar0, 20, 2 },   { "FEAT_RDM", isar0, 28, 1 },   { "FEAT_SHA3", isar0, 32, 1 },
    { "FEAT_DotProd", isar0, 44, 1 },{ "FEAT_FHM", isar0, 48, 1 },  { "FEAT_FlagM", isar0, 52, 1 },
    { "FEAT_FlagM2", isar0, 52, 2 },
    { "FEAT_DPB", isar1, 0, 1 },    { "FEAT_DPB2", isar1, 0, 2 },   { "FEAT_JSCVT", isar1, 12, 1 },
    { "FEAT_FCMA", isar1, 16, 1 },  { "FEAT_LRCPC", isar1, 20, 1 }, { "FEAT_LRCPC2", isar1, 20, 2 },
    { "FEAT_FRINTTS", isar1, 32, 1 },{ "FEAT_SB", isar1, 36, 1 },   { "FEAT_SPECRES", isar1, 40, 1 },
    { "FEAT_BF16", isar1, 44, 1 },  { "FEAT_EBF16", isar1, 44, 2 }, { "FEAT_I8MM", isar1, 52, 1 },
    { "FEAT_WFxT", isar2, 0, 2 },   { "FEAT_RPRES", isar2, 4, 1 },  { "FEAT_HBC", isar2, 20, 1 },
    { "FEAT_CSSC", isar2, 52, 1 },
    { "FEAT_LSE2", mmfr2, 32, 1 },
};

bool may_use(const char* part) {
    char name[48] = "hw.optional.arm.";
    okm_uptr n = 16;
    for (; *part; ++part) name[n++] = *part;
    int value = 0;
    return okm::stated(name, n, value) && value != 0;
}

}  // namespace
#endif

extern "C" int kal_task_instructions(kal_uintptr word, kal_u64* out) {
#if defined(__aarch64__)
    if (!out || word < 0xc020 || word > 0xc03f) return kal_err_invalid;
    // A program runs without privilege, and in 64-bit state alone.
    kal_u64 value = word == (0xc000 | pfr0) ? 0x11 : 0;
    for (const part& p : kParts) {
        if ((0xc000u | p.word) != word || (value >> p.at & 15) >= p.value || !may_use(p.name)) continue;
        value = (value & ~(kal_u64{15} << p.at)) | kal_u64{p.value} << p.at;
    }
    *out = value;
    return kal_ok;
#else
    (void)word; (void)out;
    return kal_err_not_supported;   // this processor answers a program itself
#endif
}
