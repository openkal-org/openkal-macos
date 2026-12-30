// Grants at the names they were given under, for the programs that take them (src/names.cpp, names/).
#pragma once
#include "sys.h"
#include <openkal/process.h>

namespace okm::names {

constexpr char kInsert[] = "DYLD_INSERT_LIBRARIES=";
constexpr char kNames[]  = "KAL_NAMES=";
constexpr okm_uptr kMost = 32768;

// The library's own name, or null where this program came without one. It stands beside the program's image, or in the
// directory `lib' beside that one's.
const char* library();

// `KAL_NAMES={;<len>,<name>,<len>,<place>}': the grants whose name is another than their place. False where there is none.
bool written(const kal_preopen* grants, const okm_long* fds, kal_uintptr count, char* out, okm_uptr cap);

}  // namespace okm::names
