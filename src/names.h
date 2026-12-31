// Grants at the names they were given under, for the programs that take them (src/names.cpp, names/).
#pragma once
#include "sys.h"
#include <openkal/process.h>

namespace okm::names {

constexpr char kInsert[] = "DYLD_INSERT_LIBRARIES=";
constexpr char kNames[]  = "KAL_NAMES=";
constexpr okm_uptr kMost = 65536;

// The library's own name, or null where this program came without one. It stands beside the program's image, or in the
// directory `lib' beside that one's.
const char* library();

// `KAL_NAMES={;<len>,<name>,<len>,<place>}': the grants of a start, and whether one's name is another than its place.
enum class is { nothing, where_it_lies, elsewhere };
is written(const kal_preopen* grants, const okm_long* fds, kal_uintptr count, char* out, okm_uptr cap);

// Whether the program at `path', from the directory `base', takes the library (native.h); of a script, the one its first line names.
bool taken_by(okm_long base, const char* path);

// The variable of this program's own that begins so, or null.
const char* own(const char* key);

}  // namespace okm::names
