// A library of this system reached while the program runs.
//
// THROUGH THE LOADER'S OWN `NSAddImage' FAMILY, older than `dlopen' on this
// system and kept by it (port/libSystem.tbd): `dlopen' is a name a C library
// above this implementation may define for itself, and these are not. They are
// referenced weakly: on a system without them no image is found.
#pragma once
extern "C" {
struct mach_header;
const struct mach_header* NSAddImage(const char* image, unsigned options) __attribute__((weak_import));
void* NSLookupSymbolInImage(const struct mach_header* image, const char* name, unsigned options)
    __attribute__((weak_import));
void* NSAddressOfSymbol(void* symbol) __attribute__((weak_import));
}
namespace okm {
// The library at `path', brought in when it is not here yet; null when it cannot be.
inline const mach_header* image(const char* path) {
    if (NSAddImage == nullptr || NSLookupSymbolInImage == nullptr || NSAddressOfSymbol == nullptr) return nullptr;
    return NSAddImage(path, 0x1 /* NSADDIMAGE_OPTION_RETURN_ON_ERROR */);
}
// A name of it, in the object format's spelling; null when it has none.
template <class Function>
Function named(const mach_header* library, const char* name) {
    void* symbol = library == nullptr ? nullptr
                 : NSLookupSymbolInImage(library, name, 0x4 /* NSLOOKUPSYMBOLINIMAGE_OPTION_RETURN_ON_ERROR */);
    return symbol == nullptr ? nullptr : reinterpret_cast<Function>(NSAddressOfSymbol(symbol));
}
}  // namespace okm
