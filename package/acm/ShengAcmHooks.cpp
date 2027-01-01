// SPDX-License-Identifier: BSD-2-Clause-Patent
// Board hooks for MinimalAppleACM deferred OSMetaClass registration.
// The vendored MinimalAppleACMProbe.cpp weak-imports uke_kext_class_begin/end;
// a static Mach-O prelink rejects unresolved weak_imports, so provide strong
// definitions wrapping OSMetaClass::preModLoad/postModLoad (same approach as
// UniXNU-iceland's IcelandAcmHooks.cpp, which renamed the symbols instead).
#include <libkern/c++/OSMetaClass.h>

extern "C" void *uke_kext_class_begin(const char *identifier) {
    return OSMetaClass::preModLoad(identifier);
}

extern "C" OSReturn uke_kext_class_end(void *handle) {
    return OSMetaClass::postModLoad(handle);
}
