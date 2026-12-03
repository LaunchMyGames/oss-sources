// SPDX-License-Identifier: MIT
// LaunchMyGames provider-owned shadow guest-copy extension, version 2.
//
// Provider ABI v1 deliberately returns borrowed host spans without exposing a
// retained read lease.  A mutable consumer therefore cannot safely copy from
// such a span after translate_guest returns.  This separate extension keeps
// the complete read operation inside the Wine provider while its own VM lock
// or read lease remains held.  It is append-only and does not change the
// layout or semantics of PMShadowProviderV1.

#ifndef LAUNCHMYGAMES_SHADOW_COPY_V2_H
#define LAUNCHMYGAMES_SHADOW_COPY_V2_H

#include <stdint.h>

#include "launchmygames_shadow_address_v1.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PM_SHADOW_COPY_ABI_VERSION_V2 UINT32_C(0x00020000)
#define PM_SHADOW_COPY_MAX_BYTES_V2 UINT64_C(65536)

typedef uint32_t PMShadowCopyExtensionFlagsV2;
#define PM_SHADOW_COPY_EXTENSION_GUEST_READ_V2 (UINT32_C(1) << 0)
#define PM_SHADOW_COPY_EXTENSION_ALL_OR_NOTHING_V2 (UINT32_C(1) << 1)
#define PM_SHADOW_COPY_EXTENSION_LOGICAL_PAGE_SPLIT_V2 (UINT32_C(1) << 2)
#define PM_SHADOW_COPY_EXTENSION_FLAGS_REQUIRED_V2 \
    (PM_SHADOW_COPY_EXTENSION_GUEST_READ_V2 | \
     PM_SHADOW_COPY_EXTENSION_ALL_OR_NOTHING_V2 | \
     PM_SHADOW_COPY_EXTENSION_LOGICAL_PAGE_SPLIT_V2)

// copy_guest_to_native is synchronous and provider-owned.  On entry,
// *bytes_copied must be zero.  The provider must validate the entire logical
// guest range, expected stable even generation, read permissions, destination
// native range, and every 4 KiB page before modifying the destination.  It
// must keep mapping mutation quiesced for both validation and copying.  On
// success it writes exactly size bytes and sets *bytes_copied to size.  On any
// failure it leaves the destination untouched and *bytes_copied equal to zero.
// Low native destinations and destinations overlapping the reserved shadow
// aperture are always invalid.  Version 2 intentionally exposes no guest
// write operation; writes require rollback, SMC invalidation and mutation
// epochs that are outside this non-activating checkpoint.
typedef struct PMShadowCopyExtensionV2 {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t flags;
    uint32_t reserved;
    uintptr_t provider_v1;
    void *opaque;
    uint64_t max_copy_size;

    PMShadowStatusV1 (PM_SHADOW_CALL_V1 *copy_guest_to_native)(
        void *opaque,
        uint64_t expected_generation,
        uint64_t guest_address,
        uintptr_t native_destination,
        uint64_t size,
        uint64_t *bytes_copied);
} PMShadowCopyExtensionV2;

#ifdef __cplusplus
} // extern "C"
static_assert(sizeof(PMShadowCopyExtensionV2) == 48,
              "LaunchMyGames shadow-copy extension ABI must remain fixed-width");
#else
_Static_assert(sizeof(PMShadowCopyExtensionV2) == 48,
               "LaunchMyGames shadow-copy extension ABI must remain fixed-width");
#endif

#endif // LAUNCHMYGAMES_SHADOW_COPY_V2_H
