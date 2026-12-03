// SPDX-License-Identifier: MIT
// LaunchMyGames Wine/FEX initial WoW64 dual-view bootstrap ABI, version 1.
//
// This fixed-width descriptor identifies the one frozen, initial-thread
// PEB32/TEB32 snapshot produced before the WoW64 CPU DLL is initialized.
// It is descriptive only: possession of this structure does not authorize
// translated execution, mutable guest memory, or additional threads.

#ifndef LAUNCHMYGAMES_WOW64_BOOTSTRAP_V1_H
#define LAUNCHMYGAMES_WOW64_BOOTSTRAP_V1_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PM_WOW64_BOOTSTRAP_ABI_VERSION_V1 UINT32_C(0x00010000)

typedef uint32_t PMWOW64BootstrapFlagsV1;
#define PM_WOW64_BOOTSTRAP_INITIAL_THREAD_ONLY_V1 (UINT32_C(1) << 0)
#define PM_WOW64_BOOTSTRAP_DUAL_VIEW_CANONICAL_V1 (UINT32_C(1) << 1)
#define PM_WOW64_BOOTSTRAP_WOW64INFO_NATIVE_ONLY_V1 (UINT32_C(1) << 2)

// Native addresses are ARM64 host pointers and must be at or above 4 GiB.
// Guest addresses are x86 logical addresses below 4 GiB.  Guest-host aliases
// are native addresses inside the provider's reserved sparse aperture and are
// included so the consumer can validate the mapping formula without invoking
// Mach-O callbacks from PE code.  `catalog_generation` is published last and
// must be stable, non-zero, and even.  The native WOW64INFO object immediately
// follows native_peb32 and is deliberately not mirrored into guest memory.
typedef struct PMWOW64BootstrapDescriptorV1 {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t flags;
    uint32_t reserved;
    uint64_t catalog_generation;
    uint64_t native_peb32;
    uint64_t guest_peb32;
    uint64_t guest_peb32_host;
    uint64_t native_wow64_information;
    uint64_t native_teb64;
    uint64_t native_teb32;
    uint64_t guest_teb32;
    uint64_t guest_teb32_host;
    uint64_t guest_main_image;
    uint32_t process_id;
    uint32_t thread_id;
    uint32_t peb32_size;
    uint32_t teb32_size;
    uint64_t reserved2[2];
} PMWOW64BootstrapDescriptorV1;

#ifdef __cplusplus
} // extern "C"
static_assert(sizeof(PMWOW64BootstrapDescriptorV1) == 128,
              "LaunchMyGames WoW64 bootstrap ABI must remain fixed-width");
#else
_Static_assert(sizeof(PMWOW64BootstrapDescriptorV1) == 128,
               "LaunchMyGames WoW64 bootstrap ABI must remain fixed-width");
#endif

#endif // LAUNCHMYGAMES_WOW64_BOOTSTRAP_V1_H
