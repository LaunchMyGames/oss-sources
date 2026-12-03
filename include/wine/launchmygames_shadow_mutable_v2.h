// SPDX-License-Identifier: MIT
// LaunchMyGames append-only mutable shadow-provider extension, version 2.
//
// PMShadowProviderV1 is frozen at 128 bytes and cannot safely retain translated
// host spans because it has no read-lease callbacks.  This separate table adds
// the missing lifetime contract without changing the V1 layout.  It is native
// host ABI only: PE/ARM64EC code transfers its address through a Unix-call
// bridge and must never branch to these Mach-O callback addresses directly.

#ifndef LAUNCHMYGAMES_SHADOW_MUTABLE_V2_H
#define LAUNCHMYGAMES_SHADOW_MUTABLE_V2_H

#include "launchmygames_shadow_address_v1.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PM_SHADOW_MUTABLE_ABI_VERSION_V2 UINT32_C(0x00020000)

typedef uint32_t PMShadowMutableExtensionFlagsV2;
#define PM_SHADOW_MUTABLE_QUIESCED_EPOCHS_V2 (UINT32_C(1) << 0)
#define PM_SHADOW_MUTABLE_SCOPED_READ_LEASES_V2 (UINT32_C(1) << 1)
#define PM_SHADOW_MUTABLE_MAPPING_OPERATIONS_V2 (UINT32_C(1) << 2)
#define PM_SHADOW_MUTABLE_GENERATION_VALIDATION_V2 (UINT32_C(1) << 3)
#define PM_SHADOW_MUTABLE_EXTENSION_FLAGS_REQUIRED_V2 \
    (PM_SHADOW_MUTABLE_QUIESCED_EPOCHS_V2 | \
     PM_SHADOW_MUTABLE_SCOPED_READ_LEASES_V2 | \
     PM_SHADOW_MUTABLE_MAPPING_OPERATIONS_V2 | \
     PM_SHADOW_MUTABLE_GENERATION_VALIDATION_V2)

// A successful read acquisition returns a unique non-zero opaque token and
// the exact non-zero even generation protected by that lease.  The caller must
// retain the lease while it translates or touches any returned host span and
// release it exactly once with the same generation.  begin_update blocks new
// acquisitions, drains every earlier lease, and publishes expected+1 (odd)
// before returning.  end_update drains in-flight mutations and publishes the
// next even generation.  A caller must not begin an update while it holds a
// read lease because the provider is required to wait for that lease.
//
// The thread that acquires a read lease must release it; tokens are not
// transferable between pthreads.  The provider must issue a unique read token
// for every successful process-lifetime acquisition and must never recycle a
// released token.  A failed callback leaves all outputs and V1 generation
// unchanged.
//
// This table deliberately does not duplicate begin_update, end_update, map,
// protect, unmap, invalidate, or generation.  Consumers bind provider_v1 by
// address and require opaque to equal provider_v1->opaque at admission, then
// invoke those V1 callbacks for mutations.  The thread that successfully
// begins an update owns its update token and must perform every mutation and
// end_update on that same pthread.  Update tokens
// are process-lifetime unique and cannot be recycled.  Each V1 mutator keeps
// generation at the active odd epoch; failed callbacks preserve generation
// and output parameters.
//
// This extension is valid only for a V1 provider carrying MUTABLE and none of
// IMMUTABLE, FROZEN_BOOTSTRAP, or KUSER_ONLY.  A frozen provider remains valid
// for its existing bounded read-only path, but mutable-extension admission
// must return UNSUPPORTED without invoking any extension callback.  Consumers
// must never fall back to unleased V1 translation when this table is absent or
// rejected.  Like the V1 provider function table, this extension table is
// immutable for the process lifetime after it is handed to the consumer.
typedef struct PMShadowMutableExtensionV2 {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t flags;
    uint32_t reserved;
    uintptr_t provider_v1;
    void *opaque;

    PMShadowStatusV1 (PM_SHADOW_CALL_V1 *acquire_read_lease)(
        void *opaque,
        uint64_t expected_generation,
        uint64_t *read_lease_token,
        uint64_t *leased_generation);

    PMShadowStatusV1 (PM_SHADOW_CALL_V1 *release_read_lease)(
        void *opaque,
        uint64_t read_lease_token,
        uint64_t leased_generation);

    PMShadowStatusV1 (PM_SHADOW_CALL_V1 *validate_generation)(
        void *opaque,
        uint64_t expected_generation);
} PMShadowMutableExtensionV2;

#if defined(__cplusplus)
static_assert(sizeof(PMShadowMutableExtensionV2) == 56,
              "mutable shadow extension V2 ABI size drifted");
static_assert(offsetof(PMShadowMutableExtensionV2, provider_v1) == 16,
              "mutable shadow extension V2 provider offset drifted");
static_assert(offsetof(PMShadowMutableExtensionV2, acquire_read_lease) == 32,
              "mutable shadow extension V2 acquire offset drifted");
static_assert(offsetof(PMShadowMutableExtensionV2, release_read_lease) == 40,
              "mutable shadow extension V2 release offset drifted");
static_assert(offsetof(PMShadowMutableExtensionV2, validate_generation) == 48,
              "mutable shadow extension V2 validator offset drifted");
#else
_Static_assert(sizeof(PMShadowMutableExtensionV2) == 56,
               "mutable shadow extension V2 ABI size drifted");
_Static_assert(offsetof(PMShadowMutableExtensionV2, provider_v1) == 16,
               "mutable shadow extension V2 provider offset drifted");
_Static_assert(offsetof(PMShadowMutableExtensionV2, acquire_read_lease) == 32,
               "mutable shadow extension V2 acquire offset drifted");
_Static_assert(offsetof(PMShadowMutableExtensionV2, release_read_lease) == 40,
               "mutable shadow extension V2 release offset drifted");
_Static_assert(offsetof(PMShadowMutableExtensionV2, validate_generation) == 48,
               "mutable shadow extension V2 validator offset drifted");
#endif

#ifdef __cplusplus
} // extern "C"
#endif

#endif // LAUNCHMYGAMES_SHADOW_MUTABLE_V2_H
