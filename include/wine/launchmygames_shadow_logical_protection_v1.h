// SPDX-License-Identifier: MIT
// Native-only logical protection table for the mutable shadow provider.
#ifndef LAUNCHMYGAMES_SHADOW_LOGICAL_PROTECTION_V1_H
#define LAUNCHMYGAMES_SHADOW_LOGICAL_PROTECTION_V1_H

#include "launchmygames_shadow_address_v1.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PM_SHADOW_LOGICAL_PROTECTION_ABI_VERSION_V1 UINT32_C(0x00010000)
#define PM_SHADOW_LOGICAL_PROTECTION_PAGE_SHIFT_V1 UINT8_C(12)
#define PM_SHADOW_LOGICAL_PROTECTION_ENTRY_SIZE_V1 UINT8_C(1)
#define PM_SHADOW_LOGICAL_PROTECTION_ENTRY_COUNT_V1 UINT64_C(1048576)
#define PM_SHADOW_LOGICAL_PROTECTION_TABLE_SIZE_V1 UINT64_C(1048576)

typedef uint8_t PMShadowLogicalProtectionBitsV1;
#define PM_SHADOW_LOGICAL_MAPPED_V1      (UINT8_C(1) << 0)
#define PM_SHADOW_LOGICAL_READ_V1        (UINT8_C(1) << 1)
#define PM_SHADOW_LOGICAL_WRITE_V1       (UINT8_C(1) << 2)
#define PM_SHADOW_LOGICAL_EXECUTE_V1     (UINT8_C(1) << 3)
#define PM_SHADOW_LOGICAL_GUARD_V1       (UINT8_C(1) << 4)
#define PM_SHADOW_LOGICAL_WRITE_WATCH_V1 (UINT8_C(1) << 5)
#define PM_SHADOW_LOGICAL_SMC_WRITE_TRAP_V1 (UINT8_C(1) << 6)
#define PM_SHADOW_LOGICAL_KNOWN_BITS_V1 \
  (PM_SHADOW_LOGICAL_MAPPED_V1 | PM_SHADOW_LOGICAL_READ_V1 | \
   PM_SHADOW_LOGICAL_WRITE_V1 | PM_SHADOW_LOGICAL_EXECUTE_V1 | \
   PM_SHADOW_LOGICAL_GUARD_V1 | PM_SHADOW_LOGICAL_WRITE_WATCH_V1 | \
   PM_SHADOW_LOGICAL_SMC_WRITE_TRAP_V1)

// This descriptor is native host ABI only.  Its address, table address and
// geometry are immutable for a configured process.  Its table contents change
// only while the provider exposes an odd mutation generation; consumers read
// it only under a matching read lease.
typedef struct PMShadowLogicalProtectionDescriptorV1 {
  uint32_t struct_size;
  uint32_t abi_version;
  uint8_t page_shift;
  uint8_t entry_size;
  uint16_t reserved;
  uint64_t entry_count;
  uint64_t table_address;
  uint64_t table_size;
  uint64_t identity_floor;
} PMShadowLogicalProtectionDescriptorV1;

#if defined(__cplusplus)
static_assert(sizeof(PMShadowLogicalProtectionDescriptorV1) == 48,
              "logical protection descriptor ABI size drifted");
static_assert(offsetof(PMShadowLogicalProtectionDescriptorV1, entry_count) == 16,
              "logical protection descriptor count offset drifted");
static_assert(offsetof(PMShadowLogicalProtectionDescriptorV1, table_address) == 24,
              "logical protection descriptor table offset drifted");
static_assert(offsetof(PMShadowLogicalProtectionDescriptorV1, table_size) == 32,
              "logical protection descriptor size offset drifted");
static_assert(offsetof(PMShadowLogicalProtectionDescriptorV1, identity_floor) == 40,
              "logical protection descriptor floor offset drifted");
#else
_Static_assert(sizeof(PMShadowLogicalProtectionDescriptorV1) == 48,
               "logical protection descriptor ABI size drifted");
_Static_assert(offsetof(PMShadowLogicalProtectionDescriptorV1, entry_count) == 16,
               "logical protection descriptor count offset drifted");
_Static_assert(offsetof(PMShadowLogicalProtectionDescriptorV1, table_address) == 24,
               "logical protection descriptor table offset drifted");
_Static_assert(offsetof(PMShadowLogicalProtectionDescriptorV1, table_size) == 32,
               "logical protection descriptor size offset drifted");
_Static_assert(offsetof(PMShadowLogicalProtectionDescriptorV1, identity_floor) == 40,
               "logical protection descriptor floor offset drifted");
#endif

#ifdef __cplusplus
} // extern "C"
#endif
#endif
