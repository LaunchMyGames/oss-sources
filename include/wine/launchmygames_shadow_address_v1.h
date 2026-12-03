// SPDX-License-Identifier: MIT
// LaunchMyGames Wine/FEX shadow-address provider ABI, version 1.
//
// This header is C-only by design. Wine owns one provider context per Windows
// process and passes the immutable function table to the FEX emulator. Guest
// addresses below 4 GiB must be translated; addresses at or above 4 GiB stay
// identity-mapped except for the provider's reserved host-aperture range,
// which Wine must never allocate and FEX must reject as a high logical guest
// address. No function may expose a low logical pointer to native ARM64EC code
// without an explicit thunk translation.

#ifndef LAUNCHMYGAMES_SHADOW_ADDRESS_V1_H
#define LAUNCHMYGAMES_SHADOW_ADDRESS_V1_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PM_SHADOW_ABI_VERSION_V1 UINT32_C(0x00010000)
#define PM_SHADOW_IDENTITY_FLOOR_V1 UINT64_C(0x0000000100000000)
#define PM_SHADOW_GUEST_PAGE_SIZE_V1 UINT32_C(4096)
// D2: the Darwin HOST PAGE size. Under Layout V2 this is NOT a per-guest-page
// stride and must never be used to derive a translated address; it is the
// granularity of mprotect, hence of every protection decision.
#define PM_SHADOW_HOST_SLOT_SIZE_V1 UINT32_C(16384)
#define PM_SHADOW_APERTURE_SIZE_V1 UINT64_C(0x0000000400000000)

// The shadow-aperture layout, defined in exactly one place. Layout V2
// (linear): the aperture is a contiguous image of the low 4 GiB guest space,
// so four 4 KiB guest pages share each 16 KiB Darwin host page and every host
// protection decision is granule-wide. The reservation stays
// PM_SHADOW_APERTURE_SIZE_V1 (16 GiB, decision D1) with only the low
// PM_SHADOW_IDENTITY_FLOOR_V1 bytes populated; the remainder is reserved
// PROT_NONE and has no guest preimage. Every consumer must use this macro or
// the inline wrapper below; never open-code the arithmetic. aperture_base == 0
// yields the pure aperture offset. The macro form exists so C translation
// units can pin the layout in integer constant expressions (_Static_assert)
// and C++ ones in constexpr initializers.
#define PM_SHADOW_HOST_ADDRESS_V1(aperture_base, guest_address) \
    ((uint64_t)(aperture_base) + (uint64_t)(guest_address))

static inline uint64_t pm_shadow_host_address_v1(uint64_t aperture_base, uint64_t guest_address) {
    return PM_SHADOW_HOST_ADDRESS_V1(aperture_base, guest_address);
}

// Layout tripwires, all against literals. The first pins the KUSER alias
// every component already depends on. The second is deliberately NOT
// page-aligned (the provider ntdll dispatcher source, WOW64/Module.cpp): a
// page-aligned-only test is structurally blind to intra-page-offset bugs such
// as adding the low bits twice, which would give 0x435000 or 0x436000 here.
// The third pins the top of guest space inside the populated low 4 GiB with
// no inflation; it MUST stay a literal, because restating the formula on the
// right-hand side makes the assert self-satisfying and re-spells the retired
// layout where the hygiene grep can see it.
// The fourth is the soundness precondition of a linear layout: the
// reservation must cover the whole guest address space PLUS one host page,
// because five validators bound the slot offset by
// (ShadowApertureSize - PM_SHADOW_HOST_SLOT_SIZE_V1) -- ARM64EC/Module.cpp:746,
// WOW64/Module.cpp:580-581 and :1995-1999, FEXUnixLibDarwin.cpp:271 and :438.
// A bare 4 GiB reservation would clip the top three guest pages.
// The fifth pins the power of two the x86-64 JIT hard-codes: MiscOps.cpp:323
// and :335 test aperture membership with `lsr #34`. A C8 shrink must change
// that shift in the same commit.
#if defined(__cplusplus)
#define PM_SHADOW_LAYOUT_ASSERT_V1(expr) static_assert(expr, "pm_shadow layout tripwire")
#else
#define PM_SHADOW_LAYOUT_ASSERT_V1(expr) _Static_assert(expr, "pm_shadow layout tripwire")
#endif
PM_SHADOW_LAYOUT_ASSERT_V1(
    PM_SHADOW_HOST_ADDRESS_V1(0, UINT64_C(0x7ffe0000)) == UINT64_C(0x7ffe0000));
PM_SHADOW_LAYOUT_ASSERT_V1(
    PM_SHADOW_HOST_ADDRESS_V1(0, UINT64_C(0x00435800)) == UINT64_C(0x00435800));
PM_SHADOW_LAYOUT_ASSERT_V1(
    PM_SHADOW_HOST_ADDRESS_V1(UINT64_C(0x10000000000), UINT64_C(0xFFFFFFFF)) ==
    UINT64_C(0x100FFFFFFFF));
PM_SHADOW_LAYOUT_ASSERT_V1(
    PM_SHADOW_APERTURE_SIZE_V1 >=
    PM_SHADOW_IDENTITY_FLOOR_V1 + PM_SHADOW_HOST_SLOT_SIZE_V1);
PM_SHADOW_LAYOUT_ASSERT_V1(PM_SHADOW_APERTURE_SIZE_V1 == (UINT64_C(1) << 34));

// FEX's provider consumer is Windows ARM64EC code. Wine's provider lives in a
// Darwin Mach-O Unix library, so make the cross-binary callback convention
// explicit on that side instead of relying on the platform default ABI.
#if defined(__clang__) && defined(__aarch64__) && defined(__APPLE__)
#define PM_SHADOW_CALL_V1 __attribute__((ms_abi))
#else
#define PM_SHADOW_CALL_V1
#endif

// Public ABI scalars use explicit widths. Do not replace these aliases with C
// enums: -fshort-enums would change callback return conventions across Wine
// and FEX.
typedef uint32_t PMShadowProviderFlagsV1;
// RETIRED by docs/fex-linear-aperture-plan-v2.md C4: bit 0 described the
// sparse slot layout. Never set it and never require it. It is REPLACED by,
// not supplemented with, PM_SHADOW_PROVIDER_LINEAR_APERTURE_V1 (D3): every
// consumer compares provider flags for EXACT EQUALITY, so a stale Wine or a
// stale FEX is rejected automatically -- that is the whole mechanism. The
// identifier stays defined only so unflipped first-party sources compile.
#define PM_SHADOW_PROVIDER_SPARSE_SLOT_APERTURE_V1 (UINT32_C(1) << 0)
#define PM_SHADOW_PROVIDER_KUSER_ONLY_V1 (UINT32_C(1) << 1)
#define PM_SHADOW_PROVIDER_RESERVED_HOST_RANGE_V1 (UINT32_C(1) << 2)
#define PM_SHADOW_PROVIDER_HOST_CALLBACKS_ONLY_V1 (UINT32_C(1) << 3)
#define PM_SHADOW_PROVIDER_IMMUTABLE_V1 (UINT32_C(1) << 4)
#define PM_SHADOW_PROVIDER_MUTABLE_V1 (UINT32_C(1) << 5)
#define PM_SHADOW_PROVIDER_FROZEN_BOOTSTRAP_V1 (UINT32_C(1) << 6)
#define PM_SHADOW_PROVIDER_OWNER_FINALIZE_ONCE_V1 (UINT32_C(1) << 7)
// Bit 8 is PM_SHADOW_PROVIDER_OWNER_INITIAL_STACK_ONCE_V1, defined in
// launchmygames_wow64_stack_transaction_v1.h:30. Bit 9 is the first free bit.
// D3's guarantee holds ONLY because this bit and PM_SHADOW_HOST_ADDRESS_V1
// live in the same header and therefore in the same overlay sha: a future
// layout flag must never be declared in a different header, or a partial
// overlay update could produce a flag-matched, layout-mismatched pair.
#define PM_SHADOW_PROVIDER_LINEAR_APERTURE_V1 (UINT32_C(1) << 9)

// An IMMUTABLE provider has a stable, non-zero, even generation for its full
// process lifetime. begin_update, end_update, map, protect, unmap and
// invalidate must all be present and must return UNSUPPORTED without changing
// output parameters or provider state. translate_guest, reverse_host,
// validate_native_pointer and generation remain required. V1 consumers may
// accept this exception only together with KUSER_ONLY; general sparse address
// translation requires the mutable epoch contract below.
//
// A MUTABLE provider must not also set IMMUTABLE or KUSER_ONLY. Its update and
// mapping callbacks implement the complete quiesced epoch contract described
// below. Consumers must require MUTABLE explicitly; absence of IMMUTABLE is
// not sufficient evidence that mutation is safe.
//
// A FROZEN_BOOTSTRAP provider must not also set MUTABLE, IMMUTABLE or
// KUSER_ONLY. Its immutable scalar prefix may be staged before the bounded
// bootstrap catalog is complete, but generation must return zero and every
// read callback must fail closed until finalization. Finalization publishes a
// stable, non-zero, even generation for KUSER, process-parameter and bootstrap
// image mappings. begin_update, end_update, map, protect, unmap and invalidate
// remain required function pointers and must return UNSUPPORTED without
// changing output parameters or provider state. This profile is deliberately
// non-activatable: a consumer may stage its scalar prefix only while its
// implemented translated-access capability mask is zero. Guest execution
// requires a distinct MUTABLE provider and the complete quiesced epoch
// contract; FROZEN_BOOTSTRAP is not a shortcut around that requirement.
//
// OWNER_FINALIZE_ONCE may be combined only with FROZEN_BOOTSTRAP.  It permits
// Wine, as provider owner, to perform one bounded 2 -> 3 -> 4 publication
// through a private Unix-call ABI.  Consumer-visible begin_update, end_update,
// map, protect, unmap and invalidate remain UNSUPPORTED.  The owner operation
// may update only the three declared PE32 ntdll dispatcher DWORD cells and
// permanently poisons the catalog if any failure occurs after generation 3
// is visible.  This flag does not make the provider generally mutable.

typedef uint32_t PMShadowStatusV1;
#define PM_SHADOW_STATUS_OK_V1 UINT32_C(0)
#define PM_SHADOW_STATUS_INVALID_ARGUMENT_V1 UINT32_C(1)
#define PM_SHADOW_STATUS_UNMAPPED_V1 UINT32_C(2)
#define PM_SHADOW_STATUS_ACCESS_DENIED_V1 UINT32_C(3)
#define PM_SHADOW_STATUS_CONFLICT_V1 UINT32_C(4)
#define PM_SHADOW_STATUS_OUT_OF_MEMORY_V1 UINT32_C(5)
#define PM_SHADOW_STATUS_UNSUPPORTED_V1 UINT32_C(6)
#define PM_SHADOW_STATUS_STALE_GENERATION_V1 UINT32_C(7)
#define PM_SHADOW_STATUS_NATIVE_LOW_POINTER_V1 UINT32_C(8)
#define PM_SHADOW_STATUS_INTERNAL_ERROR_V1 UINT32_C(9)

typedef uint32_t PMShadowProtectionV1;
// A zero span protection means that the host mapping owns permission checks
// and the provider is not claiming an actual guest protection mask. A
// translated span returns only READ/WRITE/EXECUTE. GUARD is a mutation-only
// modifier accepted by map/protect and is never valid as required_access or
// in PMShadowSpanV1.protection.
#define PM_SHADOW_PROTECTION_UNKNOWN_V1 UINT32_C(0)
#define PM_SHADOW_PROTECTION_NONE_V1 UINT32_C(0)
#define PM_SHADOW_PROTECTION_READ_V1 (UINT32_C(1) << 0)
#define PM_SHADOW_PROTECTION_WRITE_V1 (UINT32_C(1) << 1)
#define PM_SHADOW_PROTECTION_EXECUTE_V1 (UINT32_C(1) << 2)
#define PM_SHADOW_PROTECTION_GUARD_V1 (UINT32_C(1) << 3)
#define PM_SHADOW_PROTECTION_ACCESS_MASK_V1 \
    (PM_SHADOW_PROTECTION_READ_V1 | PM_SHADOW_PROTECTION_WRITE_V1 | \
     PM_SHADOW_PROTECTION_EXECUTE_V1)
#define PM_SHADOW_PROTECTION_MUTATION_MASK_V1 \
    (PM_SHADOW_PROTECTION_ACCESS_MASK_V1 | PM_SHADOW_PROTECTION_GUARD_V1)

typedef uint32_t PMShadowMapFlagsV1;
#define PM_SHADOW_MAP_RESERVE_V1 (UINT32_C(1) << 0)
#define PM_SHADOW_MAP_COMMIT_V1 (UINT32_C(1) << 1)
#define PM_SHADOW_MAP_KUSER_SHARED_DATA_V1 (UINT32_C(1) << 2)
#define PM_SHADOW_MAP_COPY_ON_WRITE_V1 (UINT32_C(1) << 3)
#define PM_SHADOW_MAP_SHARED_V1 (UINT32_C(1) << 4)
// WRITE_WATCH belongs to the reservation and survives a DECOMMIT. RESET
// leaves logical permissions unchanged while still participating in an odd
// mutation epoch. DECOMMIT and RESET are mutually exclusive with
// RESERVE/COMMIT and with each other.
#define PM_SHADOW_MAP_WRITE_WATCH_V1 (UINT32_C(1) << 5)
#define PM_SHADOW_MAP_DECOMMIT_V1 (UINT32_C(1) << 6)
#define PM_SHADOW_MAP_RESET_V1 (UINT32_C(1) << 7)

typedef uint32_t PMShadowDispositionV1;
#define PM_SHADOW_DISPOSITION_IDENTITY_V1 UINT32_C(0)
#define PM_SHADOW_DISPOSITION_TRANSLATED_V1 UINT32_C(1)

typedef uint32_t PMShadowNativeBoundaryV1;
#define PM_SHADOW_BOUNDARY_X64_TO_ARM64EC_V1 UINT32_C(1)
#define PM_SHADOW_BOUNDARY_ARM64EC_TO_X64_V1 UINT32_C(2)
#define PM_SHADOW_BOUNDARY_SIGNAL_OR_EXCEPTION_V1 UINT32_C(3)
#define PM_SHADOW_BOUNDARY_X86_TO_ARM64_V1 UINT32_C(4)

typedef struct PMShadowSpanV1 {
    uint64_t guest_address;
    uintptr_t host_address;
    uint64_t length;
    uint64_t generation;
    uint32_t protection;
    uint32_t disposition;
} PMShadowSpanV1;

typedef struct PMShadowFaultV1 {
    uintptr_t host_address;
    uint64_t guest_address;
    uint64_t generation;
    uint32_t access;
    uint32_t disposition;
} PMShadowFaultV1;

// All callbacks are synchronous. The provider owns `opaque` and every host
// mapping. For a mutable provider, begin_update blocks new translated
// accesses, drains active read leases, and then publishes the odd mutation
// generation before returning. end_update publishes the new even generation
// before resuming readers. Every mutator must reject a missing or stale
// update_token and must keep the generation odd. Cached spans are invalid
// outside their held read lease or update epoch. The IMMUTABLE exception is
// defined above. A provider marked HOST_CALLBACKS_ONLY may be inspected by PE
// code for immutable scalar layout data, but PE/ARM64EC code must transfer it
// through its Unix-call bridge and must never branch to callback addresses;
// those callback PCs belong to native Mach-O host code, not the EC code map.
typedef struct PMShadowProviderV1 {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t flags;
    uint8_t guest_page_shift;
    uint8_t host_slot_shift;
    uint16_t reserved;
    uint64_t identity_floor;
    uintptr_t shadow_aperture_base;
    uint64_t shadow_aperture_size;
    void *opaque;

    PMShadowStatusV1 (PM_SHADOW_CALL_V1 *begin_update)(
        void *opaque,
        uint64_t expected_generation,
        uint64_t *update_token);

    PMShadowStatusV1 (PM_SHADOW_CALL_V1 *end_update)(
        void *opaque,
        uint64_t update_token,
        uint64_t *new_generation);

    PMShadowStatusV1 (PM_SHADOW_CALL_V1 *map)(
        void *opaque,
        uint64_t update_token,
        uint64_t guest_base,
        uint64_t size,
        uint32_t protection,
        uint32_t flags,
        uint64_t *new_generation);

    PMShadowStatusV1 (PM_SHADOW_CALL_V1 *protect)(
        void *opaque,
        uint64_t update_token,
        uint64_t guest_base,
        uint64_t size,
        uint32_t protection,
        uint64_t *new_generation);

    PMShadowStatusV1 (PM_SHADOW_CALL_V1 *unmap)(
        void *opaque,
        uint64_t update_token,
        uint64_t guest_base,
        uint64_t size,
        uint64_t *new_generation);

    PMShadowStatusV1 (PM_SHADOW_CALL_V1 *translate_guest)(
        void *opaque,
        uint64_t guest_address,
        uint64_t requested_size,
        uint32_t required_access,
        PMShadowSpanV1 *translated_span);

    PMShadowStatusV1 (PM_SHADOW_CALL_V1 *reverse_host)(
        void *opaque,
        uintptr_t host_address,
        uint64_t requested_size,
        uint32_t fault_access,
        PMShadowFaultV1 *translated_fault);

    PMShadowStatusV1 (PM_SHADOW_CALL_V1 *validate_native_pointer)(
        void *opaque,
        uintptr_t pointer,
        uint64_t size,
        uint32_t boundary);

    PMShadowStatusV1 (PM_SHADOW_CALL_V1 *invalidate)(
        void *opaque,
        uint64_t update_token,
        uint64_t guest_base,
        uint64_t size,
        uint64_t *new_generation);

    uint64_t (PM_SHADOW_CALL_V1 *generation)(void *opaque);
} PMShadowProviderV1;

#ifdef __cplusplus
} // extern "C"
#endif

#endif // LAUNCHMYGAMES_SHADOW_ADDRESS_V1_H
