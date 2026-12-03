// SPDX-License-Identifier: MIT
// LaunchMyGames shadow image-map pool, version 1.
//
// Under LAUNCHMYGAMES_SHADOW_ADDRESS_V1 a guest image address must equal the host
// address the image is mapped at, so an image map that cannot use the base the
// server chose fails closed with STATUS_CONFLICTING_ADDRESSES rather than
// relocating. The server hands out those bases from the single band declared
// here, and the band is invisible to the client allocator: an ordinary
// baseless reservation placed inside it is a view the server never learns
// about, and the next image whose base lands on it is refused. Both sides read
// these constants so the client can keep every reservation below the band that
// the server owns.

#ifndef LAUNCHMYGAMES_IMAGE_MAP_POOL_V1_H
#define LAUNCHMYGAMES_IMAGE_MAP_POOL_V1_H

#include <stdint.h>

// 640 GiB to 960 GiB: the top 320 GiB of the guest address space below the
// shadow aperture. Ordinary reservations and private views stay below the
// base, images are assigned inside it.
#define LAUNCHMYGAMES_IMAGE_MAP_POOL_BASE_V1 UINT64_C(0x000000a000000000)
#define LAUNCHMYGAMES_IMAGE_MAP_POOL_SIZE_V1 UINT64_C(0x0000005000000000)
#define LAUNCHMYGAMES_IMAGE_MAP_POOL_END_V1 \
    (LAUNCHMYGAMES_IMAGE_MAP_POOL_BASE_V1 + LAUNCHMYGAMES_IMAGE_MAP_POOL_SIZE_V1)

#endif
