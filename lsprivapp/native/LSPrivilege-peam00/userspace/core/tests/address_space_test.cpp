/*
 * Host vectors for ResolvedAddresses: the DRAM-base (phys_offset) override and
 * its effect on the image->direct-map translation. No Android headers are
 * needed; init_for_soc takes the SoC family explicitly.
 */

#include "kernel/target.h"
#include "memory/address_space.h"
#include "profile/model.h"

#include <cassert>
#include <cstdint>
#include <cstdio>

namespace {
    using lsprivilege::memory::ResolvedAddresses;
    using lsprivilege::memory::SocFamily;

    lsprivilege::profile::kernel_offsets make_transport(uint64_t init_cred,
                                                      std::optional<uint64_t> phys_load,
                                                      std::optional<uint64_t> phys_offset) {
        lsprivilege::profile::kernel_offsets values{};
        values.uname_r = "test";
        values.offsets.init_cred = init_cred;
        values.misc.kernel_phys_load = phys_load;
        values.misc.kernel_phys_offset = phys_offset;
        return values;
    }
}

int main() {
    using lsprivilege::kernel::KIMAGE_TEXT_BASE;
    using lsprivilege::kernel::P0_PAGE_OFFSET;
    using lsprivilege::kernel::P0_PHYS_OFFSET;

    const uint64_t off = 0x237a0e8; /* e.g. selinux_enforcing */
    const uint64_t image = KIMAGE_TEXT_BASE + off;

    /* MTK6893 (moto): image phys 0x40080000, DRAM base 0x40000000. With the
     * profile override the translation resolves. Without an override the
     * compiled default P0_PHYS_OFFSET applies: the image physical is
     * kernel_phys_load + image offset, so a load low enough to keep that
     * physical below the default base is rejected. */
    {
        const auto transport = make_transport(0x1000, 0x40080000ULL, 0x40000000ULL);
        lsprivilege::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Mtk) == 0);
        assert(addresses.phys_offset == 0x40000000ULL);
        const uintptr_t alias = addresses.data_alias(image);
        assert(alias == (static_cast<uintptr_t>(0x80000ULL + off) | P0_PAGE_OFFSET));
        assert(alias != 0);
    }

    {
        const auto transport = make_transport(0x1000, 0x3d000000ULL, std::nullopt);
        lsprivilege::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Mtk) == 0);
        assert(addresses.phys_offset == P0_PHYS_OFFSET);
        assert(addresses.data_alias(image) == 0);
    }

    /* KASLR image-alias mode: data_alias()/data_alias_checked() return
     * nominal_image + kaslr_slide directly, ignore direct_map_shift, and reject
     * overflow / addresses outside the image window. */
    {
        const auto transport = make_transport(0x1000, 0x40080000ULL, 0x40000000ULL);
        lsprivilege::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Mtk) == 0);
        addresses.direct_map_shift = 0x123456000ULL;
        constexpr uintptr_t slide = 0x89ea00000ULL;
        addresses.enable_image_alias(slide);
        assert(addresses.image_alias_enabled);
        assert(addresses.kaslr_slide == slide);
        assert(addresses.direct_map_shift == 0);
        assert(addresses.data_alias(image) == image + slide);
        const auto checked = addresses.data_alias_checked(
            lsprivilege::target::KernelAddress<lsprivilege::target::ImageAddressDomain>(image));
        assert(checked && checked->value() == image + slide);
        assert(addresses.data_alias_checked(
            lsprivilege::target::KernelAddress<lsprivilege::target::ImageAddressDomain>(
                KIMAGE_TEXT_BASE - 1)) == std::nullopt);
        /* A slide that pushes the image past DIRECT_MAP_BASE is rejected. */
        addresses.enable_image_alias(0x4000000000ULL);
        assert(addresses.data_alias(image) == 0);
    }

    /* Absent override keeps the compiled default for every existing device. */
    {
        const auto transport = make_transport(0x1000, 0xa8000000ULL, std::nullopt);
        lsprivilege::profile::TargetProfile profile(transport);
        ResolvedAddresses addresses;
        assert(addresses.init_for_soc(&profile, SocFamily::Qcom) == 0);
        assert(addresses.phys_offset == P0_PHYS_OFFSET);
    }

    std::puts("address_space_test: ok");
    return 0;
}
