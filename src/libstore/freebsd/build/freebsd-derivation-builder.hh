#pragma once

#include "unix-derivation-builder-impl.hh"

#include "nix/util/embryo.hh"

namespace nix {

struct FreeBSDDerivationBuilder : virtual UnixDerivationBuilderImpl
{
    using UnixDerivationBuilderImpl::UnixDerivationBuilderImpl;

    FreeBSDDerivationBuilder(FreeBSDDerivationBuilder &&) = delete;
    FreeBSDDerivationBuilder(const FreeBSDDerivationBuilder &) = delete;
    FreeBSDDerivationBuilder & operator=(FreeBSDDerivationBuilder &&) = delete;
    FreeBSDDerivationBuilder & operator=(const FreeBSDDerivationBuilder &) = delete;
    /* To appease Wweak-vtables. */
    ~FreeBSDDerivationBuilder() override;

    /**
     * Start the builder as an embryonic process when possible; see
     * startChildInEmbryo().
     */
    void startChild(Descriptor builderOut) override;
};

} // namespace nix
