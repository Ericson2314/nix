#pragma once

#include "unix-derivation-builder-impl.hh"

#include "nix/store/personality.hh"
#include "store-config-private.hh"

#include <sys/prctl.h>
#include <linux/filter.h>

#include <optional>
#include <vector>

#if HAVE_LANDLOCK
#  include <linux/landlock.h>
#endif

#if HAVE_LANDLOCK && defined(LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET)
#  define DO_LANDLOCK 1
#else
#  define DO_LANDLOCK 0
#endif

namespace nix {

void setupSeccomp(const LocalSettings & localSettings);

/**
 * The program `setupSeccomp()` would install, for installing it in another
 * process, or nothing if syscalls are not to be filtered.
 */
std::optional<std::vector<struct sock_filter>> seccompProgram(const LocalSettings & localSettings);

struct LinuxDerivationBuilder : virtual UnixDerivationBuilderImpl
{
    using UnixDerivationBuilderImpl::UnixDerivationBuilderImpl;

    void enterChroot() override;

    /**
     * Start the builder with a process builder when the kernel has them;
     * see startChildInEmbryo().
     */
    void startChild(Descriptor builderOut) override;

    Embryo & confineEmbryo(Embryo & embryo) override;

    /**
     * What enterChroot() does to a forked child: the syscall filter and the
     * personality. Landlock is not applied to embryos yet.
     */
    Embryo & restrictEmbryo(Embryo & embryo) override;
};

} // namespace nix
