#pragma once
///@file

/**
 * Processes created empty and set up entirely from the outside before they
 * run anything: `nix::Embryo`, on the platforms that have them.
 *
 * Every platform's `Embryo` has at least these, each acting on the process
 * as if it did it to itself before running anything, and returning the
 * `Embryo` for chaining: `setFd()`, `chdir()`, `chroot()` (by default to our
 * own root), `setsid()`, `setIds()`, `setRlimit()`, `noNewPrivs()`, and the
 * final `exec()`.
 */

#if defined(__FreeBSD__)
#  include "nix/util/freebsd-embryo.hh"
#  define NIX_HAVE_EMBRYO 1
#elif defined(__linux__)
#  include "nix/util/linux-embryo.hh"
#  define NIX_HAVE_EMBRYO 1
#else
#  define NIX_HAVE_EMBRYO 0
#endif

namespace nix {

#if defined(__FreeBSD__)
using Embryo = freebsd::Embryo;

/**
 * Whether embryos can be created here: always on FreeBSD.
 */
inline bool embryosSupported()
{
    return true;
}
#elif defined(__linux__)
using Embryo = linux::Embryo;

/**
 * Whether embryos can be created here: on Linux, only with a kernel that
 * has process builders.
 */
inline bool embryosSupported()
{
    return linux::Embryo::supported();
}
#endif

} // namespace nix
