#pragma once
///@file

#include "nix/util/embryo.hh"
#include "nix/util/processes.hh"

#include <span>

namespace nix::unix {

#if NIX_HAVE_EMBRYO
/**
 * Implement `spawnProgram()` with `embryo`: install what `options` and `fdr`
 * ask for, then run the program. The caller has done any platform-specific
 * setup already.
 *
 * Errors setting the process up are thrown as `ExecError`, like a failure to
 * start the program in the fork-based implementations.
 */
Pid spawnProgramInEmbryo(Embryo & embryo, const SpawnOptions & options, std::span<const FdRedirection> fdr);
#endif

} // namespace nix::unix
