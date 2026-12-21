#include "nix/util/processes.hh"
#include "nix/util/freebsd-embryo.hh"

#include "unix/embryo-spawn-private.hh"

namespace nix {

Pid spawnProgram(const SpawnOptions & options, std::span<const FdRedirection> fdr)
{
    freebsd::Embryo embryo(options.dieWithParent);
    return unix::spawnProgramInEmbryo(embryo, options, fdr);
}

} // namespace nix
