#include "nix/store/personality.hh"
#include "nix/store/config.hh"
#include "nix/util/error.hh"
#include "nix/util/system-error.hh"

#include <sys/utsname.h>
#include <sys/personality.h>

#include <cstring>

namespace nix::linux {

unsigned long personalityFor(PersonalityArgs args)
{
    unsigned long persona = personality(0xffffffff);

    /* Change the personality to 32-bit if we're doing an
       i686-linux build on an x86_64-linux machine. */
    struct utsname utsbuf;
    uname(&utsbuf);
    if ((args.system == "i686-linux"
         && (std::string_view(NIX_LOCAL_SYSTEM) == "x86_64-linux"
             || (!strcmp(utsbuf.sysname, "Linux") && !strcmp(utsbuf.machine, "x86_64"))))
        || args.system == "armv7l-linux" || args.system == "armv6l-linux" || args.system == "armv5tel-linux")
        persona = PER_LINUX32;

    /* Disable address space randomization for improved
       determinism. */
    if (args.disableASLR)
        persona |= ADDR_NO_RANDOMIZE;

    return persona;
}

void setPersonality(PersonalityArgs args)
{
    if (personality(personalityFor(args)) == -1)
        throw SysError("cannot set personality");
}

} // namespace nix::linux
