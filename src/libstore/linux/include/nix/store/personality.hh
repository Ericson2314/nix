#pragma once
///@file

#include <string_view>

namespace nix::linux {

struct PersonalityArgs
{
    /**
     * Nix system-double. Used for settings PER_LINUX32 for 32 bit applications
     * on 64 bit kernels. See personality(2).
     */
    std::string_view system;
    bool disableASLR;
};

/**
 * The personality that `setPersonality()` would set, as `personality(2)`
 * takes it.
 */
unsigned long personalityFor(PersonalityArgs args);

void setPersonality(PersonalityArgs args);

} // namespace nix::linux
