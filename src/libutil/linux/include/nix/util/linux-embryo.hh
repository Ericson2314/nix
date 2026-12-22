#pragma once
///@file

#include "nix/util/file-descriptor.hh"
#include "nix/util/processes.hh"
#include "nix/util/types.hh"

#include <filesystem>
#include <optional>
#include <vector>

#include <fcntl.h>
#include <linux/filter.h>
#include <sys/resource.h>

namespace nix::linux {

/**
 * A process that does not run yet, created with `pidfd_open(0, PIDFD_EMPTY)`
 * and set up from the outside with `pidfd_config()`: the Linux
 * counterpart of FreeBSD's embryonic processes. Everything it needs is
 * installed from the outside, so unlike with `startProcess()` none of our
 * code ever runs in the child, and every setup error is reported to the
 * caller directly, as an exception.
 *
 * An embryo starts with no file descriptors, its root and working directory
 * on failfs (where every lookup fails), in no mount namespace, with our
 * credentials, and every other namespace unchosen: each must be chosen with
 * `setNamespace()` before `exec()`. Signals all start with their default
 * disposition and unblocked, and the umask is 022.
 *
 * Setters act on the process at once, as if the new process did each thing
 * to itself in that order, and return the `Embryo`, so calls can be
 * chained; nothing runs until the separate final step, `exec()`.
 *
 * The kernel interface is reached with raw system calls, so this works
 * without libc support.
 */
class Embryo
{
    /**
     * The process's pidfd.
     */
    AutoCloseFD pidfd;

public:
    /**
     * Our own root, for `chroot()`, or working directory, for `chdir()`.
     */
    static constexpr Descriptor ownDirectory = AT_FDCWD;

    /**
     * Whether the running kernel supports embryonic processes.
     */
    static bool supported();

    Embryo();

    /**
     * Install our `localFd` as the process's `remoteFd`, replacing any
     * descriptor already installed there.
     */
    Embryo & setFd(Descriptor remoteFd, Descriptor localFd, bool closeOnExec = false);

    /**
     * Set the process's working directory to the directory `dirFd` refers to,
     * or to ours.
     */
    Embryo & chdir(Descriptor dirFd = ownDirectory);

    /**
     * Set the process's root to the directory `dirFd` refers to, or to ours.
     * Any root other than ours needs `CAP_SYS_CHROOT` at this point, or
     * `noNewPrivs()` by `exec()`.
     */
    Embryo & chroot(Descriptor dirFd = ownDirectory);

    /**
     * Make the process the leader of a new session, as `setsid(2)`.
     */
    Embryo & setsid();

    /**
     * Set the process's real, effective and saved ids, as `setresgid(2)` and
     * `setresuid(2)`, and, if `groups` is given, its supplementary groups, as
     * `setgroups(2)`.
     */
    Embryo & setIds(uid_t uid, gid_t gid, std::optional<std::vector<gid_t>> groups = std::nullopt);

    /**
     * Set one of the process's resource limits, as `setrlimit(2)`.
     */
    Embryo & setRlimit(int resource, const struct rlimit & limit);

    /**
     * Set the process's `no_new_privs` attribute.
     */
    Embryo & noNewPrivs();

    /**
     * Kill the process with `SIGKILL` when the thread that runs `exec()`
     * exits, as `PR_SET_PDEATHSIG`.
     */
    Embryo & dieWithParent();

    /**
     * Choose the process's namespace of type `type` (a `CLONE_NEW*` flag):
     * ours, or a new one as with `unshare(2)`.
     */
    Embryo & setNamespace(int type, bool newNamespace);

    /**
     * Have the process join the namespace of type `type` that `nsFd` refers
     * to, as `setns(2)`. With a mount namespace, its root becomes the
     * process's root and working directory.
     */
    Embryo & joinNamespace(int type, Descriptor nsFd);

    /**
     * Choose ours for every namespace type in `types` (`CLONE_NEW*` flags).
     */
    Embryo & shareNamespaces(int types);

    /**
     * Map the ids from `insideUid` and `insideGid` on in the process's user
     * namespace, which has to be new, to `count` ids of ours from
     * `outsideUid` and `outsideGid` on, as by writing to `/proc/<pid>/uid_map`
     * and `gid_map`.
     *
     * @param denySetgroups Forbid `setgroups(2)` in the namespace.
     */
    Embryo & setIdMaps(
        uid_t insideUid,
        uid_t outsideUid,
        gid_t insideGid,
        gid_t outsideGid,
        uint32_t count,
        bool denySetgroups);

    /**
     * Start the process in the cgroup whose directory `cgroupFd` refers to. If
     * it gets a new cgroup namespace after this, that is the root of it.
     */
    Embryo & setCgroup(Descriptor cgroupFd);

    /**
     * Open the process's namespace of type `type`, e.g. to set it up.
     */
    AutoCloseFD namespaceFd(int type);

    /**
     * Install the seccomp filter `filter`, as `seccomp(SECCOMP_SET_MODE_FILTER)`.
     */
    Embryo & setSeccomp(const struct sock_fprog & filter);

    /**
     * Set the process's execution domain, as `personality(2)`.
     */
    Embryo & setPersonality(unsigned long persona);

    /**
     * Start the process with the program `program`, as
     * `execveat(dirFd, program, ...)`: `program` is resolved against the root
     * and working directory the process has been given, while `dirFd` is one
     * of our descriptors.
     *
     * @throws SysError if the program does not exist or cannot be run. No
     * process has run then.
     */
    Pid exec(
        const std::filesystem::path & program,
        const Strings & args,
        const Strings & env,
        Descriptor dirFd = AT_FDCWD,
        int flags = 0) &&;
};

} // namespace nix::linux
