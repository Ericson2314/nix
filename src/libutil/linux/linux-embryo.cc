#include "nix/util/linux-embryo.hh"
#include "nix/util/system-error.hh"
#include "nix/util/util.hh"

#include <cstdint>

#include <sys/syscall.h>
#include <unistd.h>

/* The interface for embryonic processes, which libc does not know about yet.
   These mirror `<linux/pidfd.h>` of a kernel with them. */
namespace {

#ifndef __NR_pidfd_config
#  define __NR_pidfd_config 473
#endif

constexpr unsigned int PIDFD_EMPTY = 1U << 27;

enum : unsigned int {
    PIDFD_CONFIG_SET_FD = 1,
    PIDFD_CONFIG_SET_ROOT = 2,
    PIDFD_CONFIG_SET_CWD = 3,
    PIDFD_CONFIG_SET_NS = 4,
    PIDFD_CONFIG_GET_NS_FD = 5,
    PIDFD_CONFIG_SET_IDS = 6,
    PIDFD_CONFIG_SET_RLIMIT = 7,
    PIDFD_CONFIG_SET_FLAGS = 8,
    PIDFD_CONFIG_LOAD = 9,
    PIDFD_CONFIG_SET_SECCOMP = 10,
    PIDFD_CONFIG_SET_PERSONALITY = 11,
    PIDFD_CONFIG_START = 12,
    PIDFD_CONFIG_SET_ARGS = 13,
    PIDFD_CONFIG_SET_ID_MAP = 14,
    PIDFD_CONFIG_SET_CGROUP = 15,
};

struct pidfd_config_fd
{
    int32_t fd;
    uint32_t child_fd;
    uint32_t flags;
    uint32_t reserved;
};

struct pidfd_config_dir
{
    int32_t dirfd;
    uint32_t reserved;
};

constexpr uint32_t PIDFD_NS_SHARE = 1;
constexpr uint32_t PIDFD_NS_NEW = 2;
constexpr uint32_t PIDFD_NS_FD = 3;

struct pidfd_config_ns
{
    uint64_t type;
    uint32_t mode;
    int32_t fd;
};

struct pidfd_config_ids
{
    uint32_t uid;
    uint32_t gid;
    uint64_t groups;
    uint32_t ngroups;
    uint32_t reserved;
};

struct pidfd_config_rlimit
{
    uint32_t resource;
    uint32_t reserved;
    uint64_t rlim_cur;
    uint64_t rlim_max;
};

constexpr uint32_t PIDFD_FLAG_SETSID = 1U << 0;
constexpr uint32_t PIDFD_FLAG_NO_NEW_PRIVS = 1U << 1;
constexpr uint32_t PIDFD_FLAG_DIE_WITH_PARENT = 1U << 2;

struct pidfd_config_flags
{
    uint32_t flags;
    uint32_t reserved;
};

struct pidfd_config_load
{
    int32_t dirfd;
    uint32_t flags;
    uint64_t path;
};

constexpr uint32_t PIDFD_ID_MAP_UID = 1;
constexpr uint32_t PIDFD_ID_MAP_GID = 2;
constexpr uint32_t PIDFD_ID_MAP_DENY_SETGROUPS = 1U << 0;

struct pidfd_id_extent
{
    uint32_t first;
    uint32_t lower_first;
    uint32_t count;
};

struct pidfd_config_id_map
{
    uint64_t extents;
    uint32_t nr_extents;
    uint32_t type;
    uint32_t flags;
    uint32_t reserved;
};

struct pidfd_config_cgroup
{
    int32_t fd;
    uint32_t reserved;
};

struct pidfd_config_args
{
    uint64_t argv;
    uint64_t envp;
};

struct pidfd_config_seccomp
{
    uint64_t filter;
    uint32_t flags;
    uint32_t reserved;
};

struct pidfd_config_personality
{
    uint32_t persona;
    uint32_t reserved;
};

template<typename T>
int pidfdConfig(int fd, unsigned int cmd, const T & arg)
{
    return syscall(__NR_pidfd_config, fd, cmd, &arg, sizeof(arg));
}

} // namespace

namespace nix::linux {

bool Embryo::supported()
{
    static const bool result = [] {
        /* Kernels without embryonic processes reject the unknown flag. */
        AutoCloseFD fd = syscall(SYS_pidfd_open, 0, PIDFD_EMPTY);
        return bool(fd);
    }();
    return result;
}

Embryo::Embryo()
{
    pidfd = syscall(SYS_pidfd_open, 0, PIDFD_EMPTY);
    if (!pidfd)
        throw SysError("creating an embryonic process");
}

Embryo & Embryo::setFd(Descriptor remoteFd, Descriptor localFd, bool closeOnExec)
{
    pidfd_config_fd arg{
        .fd = localFd,
        .child_fd = static_cast<uint32_t>(remoteFd),
        .flags = closeOnExec ? static_cast<uint32_t>(O_CLOEXEC) : 0,
        .reserved = 0,
    };
    if (pidfdConfig(pidfd.get(), PIDFD_CONFIG_SET_FD, arg) == -1)
        throw SysError("installing file descriptor %d as %d in a new process", localFd, remoteFd);
    return *this;
}

Embryo & Embryo::chdir(Descriptor dirFd)
{
    pidfd_config_dir arg{.dirfd = dirFd, .reserved = 0};
    if (pidfdConfig(pidfd.get(), PIDFD_CONFIG_SET_CWD, arg) == -1)
        throw SysError("setting the working directory of a new process");
    return *this;
}

Embryo & Embryo::chroot(Descriptor dirFd)
{
    pidfd_config_dir arg{.dirfd = dirFd, .reserved = 0};
    if (pidfdConfig(pidfd.get(), PIDFD_CONFIG_SET_ROOT, arg) == -1)
        throw SysError("setting the root directory of a new process");
    return *this;
}

Embryo & Embryo::setsid()
{
    pidfd_config_flags arg{.flags = PIDFD_FLAG_SETSID, .reserved = 0};
    if (pidfdConfig(pidfd.get(), PIDFD_CONFIG_SET_FLAGS, arg) == -1)
        throw SysError("creating a new session for a new process");
    return *this;
}

Embryo & Embryo::setIds(uid_t uid, gid_t gid, std::optional<std::vector<gid_t>> groups)
{
    pidfd_config_ids arg{
        .uid = uid,
        .gid = gid,
        .groups = groups ? reinterpret_cast<uintptr_t>(groups->data()) : 0,
        .ngroups = groups ? static_cast<uint32_t>(groups->size()) : 0,
        .reserved = 0,
    };
    /* An empty group list still has to be passed as one. */
    std::vector<gid_t> none(1);
    if (groups && groups->empty())
        arg.groups = reinterpret_cast<uintptr_t>(none.data());
    if (pidfdConfig(pidfd.get(), PIDFD_CONFIG_SET_IDS, arg) == -1)
        throw SysError("setting the credentials of a new process to %d:%d", uid, gid);
    return *this;
}

Embryo & Embryo::setRlimit(int resource, const struct rlimit & limit)
{
    pidfd_config_rlimit arg{
        .resource = static_cast<uint32_t>(resource),
        .reserved = 0,
        .rlim_cur = limit.rlim_cur,
        .rlim_max = limit.rlim_max,
    };
    if (pidfdConfig(pidfd.get(), PIDFD_CONFIG_SET_RLIMIT, arg) == -1)
        throw SysError("setting resource limit %d of a new process", resource);
    return *this;
}

Embryo & Embryo::noNewPrivs()
{
    pidfd_config_flags arg{.flags = PIDFD_FLAG_NO_NEW_PRIVS, .reserved = 0};
    if (pidfdConfig(pidfd.get(), PIDFD_CONFIG_SET_FLAGS, arg) == -1)
        throw SysError("setting no_new_privs for a new process");
    return *this;
}

Embryo & Embryo::dieWithParent()
{
    pidfd_config_flags arg{.flags = PIDFD_FLAG_DIE_WITH_PARENT, .reserved = 0};
    if (pidfdConfig(pidfd.get(), PIDFD_CONFIG_SET_FLAGS, arg) == -1)
        throw SysError("making a new process die with its parent");
    return *this;
}

Embryo & Embryo::setNamespace(int type, bool newNamespace)
{
    pidfd_config_ns arg{
        .type = static_cast<uint64_t>(type),
        .mode = newNamespace ? PIDFD_NS_NEW : PIDFD_NS_SHARE,
        .fd = 0,
    };
    if (pidfdConfig(pidfd.get(), PIDFD_CONFIG_SET_NS, arg) == -1)
        throw SysError("choosing namespace 0x%x of a new process", type);
    return *this;
}

Embryo & Embryo::joinNamespace(int type, Descriptor nsFd)
{
    pidfd_config_ns arg{.type = static_cast<uint64_t>(type), .mode = PIDFD_NS_FD, .fd = nsFd};
    if (pidfdConfig(pidfd.get(), PIDFD_CONFIG_SET_NS, arg) == -1)
        throw SysError("having a new process join a namespace of type 0x%x", type);
    return *this;
}

Embryo & Embryo::shareNamespaces(int types)
{
    for (int bit = 1; bit; bit <<= 1)
        if (types & bit)
            setNamespace(bit, false);
    return *this;
}

Embryo & Embryo::setIdMaps(
    uid_t insideUid, uid_t outsideUid, gid_t insideGid, gid_t outsideGid, uint32_t count, bool denySetgroups)
{
    auto set = [&](uint32_t type, uint32_t inside, uint32_t outside, uint32_t flags) {
        pidfd_id_extent extent{.first = inside, .lower_first = outside, .count = count};
        pidfd_config_id_map arg{
            .extents = reinterpret_cast<uintptr_t>(&extent),
            .nr_extents = 1,
            .type = type,
            .flags = flags,
            .reserved = 0,
        };
        if (pidfdConfig(pidfd.get(), PIDFD_CONFIG_SET_ID_MAP, arg) == -1)
            throw SysError(
                "mapping %s ids %d+%d of a new process to %d",
                type == PIDFD_ID_MAP_UID ? "user" : "group",
                inside,
                count,
                outside);
    };
    set(PIDFD_ID_MAP_UID, insideUid, outsideUid, 0);
    set(PIDFD_ID_MAP_GID, insideGid, outsideGid, denySetgroups ? PIDFD_ID_MAP_DENY_SETGROUPS : 0);
    return *this;
}

Embryo & Embryo::setCgroup(Descriptor cgroupFd)
{
    pidfd_config_cgroup arg{.fd = cgroupFd, .reserved = 0};
    if (pidfdConfig(pidfd.get(), PIDFD_CONFIG_SET_CGROUP, arg) == -1)
        throw SysError("setting the cgroup of a new process");
    return *this;
}

AutoCloseFD Embryo::namespaceFd(int type)
{
    pidfd_config_ns arg{.type = static_cast<uint64_t>(type), .mode = 0, .fd = 0};
    AutoCloseFD fd = pidfdConfig(pidfd.get(), PIDFD_CONFIG_GET_NS_FD, arg);
    if (!fd)
        throw SysError("opening namespace 0x%x of a new process", type);
    return fd;
}

Embryo & Embryo::setSeccomp(const struct sock_fprog & filter)
{
    pidfd_config_seccomp arg{
        .filter = reinterpret_cast<uintptr_t>(&filter),
        .flags = 0,
        .reserved = 0,
    };
    if (pidfdConfig(pidfd.get(), PIDFD_CONFIG_SET_SECCOMP, arg) == -1)
        throw SysError("installing a seccomp filter for a new process");
    return *this;
}

Embryo & Embryo::setPersonality(unsigned long persona)
{
    pidfd_config_personality arg{.persona = static_cast<uint32_t>(persona), .reserved = 0};
    if (pidfdConfig(pidfd.get(), PIDFD_CONFIG_SET_PERSONALITY, arg) == -1)
        throw SysError("setting the personality of a new process");
    return *this;
}

Pid Embryo::exec(
    const std::filesystem::path & program, const Strings & args, const Strings & env, Descriptor dirFd, int flags) &&
{
    auto argv = stringsToCharPtrs(args);
    auto envp = stringsToCharPtrs(env);
    pidfd_config_load arg{
        .dirfd = dirFd,
        .flags = static_cast<uint32_t>(flags),
        .path = reinterpret_cast<uintptr_t>(program.c_str()),
    };
    if (pidfdConfig(pidfd.get(), PIDFD_CONFIG_LOAD, arg) == -1)
        throw SysError("executing %s", PathFmt(program));
    pidfd_config_args argsArg{
        .argv = reinterpret_cast<uintptr_t>(argv.data()),
        .envp = reinterpret_cast<uintptr_t>(envp.data()),
    };
    if (pidfdConfig(pidfd.get(), PIDFD_CONFIG_SET_ARGS, argsArg) == -1)
        throw SysError("setting the arguments of %s", PathFmt(program));
    /* The process is our child from here on, so its pid stays ours until we
       reap it. */
    pid_t pid = syscall(__NR_pidfd_config, pidfd.get(), PIDFD_CONFIG_START, nullptr, 0);
    if (pid == -1)
        throw SysError("starting %s", PathFmt(program));
    return Pid(pid);
}

} // namespace nix::linux
