#include "nix/util/linux-embryo.hh"
#include "nix/util/system-error.hh"
#include "nix/util/util.hh"

#include <cstdint>

#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

/* The process builder interface, which libc does not know about yet. These
   mirror `<linux/pidfd.h>` of a kernel with process builders. */
namespace {

#ifndef __NR_pidfd_config
#  define __NR_pidfd_config 473
#endif

constexpr unsigned int PIDFD_EMPTY = O_CREAT;

enum : unsigned int {
    PIDFD_CONFIG_SET_FD = 1,
    PIDFD_CONFIG_SET_ROOT = 2,
    PIDFD_CONFIG_SET_CWD = 3,
    PIDFD_CONFIG_SET_NS = 4,
    PIDFD_CONFIG_GET_NS_FD = 5,
    PIDFD_CONFIG_SET_IDS = 6,
    PIDFD_CONFIG_SET_RLIMIT = 7,
    PIDFD_CONFIG_SET_FLAGS = 8,
    PIDFD_CONFIG_RUN = 9,
    PIDFD_CONFIG_SET_SECCOMP = 10,
    PIDFD_CONFIG_SET_PERSONALITY = 11,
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

struct pidfd_config_ns
{
    uint64_t type;
    uint32_t mode;
    uint32_t reserved;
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

struct pidfd_config_run
{
    int32_t dirfd;
    uint32_t flags;
    uint64_t path;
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

/* Just enough of `struct pidfd_info` for `PIDFD_GET_INFO` to give the pid. */
struct pidfd_info_pid
{
    uint64_t mask;
    uint64_t cgroupid;
    uint32_t pid;
    uint32_t tgid;
    uint32_t ppid;
    uint32_t ruid;
    uint32_t rgid;
    uint32_t euid;
    uint32_t egid;
    uint32_t suid;
    uint32_t sgid;
    uint32_t fsuid;
    uint32_t fsgid;
    int32_t exit_code;
};

constexpr uint64_t PIDFD_INFO_PID = 1ULL << 0;
const unsigned long PIDFD_GET_INFO = _IOWR(0xFF, 11, struct pidfd_info_pid);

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
        /* Kernels without process builders reject the unknown flag. */
        AutoCloseFD fd = syscall(SYS_pidfd_open, 0, PIDFD_EMPTY);
        return bool(fd);
    }();
    return result;
}

Embryo::Embryo()
{
    builder = syscall(SYS_pidfd_open, 0, PIDFD_EMPTY);
    if (!builder)
        throw SysError("creating a process builder");
}

Embryo & Embryo::setFd(Descriptor remoteFd, Descriptor localFd, bool closeOnExec)
{
    pidfd_config_fd arg{
        .fd = localFd,
        .child_fd = static_cast<uint32_t>(remoteFd),
        .flags = closeOnExec ? static_cast<uint32_t>(O_CLOEXEC) : 0,
        .reserved = 0,
    };
    if (pidfdConfig(builder.get(), PIDFD_CONFIG_SET_FD, arg) == -1)
        throw SysError("installing file descriptor %d as %d in a new process", localFd, remoteFd);
    return *this;
}

Embryo & Embryo::chdir(Descriptor dirFd)
{
    pidfd_config_dir arg{.dirfd = dirFd, .reserved = 0};
    if (pidfdConfig(builder.get(), PIDFD_CONFIG_SET_CWD, arg) == -1)
        throw SysError("setting the working directory of a new process");
    return *this;
}

Embryo & Embryo::chroot(Descriptor dirFd)
{
    pidfd_config_dir arg{.dirfd = dirFd, .reserved = 0};
    if (pidfdConfig(builder.get(), PIDFD_CONFIG_SET_ROOT, arg) == -1)
        throw SysError("setting the root directory of a new process");
    return *this;
}

Embryo & Embryo::setsid()
{
    pidfd_config_flags arg{.flags = PIDFD_FLAG_SETSID, .reserved = 0};
    if (pidfdConfig(builder.get(), PIDFD_CONFIG_SET_FLAGS, arg) == -1)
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
    if (pidfdConfig(builder.get(), PIDFD_CONFIG_SET_IDS, arg) == -1)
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
    if (pidfdConfig(builder.get(), PIDFD_CONFIG_SET_RLIMIT, arg) == -1)
        throw SysError("setting resource limit %d of a new process", resource);
    return *this;
}

Embryo & Embryo::noNewPrivs()
{
    pidfd_config_flags arg{.flags = PIDFD_FLAG_NO_NEW_PRIVS, .reserved = 0};
    if (pidfdConfig(builder.get(), PIDFD_CONFIG_SET_FLAGS, arg) == -1)
        throw SysError("setting no_new_privs for a new process");
    return *this;
}

Embryo & Embryo::dieWithParent()
{
    pidfd_config_flags arg{.flags = PIDFD_FLAG_DIE_WITH_PARENT, .reserved = 0};
    if (pidfdConfig(builder.get(), PIDFD_CONFIG_SET_FLAGS, arg) == -1)
        throw SysError("making a new process die with its parent");
    return *this;
}

Embryo & Embryo::setNamespace(int type, bool newNamespace)
{
    pidfd_config_ns arg{
        .type = static_cast<uint64_t>(type),
        .mode = newNamespace ? PIDFD_NS_NEW : PIDFD_NS_SHARE,
        .reserved = 0,
    };
    if (pidfdConfig(builder.get(), PIDFD_CONFIG_SET_NS, arg) == -1)
        throw SysError("choosing namespace 0x%x of a new process", type);
    return *this;
}

Embryo & Embryo::shareNamespaces(int types)
{
    for (int bit = 1; bit; bit <<= 1)
        if (types & bit)
            setNamespace(bit, false);
    return *this;
}

AutoCloseFD Embryo::namespaceFd(int type)
{
    pidfd_config_ns arg{.type = static_cast<uint64_t>(type), .mode = 0, .reserved = 0};
    AutoCloseFD fd = pidfdConfig(builder.get(), PIDFD_CONFIG_GET_NS_FD, arg);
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
    if (pidfdConfig(builder.get(), PIDFD_CONFIG_SET_SECCOMP, arg) == -1)
        throw SysError("installing a seccomp filter for a new process");
    return *this;
}

Embryo & Embryo::setPersonality(unsigned long persona)
{
    pidfd_config_personality arg{.persona = static_cast<uint32_t>(persona), .reserved = 0};
    if (pidfdConfig(builder.get(), PIDFD_CONFIG_SET_PERSONALITY, arg) == -1)
        throw SysError("setting the personality of a new process");
    return *this;
}

Pid Embryo::exec(
    const std::filesystem::path & program, const Strings & args, const Strings & env, Descriptor dirFd, int flags) &&
{
    auto argv = stringsToCharPtrs(args);
    auto envp = stringsToCharPtrs(env);
    pidfd_config_run arg{
        .dirfd = dirFd,
        .flags = static_cast<uint32_t>(flags),
        .path = reinterpret_cast<uintptr_t>(program.c_str()),
        .argv = reinterpret_cast<uintptr_t>(argv.data()),
        .envp = reinterpret_cast<uintptr_t>(envp.data()),
    };
    AutoCloseFD pidFd = pidfdConfig(builder.get(), PIDFD_CONFIG_RUN, arg);
    if (!pidFd)
        throw SysError("executing %s", PathFmt(program));

    /* The process is our child, so its pid stays ours until we reap it. */
    pidfd_info_pid info{};
    info.mask = PIDFD_INFO_PID;
    if (ioctl(pidFd.get(), PIDFD_GET_INFO, &info) == -1)
        throw SysError("getting the pid of %s", PathFmt(program));
    return Pid(static_cast<pid_t>(info.pid));
}

} // namespace nix::linux
