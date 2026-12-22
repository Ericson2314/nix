#pragma once

#include "chroot-derivation-builder.hh"
#include "linux-derivation-builder.hh"

namespace nix {

struct ChrootLinuxDerivationBuilder : ChrootDerivationBuilder, LinuxDerivationBuilder
{
    /**
     * Pipe for synchronising updates to the builder namespaces.
     */
    Pipe userNamespaceSync;

    /**
     * The mount namespace and user namespace of the builder, used to add additional
     * paths to the sandbox as a result of recursive Nix calls.
     */
    AutoCloseFD sandboxMountNamespace;
    AutoCloseFD sandboxUserNamespace;

    /**
     * On Linux, whether we're doing the build in its own user
     * namespace.
     */
    bool usingUserNamespace = true;

    /**
     * The cgroup of the builder, if any.
     */
    std::optional<std::filesystem::path> cgroup;

    ChrootLinuxDerivationBuilder(
        std::shared_ptr<BuildingStore> store,
        std::shared_ptr<DerivationBuilderCallbacks> miscMethods,
        DerivationBuilderParams params)
        : UnixDerivationBuilderImpl{store, miscMethods, params}
        , ChrootDerivationBuilder{store, miscMethods, params}
        , LinuxDerivationBuilder{store, miscMethods, params}
    {
    }

    uid_t sandboxUid();

    gid_t sandboxGid() override;

    std::unique_ptr<UserLock> getBuildUser() override;

    void prepareUser() override;

    void prepareSandbox() override;

    void startChild(Descriptor builderOut) override;

    void enterChroot() override;

    /**
     * Whether the builder is to be in a mount namespace. If not, its root is
     * in a mount tree that is in none.
     */
    bool needsMountNamespace();

    /**
     * Do something that drops our supplementary groups. If that is not
     * permitted, that is an error only if the settings say so.
     */
    void withoutSupplementaryGroups(fun<void()> drop);

    /**
     * Where a builtin builder's process moves itself into the cgroup, if any.
     * The sandbox does not have that file.
     */
    AutoCloseFD cgroupProcs;

    pid_t forkBuiltin(fun<void()> main) override;

    void confineBuiltin() override;

    /**
     * The sandbox's mount tree, built from the outside by
     * makeSandboxTree() as a detached tree. The builder gets its root there,
     * or in a mount namespace made from it.
     */
    AutoCloseFD sandboxTree;

    /**
     * Build `sandboxTree`, with a /proc for the PID namespace `pidNs`, and,
     * if it needs one, a /sys for the network namespace `netNs`.
     */
    void makeSandboxTree(Descriptor pidNs, Descriptor netNs);

    /**
     * Choose the embryonic builder's namespaces and set them up, and give
     * it its root in `sandboxTree`.
     */
    Embryo & confineEmbryo(Embryo & embryo) override;

    /**
     * Give the builder the sandbox user, which with a user namespace is
     * mapped to the build user.
     */
    Embryo & setEmbryoUser(Embryo & embryo) override;

    /**
     * Set up the sandbox's /dev, and the files fixed-output derivations
     * get, in the chroot directory and `pathsInChroot`.
     */
    void prepareSandboxDev();

    /**
     * Write the sandbox's /etc/passwd and /etc/group, once its uid and
     * gid are known.
     */
    void writeSandboxUsers();

    void setUser() override;

    BuilderExit unprepareBuild() override;

    void killSandbox(bool getStats) override;

    void addDependencyImpl(const StorePath & path) override;
};

} // namespace nix
