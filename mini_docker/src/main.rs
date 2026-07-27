use anyhow::{Context, Result};
use caps::{CapSet, Capability};
use flate2::read::GzDecoder;
use nix::libc;
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::sched::{CloneFlags, unshare};
use nix::sys::wait::waitpid;
use nix::unistd::{ForkResult, execv, fork, getpid, pivot_root};
use std::env;
use std::ffi::CString;
use std::fs;
use std::path::{Path, PathBuf};
use tar::Archive;
use uuid::Uuid;

const ALPINE_ROOTFS_URL: &str = "https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-minirootfs-3.24.0-x86_64.tar.gz";

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const MINIDOCKER_SLICE: &str = "minidocker.slice";

// the unprivileged uid/gid the container app runs as
const CONTAINER_UID: u32 = 10000;
const CONTAINER_GID: u32 = 10000;

// virtual filesystems mounted inside the container; skipped when chowning so we
// don't try to chown procfs/sysfs entries
const VIRTUAL_MOUNTS: [&str; 3] = ["/proc", "/sys", "/run"];

enum CgroupSetting {
    Cpu,
    Memory,
    MemorySwap,
}

impl CgroupSetting {
    fn file(&self) -> &'static str {
        match self {
            CgroupSetting::Cpu => "cpu.max",
            CgroupSetting::Memory => "memory.max",
            CgroupSetting::MemorySwap => "memory.swap.max",
        }
    }
}

fn init() -> Result<PathBuf> {
    let env = env_logger::Env::new().filter("LOG_LEVEL");
    env_logger::init_from_env(env);

    let container_id = Uuid::new_v4();
    let container_dir = PathBuf::from("/tmp").join(container_id.to_string());
    log::info!(
        "creating container {} at {}",
        container_id,
        container_dir.display()
    );

    // create the overlayfs folder structure
    for sub in ["lower", "upper", "work", "merged"] {
        fs::create_dir_all(container_dir.join(sub))?;
    }

    log::info!("downloading alpine rootfs from {}", ALPINE_ROOTFS_URL);
    let response = reqwest::blocking::get(ALPINE_ROOTFS_URL)?.error_for_status()?;
    let bytes = response.bytes()?;

    log::info!(
        "extracting rootfs into {}",
        container_dir.join("lower").display()
    );
    let tar = GzDecoder::new(&bytes[..]);
    let mut archive = Archive::new(tar);
    archive.unpack(container_dir.join("lower"))?;

    let merged = container_dir.join("merged");
    let data = format!(
        "lowerdir={},upperdir={},workdir={}",
        container_dir.join("lower").display(),
        container_dir.join("upper").display(),
        container_dir.join("work").display(),
    );
    log::info!("mounting overlayfs at {}", merged.display());
    mount(
        Some("overlay"),
        &merged,
        Some("overlay"),
        MsFlags::empty(),
        Some(data.as_str()),
    )?;

    Ok(container_dir)
}

/// Return ath to this container's child cgroup
fn container_cgroup_dir(container_dir: &Path) -> Result<PathBuf> {
    let container_id = container_dir
        .file_name()
        .and_then(|name| name.to_str())
        .context("container dir has no valid file name")?;
    Ok(Path::new(CGROUP_ROOT)
        .join(MINIDOCKER_SLICE)
        .join(format!("container-{container_id}")))
}

fn set_cgroups(container_dir: &Path) -> Result<()> {
    // make the minidocker slice and a child cgroup for our container
    let container_cgroup = container_cgroup_dir(container_dir)?;
    let slice_dir = Path::new(CGROUP_ROOT).join(MINIDOCKER_SLICE);
    log::info!("creating cgroup {}", container_cgroup.display());
    fs::create_dir_all(&container_cgroup)?;

    // enable modifying cpu and memory for the child cgroup
    fs::write(slice_dir.join("cgroup.subtree_control"), "+memory +cpu")
        .context("failed to enable controllers on the slice")?;

    // the (hardcoded) memory limits to apply
    let limits = [
        (CgroupSetting::Cpu, "10000 100000"),
        (CgroupSetting::Memory, "500M"),
        (CgroupSetting::MemorySwap, "0"),
    ];

    for (setting, value) in limits {
        let path = container_cgroup.join(setting.file());
        log::info!("setting {} = {}", path.display(), value);
        fs::write(&path, value).with_context(|| format!("failed to write {}", path.display()))?;
    }

    Ok(())
}

fn change_root(container_dir: &Path) -> Result<()> {
    log::info!("Isolating files... pivoting root dir...");
    let merged = container_dir.join("merged");
    let old_root = merged.join("old_root");

    // stop our mount changes from propagating back to the host mount tree
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .context("failed to make / rprivate")?;

    fs::create_dir_all(&old_root)?;

    // enter the new root and pivot into it, stashing the old root under old_root. Remove old_root for complete isolation.
    env::set_current_dir(&merged).context("chdir to merged failed")?;
    pivot_root(".", "old_root").context("pivot_root failed")?;

    env::set_current_dir("/").context("chdir / failed")?;
    umount2("/old_root", MntFlags::MNT_DETACH).context("umount old_root failed")?;
    fs::remove_dir_all("/old_root").context("rm old_root failed")?;

    // mount the virtual filesystems the container expects like proc (so ps only sees containter's processes)
    let vfs = [("proc", "proc", "/proc")];
    for (source, fstype, target) in vfs {
        log::info!("mounting {} at {}", fstype, target);
        mount(
            Some(source),
            target,
            Some(fstype),
            MsFlags::empty(),
            None::<&str>,
        )
        .with_context(|| format!("mount {} at {} failed", fstype, target))?;
    }

    Ok(())
}

fn set_capabilities() -> Result<()> {
    log::info!("dropping capabilities...");

    let drop_caps = [
        Capability::CAP_AUDIT_CONTROL,
        Capability::CAP_AUDIT_READ,
        Capability::CAP_AUDIT_WRITE,
        Capability::CAP_BLOCK_SUSPEND,
        Capability::CAP_DAC_READ_SEARCH,
        Capability::CAP_FSETID,
        Capability::CAP_IPC_LOCK,
        Capability::CAP_MAC_ADMIN,
        Capability::CAP_MAC_OVERRIDE,
        Capability::CAP_MKNOD,
        Capability::CAP_SETFCAP,
        Capability::CAP_SYSLOG,
        Capability::CAP_SYS_ADMIN,
        Capability::CAP_SYS_BOOT,
        Capability::CAP_SYS_MODULE,
        Capability::CAP_SYS_NICE,
        Capability::CAP_SYS_RAWIO,
        Capability::CAP_SYS_RESOURCE,
        Capability::CAP_SYS_TIME,
        Capability::CAP_WAKE_ALARM,
        Capability::CAP_SYS_CHROOT,
    ];

    // drop each capability from the bounding set via prctl, so it can never be
    // reacquired by this process or its children
    for cap in drop_caps {
        let ret =
            unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap.index() as libc::c_ulong, 0, 0, 0) };
        if ret != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("PR_CAPBSET_DROP {:?} failed", cap));
        }
    }

    log::info!("dropping future childs capabilities...");
    for cap in drop_caps {
        caps::drop(None, CapSet::Inheritable, cap)
            .with_context(|| format!("clearing inheritable {:?} failed", cap))?;
    }

    Ok(())
}

/// Basically chown -R
fn chown_recursive(path: &Path, uid: u32, gid: u32) -> Result<()> {
    std::os::unix::fs::lchown(path, Some(uid), Some(gid))
        .with_context(|| format!("chown {} failed", path.display()))?;

    // only recurse into real directories, never through symlinks
    if fs::symlink_metadata(path)?.is_dir() {
        for entry in fs::read_dir(path)? {
            let child = entry?.path();
            if VIRTUAL_MOUNTS.iter().any(|m| child == Path::new(m)) {
                continue;
            }
            chown_recursive(&child, uid, gid)?;
        }
    }
    Ok(())
}

fn drop_privileges() -> Result<()> {
    log::info!("chowning / to {}:{}", CONTAINER_UID, CONTAINER_GID);
    chown_recursive(Path::new("/"), CONTAINER_UID, CONTAINER_GID)?;

    log::info!("dropping to {}:{}", CONTAINER_UID, CONTAINER_GID);
    if unsafe { libc::setgid(CONTAINER_GID) } != 0 {
        return Err(std::io::Error::last_os_error()).context("setgid failed");
    }
    if unsafe { libc::setuid(CONTAINER_UID) } != 0 {
        return Err(std::io::Error::last_os_error()).context("setuid failed");
    }

    Ok(())
}

fn unshare_namespaces() -> Result<()> {
    // Example flags
    let flags = CloneFlags::CLONE_NEWNET | CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWPID;
    log::info!("unsharing net, mount and pid namespaces");
    unshare(flags).context("unshare failed")
}

/// Move the current process into the container cgroup, so it and its children
/// inherit the resource limits.
fn join_cgroup(container_dir: &Path) -> Result<()> {
    let cgroup_procs = container_cgroup_dir(container_dir)?.join("cgroup.procs");
    let pid = getpid();
    fs::write(&cgroup_procs, pid.as_raw().to_string())
        .with_context(|| format!("failed to join cgroup {}", cgroup_procs.display()))
}

fn exec_shell() -> Result<()> {
    let sh = CString::new("/bin/sh").expect("static string has no nul");
    execv(&sh, &[&sh]).context("execv /bin/sh failed")?;
    Ok(())
}

/// The container init (pid 1): containerize and then run the app.
fn contain(container_dir: &Path) -> Result<()> {
    join_cgroup(container_dir)?;
    change_root(container_dir)?;
    set_capabilities()?;
    drop_privileges()?;
    exec_shell()
}

fn run() -> Result<()> {
    let container_dir = init()?;
    set_cgroups(&container_dir)?;
    unshare_namespaces()?;

    match unsafe { fork() }.context("fork failed")? {
        ForkResult::Parent { child } => {
            log::info!("spawned container init as pid {}", child);
            waitpid(child, None).context("waitpid failed")?;
        }
        ForkResult::Child => contain(&container_dir)?,
    }

    Ok(())
}

fn main() {
    if let Err(e) = run() {
        log::error!("mini_docker failed: {:#}", e);
        std::process::exit(1);
    }
}
