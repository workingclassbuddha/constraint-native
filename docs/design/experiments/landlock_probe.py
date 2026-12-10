"""Experiment: Landlock read/write confinement via raw syscalls (no deps)."""
import ctypes, os, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
SYS_create, SYS_add, SYS_restrict = 444, 445, 446
abi = libc.syscall(SYS_create, None, 0, 1)
# FS access rights (ABI1..): execute, write_file, read_file, read_dir, remove_dir, remove_file, make_*...
EXECUTE, WRITE_FILE, READ_FILE, READ_DIR = 1, 2, 4, 8
ALL_FS = (1 << 13) - 1  # ABI1 rights; plus REFER(13) TRUNCATE(14) IOCTL_DEV(15) on newer ABIs
if abi >= 2: ALL_FS |= 1 << 13
if abi >= 3: ALL_FS |= 1 << 14
if abi >= 5: ALL_FS |= 1 << 15
attr = struct.pack("QQQ", ALL_FS, 0, 0)  # handled_access_fs, handled_access_net, scoped
buf = ctypes.create_string_buffer(attr)
ruleset = libc.syscall(SYS_create, buf, len(attr), 0)
assert ruleset >= 0, os.strerror(ctypes.get_errno())
def allow(path, rights):
    fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    rule = ctypes.create_string_buffer(struct.pack("=Qi", rights, fd))
    r = libc.syscall(SYS_add, ruleset, 1, rule, 0)  # LANDLOCK_RULE_PATH_BENEATH=1
    assert r == 0, os.strerror(ctypes.get_errno())
    os.close(fd)
for system in ["/usr", "/lib", "/lib64", "/bin", "/etc", "/proc", "/dev"]:
    if os.path.exists(system): allow(system, EXECUTE | READ_FILE | READ_DIR)
allow(sys.argv[1], ALL_FS)  # the "capsule"
libc.prctl(38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS
assert libc.syscall(SYS_restrict, ruleset, 0) == 0, os.strerror(ctypes.get_errno())
def attempt(label, fn):
    try: fn(); print(f"{label}=ALLOWED")
    except Exception as e: print(f"{label}=DENIED:{type(e).__name__}")
attempt("read_capsule", lambda: open(os.path.join(sys.argv[1], "a.txt")).read())
attempt("write_capsule", lambda: open(os.path.join(sys.argv[1], "b.txt"), "w").write("x"))
attempt("read_secret", lambda: open("/tmp/exp/secret/s.txt").read())
attempt("write_outside", lambda: open("/tmp/exp/evil.txt", "w").write("x"))
attempt("read_home", lambda: os.listdir(os.path.expanduser("~")))
print("abi", abi)
