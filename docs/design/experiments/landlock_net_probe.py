"""Experiment: Landlock (ABI>=4) TCP connect restricted to one port."""
import ctypes, os, socket, struct, sys, threading
libc = ctypes.CDLL(None, use_errno=True)
listener = socket.socket(); listener.bind(("127.0.0.1", 0)); listener.listen(4)
allowed_port = listener.getsockname()[1]
other = socket.socket(); other.bind(("127.0.0.1", 0)); other.listen(4)
other_port = other.getsockname()[1]
threading.Thread(target=lambda: [listener.accept() for _ in range(2)], daemon=True).start()
threading.Thread(target=lambda: [other.accept() for _ in range(2)], daemon=True).start()
BIND_TCP, CONNECT_TCP = 1, 2
attr = ctypes.create_string_buffer(struct.pack("QQQ", 0, BIND_TCP | CONNECT_TCP, 0))
rs = libc.syscall(444, attr, 24, 0); assert rs >= 0, os.strerror(ctypes.get_errno())
rule = ctypes.create_string_buffer(struct.pack("=QQ", CONNECT_TCP, allowed_port))  # landlock_net_port_attr
assert libc.syscall(445, rs, 2, rule, 0) == 0, os.strerror(ctypes.get_errno())  # LANDLOCK_RULE_NET_PORT=2
libc.prctl(38, 1, 0, 0, 0)
assert libc.syscall(446, rs, 0) == 0
for label, port in [("connect_allowed_port", allowed_port), ("connect_other_port", other_port)]:
    s = socket.socket(); s.settimeout(3)
    try: s.connect(("127.0.0.1", port)); print(f"{label}=ALLOWED")
    except Exception as e: print(f"{label}=DENIED:{type(e).__name__}")
s = socket.socket(); s.settimeout(3)
try: s.connect(("1.1.1.1", 443)); print("connect_internet_443=ALLOWED")
except Exception as e: print(f"connect_internet_443=DENIED:{type(e).__name__}")
u = socket.socket(socket.AF_UNIX)
try: u.connect("/nonexistent.sock")
except FileNotFoundError: print("unix_connect=NOT_BLOCKED_BY_LANDLOCK_NET (FileNotFound, i.e. reached the path lookup)")
except PermissionError: print("unix_connect=DENIED")
