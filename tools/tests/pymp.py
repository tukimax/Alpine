# Python's multiprocessing, subprocess and sockets through the hook.
# usage: pymp.py fork|default   (run as a file: the default start method needs a real __main__)
import multiprocessing as mp
import os
import socket
import subprocess
import sys
import time

method = sys.argv[1] if len(sys.argv) > 1 else "default"
if method != "default":
    mp.set_start_method(method, force=True)

out = []


def twice(x):
    time.sleep(0.01)
    return x * 2


def child(q2):
    q2.put(os.getpid())


def with_lock(l2, ev):
    l2.acquire()
    ev.set()
    l2.release()


def run():
    try:
        ctx = mp.get_context()
        l = ctx.Lock()
        l.acquire()
        out.append(("Lock", l.acquire(False) is False))
        l.release()
        q = ctx.Queue()
        q.put("q-ok")
        out.append(("Queue", q.get() == "q-ok"))
        with ctx.Pool(2) as pool:
            out.append(("Pool", pool.map(twice, [1, 2, 3]) == [2, 4, 6]))
        from concurrent.futures import ProcessPoolExecutor
        with ProcessPoolExecutor(2, mp_context=ctx) as ex:
            out.append(("ProcessPoolExecutor", list(ex.map(twice, [5, 6])) == [10, 12]))
        sm = mp.shared_memory.SharedMemory(create=True, size=16)
        sm.buf[0:3] = b"abc"
        out.append(("SharedMemory", bytes(sm.buf[0:3]) == b"abc"))
        sm.close()
        sm.unlink()
        evt = ctx.Event()
        evt.set()
        out.append(("Event", evt.is_set()))
        with ctx.Manager() as m:
            b = m.list([1])
            b.append(2)
            ar = m.Array("i", [1, 2])
            ar[0] = 9
            out.append(("Manager", list(b) == [1, 2] and ar[0] == 9))
        sem = ctx.Semaphore(1)
        sem.acquire()
        out.append(("Semaphore", sem.release() is None))
        q2 = ctx.Queue()
        p = ctx.Process(target=child, args=(q2,))
        p.start()
        out.append(("Process", q2.get() != os.getpid()))
        p.join()
        l2 = ctx.Lock()
        ev = ctx.Event()
        p = ctx.Process(target=with_lock, args=(l2, ev))
        p.start()
        out.append(("LockAcrossProcesses", ev.wait(10)))
        p.join()
        t = ctx.Timer(0.05, lambda: None)
        t.start()
        t.join()
        out.append(("Timer", True))
    except Exception as e:
        out.append(("exception", repr(e)))


def report():
    for name, ok in out:
        print(("PASS" if ok is True else "FAIL"), "py-mp-" + name, "" if ok is True else repr(ok))
    r = subprocess.run(["/bin/echo", "subprocess-ok"], capture_output=True, text=True)
    print("PASS" if r.returncode == 0 and r.stdout == "subprocess-ok\n" else "FAIL", "py-subprocess")
    try:
        subprocess.run(["/no/such/prog"])
        print("FAIL py-subprocess-missing")
    except FileNotFoundError:
        print("PASS py-subprocess-missing")
    p = subprocess.Popen(["/bin/echo", "popen-ok"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    o, e = p.communicate()
    print("PASS" if p.returncode == 0 and o == b"popen-ok\n" else "FAIL", "py-popen", o)
    r = subprocess.run("echo shell-ok; exit 5", shell=True, capture_output=True, text=True)
    print("PASS" if r.returncode == 5 and r.stdout == "shell-ok\n" else "FAIL", "py-shell", (r.returncode, r.stdout))
    r = subprocess.run(["sh", "-c", "exec -a renamed /bin/bash -c 'echo $0'"], capture_output=True, text=True)
    print("PASS" if r.stdout == "renamed\n" else "FAIL", "py-exec-a", r.stdout)
    try:
        ai = socket.getaddrinfo("dl-cdn.alpinelinux.org", "https", socket.AF_INET, socket.SOCK_STREAM)
        print("PASS" if ai and ai[0][4][1] == 443 else "FAIL", "py-getaddrinfo", ai[0][4] if ai else "")
    except Exception as e:
        print("FAIL py-getaddrinfo", repr(e))
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    print("PASS" if s.getsockname()[1] > 0 else "FAIL", "py-socket-bind")
    s.close()
    print("PASS" if socket.if_nameindex()[0][1] == "lo" else "FAIL", "py-if-nameindex", socket.if_nameindex()[:1])
    print("INFO py-cpu-count", os.cpu_count(), "py-exe", os.readlink("/proc/self/exe"), "executable", sys.executable,
          "start", mp.get_start_method(), "cwd", os.getcwd())


if __name__ == "__main__":
    run()
    report()
