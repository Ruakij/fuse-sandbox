//go:build linux && mounttest

// Real sandboxes around a real FUSE daemon. Needs root, a Linux kernel and
// /dev/fuse, so it is behind the mounttest build tag: see "make test-mount".
//
// The daemon is loopfs serving the sandbox's own root at the target, so reading
// the target from the host shows exactly what a daemon in the sandbox can reach.
package sandbox

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const fuseSuperMagic = 0x65735546

var sandboxBin, loopfsBin string

func TestMain(m *testing.M) {
	Init()
	dir, err := os.MkdirTemp("", "fuse-sandbox-bin")
	if err != nil {
		panic(err)
	}
	sandboxBin, loopfsBin = filepath.Join(dir, "fuse-sandbox"), filepath.Join(dir, "loopfs")
	for bin, pkg := range map[string]string{sandboxBin: "../../cmd/fuse-sandbox", loopfsBin: "../../test/loopfs"} {
		cmd := exec.Command("go", "build", "-o", bin, pkg)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			panic(string(out))
		}
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

type env struct {
	root, target, data, secret string
}

// newEnv lays out a target and a data dir on a shared mount, as a kubelet pods
// dir and a hostPath would be.
func newEnv(t *testing.T) *env {
	t.Helper()
	root := t.TempDir()
	must(t, unix.Mount(root, root, "", unix.MS_BIND, ""))
	t.Cleanup(func() { _ = unix.Unmount(root, unix.MNT_DETACH) })
	must(t, unix.Mount("", root, "", unix.MS_REC|unix.MS_SHARED, ""))

	e := &env{root: root, target: filepath.Join(root, "target"), data: filepath.Join(root, "data"), secret: filepath.Join(root, "secret")}
	for _, d := range []string{e.target, e.data, e.secret, filepath.Join(e.data, "sub")} {
		must(t, os.MkdirAll(d, 0o755))
	}
	must(t, os.WriteFile(filepath.Join(e.data, "file"), []byte("data"), 0o644))
	must(t, os.WriteFile(filepath.Join(e.secret, "shadow"), []byte("secret"), 0o600))
	return e
}

func (e *env) args(extra ...string) []string {
	args := append([]string{"-target", e.target + ":/t", "-dev", "/dev/fuse"}, extra...)
	return append(args, "--", loopfsBin, "/", "/t")
}

// start runs the sandbox and returns once its mount is live at the target, and a
// channel closed on its exit.
func (e *env) start(t *testing.T, extra ...string) <-chan struct{} {
	t.Helper()
	return startMounted(t, exec.Command(sandboxBin, e.args(extra...)...), e.target)
}

// daemon starts the sandbox and returns the daemon's host pid.
func (e *env) daemon(t *testing.T, extra ...string) int {
	t.Helper()
	cmd := exec.Command(sandboxBin, e.args(extra...)...)
	startMounted(t, cmd, e.target)
	return childOf(t, cmd.Process.Pid)
}

// childOf returns the pid of the sandbox's daemon, its only child.
func childOf(t *testing.T, sandbox int) int {
	t.Helper()
	ents, err := os.ReadDir("/proc")
	must(t, err)
	for _, d := range ents {
		b, err := os.ReadFile(filepath.Join("/proc", d.Name(), "stat"))
		if err != nil {
			continue
		}
		if f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:])); f[1] == strconv.Itoa(sandbox) {
			pid, _ := strconv.Atoi(d.Name())
			return pid
		}
	}
	t.Fatal("no daemon among the sandbox's children")
	return 0
}

// wantOwnFDs fails if the daemon holds a file from outside the sandbox other
// than its stdio: /proc/self/fd would open it for the daemon.
func wantOwnFDs(t *testing.T, pid int) {
	t.Helper()
	dir := fmt.Sprintf("/proc/%d/", pid)
	b, err := os.ReadFile(dir + "mountinfo")
	must(t, err)
	mounts := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 0 {
			mounts[f[0]] = true
		}
	}
	ents, err := os.ReadDir(dir + "fd")
	must(t, err)
	for _, ent := range ents {
		if n, _ := strconv.Atoi(ent.Name()); n < 3 {
			continue
		}
		link, err := os.Readlink(dir + "fd/" + ent.Name())
		if errors.Is(err, fs.ErrNotExist) {
			continue // closed meanwhile
		}
		must(t, err)
		info, err := os.ReadFile(dir + "fdinfo/" + ent.Name())
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		must(t, err)
		// Pipes, sockets and anonymous inodes lead nowhere.
		if !strings.HasPrefix(link, "/") {
			continue
		}
		for _, l := range strings.Split(string(info), "\n") {
			if id, ok := strings.CutPrefix(l, "mnt_id:"); ok && !mounts[strings.TrimSpace(id)] {
				t.Errorf("daemon holds fd %s on %s, outside the sandbox", ent.Name(), link)
			}
		}
	}
}

func startMounted(t *testing.T, cmd *exec.Cmd, target string) <-chan struct{} {
	t.Helper()
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	startDying(t, cmd)
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		_ = unix.Unmount(target, unix.MNT_DETACH)
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
		}
	})

	deadline := time.Now().Add(10 * time.Second)
	for !isFUSE(target) {
		select {
		case <-exited:
			t.Fatalf("sandbox exited before mounting: %v\n%s", cmd.ProcessState, &out)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("no FUSE mount at %s within 10s\n%s", target, &out)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return exited
}

// startDying starts cmd to be killed along with the test. An orphaned sandbox
// would keep a fuzz worker's pipes to its coordinator open, and hang it.
func startDying(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Pdeathsig = unix.SIGKILL
	must(t, cmd.Start())
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func isFUSE(path string) bool {
	var st unix.Statfs_t
	return unix.Statfs(path, &st) == nil && st.Type == fuseSuperMagic
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	must(t, err)
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func mountCount(t *testing.T) int {
	t.Helper()
	b, err := os.ReadFile("/proc/self/mountinfo")
	must(t, err)
	return strings.Count(string(b), "\n")
}

func wantContent(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Errorf("read %s = %q, %v; want %q", path, got, err, want)
	}
}

func TestSandboxHoldsOnlyWhatIsBound(t *testing.T) {
	e := newEnv(t)
	before := mountCount(t)
	e.start(t, "-bind", e.data+":/data")

	if got := mountCount(t) - before; got != 1 {
		t.Errorf("host gained %d mounts, want only the target", got)
	}
	binDir := strings.Split(strings.TrimPrefix(loopfsBin, "/"), "/")[0]
	want := []string{binDir, "data", "dev", "proc", "t"}
	slices.Sort(want)
	if got := names(t, e.target); !slices.Equal(got, want) {
		t.Errorf("sandbox root = %v, want %v", got, want)
	}
	if got, want := names(t, filepath.Join(e.target, "dev")), []string{"fuse", "null"}; !slices.Equal(got, want) {
		t.Errorf("sandbox /dev = %v, want %v", got, want)
	}
	wantContent(t, filepath.Join(e.target, "data", "file"), "data")

	if got := names(t, filepath.Join(e.target, "proc")); !slices.Equal(got, []string{"self"}) {
		t.Errorf("sandbox /proc = %v, want only self", got)
	}
	if got := names(t, filepath.Join(e.target, "proc", "self")); !slices.Equal(got, []string{"fd"}) {
		t.Errorf("sandbox /proc/self = %v, want only fd", got)
	}
}

func TestMountinfo(t *testing.T) {
	e := newEnv(t)
	pid := e.daemon(t, "-mountinfo")
	if got := names(t, filepath.Join(e.target, "proc", "self")); !slices.Equal(got, []string{"fd", "mountinfo"}) {
		t.Errorf("sandbox /proc/self = %v, want fd and mountinfo", got)
	}
	// Not through loopfs, which serves proc files by their size of 0.
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/root/proc/self/mountinfo", pid))
	must(t, err)
	var points []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		points = append(points, strings.Fields(l)[4])
	}
	if !slices.Contains(points, "/t") || slices.Contains(points, e.target) {
		t.Errorf("sandbox mountinfo has mountpoints %v, want the sandbox's", points)
	}
}

// TestBindAttributes checks that binds hold no devices or setuid programs, but
// may hold helpers the daemon runs, like fusermount3.
func TestBindAttributes(t *testing.T) {
	e := newEnv(t)
	pid := e.daemon(t, "-bind", e.data+":/data")
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/mountinfo", pid))
	must(t, err)
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 5 && f[4] == "/data" {
			opts := strings.Split(f[5], ",")
			if !slices.Contains(opts, "nosuid") || !slices.Contains(opts, "nodev") || slices.Contains(opts, "noexec") {
				t.Errorf("/data mounted %s, want nosuid,nodev and exec", f[5])
			}
			return
		}
	}
	t.Error("no /data in the daemon's mountinfo")
}

func TestInheritedFDsStayOut(t *testing.T) {
	e := newEnv(t)
	secret, err := os.Open(e.secret)
	must(t, err)
	defer secret.Close()
	cmd := exec.Command(sandboxBin, e.args()...)
	cmd.ExtraFiles = []*os.File{secret}
	startMounted(t, cmd, e.target)
	wantOwnFDs(t, childOf(t, cmd.Process.Pid))
}

func TestNamespaces(t *testing.T) {
	for _, share := range []bool{false, true} {
		var extra []string
		if share {
			extra = append(extra, "-share-net")
		}
		pid := newEnv(t).daemon(t, extra...)
		for _, ns := range []string{"mnt", "pid", "ipc", "uts", "cgroup", "net"} {
			host, err := os.Readlink("/proc/self/ns/" + ns)
			must(t, err)
			daemon, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/%s", pid, ns))
			must(t, err)
			if want := !share || ns != "net"; (host != daemon) != want {
				t.Errorf("share-net=%v: daemon has its own %s namespace: %v, want %v", share, ns, host != daemon, want)
			}
		}
	}
}

func TestPrivileges(t *testing.T) {
	pid := newEnv(t).daemon(t)
	var keep uint64
	for _, c := range keptCaps {
		keep |= 1 << c
	}
	want := map[string]string{
		"CapInh": fmt.Sprintf("%016x", 0), "CapPrm": fmt.Sprintf("%016x", keep), "CapEff": fmt.Sprintf("%016x", keep),
		"CapBnd": fmt.Sprintf("%016x", keep), "CapAmb": fmt.Sprintf("%016x", 0), "NoNewPrivs": "1",
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	must(t, err)
	for _, l := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(l, ":")
		if w, ok := want[k]; ok {
			if v = strings.TrimSpace(v); v != w {
				t.Errorf("daemon %s = %s, want %s", k, v, w)
			}
			delete(want, k)
		}
	}
	for k := range want {
		t.Errorf("no %s in the daemon's status", k)
	}
}

// The mountpoints of the new root have to be traversable for whatever uid the
// daemon acts as, and the daemon keeps the umask it was started with.
func TestUmaskOfTheCallerDoesNotCloseTheRoot(t *testing.T) {
	const umask = 0o077
	old := unix.Umask(umask)
	t.Cleanup(func() { unix.Umask(old) })
	e := newEnv(t)
	pid := e.daemon(t, "-bind", e.data+":/a/b/data")
	for _, dir := range []string{"/a", "/a/b"} {
		fi, err := os.Stat(fmt.Sprintf("/proc/%d/root%s", pid, dir))
		must(t, err)
		if got := fi.Mode().Perm(); got != 0o755 {
			t.Errorf("%s in the sandbox has mode %o, want 755", dir, got)
		}
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	must(t, err)
	if want := fmt.Sprintf("Umask:\t%04o\n", umask); !strings.Contains(string(b), want) {
		t.Errorf("daemon status lacks %q", want)
	}
}

func TestUnmountingTheTargetStopsTheSandbox(t *testing.T) {
	e := newEnv(t)
	exited := e.start(t)
	must(t, unix.Unmount(e.target, unix.MNT_DETACH))
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("sandbox still running 5s after its target was unmounted")
	}
}

func TestBindStaysOnTheCheckedDirectory(t *testing.T) {
	e := newEnv(t)
	e.start(t, "-bind", e.data+":/data")

	must(t, os.Rename(e.data, e.data+".old"))
	must(t, os.Symlink(e.secret, e.data))

	if got := names(t, filepath.Join(e.target, "data")); slices.Contains(got, "shadow") {
		t.Errorf("swapped-in directory reached the sandbox: %v", got)
	}
	wantContent(t, filepath.Join(e.target, "data", "file"), "data")
}

// TestBindsTakeNoSubmounts checks the pair the bind policy rests on: a mount
// appearing under a bind's source on the host stays outside the sandbox, at
// every depth and whether the bind is writable or read-only, while the target
// still propagates the daemon's mount out to the host.
func TestBindsTakeNoSubmounts(t *testing.T) {
	for _, flag := range []string{"-bind", "-ro-bind"} {
		t.Run(flag, func(t *testing.T) {
			e := newEnv(t)
			sub := filepath.Join(e.data, "sub")
			// Present when the bind is cloned, so its own propagation must be cut too.
			must(t, unix.Mount("early", sub, "tmpfs", 0, ""))
			t.Cleanup(func() { _ = unix.Unmount(sub, unix.MNT_DETACH) })
			e.start(t, flag, e.data+":/data")
			// start waits for the daemon's mount at the host path of the target.
			if !isFUSE(e.target) {
				t.Fatal("the daemon's mount did not propagate out to the target")
			}

			deeper := filepath.Join(sub, "deeper")
			must(t, os.Mkdir(deeper, 0o755))
			must(t, unix.Mount("late", deeper, "tmpfs", 0, ""))
			t.Cleanup(func() { _ = unix.Unmount(deeper, unix.MNT_DETACH) })
			must(t, os.WriteFile(filepath.Join(deeper, "late"), []byte("late"), 0o644))

			inside := filepath.Join(e.target, "data", "sub", "deeper", "late")
			if _, err := os.Stat(inside); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("stat %s = %v, want the host mount to stay outside the bind", inside, err)
			}
			wantContent(t, filepath.Join(e.target, "data", "file"), "data")
		})
	}
}

func TestReadOnlyBind(t *testing.T) {
	e := newEnv(t)
	e.start(t, "-ro-bind", e.data+":/data")

	wantContent(t, filepath.Join(e.target, "data", "file"), "data")
	err := os.WriteFile(filepath.Join(e.target, "data", "new"), nil, 0o644)
	if !errors.Is(err, unix.EROFS) {
		t.Errorf("write through a read-only bind = %v, want EROFS", err)
	}
}

func TestRefusesSymlinkedHostPaths(t *testing.T) {
	e := newEnv(t)
	link := filepath.Join(e.root, "link")
	must(t, os.Symlink(e.data, link))

	out, err := exec.Command(sandboxBin, e.args("-bind", link+":/data")...).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "contains a symlink") {
		t.Errorf("bind of a symlinked path = %v, %s; want a refusal", err, out)
	}
	if isFUSE(e.target) {
		t.Error("target was mounted despite the refusal")
	}
}

func TestCommand(t *testing.T) {
	e := newEnv(t)
	cmd, err := Command(&Config{
		Target:  Bind{Host: e.target, Sandbox: "/t"},
		Binds:   []Bind{{Host: e.data, Sandbox: "/data", ReadOnly: true}},
		Devices: []string{"/dev/fuse"},
		Command: []string{loopfsBin, "/", "/t"},
	})
	must(t, err)
	exited := startMounted(t, cmd, e.target)

	wantContent(t, filepath.Join(e.target, "data", "file"), "data")
	must(t, unix.Unmount(e.target, unix.MNT_DETACH))
	<-exited
	if !cmd.ProcessState.Success() {
		t.Errorf("sandbox exited with %v after its target was unmounted", cmd.ProcessState)
	}
}
