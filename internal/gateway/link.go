package gateway

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// gatewayMAC is the gateway's MAC address.
const gatewayMAC = tcpip.LinkAddress("\x02\xb4\x19\x00\x00\x01")

// NewLink makes a network namespace, mounted on path, a new file, whose network leads only to the gateway: it has a TAP device, which gVisor's network stack uses as its own, with its address and its routes, and the link endpoint it returns is the device's other end, which closeTAP closes, once nothing uses the endpoint.
// The namespace lasts until path is unmounted.
func NewLink(path string) (ep stack.LinkEndpoint, closeTAP func(), err error) {
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		return nil, nil, err
	}
	type result struct {
		fd  int
		err error
	}
	done := make(chan result)
	go func() {
		// The thread is in the new namespace: it isn't unlocked, so that it ends with this goroutine, and runs no other.
		runtime.LockOSThread()
		fd, err := newTAP(path)
		done <- result{fd, err}
	}()
	r := <-done
	if r.err != nil {
		return nil, nil, fmt.Errorf("network namespace: %w", r.err)
	}
	if ep, err = tapEndpoint(r.fd); err != nil {
		unix.Close(r.fd)
		return nil, nil, err
	}
	return ep, func() { unix.Close(r.fd) }, nil
}

func tapEndpoint(fd int) (stack.LinkEndpoint, error) {
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	return fdbased.New(&fdbased.Options{
		FDs:                []int{fd},
		MTU:                MTU,
		EthernetHeader:     true,
		Address:            gatewayMAC,
		PacketDispatchMode: fdbased.Readv,
	})
}

// newTAP moves the thread to a new network namespace, which it mounts on path, and returns the descriptor of its TAP device.
func newTAP(path string) (int, error) {
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		return -1, err
	}
	if err := unix.Mount("/proc/thread-self/ns/net", path, "", unix.MS_BIND, ""); err != nil {
		return -1, err
	}
	const name = "eth0"
	fd, err := openTAP(name)
	if err != nil {
		return -1, err
	}
	// gVisor takes the interface's address, MTU and routes from the namespace.
	err = errors.Join(
		ip("link", "set", "lo", "up"),
		ip("addr", "add", fmt.Sprintf("%s/%d", GuestAddr, Network.Bits()), "dev", name),
		ip("link", "set", name, "mtu", strconv.Itoa(MTU), "up"),
		ip("route", "add", "default", "via", GatewayAddr.String()),
	)
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func openTAP(name string) (int, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("/dev/net/tun: %w", err)
	}
	var req struct {
		name  [unix.IFNAMSIZ]byte
		flags uint16
		_     [22]byte
	}
	copy(req.name[:], name)
	req.flags = unix.IFF_TAP | unix.IFF_NO_PI
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&req))); errno != 0 {
		unix.Close(fd)
		return -1, fmt.Errorf("TUNSETIFF %s: %w", name, errno)
	}
	return fd, nil
}

// ip runs in the thread's namespace, as a new process does.
// It is the system's, not one that a sandbox may have left in a directory of $PATH.
func ip(args ...string) error {
	path := "/sbin/ip"
	for _, p := range []string{"/usr/sbin/ip", "/usr/bin/ip", "/bin/ip"} {
		if _, err := os.Stat(p); err == nil {
			path = p
			break
		}
	}
	if out, err := exec.Command(path, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("ip %v: %w: %s", args, err, out)
	}
	return nil
}
