package vault

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// Disable echo on a real terminal; fail closed for redirected input.
func DisableEcho(f *os.File) (func(), error) {
	fd := f.Fd()
	var old syscall.Termios
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&old)))
	if e != 0 {
		return nil, fmt.Errorf("a real interactive terminal is required")
	}
	next := old
	next.Lflag &^= syscall.ECHO | syscall.ECHONL
	next.Lflag |= syscall.ICANON | syscall.ISIG
	next.Iflag |= syscall.ICRNL
	_, _, e = syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&next)))
	if e != 0 {
		return nil, fmt.Errorf("cannot disable terminal echo")
	}
	return func() { syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&old))) }, nil
}
