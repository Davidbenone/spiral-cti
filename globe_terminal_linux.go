package main

import (
	"io"

	"golang.org/x/sys/unix"
	"os"
	"syscall"
	"unsafe"
)

func globeTerminalSize() (int, int, bool) {
	var ws struct{ Rows, Cols, X, Y uint16 }
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, os.Stdout.Fd(), syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&ws)))
	return int(ws.Cols), int(ws.Rows), e == 0 && ws.Cols > 0 && ws.Rows > 0 && os.Getenv("TERM") != "dumb"
}

func globeOutputMode() (func(), error) { return func() {}, nil }

func globeInputMode() (func() (string, error), func(), error) {
	fd := int(os.Stdin.Fd())
	mode, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, nil, err
	}
	keys := *mode
	keys.Lflag &^= unix.ICANON | unix.ECHO
	keys.Cc[unix.VMIN], keys.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &keys); err != nil {
		return nil, nil, err
	}
	readByte := func() (byte, error) {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, 80)
		if err == unix.EINTR || n == 0 && err == nil {
			return 0, nil
		}
		if err != nil {
			return 0, err
		}
		var key [1]byte
		n, err = unix.Read(fd, key[:])
		if err == unix.EINTR {
			return 0, nil
		}
		if n == 0 && err == nil {
			return 0, io.EOF
		}
		return key[0], err
	}
	var decode globeKeyDecoder
	return func() (string, error) {
		key, err := readByte()
		return decode.feed(key), err
	}, func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, mode) }, nil
}
