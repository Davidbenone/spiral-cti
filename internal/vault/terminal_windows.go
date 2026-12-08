package vault

import (
	"fmt"
	"os"
	"syscall"
)

var setMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

func DisableEcho(f *os.File) (func(), error) {
	fd := f.Fd()
	var old uint32
	if syscall.GetConsoleMode(syscall.Handle(fd), &old) != nil {
		return nil, fmt.Errorf("a real interactive Windows console is required")
	}
	// ENABLE_ECHO_INPUT = 4, ENABLE_LINE_INPUT = 2, ENABLE_PROCESSED_INPUT = 1.
	next := (old &^ 4) | 2 | 1
	r, _, _ := setMode.Call(fd, uintptr(next))
	if r == 0 {
		return nil, fmt.Errorf("cannot disable console echo")
	}
	return func() { setMode.Call(fd, uintptr(old)) }, nil
}
