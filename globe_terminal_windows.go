package main

import (
	"golang.org/x/sys/windows"

	"fmt"
	"os"
	"syscall"
	"unsafe"
)

func globeConsoleWindow() (windows.SmallRect, error) {
	var info windows.ConsoleScreenBufferInfo
	err := windows.GetConsoleScreenBufferInfo(windows.Handle(os.Stdout.Fd()), &info)
	return info.Window, err
}

func globeTerminalSize() (int, int, bool) {
	window, err := globeConsoleWindow()
	return int(window.Right) - int(window.Left) + 1, int(window.Bottom) - int(window.Top) + 1, err == nil
}

func globeOutputMode() (func(), error) {
	h := os.Stdout.Fd()
	var mode uint32
	if syscall.GetConsoleMode(syscall.Handle(h), &mode) != nil {
		return nil, fmt.Errorf("console unavailable")
	}
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")
	r, _, _ := proc.Call(h, uintptr(mode|5))
	if r == 0 {
		return nil, fmt.Errorf("virtual terminal unavailable")
	}
	return func() { proc.Call(h, uintptr(mode)) }, nil
}

func globeInputMode() (func() (string, error), func(), error) {
	handle := windows.Handle(os.Stdin.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		return nil, nil, err
	}
	keyMode := (mode | windows.ENABLE_EXTENDED_FLAGS | windows.ENABLE_MOUSE_INPUT | windows.ENABLE_VIRTUAL_TERMINAL_INPUT) &^ (windows.ENABLE_LINE_INPUT |
		windows.ENABLE_ECHO_INPUT | windows.ENABLE_QUICK_EDIT_MODE)
	if err := windows.SetConsoleMode(handle, keyMode); err != nil {
		return nil, nil, err
	}
	readConsoleInput := windows.NewLazySystemDLL("kernel32.dll").NewProc("ReadConsoleInputW")
	var decode globeKeyDecoder
	leftDown := false
	return func() (string, error) {
		event, err := windows.WaitForSingleObject(handle, 80)
		if err != nil {
			return "", err
		}
		if event == uint32(windows.WAIT_TIMEOUT) {
			return decode.feed(0), nil
		}
		// INPUT_RECORD has a 16-byte, DWORD-aligned event union.
		var record struct {
			kind, padding                           uint16
			keyDown                                 uint32
			repeat, virtualKey, scanCode, character uint16
			controlState                            uint32
		}
		var count uint32
		ok, _, callErr := readConsoleInput.Call(uintptr(handle), uintptr(unsafe.Pointer(&record)), 1, uintptr(unsafe.Pointer(&count)))
		if ok == 0 {
			return "", callErr
		}
		const keyEvent = 1
		const mouseEvent = 2
		if count == 1 && record.kind == mouseEvent {
			x := int(int16(record.keyDown & 0xffff))
			y := int(int16(record.keyDown >> 16))
			buttonState := uint32(record.repeat) | uint32(record.virtualKey)<<16
			left := buttonState&1 != 0
			prefix := '@'
			switch {
			case left && !leftDown:
				prefix = '!'
			case left && record.controlState&1 != 0: // MOUSE_MOVED
				prefix = '~'
			case !left && leftDown:
				prefix = '^'
			}
			leftDown = left
			// Mouse records use screen-buffer coordinates; the view starts at
			// the visible console window, which can be scrolled.
			window, err := globeConsoleWindow()
			if err != nil {
				return "", nil
			}
			return fmt.Sprintf("%c%d,%d", prefix, x-int(window.Left)+1, y-int(window.Top)+1), nil
		}
		if count == 1 && record.kind == keyEvent && record.keyDown != 0 {
			switch record.virtualKey {
			case 0x1B:
				return "esc", nil
			case 0x25:
				return "left", nil
			case 0x26:
				return "up", nil
			case 0x27:
				return "right", nil
			case 0x28:
				return "down", nil
			}
			if record.character < 128 {
				return decode.feed(byte(record.character)), nil
			}
		}
		return "", nil
	}, func() { _ = windows.SetConsoleMode(handle, mode) }, nil
}
