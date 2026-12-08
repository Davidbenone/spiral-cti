//go:build !linux && !windows

package vault

import (
	"errors"
	"os"
)

func DisableEcho(*os.File) (func(), error) {
	return nil, errors.New("secure terminal input is unavailable on this platform")
}
