//go:build !unix

package storagecfg

import "errors"

func isMountPoint(path string) (bool, error) {
	return false, errors.New("проверка точки монтирования поддерживается только в Linux и других Unix")
}
