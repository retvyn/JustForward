//go:build windows

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

const (
	agentStateLockSentinelOffset = uint32(0x7fffffff)
	_                            = uint(windows.ERROR_LOCK_VIOLATION) - 33
	_                            = 33 - uint(windows.ERROR_LOCK_VIOLATION)
)

func lockAgentStateFile(file *os.File) error {
	if file == nil {
		return os.ErrInvalid
	}
	return windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{Offset: agentStateLockSentinelOffset})
}

func unlockAgentStateFile(file *os.File) error {
	if file == nil {
		return os.ErrInvalid
	}
	return windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, &windows.Overlapped{Offset: agentStateLockSentinelOffset})
}

func lockBBRStateFile(file *os.File, write bool) error {
	if file == nil {
		return os.ErrInvalid
	}
	mode := uint32(windows.LOCKFILE_FAIL_IMMEDIATELY)
	if write {
		mode |= windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	return windows.LockFileEx(windows.Handle(file.Fd()), mode, 0, 1, 0, new(windows.Overlapped))
}

func replaceTrafficStateFileNoSync(source, target string) error {
	from, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

func replaceTrafficStateFile(source, target, stateDir string) error {
	if err := replaceTrafficStateFileNoSync(source, target); err != nil {
		return err
	}
	return syncTrafficStateDirectoryAfterMutation(stateDir)
}

func removeTrafficStateFile(path, stateDir string) error {
	from, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	tombstone, err := windows.UTF16PtrFromString(path + ".removed")
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(from, tombstone, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return ensureTrafficStateDirectoryDurable(stateDir)
		}
		return err
	}
	err = syncTrafficStateDirectoryAfterMutation(stateDir)
	_ = os.Remove(path + ".removed")
	return err
}

func syncTrafficStateDirectory(string) error { return nil }
