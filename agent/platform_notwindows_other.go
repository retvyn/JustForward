//go:build !windows

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func flockWithEINTR(fd, how int) error {
	for {
		if err := unix.Flock(fd, how); !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func lockAgentStateFile(file *os.File) error {
	if file == nil {
		return os.ErrInvalid
	}
	return flockWithEINTR(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}

func lockBBRStateFile(file *os.File, write bool) error {
	if file == nil {
		return os.ErrInvalid
	}
	mode := unix.LOCK_SH
	if write {
		mode = unix.LOCK_EX
	}
	return flockWithEINTR(int(file.Fd()), mode|unix.LOCK_NB)
}

func unlockAgentStateFile(file *os.File) error {
	if file == nil {
		return os.ErrInvalid
	}
	return flockWithEINTR(int(file.Fd()), unix.LOCK_UN)
}

func replaceTrafficStateFileNoSync(source, target string) error {
	return os.Rename(source, target)
}

func replaceTrafficStateFile(source, target, stateDir string) error {
	if err := replaceTrafficStateFileNoSync(source, target); err != nil {
		return err
	}
	return syncTrafficStateDirectoryAfterMutation(stateDir)
}

func removeTrafficStateFile(path, stateDir string) error {
	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) {
			return ensureTrafficStateDirectoryDurable(stateDir)
		}
		return err
	}
	return syncTrafficStateDirectoryAfterMutation(stateDir)
}

func syncTrafficStateDirectory(stateDir string) error {
	dir, err := os.Open(stateDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
