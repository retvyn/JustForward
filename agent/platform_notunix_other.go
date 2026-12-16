//go:build !unix

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

const windowsErrorLockViolation = syscall.Errno(33)

func openAndLockAgentInstanceFile(path string) (*os.File, bool, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, false, err
	}
	if err := lockAgentStateFile(file); err != nil {
		_ = file.Close()
		if errors.Is(err, windowsErrorLockViolation) {
			return nil, true, fmt.Errorf("%w: %v", errAgentInstanceLocked, err)
		}
		return nil, false, err
	}
	return file, false, nil
}

func unlockAgentInstanceFile(file *os.File) error {
	if file == nil {
		return nil
	}
	return unlockAgentStateFile(file)
}

func configureDetachedServiceCommand(*exec.Cmd)   {}
func configureSupervisedProcessCommand(*exec.Cmd) {}

func signalSupervisedProcessGroup(int, syscall.Signal) error {
	return errors.New("process group signaling unsupported on this platform")
}

func signalOrphanProcessGroup(int, syscall.Signal) error {
	return errors.New("process group signaling unsupported on this platform")
}

func execReplaceProcess(string, []string, []string) error {
	return errors.New("process replacement unsupported on this platform")
}

func isProcessTerminatedBySIGTERM(error) bool { return false }
