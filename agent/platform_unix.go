//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

func openAndLockAgentInstanceFile(path string) (*os.File, bool, error) {
	for range 16 {
		var fd int
		var err error
		for {
			if fd, err = syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC, 0600); !errors.Is(err, syscall.EINTR) {
				break
			}
		}
		if err != nil {
			return nil, false, err
		}
		syscall.CloseOnExec(fd)
		for {
			if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(err, syscall.EINTR) {
				break
			}
		}
		if err != nil {
			_ = syscall.Close(fd)
			if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
				return nil, true, fmt.Errorf("%w: %v", errAgentInstanceLocked, err)
			}
			return nil, false, err
		}
		var fdStat, pathStat syscall.Stat_t
		if syscall.Fstat(fd, &fdStat) == nil {
			if statErr := syscall.Stat(path, &pathStat); statErr != nil || fdStat.Dev != pathStat.Dev || fdStat.Ino != pathStat.Ino {
				_ = syscall.Flock(fd, syscall.LOCK_UN)
				_ = syscall.Close(fd)
				continue
			}
		}
		if file := os.NewFile(uintptr(fd), path); file != nil {
			return file, false, nil
		}
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		_ = syscall.Close(fd)
		return nil, false, errors.New("failed to wrap locked file descriptor")
	}
	return nil, false, fmt.Errorf("agent instance lock file %s was repeatedly replaced", path)
}

func unlockAgentInstanceFile(file *os.File) error {
	if file == nil {
		return nil
	}
	return syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
}

func configureDetachedServiceCommand(cmd *exec.Cmd) {
	if cmd != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	}
}

func configureSupervisedProcessCommand(cmd *exec.Cmd) {
	if cmd != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
}

func signalSupervisedProcessGroup(pid int, sig syscall.Signal) error {
	if pid <= 1 {
		return nil
	}
	return syscall.Kill(-pid, sig)
}

func signalOrphanProcessGroup(pid int, sig syscall.Signal) error {
	if pid <= 1 {
		return nil
	}
	pgid, err := syscall.Getpgid(pid)
	if err != nil || pgid != pid {
		return errors.New("process is not its own process group leader")
	}
	if ownPgid, err := syscall.Getpgid(os.Getpid()); err == nil && ownPgid == pgid {
		return errors.New("refusing to signal agent's own process group")
	}
	return syscall.Kill(-pid, sig)
}

func execReplaceProcess(binaryPath string, argv, envv []string) error {
	return syscall.Exec(binaryPath, argv, envv)
}

func isProcessTerminatedBySIGTERM(err error) bool {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ProcessState == nil {
		return false
	}
	ws, ok := exitErr.ProcessState.Sys().(syscall.WaitStatus)
	return ok && ws.Signaled() && ws.Signal() == syscall.SIGTERM
}
