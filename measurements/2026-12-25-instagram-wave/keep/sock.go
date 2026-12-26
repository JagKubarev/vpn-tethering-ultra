//go:build linux

package main

import "syscall"

func reuse(fd uintptr) { syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1) }

// TCP_REPAIR (19): close() после него ничего не шлёт в сеть
func repair(fd uintptr) error { return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, 19, 1) }
