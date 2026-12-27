package main

import "syscall"

// noFragment — как у usque: пакет больше канала не дробить, QUIC подберёт размер сам
func noFragment(fd uintptr) {
	_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, syscall.IP_PMTUDISC_DO)
}
