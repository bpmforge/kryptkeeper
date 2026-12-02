// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package btposture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// hciDevNone is HCI_DEV_NONE from BlueZ lib/hci.h: x/sys does not export it.
// The control channel binds to it to address no particular controller.
const hciDevNone = 0xFFFF

const mgmtTimeout = 5 * time.Second

type sysMgmt struct{ fd int }

func newMgmt() (mgmt, error) {
	fd, err := unix.Socket(unix.AF_BLUETOOTH, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.BTPROTO_HCI)
	if err != nil {
		return nil, fmt.Errorf("open mgmt socket: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrHCI{Dev: hciDevNone, Channel: unix.HCI_CHANNEL_CONTROL}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("bind mgmt socket: %w", err)
	}
	tv := unix.NsecToTimeval(int64(mgmtTimeout))
	for _, opt := range []int{unix.SO_RCVTIMEO, unix.SO_SNDTIMEO} {
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, opt, &tv); err != nil {
			unix.Close(fd)
			return nil, fmt.Errorf("set mgmt socket timeout: %w", err)
		}
	}
	return &sysMgmt{fd: fd}, nil
}

func (m *sysMgmt) Close() error { return unix.Close(m.fd) }

func (m *sysMgmt) call(opcode, index uint16) ([]byte, error) {
	var req [mgmtHeaderSize]byte
	binary.LittleEndian.PutUint16(req[0:], opcode)
	binary.LittleEndian.PutUint16(req[2:], index)
	if _, err := unix.Write(m.fd, req[:]); err != nil {
		return nil, fmt.Errorf("mgmt write: %w", err)
	}
	deadline := time.Now().Add(mgmtTimeout)
	buf := make([]byte, 2048)
	for time.Now().Before(deadline) {
		n, err := unix.Read(m.fd, buf)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, fmt.Errorf("mgmt read: %w", err)
		}
		params, matched, err := mgmtReply(buf[:n], opcode, index)
		if err != nil {
			return nil, err
		}
		if matched {
			return params, nil
		}
	}
	return nil, errors.New("mgmt reply timed out")
}

func (m *sysMgmt) Indexes() ([]uint16, error) {
	p, err := m.call(mgmtOpReadIndexList, mgmtIndexNone)
	if err != nil {
		return nil, err
	}
	return decodeIndexList(p)
}

func (m *sysMgmt) Info(index uint16) (ControllerInfo, error) {
	p, err := m.call(mgmtOpReadInfo, index)
	if err != nil {
		return ControllerInfo{}, err
	}
	return DecodeControllerInfo(p)
}
