package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "sandcrab-link:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || (args[0] != "client" && args[0] != "node") {
		return errors.New("use client -help or node -help")
	}
	node := args[0] == "node"
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	address := flags.String("address", "", "node private IP:port")
	socket := flags.String("socket", "", "local Unix socket path")
	cert := flags.String("cert", "", "local certificate file")
	key := flags.String("key", "", "local private key file")
	peer := flags.String("peer", "", "pinned peer certificate file")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	addr, err := netip.ParseAddrPort(*address)
	if err != nil || !private(addr.Addr()) || addr.Port() == 0 || flags.NArg() != 0 {
		return errors.New("expected a private or loopback IP and nonzero port")
	}
	var files [][]byte
	for _, path := range []string{*cert, *key, *peer} {
		if err := protected(path, false); err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || !trusted(info, false) ||
			info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Size() > 65536 ||
			(path == *key && info.Mode().Perm() != 0600 && info.Mode().Perm() != 0400) {
			return errors.New("unsafe or missing credential file")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files = append(files, data)
	}
	cfg, err := credentials(node, files[0], files[1], files[2])
	if err != nil {
		return err
	}
	if err := protected(*socket, node); err != nil {
		return err
	}
	var listener net.Listener
	if node {
		listener, err = net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	} else {
		dir, e := os.Stat(filepath.Dir(*socket))
		if e != nil || dir.Mode().Perm() != 0700 || dir.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return errors.New("socket directory must be owned by this user with mode 0700")
		}
		listener, err = net.Listen("unix", *socket)
		if err == nil {
			err = os.Chmod(*socket, 0600)
			if err != nil {
				listener.Close()
			}
		}
	}
	if err != nil {
		return err
	}
	defer listener.Close()
	return serve(ctx, listener, func(ctx context.Context, conn net.Conn) {
		connect(ctx, conn, cfg, node, addr, *socket)
	})
}

func connect(ctx context.Context, conn net.Conn, cfg *tls.Config, node bool, addr netip.AddrPort, socket string) {
	setup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var upstream destination
	var d net.Dialer
	if node {
		secure := tls.Server(conn, cfg)
		if !private(conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()) || secure.HandshakeContext(setup) != nil {
			return
		}
		conn = secure
		info, err := os.Lstat(socket)
		if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0007 != 0 ||
			info.Sys().(*syscall.Stat_t).Uid != 0 {
			return
		}
		local, err := d.DialContext(setup, "unix", socket)
		if err != nil {
			return
		}
		upstream = local.(*net.UnixConn)
		defer upstream.Close()
		if !peerUID(upstream, 0) {
			return
		}
	} else {
		if !peerUID(conn, uint32(os.Geteuid())) {
			return
		}
		remote, err := d.DialContext(setup, "tcp", addr.String())
		if err != nil {
			return
		}
		defer remote.Close()
		secure := tls.Client(remote, cfg)
		if secure.HandshakeContext(setup) != nil {
			return
		}
		upstream = secure
	}
	cancel()
	live, end := context.WithTimeout(ctx, 6*time.Minute)
	defer end()
	relay(live, conn, upstream)
}

func trusted(info os.FileInfo, rootOnly bool) bool {
	uid := info.Sys().(*syscall.Stat_t).Uid
	return (uid == 0 || !rootOnly && uid == uint32(os.Geteuid())) && info.Mode().Perm()&0022 == 0
}

func protected(path string, rootOnly bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("clean absolute paths required")
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || !trusted(info, rootOnly) {
			return fmt.Errorf("unsafe directory %s", dir)
		}
		if dir == "/" {
			return nil
		}
	}
}

func peerUID(conn net.Conn, uid uint32) bool {
	raw, err := conn.(*net.UnixConn).SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(fd uintptr) {
		cred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		ok = err == nil && cred.Uid == uid
	})
	return err == nil && ok
}
