// Command sandcrab-link connects one private Unix client to one dedicated daemon.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
)

const (
	maxLinks  = 32
	wireLimit = 65 << 20
)

func private(ip netip.Addr) bool {
	return ip.Zone() == "" && (ip.IsPrivate() || ip.IsLoopback())
}

func credentials(node bool, cert, key, peer []byte) (*tls.Config, error) {
	local, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(peer)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected one PEM peer certificate")
	}
	pin, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(local.Certificate[0])
	if err != nil {
		return nil, err
	}
	if bytes.Equal(pin.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
		return nil, errors.New("distinct keys required")
	}
	roots := x509.NewCertPool()
	roots.AddCert(pin)
	cfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		Certificates:           []tls.Certificate{local},
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || !pin.Equal(state.PeerCertificates[0]) {
				return errors.New("unexpected peer certificate")
			}
			return nil
		},
	}
	if node {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = roots
	} else {
		cfg.ServerName = "sandcrab-node"
		cfg.RootCAs = roots
	}
	return cfg, nil
}

func serve(ctx context.Context, listener net.Listener, connect func(context.Context, net.Conn)) error {
	ctx, stop := context.WithCancel(ctx)
	defer context.AfterFunc(ctx, func() { listener.Close() })()
	var wg sync.WaitGroup
	defer wg.Wait()
	defer stop()
	slots := make(chan struct{}, maxLinks)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			wg.Go(func() {
				defer func() { <-slots }()
				defer conn.Close()
				connect(ctx, conn)
			})
		default:
			conn.Close()
		}
	}
}

type destination interface {
	net.Conn
	CloseWrite() error
}

// Forward one connection without interpreting HTTP. A sender may close its
// write half and still read the response. A failed copy closes both sides.
func relay(ctx context.Context, from net.Conn, to destination) {
	closeBoth := func() {
		from.Close()
		to.Close()
	}
	defer context.AfterFunc(ctx, closeBoth)()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := io.CopyN(to, from, wireLimit)
		if err != io.EOF || to.CloseWrite() != nil {
			closeBoth()
		}
	}()
	io.CopyN(from, to, wireLimit)
	closeBoth()
	<-done
}
