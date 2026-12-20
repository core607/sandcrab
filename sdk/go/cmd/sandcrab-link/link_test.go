package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func identity(t *testing.T, role string) ([]byte, []byte) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"sandcrab-" + role},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	raw, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	check(t, err)
	secret, err := x509.MarshalPKCS8PrivateKey(key)
	check(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret})
}

func TestExactPin(t *testing.T) {

	node, nk := identity(t, "node")
	client, _ := identity(t, "client")
	server, err := credentials(true, node, nk, client)
	check(t, err)
	if server.VerifyConnection(tls.ConnectionState{}) == nil || server.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{{}}}) == nil {
		t.Fatal("accepted a missing or mismatched leaf")
	}
}

func TestMutualAuthentication(t *testing.T) {
	node, nk := identity(t, "node")
	client, ck := identity(t, "client")
	other, _ := identity(t, "node")
	for _, tc := range []string{"paired", "unknown client", "unknown node", "missing client", "old TLS"} {
		t.Run(tc, func(t *testing.T) {
			nodePin, clientPin := node, client
			switch tc {
			case "unknown client":
				clientPin = other
			case "unknown node":
				nodePin = other
			}
			server, err := credentials(true, node, nk, clientPin)
			check(t, err)
			caller, err := credentials(false, client, ck, nodePin)
			check(t, err)
			if tc == "missing client" {
				caller.Certificates = nil
			}
			if tc == "old TLS" {
				caller.MinVersion, caller.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
			}
			l, err := net.Listen("tcp", "127.0.0.1:0")
			check(t, err)
			defer l.Close()
			c, err := net.Dial("tcp", l.Addr().String())
			check(t, err)
			defer c.Close()
			s, err := l.Accept()
			check(t, err)
			defer s.Close()
			deadline := time.Now().Add(3 * time.Second)
			check(t, c.SetDeadline(deadline))
			check(t, s.SetDeadline(deadline))
			result := make(chan error)
			go func() { result <- tls.Server(s, server).Handshake() }()
			clientErr := tls.Client(c, caller).Handshake()
			serverErr := <-result
			if (serverErr == nil) != (tc == "paired") || (tc == "paired" && clientErr != nil) {
				t.Fatalf("node %v, caller %v", serverErr, clientErr)
			}
		})
	}
}

func TestPrivateOnly(t *testing.T) {
	for _, ip := range []string{"0.0.0.0", "::", "203.0.113.1", "2001:db8::1", "169.254.169.254"} {
		if private(netip.MustParseAddr(ip)) {
			t.Fatal(ip)
		}
	}
}
