package proxy

import (
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

func newMLDSATestCA(t *testing.T, params mldsa.Parameters) *CA {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"Gatekeeper"}, CommonName: "boxes-gatekeeper-ca-mldsa"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := LoadCA(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func dualCAProxy(t *testing.T) (*Proxy, *CA, *CA) {
	t.Helper()
	classic, err := generateCA()
	if err != nil {
		t.Fatal(err)
	}
	pq := newMLDSATestCA(t, mldsa.MLDSA65())
	p := NewProxy()
	p.SetCA(classic)
	if err := p.SetMLDSACA(pq); err != nil {
		t.Fatal(err)
	}
	return p, classic, pq
}

func handshakeLeaf(t *testing.T, p *Proxy, client *tls.Config) *x509.Certificate {
	t.Helper()
	cc, sc := net.Pipe()
	defer cc.Close()
	srv := tls.Server(sc, &tls.Config{
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return p.certificateFor("api.example.com", h)
		},
	})
	done := make(chan error, 1)
	go func() { done <- srv.Handshake(); sc.Close() }()
	client.ServerName = "api.example.com"
	cl := tls.Client(cc, client)
	if err := cl.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	<-done
	return cl.ConnectionState().PeerCertificates[0]
}

func bothRoots(classic, pq *CA) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(classic.cert)
	pool.AddCert(pq.cert)
	return pool
}

func TestCertificateFor_MLDSAClientGetsMLDSALeaf(t *testing.T) {
	p, classic, pq := dualCAProxy(t)
	leaf := handshakeLeaf(t, p, &tls.Config{RootCAs: bothRoots(classic, pq)})
	if _, ok := leaf.PublicKey.(*mldsa.PublicKey); !ok {
		t.Fatalf("leaf key = %T, want *mldsa.PublicKey", leaf.PublicKey)
	}
	if err := leaf.CheckSignatureFrom(pq.cert); err != nil {
		t.Errorf("leaf not signed by ML-DSA CA: %v", err)
	}
}

func TestCertificateFor_TLS12ClientGetsP384Leaf(t *testing.T) {
	p, classic, pq := dualCAProxy(t)
	leaf := handshakeLeaf(t, p, &tls.Config{RootCAs: bothRoots(classic, pq), MaxVersion: tls.VersionTLS12})
	if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("leaf key = %T, want *ecdsa.PublicKey", leaf.PublicKey)
	}
	if err := leaf.CheckSignatureFrom(classic.cert); err != nil {
		t.Errorf("leaf not signed by classic CA: %v", err)
	}
}

func TestCertificateFor_ClientHelloMatrix(t *testing.T) {
	p, _, _ := dualCAProxy(t)
	ecdsaOnly := []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384, tls.PSSWithSHA256}
	withMLDSA := append([]tls.SignatureScheme{tls.MLDSA65}, ecdsaOnly...)
	tests := []struct {
		name  string
		hello *tls.ClientHelloInfo
		mldsa bool
	}{
		{"tls13 with ML-DSA-65", &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS13}, SignatureSchemes: withMLDSA}, true},
		{"ML-DSA listed but TLS 1.2 only", &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS12}, SignatureSchemes: withMLDSA}, false},
		{"ML-DSA only in signature_algorithms_cert", &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS13}, SignatureSchemes: ecdsaOnly}, false},
		{"only ML-DSA-44", &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS13}, SignatureSchemes: []tls.SignatureScheme{tls.MLDSA44}}, false},
		{"no signature_algorithms", &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS13}}, false},
		{"nil hello", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert, err := p.certificateFor("api.example.com", tt.hello)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(cert.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			_, got := leaf.PublicKey.(*mldsa.PublicKey)
			if got != tt.mldsa {
				t.Errorf("ML-DSA leaf = %v, want %v", got, tt.mldsa)
			}
		})
	}
}

func TestCertificateFor_NoMLDSACAMatchesClassic(t *testing.T) {
	classic, err := generateCA()
	if err != nil {
		t.Fatal(err)
	}
	p := NewProxy()
	p.SetCA(classic)
	hello := &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS13}, SignatureSchemes: []tls.SignatureScheme{tls.MLDSA65}}
	cert, err := p.certificateFor("api.example.com", hello)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("leaf key = %T, want *ecdsa.PublicKey", leaf.PublicKey)
	}
}

func TestMLDSACache_KeyedByHostAndLeafType(t *testing.T) {
	p, _, _ := dualCAProxy(t)
	mldsaHello := &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS13}, SignatureSchemes: []tls.SignatureScheme{tls.MLDSA65}}
	classicHello := &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS12}}
	pq1, _ := p.certificateFor("h.example.com", mldsaHello)
	ec1, _ := p.certificateFor("h.example.com", classicHello)
	pq2, _ := p.certificateFor("h.example.com", mldsaHello)
	ec2, _ := p.certificateFor("h.example.com", classicHello)
	if pq1 != pq2 || ec1 != ec2 {
		t.Error("repeat request for the same host and leaf type must hit the cache")
	}
	if pq1 == ec1 {
		t.Error("ML-DSA and P-384 leaves for one host must be distinct")
	}
}

func TestSetMLDSACA_RejectsClassicCA(t *testing.T) {
	classic, err := generateCA()
	if err != nil {
		t.Fatal(err)
	}
	if err := NewProxy().SetMLDSACA(classic); err == nil {
		t.Fatal("SetMLDSACA accepted a P-384 CA")
	}
}

func TestLoadCA_RejectsMLDSA44AndMismatchedKey(t *testing.T) {
	ok := newMLDSATestCA(t, mldsa.MLDSA65())
	other := newMLDSATestCA(t, mldsa.MLDSA65())
	if _, err := LoadCA(ok.certPEM, other.keyPEM); err == nil {
		t.Error("LoadCA accepted a key that does not match the ML-DSA certificate")
	}
	key44, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key44)
	if _, err := LoadCA(ok.certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err == nil {
		t.Error("LoadCA accepted an ML-DSA-44 CA key")
	}
}
