package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"testing"
)

func TestGenerateCert_LeafIsECDSAP384(t *testing.T) {
	ca, err := generateCA()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.GenerateCert("api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("leaf key type = %T, want *ecdsa.PublicKey", leaf.PublicKey)
	}
	if pub.Curve != elliptic.P384() {
		t.Errorf("leaf curve = %s, want P-384", pub.Curve.Params().Name)
	}
	if err := leaf.CheckSignatureFrom(ca.cert); err != nil {
		t.Errorf("leaf not signed by CA: %v", err)
	}
}

func TestGenerateCA_FallbackKeyIsECDSAP384(t *testing.T) {
	ca, err := generateCA()
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := ca.cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("CA key type = %T, want *ecdsa.PublicKey", ca.cert.PublicKey)
	}
	if pub.Curve != elliptic.P384() {
		t.Errorf("CA curve = %s, want P-384", pub.Curve.Params().Name)
	}
}
