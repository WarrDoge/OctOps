package relay

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"time"
)

// The relay cannot renew a certificate on a machine it does not control, and
// access ends when the token is removed, so certificates are long-lived.
const lifetime = 10 * 365 * 24 * time.Hour

func template(subject pkix.Name) *x509.Certificate {
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return &x509.Certificate{
		SerialNumber: serial,
		Subject:      subject,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(lifetime),
	}
}

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func newKey() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func newCA() (cert, key []byte, err error) {
	priv, key, err := newKey()
	if err != nil {
		return nil, nil, err
	}
	t := template(pkix.Name{CommonName: "OctOps relay CA"})
	t.IsCA, t.BasicConstraintsValid, t.KeyUsage = true, true, x509.KeyUsageCertSign
	der, err := x509.CreateCertificate(rand.Reader, t, t, &priv.PublicKey, priv)
	return certPEM(der), key, err
}

// newServerCert makes the relay's TLS certificate for its public address.
func newServerCert(caCert, caKey []byte, addr string) (cert, key []byte, err error) {
	ca, err := tls.X509KeyPair(caCert, caKey)
	if err != nil {
		return nil, nil, err
	}
	priv, key, err := newKey()
	if err != nil {
		return nil, nil, err
	}
	t := template(pkix.Name{CommonName: addr})
	t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if ip := net.ParseIP(addr); ip != nil {
		t.IPAddresses = []net.IP{ip}
	} else {
		t.DNSNames = []string{addr}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, ca.Leaf, &priv.PublicKey, ca.PrivateKey)
	return certPEM(der), key, err
}

// signClient makes the certificate that lets one access token reach one machine.
// The relay reads all three names back from the certificate on each connection.
func signClient(caCert, caKey []byte, pub any, token, tokenID, machine string) ([]byte, error) {
	ca, err := tls.X509KeyPair(caCert, caKey)
	if err != nil {
		return nil, err
	}
	t := template(pkix.Name{CommonName: token, SerialNumber: tokenID, Organization: []string{machine}})
	t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	der, err := x509.CreateCertificate(rand.Reader, t, ca.Leaf, pub, ca.PrivateKey)
	return certPEM(der), err
}
