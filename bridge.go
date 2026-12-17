package main

import "C"
import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"sync"
	"time"

	"github.com/apernet/hysteria/app/v2/cmd"
)

var (
	runningMu sync.Mutex
	isRunning bool
)

//export GenCert
func GenCert(certPath *C.char, keyPath *C.char) C.int {
	cPath := C.GoString(certPath)
	kPath := C.GoString(keyPath)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return -1
	}

	serialNumber, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      pkix.Name{CommonName: "https://bing.com"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(3650 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"https://bing.com"},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return -2
	}

	certOut, err := os.Create(cPath)
	if err != nil {
		return -3
	}
	defer certOut.Close()
	pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes})

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return -4
	}
	keyOut, err := os.Create(kPath)
	if err != nil {
		return -5
	}
	defer keyOut.Close()
	pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	return 0
}

//export StartHy2
func StartHy2(configPath *C.char) C.int {
	runningMu.Lock()
	defer runningMu.Unlock()
	if isRunning {
		return 1
	}
	path := C.GoString(configPath)
	os.Args = []string{"hysteria", "server", "-c", path}
	isRunning = true
	go func() {
		defer func() {
			runningMu.Lock()
			isRunning = false
			runningMu.Unlock()
		}()
		_ = cmd.Execute()
	}()
	return 0
}

//export StopHy2
func StopHy2() C.int {
	runningMu.Lock()
	defer runningMu.Unlock()
	isRunning = false
	return 0
}

func main() {}

