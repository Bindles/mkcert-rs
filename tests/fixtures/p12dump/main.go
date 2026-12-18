// p12dump decodes a PKCS #12 file with the same Go library mkcert uses
// (software.sslmate.com/src/go-pkcs12 v0.2.0) and prints its contents.
// It is a test helper for the parity suite, not part of the Rust port.
package main

import (
	"fmt"
	"os"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: p12dump <file.p12>")
		os.Exit(2)
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Println("READ ERROR:", err)
		os.Exit(1)
	}
	key, cert, caCerts, err := pkcs12.DecodeChain(data, "changeit")
	if err != nil {
		fmt.Println("DECODE ERROR:", err)
		os.Exit(1)
	}
	fmt.Printf("leaf subject: %s\n", cert.Subject.String())
	fmt.Printf("leaf issuer: %s\n", cert.Issuer.String())
	fmt.Printf("leaf dns: %v\n", cert.DNSNames)
	fmt.Printf("leaf emails: %v\n", cert.EmailAddresses)
	fmt.Printf("leaf ips: %v\n", cert.IPAddresses)
	fmt.Printf("leaf ext key usage: %v\n", cert.ExtKeyUsage)
	fmt.Printf("ca count: %d\n", len(caCerts))
	for _, ca := range caCerts {
		fmt.Printf("ca subject org: %v ca: %v\n", ca.Subject.Organization, ca.IsCA)
	}
	fmt.Printf("key type: %T\n", key)
}
