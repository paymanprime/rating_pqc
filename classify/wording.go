package classify

import "fmt"

// Wording is the report text for a class (Stage 1 plan, table "Class
// wording"). Counsel signs it off; a change here changes Version.
func Wording(c Class, reason EReason) string {
	switch c {
	case ClassB:
		return "Chrome and Edge are expected to show a full-page warning on this endpoint from 15 March 2027 unless its certificate is replaced. Every certificate path we found includes a CA key on ECDSA P-256. Ask the supplier for a written reissue date."
	case ClassD:
		return "One certificate path we found includes a P-256 CA key and another does not. Whether browsers warn depends on which path they build. Ask the supplier to stop serving the path through the P-256 CA."
	case ClassC:
		return "Every path includes a P-256 CA key, but this certificate expires before 15 March 2027. Ask the supplier to confirm that its replacement will chain to a CA without a P-256 key."
	case ClassA:
		return "No certificate path we found includes a P-256 CA key. The chain meets the 15 March rule as served on the date measured."
	case ClassE:
		r := reason
		if r == "" {
			r = ReasonUntrusted
		}
		return fmt.Sprintf("We found no valid path to the Chrome Root Store (reason: %s). The 15 March rule does not change this endpoint's status.", r)
	}
	return ""
}

// Headline is the short label used in tables and the summary.
func Headline(c Class) string {
	switch c {
	case ClassB:
		return "Expected to warn from 15 March"
	case ClassD:
		return "Depends on the path browsers build"
	case ClassC:
		return "Replacement must avoid P-256 CAs"
	case ClassA:
		return "Meets the 15 March rule"
	case ClassE:
		return "No valid path today"
	}
	return ""
}

// WordingPriority is the order in which the report lists classes that need
// action: B first, then D, then C. Others return 0.
func WordingPriority(c Class) int {
	switch c {
	case ClassB:
		return 1
	case ClassD:
		return 2
	case ClassC:
		return 3
	}
	return 0
}

// FindingInfo is a finding's title, basis and whether it is informational.
type FindingInfo struct {
	Code          string
	Title         string
	Basis         string
	Informational bool
}

// Findings describes every finding code, in report order.
var Findings = map[string]FindingInfo{
	FindHYB:    {FindHYB, "Hybrid key exchange", "The browser-like probe negotiated X25519MLKEM768 or SecP256r1MLKEM768", false},
	FindCNSA:   {FindCNSA, "CNSA-level hybrid supported", "The CNSA-level probe completed with SecP384r1MLKEM1024", false},
	FindCLS:    {FindCLS, "Classical only", "The browser-like probe negotiated a classical group and the CNSA-level probe failed", false},
	FindPQF:    {FindPQF, "Post-quantum hello failed", "The browser-like probe failed while the classical control succeeded; from R0.1 the drop test names the cause where it can", false},
	FindPOL:    {FindPOL, "Key-exchange policy", "Four hellos that differ only in group order and key shares, with the classical control, give one of six policies", true},
	FindSPLIT:  {FindSPLIT, "Large hello lost", "From both regions, 2,048-byte hellos got no answer, classical or hybrid, while a small classical hello was answered", false},
	FindPQLOST: {FindPQLOST, "Post-quantum hello lost", "From both regions, a 2,048-byte hybrid hello got no answer while a 2,048-byte classical hello was answered", false},
	FindDRAFT:  {FindDRAFT, "Obsolete draft hybrid accepted", "A hello offering only X25519Kyber768Draft00 got a ServerHello selecting it", true},
	FindHRR:    {FindHRR, "Second key share requested", "The server answered the browser-like probe with a HelloRetryRequest", true},
	FindT12:    {FindT12, "TLS 1.2 only", "No probe negotiated TLS 1.3", false},
	FindLEAF:   {FindLEAF, "P-256 server key", "The server's own key is ECDSA P-256; Google recommends moving server keys off P-256, but this is not part of the 15 March rule", false},
	FindINC:    {FindINC, "Incomplete chain", "A valid path needed a certificate fetched from an issuer URL; other clients may not fetch it", false},
	FindXTRA:   {FindXTRA, "Unused certificate served", "The server sent a certificate that lies on no valid path", false},
	FindADDR:   {FindADDR, "Chains differ by address", "Two addresses for the name served different chains; the endpoint takes the higher-priority class", false},
	FindDROP:   {FindDROP, "Clean path ends before 15 March", "A path without a P-256 CA key is valid now, but none survives to 15 March 2027", false},
	FindCTD:    {FindCTD, "Served certificate not the newest logged", "The issuing CA observed differs from the newest certificate in the certificate logs", true},
	FindEDGE:   {FindEDGE, "Probably managed by a CDN", "The address is in a CDN's published range, or a CDN name is in the CNAME chain", false},
}

// NotMeasuredText explains a not-measured outcome in the report.
func NotMeasuredText(reason string) string {
	switch reason {
	case "opted out":
		return "Not measured: the name or address is on our opt-out list."
	case "address refused":
		return "Not measured: every address for this name is private, reserved or otherwise refused by our address guard."
	case "dns_failed":
		return "Not measured: the name did not resolve."
	case "connect_timeout", "handshake_timeout":
		return "Not measured: the server did not answer on port 443 within our time limit, from either region."
	case "refused":
		return "Not measured: the connection to port 443 was refused."
	case "reset":
		return "Not measured: the server reset the connection."
	case "protocol_error":
		return "Not measured: the server's answer was not a valid TLS handshake."
	case "no probe result":
		return "Not measured: no probe result arrived before the deadline."
	}
	if len(reason) > len("tls_alert:") && reason[:len("tls_alert:")] == "tls_alert:" {
		return fmt.Sprintf("Not measured: the server ended the handshake with TLS alert %s.", reason[len("tls_alert:"):])
	}
	return "Not measured: " + reason + "."
}
