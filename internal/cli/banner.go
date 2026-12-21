package cli

import (
	"fmt"
)

const (
	AppVersion = "1.0.0"
	AppBuild   = "2026.12"
	AppAuthor  = "NetScope Core Contributors"
)

const BannerText = `
  _   _      _   ____                       
 | \ | | ___| |_/ ___|  ___ ___  _ __   ___ 
 |  \| |/ _ \ __\___ \ / __/ _ \| '_ \ / _ \
 | |\  |  __/ |_ ___) | (_| (_) | |_) |  __/
 |_| \_|\___|\__|____/ \___\___/| .__/ \___|
                                |_|          
 NetScope - High-Performance Network Discovery & TCP Port Scanner
`

const WarningDisclaimer = `[!] LEGAL DISCLAIMER: NetScope is developed strictly for authorized network
    diagnostics, IT administration, and cybersecurity education. Scanning
    unauthorized networks or target systems without explicit prior permission
    may violate local, state, and international cyber laws. Use responsibly.
`

func PrintBanner(quiet bool) {
	if quiet {
		return
	}
	fmt.Print(BannerText)
	fmt.Print(WarningDisclaimer)
}
