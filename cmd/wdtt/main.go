package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"

	"github.com/ildarmaga/wdtt/pkg/sharelink"

	"wdtt-panel"
	"wdtt-server"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "mrtt-link" {
		// Runtime helper: stdin {key: connect fields}, stdout {key: mrtt:// link}.
		var input map[string]map[string]string
		if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
			log.Fatalf("mrtt-link: %v", err)
		}
		output := make(map[string]string, len(input))
		for key, fields := range input {
			link, err := sharelink.MRTTLink(fields)
			if err != nil {
				log.Fatalf("mrtt-link: %v", err)
			}
			output[key] = link
		}
		json.NewEncoder(os.Stdout).Encode(output)
		return
	}
	noPanel := false
	panelOnly := false
	initPanel := false
	createKey := false
	setCredentials := false
	filtered := make([]string, 0, len(os.Args))
	for _, arg := range os.Args {
		switch arg {
		case "-no-panel":
			noPanel = true
		case "-node-only":
			noPanel = true
		case "-panel-only":
			panelOnly = true
		case "-init-panel":
			initPanel = true
		case "-create-node-key":
			createKey = true
		case "-set-credentials":
			setCredentials = true
		case "-version", "--version":
			fmt.Println(panel.FormatPanelVersion())
			os.Exit(0)
		default:
			filtered = append(filtered, arg)
		}
	}
	os.Args = filtered

	if err := panel.BootstrapDB(); err != nil {
		log.Fatalf("[PANEL] bootstrap: %v", err)
	}
	if initPanel {
		if err := panel.ConfigureInstallation(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if setCredentials {
		if err := panel.SetCredentials(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if createKey {
		if err := panel.CreateNodeAPIKey(); err != nil {
			log.Fatal(err)
		}
		return
	}

	if !noPanel {
		panel.InitUnifiedLogSink()
		if panelOnly {
			if err := panel.Run(); err != nil {
				log.Fatal(err)
			}
			return
		}
		go func() {
			if err := panel.Run(); err != nil {
				log.Fatalf("[PANEL] %v", err)
			}
		}()
		log.Println("[PANEL] веб-панель запущена в том же процессе")
	}
	go func() {
		if err := panel.RunNodeAgent(); err != nil {
			log.Fatalf("[NODE] %v", err)
		}
	}()

	server.Run()
}
