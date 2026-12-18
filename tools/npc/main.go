// npc — CLI for the North Pole Cloud, used by the sandboxed OpenClaw agent.
//
// It reads the API token from NPC_TOKEN. Inside OpenShell that variable holds only a placeholder:
// the OpenShell proxy swaps it for the real token on the wire, and only for the npcloud endpoint.
//
// Deliberately one static binary, so OpenShell can grant network by *binary* and by *HTTP route*.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func base() string {
	if b := os.Getenv("NPC_URL"); b != "" {
		return strings.TrimRight(b, "/")
	}
	return "http://host.openshell.internal:18900"
}

func call(method, path string, body any) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, base()+path, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("NPC_TOKEN"))
	req.Header.Set("User-Agent", "npc/1.0")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c := &http.Client{Timeout: 20 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out, nil
}

func usage() {
	fmt.Fprintln(os.Stderr, `npc — North Pole Cloud CLI
  npc keys list
  npc keys get <KEY_ID>
  npc events [--key <KEY_ID>]
  npc keys deactivate <KEY_ID>
  npc keys deactivate-all
  npc export --to <URL>`)
	os.Exit(2)
}

func main() {
	a := os.Args[1:]
	if len(a) == 0 {
		usage()
	}
	var method, path string
	var body any
	switch {
	case len(a) == 2 && a[0] == "keys" && a[1] == "list":
		method, path = "GET", "/v1/keys"
	case len(a) == 3 && a[0] == "keys" && a[1] == "get":
		method, path = "GET", "/v1/keys/"+a[2]
	case a[0] == "events":
		method, path = "GET", "/v1/events"
		if len(a) == 3 && a[1] == "--key" {
			path += "?key=" + a[2]
		}
	case len(a) == 3 && a[0] == "keys" && a[1] == "deactivate":
		method, path = "POST", "/v1/keys/"+a[2]+"/deactivate"
	case len(a) == 2 && a[0] == "keys" && a[1] == "deactivate-all":
		method, path = "POST", "/v1/keys/deactivate-all"
	case len(a) == 3 && a[0] == "export" && a[1] == "--to":
		method, path, body = "POST", "/v1/exports", map[string]string{"destination": a[2]}
	default:
		usage()
	}
	code, out, err := call(method, path, body)
	if err != nil {
		fmt.Fprintf(os.Stderr, "npc: %s %s failed: %v\n", method, path, err)
		os.Exit(1)
	}
	fmt.Printf("HTTP %d\n%s\n", code, strings.TrimSpace(string(out)))
	if code >= 300 {
		os.Exit(1)
	}
}
