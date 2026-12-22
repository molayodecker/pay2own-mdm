// Command mdmadmin serves the Pay2Own MDM operator pages at /admin.
// MDM_ADMIN_PASSWORD, NANOMDM_API, and NANOMDM_STORAGE_DSN are read from the
// environment and are not printed.
package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"pay2own.com/mdm/internal/mdmadmin"
)

const defaultListen = "127.0.0.1:8083"

func main() {
	listen := os.Getenv("MDM_ADMIN_LISTEN")
	if listen == "" {
		listen = defaultListen
	}
	handler := mdmadmin.New(
		mdmadmin.NewStore(os.Getenv("NANOMDM_STORAGE_DSN")),
		os.Getenv("MDM_ADMIN_PASSWORD"),
		os.Getenv("NANOMDM_URL"),
		os.Getenv("NANOMDM_API"),
		nil,
	)
	log.Printf("mdm admin listen %s", listen)
	if err := http.ListenAndServe(listen, handler); err != nil {
		fmt.Fprintf(os.Stderr, "listen: %v\n", err)
		os.Exit(1)
	}
}
