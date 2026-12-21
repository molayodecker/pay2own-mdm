// Command enrollprofile writes the Pay2Own enrollment profile.
// SCEP_CHALLENGE is read from the environment and is not printed.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"howett.net/plist"
	"pay2own.com/mdm/internal/enrollprofile"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("enrollprofile", flag.ContinueOnError)
	fs.SetOutput(stderr)
	output := fs.String("o", "enroll.mobileconfig", "output path")
	topicFile := fs.String("topic-file", "", "JSON from PUT /v1/pushcert; overrides PUSH_TOPIC")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	challenge := os.Getenv("SCEP_CHALLENGE")
	var topic string
	var err error
	if *topicFile != "" {
		topic, err = topicFromFile(*topicFile)
		if err != nil {
			fmt.Fprintf(stderr, "read topic: %v\n", err)
			return 1
		}
	} else {
		topic = os.Getenv("PUSH_TOPIC")
	}
	if challenge == "" || topic == "" {
		fmt.Fprintln(stderr, "SCEP_CHALLENGE must be set, and PUSH_TOPIC or -topic-file is required")
		return 1
	}

	profile := enrollprofile.Build(challenge, topic)
	f, err := os.Create(*output)
	if err != nil {
		fmt.Fprintf(stderr, "create profile: %v\n", err)
		return 1
	}
	enc := plist.NewEncoder(f)
	enc.Indent("\t")
	if err := enc.Encode(profile); err != nil {
		f.Close()
		fmt.Fprintf(stderr, "write profile: %v\n", err)
		return 1
	}
	if err := f.Close(); err != nil {
		fmt.Fprintf(stderr, "close profile: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "wrote %s\n", *output)
	fmt.Fprintf(stdout, "SCEP %s\n", enrollprofile.SCEPURL)
	fmt.Fprintf(stdout, "MDM %s\n", enrollprofile.MDMURL)
	fmt.Fprintf(stdout, "topic %s\n", topic)
	return 0
}

func topicFromFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var body struct {
		Topic string `json:"topic"`
	}
	if err := json.Unmarshal(b, &body); err != nil {
		return "", err
	}
	if body.Topic == "" {
		return "", fmt.Errorf("topic is empty")
	}
	return body.Topic, nil
}
