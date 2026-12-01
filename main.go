// WinTrace follows Sysmon's file, registry and connection events for one PID.
package main

import (
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const channel = "Microsoft-Windows-Sysmon/Operational"

type event struct {
	System struct {
		ID     int    `xml:"EventID"`
		Record uint64 `xml:"EventRecordID"`
		Time   struct {
			UTC string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	Fields []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

func events(in io.Reader, visit func(event)) error {
	decoder := xml.NewDecoder(in)
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if start, ok := token.(xml.StartElement); ok && start.Name.Local == "Event" {
			var e event
			if err := decoder.DecodeElement(&e, &start); err != nil {
				return err
			}
			visit(e)
		}
	}
}

func describe(e event, pid string) string {
	fields := map[string]string{}
	for _, f := range e.Fields {
		fields[f.Name] = f.Value
	}
	if fields["ProcessId"] != pid {
		return ""
	}
	var action, target string
	switch e.System.ID {
	case 3:
		action = "connect"
		target = fields["Protocol"] + " " + fields["DestinationIp"] + " port " + fields["DestinationPort"]
	case 11:
		action = "file-create"
		target = fields["TargetFilename"]
	case 12, 13, 14:
		action = "registry/" + fields["EventType"]
		target = fields["TargetObject"]
	default:
		return ""
	}
	return fmt.Sprintf("%s  pid=%s  %s  %q", e.System.Time.UTC, pid, action, target)
}

func query(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "wevtutil.exe", append([]string{"qe", channel, "/f:xml", "/uni:true"}, args...)...)
	data, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("read %s: %w: %s", channel, err, strings.TrimSpace(string(data)))
	}
	if len(data)%2 != 0 {
		return nil, errors.New("incomplete UTF-16 output from wevtutil")
	}
	units := make([]uint16, len(data)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(data[2*i:])
	}
	return []byte(strings.TrimPrefix(string(utf16.Decode(units)), "\uFEFF")), nil
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "watch" {
		return errors.New("usage: wintrace watch --pid PID [--xml export.xml]")
	}
	flags := flag.NewFlagSet("watch", flag.ContinueOnError)
	pid := flags.Uint64("pid", 0, "decimal process ID")
	input := flags.String("xml", "", "read an exported Sysmon XML file")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || *pid == 0 || *pid > 4294967295 {
		return errors.New("expected a Windows PID")
	}
	id := strconv.FormatUint(*pid, 10)
	var cursor uint64
	visit := func(e event) {
		if e.System.Record > cursor {
			cursor = e.System.Record
		}
		if line := describe(e, id); line != "" {
			fmt.Fprintln(out, line)
		}
	}
	if *input != "" {
		f, err := os.Open(*input)
		if err != nil {
			return err
		}
		defer f.Close()
		return events(f, visit)
	}
	if runtime.GOOS != "windows" {
		return errors.New("live mode requires Windows and Sysmon")
	}
	latest, err := query(ctx, "/rd:true", "/c:1")
	if err != nil {
		return err
	}
	if err = events(strings.NewReader(string(latest)), func(e event) { cursor = e.System.Record }); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "following %s, pid=%s, after record %d\n", channel, id, cursor)
	for ctx.Err() == nil {
		where := fmt.Sprintf("*[System[(EventID=3 or EventID=11 or EventID=12 or EventID=13 or EventID=14) and EventRecordID>%d] and EventData[Data[@Name='ProcessId']='%s']]", cursor, id)
		page, err := query(ctx, "/rd:false", "/c:128", "/q:"+where)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
		count := 0
		err = events(strings.NewReader(string(page)), func(e event) { visit(e); count++ })
		if err != nil {
			return err
		}
		if count < 128 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
			}
		}
	}
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "wintrace:", err)
		os.Exit(1)
	}
}
