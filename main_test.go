package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestReadExport(t *testing.T) {
	var out bytes.Buffer
	err := run(context.Background(), []string{"watch", "--pid", "1234", "--xml", "testdata/events.xml"}, &out)
	if err != nil || !strings.Contains(out.String(), "file-create") || strings.Contains(out.String(), "pid=555") {
		t.Fatalf("output %q, err %v", out.String(), err)
	}
}
