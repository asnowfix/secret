package cmd

import (
	"bufio"
	"bytes"
	"io"
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// skipUTF8BOM returns r without any leading UTF-8 byte order marks.
//
// Windows PowerShell prepends one (two, under a UTF-8 console) when text is
// piped into a native program, and neither git nor Docker ever sends one. The
// credential helpers' protocols are plain text or JSON that cannot start with
// U+FEFF, so dropping it loses nothing and keeps a hand-piped request working.
func skipUTF8BOM(r io.Reader) io.Reader {
	br := bufio.NewReader(r)
	for {
		head, err := br.Peek(len(utf8BOM))
		if err != nil || !bytes.Equal(head, utf8BOM) {
			return br
		}
		_, _ = br.Discard(len(utf8BOM))
	}
}
