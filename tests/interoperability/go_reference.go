// SHA3-256 reference process for public, length-prefixed test messages.
package main

import (
	"crypto/sha3"
	"encoding/binary"
	"io"
	"os"
)

func run() int {
	var header [4]byte
	var message [13836]byte
	for count := 0; ; count++ {
		_, err := io.ReadFull(os.Stdin, header[:])
		switch err {
		case io.EOF:
			return 0
		case io.ErrUnexpectedEOF:
			return 2
		case nil:
		default:
			return 1
		}
		size := binary.BigEndian.Uint32(header[:])
		if count == 241 || size > uint32(len(message)) {
			return 2
		}
		data := message[:size]
		if _, err := io.ReadFull(os.Stdin, data); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return 2
			}
			return 1
		}
		digest := sha3.Sum256(data)
		if _, err := os.Stdout.Write(digest[:]); err != nil {
			return 1
		}
	}
}

func main() {
	os.Exit(run())
}
