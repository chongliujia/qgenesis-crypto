// Encode or compare five public frames. This process does not verify signatures.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
)

const (
	fixtureSize = 51934
	payloadSize = 114 + 3309
)

type frame [4 + payloadSize]byte

func decodeHex(field, dst []byte) bool {
	if len(field) != hex.EncodedLen(len(dst)) {
		return false
	}
	for _, b := range field {
		if b >= 'A' && b <= 'F' {
			return false
		}
	}
	_, err := hex.Decode(dst, field)
	return err == nil
}

func loadFrames(frames *[3]frame) bool {
	f, err := os.Open("tests/vectors/transfer-history.txt")
	if err != nil {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(f, fixtureSize+1))
	if f.Close() != nil || err != nil || len(data) != fixtureSize {
		return false
	}

	rows := [...]struct {
		label    string
		amount   uint64
		sequence uint64
	}{
		{"first", 1250, 7}, {"second", 250, 8}, {"third", 500, 9},
		{"conflict", 1251, 7}, {"overdraft", 751, 8}, {"zero", 0, 8}, {"route", 250, 8},
	}
	lines := bytes.Split(data, []byte{'\n'})
	var key [1974]byte
	if len(lines) != len(rows)+2 || len(lines[len(lines)-1]) != 0 || !decodeHex(lines[0], key[:]) {
		return false
	}
	for i, row := range rows {
		fields := bytes.Split(lines[i+1], []byte{' '})
		if len(fields) != 3 || string(fields[0]) != row.label {
			return false
		}
		var packet frame
		binary.BigEndian.PutUint32(packet[:4], payloadSize)
		body := packet[4 : 4+114]
		body[0] = 1
		for j := range 32 {
			body[2+j], body[34+j], body[66+j] = 0x11, 0x22, 0x33
		}
		if row.label == "route" {
			body[66] = 0x44
		}
		binary.LittleEndian.PutUint64(body[98:106], row.amount)
		binary.LittleEndian.PutUint64(body[106:], row.sequence)
		var reference [114]byte
		if !decodeHex(fields[1], reference[:]) || !bytes.Equal(reference[:], body) ||
			!decodeHex(fields[2], packet[4+114:]) {
			return false
		}
		if i < len(frames) {
			frames[i] = packet
		}
	}
	return true
}

func compareSection(expected, buffer []byte) int {
	_, err := io.ReadFull(os.Stdin, buffer)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return 2
	}
	if err != nil {
		return 1
	}
	if !bytes.Equal(buffer, expected) {
		return 2
	}
	return 0
}

func transfer() int {
	if len(os.Args) != 2 || (os.Args[1] != "emit" && os.Args[1] != "check") {
		return 1
	}
	emit := os.Args[1] == "emit"
	if emit {
		info, err := os.Stdout.Stat()
		if err != nil || info.Mode()&os.ModeCharDevice != 0 {
			return 1
		}
	}
	var frames [3]frame
	if !loadFrames(&frames) {
		return 1
	}
	var buffer [payloadSize]byte
	for _, i := range [...]int{0, 1, 0, 2, 1} {
		want := &frames[i]
		if emit {
			if _, err := os.Stdout.Write(want[:]); err != nil {
				return 1
			}
			continue
		}
		if status := compareSection(want[:4], buffer[:4]); status != 0 {
			return status
		}
		if status := compareSection(want[4:], buffer[:]); status != 0 {
			return status
		}
	}
	if !emit {
		if _, err := io.ReadFull(os.Stdin, buffer[:1]); err == nil {
			return 2
		} else if err != io.EOF {
			return 1
		}
		if _, err := io.WriteString(os.Stdout, "frames=5 bytes=17135\n"); err != nil {
			return 1
		}
	}
	return 0
}

func main() {
	os.Exit(transfer())
}
