package store

import (
	"bufio"
	"encoding/json"
	"io"

	"github.com/seibel777/tien.app/pkg/model"
)

func WriteJSONL(writer io.Writer, findings []model.Finding) error {
	buf := bufio.NewWriter(writer)
	enc := json.NewEncoder(buf)
	for _, finding := range findings {
		if err := enc.Encode(finding); err != nil {
			return err
		}
	}
	return buf.Flush()
}

func ReadJSONL(reader io.Reader) ([]model.Finding, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var findings []model.Finding
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var finding model.Finding
		if err := json.Unmarshal(line, &finding); err != nil {
			return nil, err
		}
		findings = append(findings, finding)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return findings, nil
}
