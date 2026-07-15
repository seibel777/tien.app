package store

import (
	"encoding/gob"
	"errors"
	"io"

	"github.com/seibel777/tien.app/pkg/model"
)

func WriteGob(writer io.Writer, findings []model.Finding) error {
	enc := gob.NewEncoder(writer)
	for _, finding := range findings {
		if err := enc.Encode(finding); err != nil {
			return err
		}
	}
	return nil
}

func ReadGob(reader io.Reader) ([]model.Finding, error) {
	dec := gob.NewDecoder(reader)
	var findings []model.Finding
	for {
		var finding model.Finding
		if err := dec.Decode(&finding); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		findings = append(findings, finding)
	}
	return findings, nil
}
