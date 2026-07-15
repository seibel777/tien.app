package store

import (
	"fmt"
	"io"

	"github.com/seibel777/tien.app/pkg/model"
)

func ReadFindings(reader io.Reader, format Format) ([]model.Finding, error) {
	switch format {
	case FormatGob:
		return ReadGob(reader)
	case FormatJSONL:
		return ReadJSONL(reader)
	default:
		return nil, fmt.Errorf("unsupported format %q", format)
	}
}

func WriteFindings(writer io.Writer, format Format, findings []model.Finding) error {
	switch format {
	case FormatGob:
		return WriteGob(writer, findings)
	case FormatJSONL:
		return WriteJSONL(writer, findings)
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}
