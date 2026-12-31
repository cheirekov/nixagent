package hub

import (
	"errors"
	"os"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

func (s Store) Carrier() (*proto.Carrier, error) {
	var c proto.Carrier
	err := files.ReadJSON(s.path("notice.json"), &c)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return &c, err
}
