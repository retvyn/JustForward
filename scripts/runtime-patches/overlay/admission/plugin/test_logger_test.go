package admission

import (
	"github.com/go-gost/core/logger"
	xlogger "github.com/go-gost/x/logger"
)

func init() {
	if logger.Default() == nil {
		logger.SetDefault(xlogger.Nop())
	}
}
