package output

import (
	"time"

	"web-cli/internal/model"
)

func NewScanResult(cidr, ports string, timeout time.Duration, services []model.ServiceAsset, answers model.MDNSAnswerSet) model.ScanResult {
	return model.ScanResult{
		ScanInput: model.ScanInput{
			CIDR:    cidr,
			Ports:   ports,
			Timeout: timeout.String(),
		},
		Services: services,
		Answers:  answers,
		Stats: model.ScanStats{
			ServiceCount: len(services),
		},
	}
}
