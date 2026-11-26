package comparison

import (
	"context"
	"errors"
	"io"

	"binaryscan.local/backend/internal/filetype"
)

const hexPageBytes = 4096
const maxHexPages = 32768

var errAddressBudget = errors.New("Intel HEX address coverage budget exceeded")
var errConflictingAddress = errors.New("Intel HEX records disagree at the same address")

type IntelHEXResult struct {
	Status         string  `json:"status"`
	SourceBytes    int64   `json:"sourceBytes"`
	TargetBytes    int64   `json:"targetBytes"`
	MatchedBytes   int64   `json:"matchedBytes"`
	SourceCoverage float64 `json:"sourceCoverage"`
	TargetCoverage float64 `json:"targetCoverage"`
}

type hexPage struct {
	values  [hexPageBytes]byte
	present [hexPageBytes / 64]uint64
}

func addressPages(ctx context.Context, input io.Reader) (map[uint32]*hexPage, int64, error) {
	pages := make(map[uint32]*hexPage)
	var count int64
	err := filetype.WalkIntelHEX(input, func(address uint32, data []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, value := range data {
			key := address / hexPageBytes
			page := pages[key]
			if page == nil {
				if len(pages) >= maxHexPages {
					return errAddressBudget
				}
				page = new(hexPage)
				pages[key] = page
			}
			offset := address % hexPageBytes
			mask := uint64(1) << (offset % 64)
			used := &page.present[offset/64]
			if *used&mask != 0 {
				if page.values[offset] != value {
					return errConflictingAddress
				}
			} else {
				page.values[offset] = value
				*used |= mask
				count++
			}
			address++
		}
		return nil
	})
	return pages, count, err
}

func CompareIntelHEX(ctx context.Context, source, target io.Reader) (IntelHEXResult, error) {
	result := IntelHEXResult{Status: "complete"}
	sourcePages, sourceBytes, err := addressPages(ctx, source)
	if err != nil {
		return hexComparisonIssue(err)
	}
	targetPages, targetBytes, err := addressPages(ctx, target)
	if err != nil {
		return hexComparisonIssue(err)
	}
	if sourceBytes == 0 || targetBytes == 0 {
		return IntelHEXResult{Status: "no_data_records"}, nil
	}
	result.SourceBytes, result.TargetBytes = sourceBytes, targetBytes
	for key, sourcePage := range sourcePages {
		if err := ctx.Err(); err != nil {
			return IntelHEXResult{}, err
		}
		targetPage := targetPages[key]
		if targetPage == nil {
			continue
		}
		for offset, value := range sourcePage.values {
			mask := uint64(1) << (offset % 64)
			if (sourcePage.present[offset/64]&targetPage.present[offset/64])&mask != 0 &&
				value == targetPage.values[offset] {
				result.MatchedBytes++
			}
		}
	}
	result.SourceCoverage = float64(result.MatchedBytes) / float64(sourceBytes)
	result.TargetCoverage = float64(result.MatchedBytes) / float64(targetBytes)
	return result, nil
}

func hexComparisonIssue(err error) (IntelHEXResult, error) {
	switch {
	case errors.Is(err, errAddressBudget):
		return IntelHEXResult{Status: "address_budget"}, nil
	case errors.Is(err, errConflictingAddress):
		return IntelHEXResult{Status: "conflicting_address"}, nil
	default:
		return IntelHEXResult{}, err
	}
}
