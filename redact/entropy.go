package redact

import "math"

// ShannonEntropy returns the Shannon entropy in bits per rune of s.
func ShannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := make(map[rune]int)
	total := 0
	for _, r := range s {
		counts[r]++
		total++
	}
	var entropy float64
	ftotal := float64(total)
	for _, c := range counts {
		p := float64(c) / ftotal
		entropy -= p * math.Log2(p)
	}
	return entropy
}
