package keyrules

// Parses says how many keys were read.
func Parses(history *History) int { return history.latest.parses }

// Verifications says how many signatures were verified.
func Verifications(history *History) int { return history.latest.verifications }
