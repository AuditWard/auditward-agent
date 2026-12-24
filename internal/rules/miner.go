package rules

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

var (
	// Exact base names only: a wrapper script or documentation named after a miner stays quiet. gminer ships as
	// `miner`, too generic to list, so its flags catch it.
	minerNames = []string{
		"xmrig", "xmrig-notls", "xmr-stak", "xmr-stak-rx", "ccminer", "cpuminer", "cpuminer-multi", "cpuminer-opt",
		"minerd", "t-rex", "lolminer", "nbminer", "teamredminer", "phoenixminer", "nanominer", "srbminer",
		"srbminer-multi", "ethminer", "bminer", "nheqminer", "cgminer", "bfgminer", "kawpowminer", "wildrig-multi",
		"kdevtmpfsi",
	}
	stratumAddress = regexp.MustCompile(`(?i)stratum[0-9]*\+[a-z]+://`)
	minerFlags     = []string{
		"--donate-level", "--donate-over-proxy", "--cpu-max-threads-hint", "--randomx-1gb-pages", "--randomx-mode",
		"--coinbase-addr", "-epool", "-ewal",
	}
	poolFlags   = []string{"-o", "--url", "--pool", "-pool", "--server"}
	walletFlags = []string{"-u", "--user", "--wallet", "-wal", "--userpass", "-O", "--coin"}
	// No scheme, or a pool's own: an http, https, ws or wss URL with a user is an API client such as kubectl or curl.
	poolAddress = regexp.MustCompile(`(?i)^(?:(?:stratum[0-9]*(?:\+[a-z]+)?|ssl|tls|tcp)://)?[a-z0-9][a-z0-9.-]*:[0-9]{2,5}/?$`)
)

// MinerExecutable is the crypto_miner name match: the executable's base name, without a memfd prefix, is a known
// miner's, ignoring case.
func MinerExecutable(executable string) bool {
	name := strings.TrimPrefix(path.Base(executable), memfdName)
	return slices.Contains(minerNames, strings.ToLower(name))
}

// MinerArguments is the crypto_miner flag match: a stratum address or a miner-only flag anywhere, or a pool host:port
// with a wallet in one command. The arguments are one command, and each shell string among them (`sh -c "..."`) is
// split on `;`, `&` and `|` into commands of its own, so flags of two commands never pair.
func MinerArguments(args []string) bool {
	if minerCommand(args) {
		return true
	}
	for _, arg := range args {
		if !strings.ContainsAny(arg, " \t\n;&|") {
			continue
		}
		for _, segment := range strings.FieldsFunc(arg, shellSeparator) {
			if minerCommand(strings.Fields(segment)) {
				return true
			}
		}
	}
	return false
}

func shellSeparator(r rune) bool {
	return r == ';' || r == '&' || r == '|' || r == '\n'
}

func minerCommand(words []string) bool {
	pool, wallet := false, false
	for index, word := range words {
		if strings.Contains(word, "://") && stratumAddress.MatchString(word) {
			return true
		}
		flag, value, attached := strings.Cut(word, "=")
		if slices.Contains(minerFlags, flag) {
			return true
		}
		if !attached {
			if index+1 == len(words) {
				continue
			}
			value = words[index+1]
		}
		pool = pool || slices.Contains(poolFlags, flag) && poolAddress.MatchString(value)
		wallet = wallet || slices.Contains(walletFlags, flag) && value != ""
	}
	return pool && wallet
}
