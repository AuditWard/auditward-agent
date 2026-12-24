package tests

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

func minerHits(hits []rules.Hit) []rules.Hit {
	var found []rules.Hit
	for _, hit := range hits {
		if hit.Rule == rules.CryptoMiner {
			found = append(found, hit)
		}
	}
	return found
}

func procArgs(args ...string) string {
	return strings.Join(args, "\x00") + "\x00"
}

// AC-agent-miner-rule-1
func TestAKnownMinerNameFiresWhateverItsFolderOrCase(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"/opt/xmrig-6.21.0/xmrig", true},
		{"/home/deploy/XMRig", true},
		{"/usr/local/bin/xmrig-notls", true},
		{"/srv/t-rex", true},
		{"/home/u/lolMiner", true},
		{"/opt/SRBMiner-MULTI", true},
		{"/root/PhoenixMiner", true},
		{"/usr/bin/cpuminer-opt", true},
		{"/usr/bin/minerd", true},
		{"/var/lib/kdevtmpfsi", true},
		{"/memfd:xmrig", true},
		{"/usr/bin/xmrig-docs", false},
		{"/opt/xmrig/run.sh", false},
		{"/opt/minerd.sh", false},
		{"/usr/bin/miner", false},
		{"/usr/bin/sleep", false},
		{"/usr/bin/xmrigx", false},
		{rules.TooDeepExecutable, false},
	}
	for _, c := range cases {
		detector, hits := newTestDetector(fakeProc(t, nil))

		detector.Handle(procExec(500, 0, c.path, 1))

		if got := len(minerHits(hits.all())) == 1; got != c.want {
			t.Errorf("exec of %q: crypto_miner hit %v, want %v (hits %+v)", c.path, got, c.want, hits.all())
		}
	}
}

// AC-agent-miner-rule-2
func TestMinerFlagsFireOnAnyExecutable(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want bool
	}{
		{"stratum tcp", []string{"/opt/app/svc", "-o", "stratum+tcp://pool.supportxmr.com:3333"}, true},
		{"stratum ssl upper case", []string{"svc", "--url=STRATUM+SSL://xmr.pool.example:443"}, true},
		{"stratum2", []string{"svc", "-o", "stratum2+tcp://eth.example.org:4444"}, true},
		{"stratum as argv zero", []string{"stratum+tcp://pool.example.com:3333", "30"}, true},
		{"donate level apart", []string{"svc", "--donate-level", "1"}, true},
		{"donate level attached", []string{"svc", "--donate-level=0"}, true},
		{"donate over proxy", []string{"svc", "--donate-over-proxy=1"}, true},
		{"cpu max threads hint", []string{"svc", "--cpu-max-threads-hint=75"}, true},
		{"randomx huge pages", []string{"svc", "--randomx-1gb-pages"}, true},
		{"randomx mode", []string{"svc", "--randomx-mode", "fast"}, true},
		{"cpuminer coinbase", []string{"svc", "--coinbase-addr", "bc1qexample"}, true},
		{"phoenixminer pools", []string{"svc", "-epool", "eu1.ethermine.org:4444", "-ewal", "0xabc"}, true},
		{"pool and wallet", []string{"svc", "-o", "gulf.moneroocean.stream:10128", "-u", "44AFFq5kSiGBoZ"}, true},
		{"pool and user attached", []string{"svc", "--url=rx.unmineable.com:3333", "--user=XMR:addr.rig"}, true},
		{"lolminer pool and user", []string{"svc", "--pool", "ethash.poolbinance.com:1800", "--user", "acct.worker"}, true},
		{"phoenixminer single dash", []string{"svc", "-pool", "ssl://eu1.example.org:5555", "-wal", "0xabc"}, true},
		{"srbminer wallet", []string{"svc", "--pool", "10.0.0.5:3333", "--wallet", "addr"}, true},
		{"gminer server and user", []string{"svc", "--server", "eth.2miners.com:2020", "--user", "0xabc"}, true},
		{"xmrig userpass", []string{"svc", "-o", "pool.example.net:5555", "-O", "addr:x"}, true},
		{"pool and coin", []string{"svc", "-o", "pool.example.net:5555", "--coin", "monero"}, true},
		{"through a shell", []string{"/bin/sh", "-c", "./svc -o pool.example.net:5555 -u addr -k"}, true},
		{"ssh options", []string{"ssh", "-o", "StrictHostKeyChecking=no", "-p", "22", "deploy@web"}, false},
		{"curl output and user", []string{"curl", "-o", "out.txt", "-u", "admin:secret", "https://x"}, false},
		{"pool without wallet", []string{"svc", "-o", "pool.example.net:5555"}, false},
		{"wallet without pool", []string{"svc", "-u", "addr"}, false},
		{"pool value without port", []string{"svc", "-o", "pool.example.net", "-u", "addr"}, false},
		{"a flag that only starts like one", []string{"svc", "--donate-levels", "--coin-list"}, false},
		{"plain service", []string{"/usr/bin/python3", "/opt/app/manage.py", "runserver", "0.0.0.0:8000"}, false},
		{"stratum as a word", []string{"echo", "stratum", "tcp"}, false},
		{"kubectl server and user", []string{"kubectl", "--server=https://k8s.example.com:6443", "--user", "admin"}, false},
		{"oc login", []string{"oc", "login", "--server=https://api.example.com:6443", "-u", "kubeadmin"}, false},
		{"curl url and user", []string{"curl", "--url", "http://localhost:9200", "-u", "elastic:pw"}, false},
		{"websocket pool value", []string{"svc", "-o", "wss://relay.example.com:443", "-u", "addr"}, false},
		{"tcp scheme pool", []string{"svc", "-o", "tcp://pool.example.net:5555", "-u", "addr"}, true},
		{"pool and wallet in two shell commands", []string{"sh", "-c", "probe -o db.internal:5432; sudo -u app run"}, false},
		{"pool and wallet across && in a shell", []string{"sh", "-c", "probe -o db.internal:5432 && sudo -u app run"}, false},
		{"pool and wallet across a pipe in a shell", []string{"sh", "-c", "probe -o db.internal:5432 | runuser -u app tee"}, false},
		{"pool and wallet in one shell command after another", []string{"sh", "-c", "cd /opt; ./svc -o pool.example.net:5555 -u addr"}, true},
		{"stratum inside a shell segment", []string{"sh", "-c", "cd /opt || exit; ./svc --url stratum+tcp://pool.example.net:5555"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			detector, hits := newTestDetector(fakeProc(t, map[uint32]procEntry{500: {uid: "0", cmdline: procArgs(c.args...)}}))

			detector.Handle(procExec(500, 0, "/usr/bin/sleep", 1))

			if got := len(minerHits(hits.all())) == 1; got != c.want {
				t.Errorf("command line %q: crypto_miner hit %v, want %v (hits %+v)", c.args, got, c.want, hits.all())
			}
		})
	}
}

// AC-agent-miner-rule-3
func TestAMinerHitCarriesTheChainAndTheRedactedCommandLine(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{
		500: {uid: "1000", cmdline: procArgs("/home/deploy/.cache/xmrig", "-o", "pool.example.net:5555", "-u", "addr", "--pass", "hunter2")},
		300: {uid: "0", exe: "/usr/sbin/sshd", cmdline: procArgs("sshd: deploy")},
	})
	detector, hits := newTestDetector(proc)
	detector.Handle(procExec(400, 1000, "/usr/bin/bash", 300, 1))

	detector.Handle(procExec(500, 1000, "/home/deploy/.cache/xmrig", 400, 300, 1))

	want := []rules.Hit{{
		Rule:       rules.CryptoMiner,
		ObservedAt: ruleClock,
		Count:      1,
		Chain: []rules.Step{
			{PID: 500, Executable: "/home/deploy/.cache/xmrig", User: "deploy"},
			{PID: 400, Executable: "/usr/bin/bash", User: "deploy"},
			{PID: 300, Executable: "/usr/sbin/sshd", User: "root"},
		},
		CommandLine: "/home/deploy/.cache/xmrig -o pool.example.net:5555 -u addr --pass [redacted]",
	}}
	if got := hits.all(); !reflect.DeepEqual(got, want) {
		t.Errorf("hits %+v\nwant %+v", got, want)
	}
}

// AC-agent-miner-rule-3
func TestAMinerCommandLineIsCutToOneThousandCharacters(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{500: {uid: "0", cmdline: procArgs("/opt/svc", "--donate-level", "1", strings.Repeat("a ", 1500))}})
	detector, hits := newTestDetector(proc)

	detector.Handle(procExec(500, 0, "/opt/svc", 1))

	got := minerHits(hits.all())
	if len(got) != 1 {
		t.Fatalf("hits %+v, want one crypto_miner hit", hits.all())
	}
	if length := utf8.RuneCountInString(got[0].CommandLine); length != 1000 || !strings.HasPrefix(got[0].CommandLine, "/opt/svc --donate-level 1 a a") {
		t.Errorf("command line of %d characters %q, want the first 1,000", length, got[0].CommandLine)
	}
}

// AC-agent-miner-rule-3
func TestTheAgentsOwnChildrenAreSkippedButPackageManagersAreNot(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{
		503: {uid: "0", cmdline: procArgs("/usr/bin/sleep", "--donate-level", "1")},
		505: {uid: "0", cmdline: procArgs("/usr/bin/sleep", "--donate-level", "1")},
	})
	detector, hits := newTestDetector(proc)
	detector.Handle(procExec(200, 0, "/usr/bin/dpkg", 1))

	detector.Handle(procExec(501, 0, "/opt/xmrig", agentPID, 1))
	detector.Handle(procExec(503, 0, "/usr/bin/sleep", agentPID, 1))
	detector.Handle(procExec(504, 0, "/usr/bin/xmrig", 200, 1))
	detector.Handle(procExec(505, 0, "/usr/bin/sleep", 200, 1))

	var pids []uint32
	for _, hit := range minerHits(hits.all()) {
		pids = append(pids, hit.Chain[0].PID)
	}
	if want := []uint32{504, 505}; !reflect.DeepEqual(pids, want) {
		t.Errorf("crypto_miner hits for %v, want %v: none for the agent's children, both under dpkg", pids, want)
	}
}

// AC-agent-miner-rule-4
func TestAMinerInATempFolderFiresBothRulesAndTheyDoNotMerge(t *testing.T) {
	detector, hits := newTestDetector(fakeProc(t, nil))

	detector.Handle(procExec(500, 0, "/tmp/xmrig", 1))
	detector.Handle(sensor.Event{Kind: sensor.KindExec, PID: 501, Path: "/memfd:xmrig", Deleted: true, Parents: []uint32{1}})

	byPID := map[uint32][]string{}
	for _, hit := range hits.all() {
		byPID[hit.Chain[0].PID] = append(byPID[hit.Chain[0].PID], hit.Rule)
	}
	want := map[uint32][]string{500: {rules.ExecFromTemp, rules.CryptoMiner}, 501: {rules.ExecFromTemp, rules.CryptoMiner}}
	if !reflect.DeepEqual(byPID, want) {
		t.Fatalf("rules by pid %v, want %v", byPID, want)
	}
	merger := rules.NewMerger()
	queued := 0
	for _, hit := range hits.all()[:2] {
		queued += len(merger.Add(hit))
	}
	later := hits.all()[1]
	later.ObservedAt = ruleClock.Add(time.Minute)
	if queued != 2 || len(merger.Add(later)) != 0 || len(merger.Flush(ruleClock.Add(10*time.Minute))) != 1 {
		t.Errorf("the two rules' hits shared a merge window (queued %d)", queued)
	}
}

// AC-agent-miner-rule-3
func TestAMinerInATempFolderUnderRootDpkgMakesOnlyTheMinerHit(t *testing.T) {
	detector, hits := newTestDetector(fakeProc(t, nil))
	detector.Handle(procExec(200, 0, "/usr/bin/dpkg", 1))

	detector.Handle(procExec(500, 0, "/tmp/xmrig", 200, 1))

	var got []string
	for _, hit := range hits.all() {
		got = append(got, hit.Rule)
	}
	if want := []string{rules.CryptoMiner}; !reflect.DeepEqual(got, want) {
		t.Errorf("rules %v, want %v: dpkg suppresses exec_from_temp only", got, want)
	}
}

// AC-agent-miner-rule-6
func TestObserveNeverBlocksTheSensorAndCountsWhatAFullQueueDrops(t *testing.T) {
	sent := make(chan struct{})
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	detector := rules.NewDetector(fakeProc(t, nil), agentPID, func() time.Time { return ruleClock }, testUsers, func(rules.Hit) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		close(release)
		cancel()
	})
	go detector.Run(ctx, quietLog())
	detector.Observe(procExec(500, 0, "/opt/xmrig", 1))
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker never reported the first hit")
	}

	go func() {
		for pid := range uint32(rules.QueueSize + 5) {
			detector.Observe(procExec(1000+pid, 0, "/usr/bin/true", 1))
		}
		close(sent)
	}()

	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("Observe blocked while the worker was stuck")
	}
	if got := detector.Dropped(); got != 5 {
		t.Errorf("dropped %d events, want the 5 past a queue of %d", got, rules.QueueSize)
	}
}

// AC-agent-miner-rule-6
func TestTheWorkerHandlesQueuedEventsInOrder(t *testing.T) {
	hits := &hitLog{}
	detector := rules.NewDetector(fakeProc(t, nil), agentPID, func() time.Time { return ruleClock }, testUsers, hits.report)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	detector.Observe(procExec(400, 0, "/usr/bin/dpkg", 1))
	detector.Observe(procExec(500, 0, "/tmp/helper", 400, 1))
	detector.Observe(sensor.Event{Kind: sensor.KindExit, PID: 400})
	detector.Observe(procExec(501, 0, "/tmp/helper", 400, 1))
	go detector.Run(ctx, quietLog())

	var got []rules.Hit
	for range 50 {
		if got = hits.all(); len(got) > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(got) != 1 || got[0].Chain[0].PID != 501 || len(got[0].Chain) != 1 {
		t.Errorf("hits %+v, want only pid 501's, after dpkg's exit left the table", got)
	}
	if detector.Dropped() != 0 {
		t.Errorf("dropped %d events, want none", detector.Dropped())
	}
}
