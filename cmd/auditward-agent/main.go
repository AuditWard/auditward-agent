package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/AuditWard/auditward-agent/internal/admins"
	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

var version = "0.1.0-dev"

// maxProcs keeps each sensor wakeup from waking idle Go processors on every core.
const maxProcs = 2

func main() {
	if os.Getenv("GOMAXPROCS") == "" {
		runtime.GOMAXPROCS(min(runtime.GOMAXPROCS(0), maxProcs))
	}
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	flags := flag.NewFlagSet("auditward-agent", flag.ContinueOnError)
	apiURL := flags.String("api", client.DefaultBaseURL, "API base URL (https only)")
	stateDir := flags.String("state-dir", client.DefaultStateDir, "directory that holds the host credential")
	tokenFile := flags.String("token-file", client.DefaultTokenFile, "file that holds the enrollment token")
	showVersion := flags.Bool("version", false, "print the agent version and exit")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Println(version)
		return 0
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := client.CheckBaseURL(*apiURL); err != nil {
		log.Error("The API base URL is not usable", "error", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	api := client.New(*apiURL, "auditward-agent/"+version)
	detections := client.NewDetections(api, log, time.Now, client.DefaultBackoff())
	detector := rules.NewDetector("/proc", uint32(os.Getpid()), time.Now, rules.SystemUsers(), detections.Report)
	sockets := &sensor.Sockets{}
	detector.Listening = sockets.Listening
	detector.HostMountNS = sockets.HostMountNS
	detector.Switches = detections.Switches
	detector.Baseline = &client.ListenerFile{Path: filepath.Join(*stateDir, client.ListenerBaselineFile), Log: log}
	go detector.Run(ctx, log)
	watch := &admins.Watch{
		Root: "/", HostMountNS: sockets.HostMountNS, Now: time.Now, Log: log,
		Store: &client.AdminFile{Path: filepath.Join(*stateDir, client.AdminHistoryFile), Log: log},
	}
	watch.Start()
	observe := func(event sensor.Event) {
		detector.Observe(event)
		watch.Observe(event)
	}
	agent := &client.Agent{
		Client:    api,
		StateDir:  *stateDir,
		TokenFile: *tokenFile,
		Version:   version,
		Inventory: inventory.Collector{Root: "/", Rpm: inventory.QueryRpm},
		EC2:       inventory.IMDS{Endpoint: inventory.DefaultIMDSEndpoint, Timeout: inventory.DefaultIMDSTimeout},
		Kernel:    sensor.Host{Root: "/", HaveRingbuf: sensor.HaveRingbuf},
		Sensor: &sensor.Runtime{
			Log: log,
			Exec: &sensor.Exec{
				Log: log, Now: time.Now, Seen: sensor.NewExecutables(), Observe: observe, Ports: rules.PoolPorts,
			},
			Sockets:  sockets,
			Mappings: &sensor.Mappings{Log: log, Now: time.Now, Loaded: sensor.NewLoadedFiles()},
		},
		Detections:       detections,
		Admins:           watch,
		DropCapabilities: sensor.DropCapabilities,
		Log:              log,
		Sleep:            client.Sleep,
		Jitter:           client.Jitter,
		Now:              time.Now,
		Backoff:          client.DefaultBackoff(),
	}
	log.Info("Starting the AuditWard agent", "version", version)
	err := agent.Run(ctx)
	watch.Save()
	status := client.ExitStatus(err)
	if status == 1 {
		log.Error("The agent stopped", "error", err)
	}
	return status
}
