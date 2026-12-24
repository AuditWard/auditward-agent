package sensor

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -type event -type connection exec bpf/exec.c -- -I./bpf
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -type listener sockets bpf/sockets.c -- -I./bpf
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -type mapping mappings bpf/mappings.c -- -I./bpf
