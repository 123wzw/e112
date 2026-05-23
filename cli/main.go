package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" bpf ../ebpf/syscall_monitor.bpf.c -- -I../ebpf

type Event struct {
	PID         uint32    `json:"pid"`
	TGID        uint32    `json:"tgid"`
	Timestamp   time.Time `json:"timestamp"`
	Duration    uint64    `json:"duration_ns,omitempty"`
	SyscallID   int32     `json:"syscall_id"`
	Comm        string    `json:"comm"`
	SyscallName string    `json:"syscall_name"`
	Filename    string    `json:"filename,omitempty"`
	Retval      int32     `json:"retval,omitempty"`
	IsEnter     bool      `json:"is_enter"`
}

type bpfEvent struct {
	PID         uint32
	TGID        uint32
	Timestamp   uint64
	Duration    uint64
	SyscallID   int32
	Comm        [16]byte
	SyscallName [32]byte
	Filename    [256]byte
	Retval      int32
	IsEnter     uint8
}

const (
	eventChannelSize = 50000
	workerCount      = 8
)

func main() {
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("Failed to remove memlock rlimit: %v", err)
	}

	objs := bpfObjects{}
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatalf("Failed to load BPF objects: %v", err)
	}
	defer objs.Close()

	enterLink, err := link.AttachRawTracepoint(link.RawTracepointOptions{
		Name:    "sys_enter",
		Program: objs.RawSysEnter,
	})
	if err != nil {
		log.Fatalf("Failed to attach sys_enter tracepoint: %v", err)
	}
	defer enterLink.Close()

	exitLink, err := link.AttachRawTracepoint(link.RawTracepointOptions{
		Name:    "sys_exit",
		Program: objs.RawSysExit,
	})
	if err != nil {
		log.Fatalf("Failed to attach sys_exit tracepoint: %v", err)
	}
	defer exitLink.Close()

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatalf("Failed to create ringbuf reader: %v", err)
	}
	defer rd.Close()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	eventChan := make(chan []byte, eventChannelSize)
	jsonChan := make(chan string, eventChannelSize)

	var wg sync.WaitGroup

	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go eventWorker(eventChan, jsonChan, &wg)
	}

	go outputWorker(jsonChan)

	go func() {
		<-sig
		log.Println("Shutting down...")
		rd.Close()
		close(eventChan)
		wg.Wait()
		close(jsonChan)
		os.Exit(0)
	}()

	log.Printf("eBPF syscall monitor started with %d workers, buffer size: %d events", workerCount, eventChannelSize)
	log.Println("Capturing all syscalls via raw_tracepoint")

	for {
		record, err := rd.Read()
		if err != nil {
			if err == ringbuf.ErrClosed {
				return
			}
			log.Printf("Failed to read from ring buffer: %v", err)
			continue
		}

		select {
		case eventChan <- record.RawSample:
		default:
		}
	}
}

func eventWorker(eventChan <-chan []byte, jsonChan chan<- string, wg *sync.WaitGroup) {
	defer wg.Done()

	for rawSample := range eventChan {
		var bpfEvt bpfEvent
		if err := binary.Read(bytes.NewBuffer(rawSample), binary.LittleEndian, &bpfEvt); err != nil {
			continue
		}

		evt := Event{
			PID:         bpfEvt.PID,
			TGID:        bpfEvt.TGID,
			Timestamp:   time.Unix(0, int64(bpfEvt.Timestamp)),
			Duration:    bpfEvt.Duration,
			SyscallID:   bpfEvt.SyscallID,
			Comm:        nullTerminatedString(bpfEvt.Comm[:]),
			SyscallName: nullTerminatedString(bpfEvt.SyscallName[:]),
			Filename:    nullTerminatedString(bpfEvt.Filename[:]),
			Retval:      bpfEvt.Retval,
			IsEnter:     bpfEvt.IsEnter != 0,
		}

		jsonData, err := json.Marshal(evt)
		if err != nil {
			continue
		}

		jsonChan <- string(jsonData)
	}
}

func outputWorker(jsonChan <-chan string) {
	var batch []string
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case jsonStr, ok := <-jsonChan:
			if !ok {
				flushBatch(batch)
				return
			}
			batch = append(batch, jsonStr)
			if len(batch) >= 500 {
				flushBatch(batch)
				batch = batch[:0]
			}
		case <-ticker.C:
			if len(batch) > 0 {
				flushBatch(batch)
				batch = batch[:0]
			}
		}
	}
}

func flushBatch(batch []string) {
	for _, s := range batch {
		fmt.Println(s)
	}
	runtime.Gosched()
}

func nullTerminatedString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}
