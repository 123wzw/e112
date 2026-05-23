#!/usr/bin/env python3
import json
import time
import random
import requests
from datetime import datetime, timezone
import threading
import statistics

SYSCALLS = ["openat", "openat_ret", "execve", "execve_ret"]
PROCESSES = ["bash", "ls", "cat", "vim", "python", "node", "nginx", "docker", "systemd", "sshd"]
BACKEND_URL = "http://localhost:5000/api/events/batch"

def generate_event():
    process = random.choice(PROCESSES)
    syscall = random.choice(SYSCALLS)
    
    event = {
        "pid": random.randint(1000, 65535),
        "tgid": random.randint(1000, 65535),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "comm": process,
        "syscall_name": syscall
    }
    
    if "ret" in syscall:
        event["retval"] = random.randint(-10, 100)
    else:
        event["filename"] = f"/{random.choice(['etc', 'usr', 'home', 'var', 'tmp'])}/{random.choice(['passwd', 'hosts', 'bin', 'lib', 'log'])}"
    
    return event

def benchmark_single_thread(events_per_second, duration=10):
    print(f"\nBenchmark: {events_per_second} events/sec for {duration} seconds...")
    
    batch_size = 100
    total_events = events_per_second * duration
    sent_events = 0
    start_time = time.time()
    error_count = 0
    
    while sent_events < total_events:
        batch = []
        for _ in range(batch_size):
            batch.append(json.dumps(generate_event()))
        
        try:
            data = '\n'.join(batch)
            response = requests.post(
                BACKEND_URL,
                data=data,
                headers={"Content-Type": "application/x-ndjson"},
                timeout=10
            )
            if response.status_code == 200:
                sent_events += batch_size
            else:
                error_count += 1
        except Exception as e:
            error_count += 1
        
        elapsed = time.time() - start_time
        expected_time = sent_events / events_per_second
        if elapsed < expected_time:
            time.sleep(expected_time - elapsed)
    
    elapsed_time = time.time() - start_time
    actual_rate = sent_events / elapsed_time
    
    print(f"  Total sent: {sent_events} events")
    print(f"  Elapsed time: {elapsed_time:.2f}s")
    print(f"  Actual rate: {actual_rate:.1f} events/sec")
    print(f"  Errors: {error_count}")
    
    return actual_rate > events_per_second * 0.95

def main():
    print("=" * 60)
    print("eBPF Syscall Monitor - Backend Performance Benchmark")
    print("=" * 60)
    
    try:
        response = requests.get("http://localhost:5000/api/health", timeout=5)
        if response.status_code != 200:
            print("Error: Backend is not healthy")
            return
    except Exception as e:
        print(f"Error: Cannot connect to backend - {e}")
        print("Please start the backend first: cd backend && python app.py")
        return
    
    print("Backend is running. Starting benchmark...")
    
    test_rates = [100, 500, 1000, 2000, 5000]
    results = []
    
    for rate in test_rates:
        success = benchmark_single_thread(rate, duration=5)
        results.append((rate, success))
        if not success:
            print(f"  WARNING: System could not keep up with {rate} events/sec")
            break
    
    print("\n" + "=" * 60)
    print("Benchmark Summary")
    print("=" * 60)
    for rate, success in results:
        status = "PASS" if success else "FAIL"
        print(f"  {rate} events/sec: {status}")
    
    max_pass = max([r for r, s in results if s], default=0)
    print(f"\nMaximum sustainable rate: ~{max_pass} events/sec")
    print("=" * 60)

if __name__ == "__main__":
    main()
