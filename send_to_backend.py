#!/usr/bin/env python3
import sys
import requests
import threading
import queue
import time
import signal

BACKEND_URL = "http://localhost:5000/api/events/batch"
BATCH_SIZE = 500
FLUSH_INTERVAL = 0.1
MAX_QUEUE_SIZE = 10000
WORKER_COUNT = 2

class BatchSender:
    def __init__(self):
        self.queue = queue.Queue(maxsize=MAX_QUEUE_SIZE)
        self.workers = []
        self.running = True
        self.sent_count = 0
        self.dropped_count = 0
        self.lock = threading.Lock()
        
        for _ in range(WORKER_COUNT):
            t = threading.Thread(target=self.worker)
            t.daemon = True
            t.start()
            self.workers.append(t)
        
        signal.signal(signal.SIGINT, self.handle_shutdown)
        signal.signal(signal.SIGTERM, self.handle_shutdown)

    def handle_shutdown(self, signum, frame):
        print(f"\nShutting down... Sent: {self.sent_count}, Dropped: {self.dropped_count}", file=sys.stderr)
        self.running = False
        self.flush()
        sys.exit(0)

    def send(self, line):
        try:
            self.queue.put_nowait(line)
        except queue.Full:
            with self.lock:
                self.dropped_count += 1
            if self.dropped_count % 1000 == 0:
                print(f"Warning: Queue full, dropped {self.dropped_count} events", file=sys.stderr)

    def worker(self):
        batch = []
        last_flush = time.time()
        
        while self.running or not self.queue.empty():
            try:
                try:
                    line = self.queue.get(timeout=0.01)
                    batch.append(line)
                except queue.Empty:
                    pass
                
                now = time.time()
                if len(batch) >= BATCH_SIZE or (batch and (now - last_flush) >= FLUSH_INTERVAL):
                    self.send_batch(batch)
                    batch = []
                    last_flush = now
                    
            except Exception as e:
                print(f"Worker error: {e}", file=sys.stderr)
        
        if batch:
            self.send_batch(batch)

    def send_batch(self, batch):
        if not batch:
            return
        
        try:
            data = '\n'.join(batch)
            response = requests.post(
                BACKEND_URL,
                data=data,
                headers={"Content-Type": "application/x-ndjson"},
                timeout=30
            )
            if response.status_code != 200:
                print(f"Failed to send batch: {response.status_code}", file=sys.stderr)
            else:
                with self.lock:
                    self.sent_count += len(batch)
                    if self.sent_count % 10000 == 0:
                        print(f"Progress: Sent {self.sent_count} events", file=sys.stderr)
        except Exception as e:
            print(f"Error sending batch: {e}", file=sys.stderr)

    def flush(self):
        while not self.queue.empty():
            time.sleep(0.1)

    def print_stats(self):
        with self.lock:
            return self.sent_count, self.dropped_count

def main():
    sender = BatchSender()
    print("Batch sender started. Reading from stdin...", file=sys.stderr)
    
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            sender.send(line)
            print(line)
    except Exception as e:
        print(f"Error reading input: {e}", file=sys.stderr)
    finally:
        sender.running = False
        time.sleep(0.5)
        sent, dropped = sender.print_stats()
        print(f"Final stats: Sent={sent}, Dropped={dropped}", file=sys.stderr)

if __name__ == "__main__":
    main()
