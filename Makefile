.PHONY: all build build-cli build-backend build-frontend clean run-backend run-frontend start-influxdb

all: build

build: build-cli build-backend build-frontend

build-cli:
	cd cli && go mod tidy && go generate && go build -o syscall-monitor .

build-backend:
	cd backend && pip install -r requirements.txt

build-frontend:
	cd frontend && npm install && npm run build

clean:
	rm -f cli/syscall-monitor
	rm -rf frontend/dist
	rm -rf cli/bpf_*.go

start-influxdb:
	docker run -d -p 8086:8086 \
		--name influxdb \
		-v influxdb-data:/var/lib/influxdb2 \
		influxdb:2.7

stop-influxdb:
	docker stop influxdb && docker rm influxdb

run-backend:
	cd backend && python app.py

run-frontend:
	cd frontend && npm run dev

run-cli:
	cd cli && sudo ./syscall-monitor

run-cli-pipe:
	cd cli && sudo ./syscall-monitor | python3 ../send_to_backend.py

run-mock-test:
	python3 mock_data.py | python3 send_to_backend.py

run-benchmark:
	python3 benchmark.py

docker-up:
	docker-compose up -d

docker-down:
	docker-compose down
