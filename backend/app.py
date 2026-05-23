import os
import json
from datetime import datetime
from flask import Flask, request, jsonify
from flask_cors import CORS
from influxdb_client import InfluxDBClient, Point
from influxdb_client.client.write_api import ASYNCHRONOUS, WriteOptions
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
CORS(app)

INFLUXDB_URL = os.getenv('INFLUXDB_URL', 'http://localhost:8086')
INFLUXDB_TOKEN = os.getenv('INFLUXDB_TOKEN', '')
INFLUXDB_ORG = os.getenv('INFLUXDB_ORG', 'syscall-monitor')
INFLUXDB_BUCKET = os.getenv('INFLUXDB_BUCKET', 'syscalls')

influx_client = InfluxDBClient(url=INFLUXDB_URL, token=INFLUXDB_TOKEN, org=INFLUXDB_ORG)

write_options = WriteOptions(
    batch_size=5000,
    flush_interval=100,
    jitter_interval=0,
    retry_interval=5000,
    max_retries=5,
    max_retry_delay=125000,
    exponential_base=2
)
write_api = influx_client.write_api(write_options=write_options)
query_api = influx_client.query_api()


@app.route('/api/events', methods=['POST'])
def receive_events():
    try:
        data = request.get_json()
        if isinstance(data, dict):
            events = [data]
        else:
            events = data

        points = []
        for event in events:
            point = Point("syscall") \
                .tag("pid", str(event.get('pid'))) \
                .tag("tgid", str(event.get('tgid'))) \
                .tag("comm", event.get('comm', '')) \
                .tag("syscall_name", event.get('syscall_name', '')) \
                .field("filename", event.get('filename', '')) \
                .field("retval", event.get('retval', 0)) \
                .time(datetime.fromisoformat(event['timestamp'].replace('Z', '+00:00')))
            
            points.append(point)

        write_api.write(bucket=INFLUXDB_BUCKET, org=INFLUXDB_ORG, record=points)
        return jsonify({"status": "success", "count": len(points)}), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/events/stream', methods=['POST'])
def stream_event():
    try:
        line = request.data.decode('utf-8').strip()
        if not line:
            return jsonify({"status": "no data"}), 200

        event = json.loads(line)
        
        point = Point("syscall") \
            .tag("pid", str(event.get('pid'))) \
            .tag("tgid", str(event.get('tgid'))) \
            .tag("comm", event.get('comm', '')) \
            .tag("syscall_name", event.get('syscall_name', '')) \
            .field("filename", event.get('filename', '')) \
            .field("retval", event.get('retval', 0)) \
            .time(datetime.fromisoformat(event['timestamp'].replace('Z', '+00:00')))
        
        write_api.write(bucket=INFLUXDB_BUCKET, org=INFLUXDB_ORG, record=point)
        return jsonify({"status": "success"}), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/events/batch', methods=['POST'])
def receive_batch_events():
    try:
        raw_data = request.data.decode('utf-8')
        lines = raw_data.strip().split('\n')
        
        points = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            
            try:
                event = json.loads(line)
                point = Point("syscall") \
                    .tag("pid", str(event.get('pid'))) \
                    .tag("tgid", str(event.get('tgid'))) \
                    .tag("comm", event.get('comm', '')) \
                    .tag("syscall_name", event.get('syscall_name', '')) \
                    .field("filename", event.get('filename', '')) \
                    .field("retval", event.get('retval', 0)) \
                    .time(datetime.fromisoformat(event['timestamp'].replace('Z', '+00:00')))
                points.append(point)
            except (json.JSONDecodeError, KeyError):
                continue
        
        if points:
            write_api.write(bucket=INFLUXDB_BUCKET, org=INFLUXDB_ORG, record=points)
        
        return jsonify({"status": "success", "count": len(points)}), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/syscalls/frequency', methods=['GET'])
def get_syscall_frequency():
    try:
        start_time = request.args.get('start', '-1h')
        end_time = request.args.get('end', 'now()')
        process_filter = request.args.get('process', '')
        window = request.args.get('window', '1m')

        filter_clause = ''
        if process_filter:
            filter_clause = f'|> filter(fn: (r) => r["comm"] == "{process_filter}")'

        query = f'''
        from(bucket: "{INFLUXDB_BUCKET}")
          |> range(start: {start_time}, stop: {end_time})
          |> filter(fn: (r) => r["_measurement"] == "syscall")
          |> filter(fn: (r) => r["_field"] == "retval")
          {filter_clause}
          |> aggregateWindow(every: {window}, fn: count)
          |> yield(name: "frequency")
        '''

        tables = query_api.query(query, org=INFLUXDB_ORG)
        
        results = []
        for table in tables:
            for record in table.records:
                results.append({
                    "time": record.get_time().isoformat(),
                    "syscall": record.values.get('syscall_name', ''),
                    "process": record.values.get('comm', ''),
                    "count": record.get_value()
                })

        return jsonify(results), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/processes', methods=['GET'])
def get_processes():
    try:
        query = f'''
        from(bucket: "{INFLUXDB_BUCKET}")
          |> range(start: -1h)
          |> filter(fn: (r) => r["_measurement"] == "syscall")
          |> keep(columns: ["comm"])
          |> distinct(column: "comm")
          |> yield(name: "processes")
        '''

        tables = query_api.query(query, org=INFLUXDB_ORG)
        
        processes = []
        for table in tables:
            for record in table.records:
                comm = record.get_value()
                if comm:
                    processes.append(comm)

        return jsonify(sorted(list(set(processes)))), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/syscalls', methods=['GET'])
def get_syscalls():
    try:
        query = f'''
        from(bucket: "{INFLUXDB_BUCKET}")
          |> range(start: -1h)
          |> filter(fn: (r) => r["_measurement"] == "syscall")
          |> keep(columns: ["syscall_name"])
          |> distinct(column: "syscall_name")
          |> yield(name: "syscalls")
        '''

        tables = query_api.query(query, org=INFLUXDB_ORG)
        
        syscalls = []
        for table in tables:
            for record in table.records:
                name = record.get_value()
                if name:
                    syscalls.append(name)

        return jsonify(sorted(list(set(syscalls)))), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/health', methods=['GET'])
def health_check():
    return jsonify({"status": "healthy"}), 200


@app.route('/api/callchain/sankey', methods=['GET'])
def get_callchain_sankey():
    try:
        start_time = request.args.get('start', '-15m')
        end_time = request.args.get('end', 'now()')
        process_filter = request.args.get('process', '')
        min_count = int(request.args.get('min_count', '5'))
        max_nodes = int(request.args.get('max_nodes', '20'))

        filter_clause = ''
        if process_filter:
            filter_clause = f'|> filter(fn: (r) => r["comm"] == "{process_filter}")'

        query = f'''
        from(bucket: "{INFLUXDB_BUCKET}")
          |> range(start: {start_time}, stop: {end_time})
          |> filter(fn: (r) => r["_measurement"] == "syscall")
          |> filter(fn: (r) => r["_field"] == "retval")
          {filter_clause}
          |> keep(columns: ["_time", "pid", "comm", "syscall_name"])
          |> sort(columns: ["_time"])
          |> yield(name: "raw_events")
        '''

        tables = query_api.query(query, org=INFLUXDB_ORG)
        
        pid_sequences = {}
        for table in tables:
            for record in table.records:
                pid = record.values.get('pid', '')
                syscall = record.values.get('syscall_name', '')
                if not pid or not syscall:
                    continue
                if pid not in pid_sequences:
                    pid_sequences[pid] = []
                pid_sequences[pid].append(syscall)

        transitions = {}
        for pid, seq in pid_sequences.items():
            for i in range(len(seq) - 1):
                key = f"{seq[i]}->{seq[i + 1]}"
                transitions[key] = transitions.get(key, 0) + 1

        sorted_transitions = sorted(transitions.items(), key=lambda x: x[1], reverse=True)
        
        top_transitions = [(k, v) for k, v in sorted_transitions if v >= min_count][:max_nodes * 2]

        node_set = set()
        for key, _ in top_transitions:
            src, dst = key.split('->')
            node_set.add(src)
            node_set.add(dst)

        nodes = []
        node_index = {}
        for i, node in enumerate(sorted(node_set)):
            node_index[node] = i
            nodes.append({"name": node})

        links = []
        for key, count in top_transitions:
            src, dst = key.split('->')
            if src in node_index and dst in node_index:
                links.append({
                    "source": node_index[src],
                    "target": node_index[dst],
                    "value": count
                })

        return jsonify({
            "nodes": nodes,
            "links": links,
            "total_transitions": len(sorted_transitions)
        }), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/api/syscalls/top', methods=['GET'])
def get_top_syscalls():
    try:
        start_time = request.args.get('start', '-1h')
        end_time = request.args.get('end', 'now()')
        limit = int(request.args.get('limit', '10'))

        query = f'''
        from(bucket: "{INFLUXDB_BUCKET}")
          |> range(start: {start_time}, stop: {end_time})
          |> filter(fn: (r) => r["_measurement"] == "syscall")
          |> filter(fn: (r) => r["_field"] == "retval")
          |> group(columns: ["syscall_name"])
          |> count()
          |> sort(columns: ["_value"], desc: true)
          |> limit(n: {limit})
          |> yield(name: "top_syscalls")
        '''

        tables = query_api.query(query, org=INFLUXDB_ORG)
        
        results = []
        for table in tables:
            for record in table.records:
                results.append({
                    "name": record.values.get('syscall_name', ''),
                    "count": record.get_value()
                })

        results.sort(key=lambda x: x['count'], reverse=True)
        return jsonify(results[:limit]), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
