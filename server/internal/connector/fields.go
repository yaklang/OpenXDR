package connector

import "maps"

// fields 同时约束递归投影与发布的 Schema，数组只允许同构对象。
type fields map[string]any
type array fields

var endpoint = fields{"ip": "ip", "hostname": "string", "name": "string", "port": "port", "uid": "string"}
var connection = fields{"direction_id": "direction", "protocol_name": "string", "protocol_num": "protocol", "uid": "string", "community_uid": "string"}
var file = fields{"name": "string", "path": "string", "uid": "string", "type_id": "int"}
var user = fields{"name": "string", "uid": "string", "domain": "string"}
var process = fields{"name": "string", "pid": "int", "cmd_line": "string", "uid": "string", "file": file, "user": user, "working_directory": "string"}
var common = fields{
	"unmapped":  "object",
	"class_uid": "int", "category_uid": "int", "activity_id": "int", "type_uid": "int", "severity_id": "int",
	"time": "int", "start_time": "int", "end_time": "int", "message": "string",
	"metadata": fields{
		"uid": "uid", "version": "string", "log_name": "string", "correlation_uid": "string",
		"product": fields{"name": "string", "vendor_name": "string", "version": "string", "uid": "string"},
	},
}
var activities = map[int][]int64{
	ClassDetectionFinding: {0, 1, 2, 3, 99},
	ClassNetworkActivity:  {0, 1, 2, 3, 4, 5, 6, 7, 99},
	ClassDNSActivity:      {0, 1, 2, 6, 99},
}
var classes = map[int]fields{
	ClassDetectionFinding: {
		"is_alert":     "bool",
		"count":        "posint",
		"finding_info": fields{"uid": "uid", "title": "string", "desc": "string", "analytic": fields{"uid": "uid", "name": "string", "type_id": "int", "type": "string", "version": "string"}},
		"device":       fields{"uid": "uid", "ip": "ip", "hostname": "uid", "name": "string", "type_id": "int"},
		"evidences": array{
			"src_endpoint": endpoint, "dst_endpoint": endpoint, "connection_info": connection,
			"process":   process,
			"container": fields{"name": "string", "uid": "string", "runtime": "string", "image": fields{"name": "string", "uid": "string", "tag": "string"}},
			"file":      file, "user": user,
			"http_request": fields{"x_forwarded_for": "ips", "http_method": "method", "url": fields{"hostname": "uid", "path": "url_path"}},
		},
	},
	ClassNetworkActivity: {
		"traffic": fields{"bytes": "int", "bytes_in": "int", "bytes_out": "int", "bytes_missed": "int", "packets": "int", "packets_in": "int", "packets_out": "int"},
	},
	ClassDNSActivity: {
		"query":    fields{"hostname": "string", "type": "string", "class": "string", "opcode_id": "int", "packet_uid": "int"},
		"answers":  array{"rdata": "string", "type": "string", "hostname": "string", "ttl": "int", "class": "string"},
		"rcode_id": "int", "rcode": "string",
	},
}

func init() {
	process["parent_process"] = maps.Clone(process)
	for id, f := range classes {
		maps.Copy(f, common)
		if id != ClassDetectionFinding {
			f["src_endpoint"], f["dst_endpoint"], f["connection_info"] = endpoint, endpoint, connection
		}
	}
}
