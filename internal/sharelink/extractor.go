package sharelink

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// FromOutbound safely parses an Xray outbound map configuration into a typed NodeSpec.
// It eliminates the need for manual type assertions across CLI, TUI, and runner packages.
func FromOutbound(outbound map[string]interface{}) *NodeSpec {
	if outbound == nil {
		return &NodeSpec{Protocol: "unknown"}
	}

	spec := &NodeSpec{}
	proto, _ := outbound["protocol"].(string)
	spec.Protocol = proto

	settings, _ := outbound["settings"].(map[string]interface{})
	stream, _ := outbound["streamSettings"].(map[string]interface{})

	switch proto {
	case ProtoVLESS, ProtoVMess:
		if vnext := getMapSlice(settings, "vnext"); len(vnext) > 0 {
			spec.Address = stringValue(vnext[0]["address"])
			spec.Port = intValue(vnext[0]["port"])
			if users := getMapSlice(vnext[0], "users"); len(users) > 0 {
				spec.UUID = stringValue(users[0]["id"])
				spec.Flow = stringValue(users[0]["flow"])
				if proto == ProtoVLESS {
					if enc := stringValue(users[0]["encryption"]); enc != "" {
						spec.Password = enc
					}
				}
			}
		} else if settings != nil {
			spec.Address = stringValue(settings["address"])
			spec.Port = intValue(settings["port"])
			spec.UUID = stringValue(settings["id"])
			spec.Flow = stringValue(settings["flow"])
			if proto == ProtoVLESS {
				if enc := stringValue(settings["encryption"]); enc != "" {
					spec.Password = enc
				}
			}
		}
		if proto == ProtoVLESS && (spec.Password == "" || spec.Password == "none") {
			if dec := stringValue(settings["decryption"]); dec != "" && dec != "none" {
				spec.Password = dec
			}
		}

	case ProtoShadowsocks:
		if servers := getMapSlice(settings, "servers"); len(servers) > 0 {
			spec.Address = stringValue(servers[0]["address"])
			spec.Port = intValue(servers[0]["port"])
			spec.Method = stringValue(servers[0]["method"])
			spec.Password = stringValue(servers[0]["password"])
		} else if settings != nil {
			spec.Address = stringValue(settings["address"])
			spec.Port = intValue(settings["port"])
			spec.Method = stringValue(settings["method"])
			spec.Password = stringValue(settings["password"])
		}

	case ProtoSocks, ProtoHTTP:
		if servers := getMapSlice(settings, "servers"); len(servers) > 0 {
			spec.Address = stringValue(servers[0]["address"])
			spec.Port = intValue(servers[0]["port"])
			if users := getMapSlice(servers[0], "users"); len(users) > 0 {
				spec.User = stringValue(users[0]["user"])
				spec.Password = stringValue(users[0]["pass"])
			}
		} else if settings != nil {
			spec.Address = stringValue(settings["address"])
			spec.Port = intValue(settings["port"])
			spec.User = stringValue(settings["user"])
			spec.Password = stringValue(settings["pass"])
		}

	case ProtoFreedom:
		if sockopt, ok := stream["sockopt"].(map[string]interface{}); ok {
			spec.Address = stringValue(sockopt["interface"])
		}
		if sendThrough, ok := outbound["sendThrough"].(string); ok {
			spec.Host = sendThrough
		}

	case "hysteria", ProtoHysteria2:
		spec.Protocol = ProtoHysteria2
		spec.Address = stringValue(settings["address"])
		spec.Port = intValue(settings["port"])

	case ProtoWireGuard:
		if peers := getMapSlice(settings, "peers"); len(peers) > 0 {
			endpoint := stringValue(peers[0]["endpoint"])
			host, portStr, err := net.SplitHostPort(endpoint)
			if err == nil {
				spec.Address = host
				spec.Port, _ = strconv.Atoi(portStr)
			} else {
				spec.Address = endpoint
			}
			if pubKey := stringValue(peers[0]["publicKey"]); pubKey != "" {
				spec.PublicKey = pubKey
			}
		}
	}

	if stream != nil {
		spec.Transport = stringValue(stream["network"])
		spec.Security = stringValue(stream["security"])

		if reality, ok := stream["realitySettings"].(map[string]interface{}); ok {
			spec.SNI = stringValue(reality["serverName"])
			spec.PublicKey = stringValue(reality["publicKey"])
			spec.MLDSA65Verify = stringValue(reality["mldsa65Verify"])
			spec.ShortID = stringValue(reality["shortId"])
			spec.Fingerprint = stringValue(reality["fingerprint"])
			spec.SpiderX = stringValue(reality["spiderX"])
		}

		if tls, ok := stream["tlsSettings"].(map[string]interface{}); ok {
			if spec.SNI == "" {
				spec.SNI = stringValue(tls["serverName"])
			}
			if alpnList := getSliceStrings(tls["alpn"]); len(alpnList) > 0 {
				spec.ALPN = strings.Join(alpnList, ",")
			}
			if pin := stringValue(tls["pinnedPeerCertSha256"]); pin != "" {
				spec.PinnedPeerCertSha256 = pin
			}
			if vcn := stringValue(tls["verifyPeerCertByName"]); vcn != "" {
				spec.VerifyPeerCertByName = vcn
			}
			if insecure, ok := tls["allowInsecure"].(bool); ok && insecure {
				spec.Insecure = true
			}
		}

		if xtls, ok := stream["xtlsSettings"].(map[string]interface{}); ok {
			if spec.SNI == "" {
				spec.SNI = stringValue(xtls["serverName"])
			}
			if alpnList := getSliceStrings(xtls["alpn"]); len(alpnList) > 0 {
				spec.ALPN = strings.Join(alpnList, ",")
			}
		}

		if ws, ok := stream["wsSettings"].(map[string]interface{}); ok {
			spec.Path = stringValue(ws["path"])
			if headers, ok := ws["headers"].(map[string]interface{}); ok {
				spec.Host = stringValue(headers["Host"])
			}
		}

		if xhttp, ok := stream["xhttpSettings"].(map[string]interface{}); ok {
			spec.Path = stringValue(xhttp["path"])
			spec.Host = stringValue(xhttp["host"])
			spec.Mode = stringValue(xhttp["mode"])
		}

		if grpc, ok := stream["grpcSettings"].(map[string]interface{}); ok {
			spec.ServiceName = stringValue(grpc["serviceName"])
			if spec.Path == "" {
				spec.Path = spec.ServiceName
			}
			if multi, ok := grpc["multiMode"].(bool); ok && multi {
				spec.Mode = "multi"
			}
		}

		if httpSet, ok := stream["httpSettings"].(map[string]interface{}); ok {
			spec.Path = stringValue(httpSet["path"])
		}

		if hy, ok := stream["hysteriaSettings"].(map[string]interface{}); ok {
			if auth := stringValue(hy["auth"]); auth != "" {
				spec.Password = auth
			}
		}

		if fm, ok := stream["finalmask"].(map[string]interface{}); ok {
			udp := getMapSlice(fm, "udp")
			if len(udp) > 0 && stringValue(udp[0]["type"]) == "salamander" {
				spec.ObfsType = "salamander"
				if s, ok := udp[0]["settings"].(map[string]interface{}); ok {
					spec.ObfsPassword = stringValue(s["password"])
				}
			}
		}
	}

	return spec
}

func getMapSlice(m map[string]interface{}, key string) []map[string]interface{} {
	if m == nil {
		return nil
	}
	raw, ok := m[key].([]interface{})
	if !ok {
		return nil
	}
	var res []map[string]interface{}
	for _, item := range raw {
		if asMap, ok := item.(map[string]interface{}); ok {
			res = append(res, asMap)
		}
	}
	return res
}

func stringValue(v interface{}) string {
	if v == nil {
		return ""
	}
	switch val := v.(type) {
	case string:
		return strings.TrimSpace(val)
	default:
		return strings.TrimSpace(fmt.Sprint(val))
	}
}

func intValue(v interface{}) int {
	if v == nil {
		return 0
	}
	switch val := v.(type) {
	case int:
		return val
	case float64:
		return int(val)
	case int64:
		return int(val)
	case string:
		i, _ := strconv.Atoi(strings.TrimSpace(val))
		return i
	default:
		return 0
	}
}

func getSliceStrings(v interface{}) []string {
	if v == nil {
		return nil
	}
	switch val := v.(type) {
	case []string:
		return val
	case []interface{}:
		var res []string
		for _, item := range val {
			if s := stringValue(item); s != "" {
				res = append(res, s)
			}
		}
		return res
	default:
		return nil
	}
}

