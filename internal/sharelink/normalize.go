package sharelink

import "strings"

// FlattenLegacyOutbound migrates legacy nested Xray outbound settings ("vnext" or
// "servers") into the flat "settings" format required by Xray-core v26.12.22+.
// For VLESS outbounds it also migrates legacy settings.decryption into
// settings.encryption and ensures settings.encryption defaults to "none".
// Returns true if the outbound map was modified.
func FlattenLegacyOutbound(outbound map[string]interface{}) bool {
	if outbound == nil {
		return false
	}
	proto, _ := outbound["protocol"].(string)
	settings, ok := outbound["settings"].(map[string]interface{})
	if !ok || settings == nil {
		return false
	}

	changed := false
	switch proto {
	case ProtoVLESS, ProtoVMess:
		if vnext := getMapSlice(settings, "vnext"); len(vnext) > 0 {
			node := vnext[0]
			copyFieldIfAbsent(settings, node, "address")
			copyFieldIfAbsent(settings, node, "port")
			if users := getMapSlice(node, "users"); len(users) > 0 {
				user := users[0]
				copyFieldIfAbsent(settings, user, "id")
				copyFieldIfAbsent(settings, user, "level")
				copyFieldIfAbsent(settings, user, "email")
				if proto == ProtoVLESS {
					copyFieldIfAbsent(settings, user, "flow")
					copyFieldIfAbsent(settings, user, "encryption")
				} else {
					copyFieldIfAbsent(settings, user, "security")
					copyFieldIfAbsent(settings, user, "experiments")
				}
			}
			delete(settings, "vnext")
			changed = true
		}
		if proto == ProtoVLESS {
			if dec, ok := settings["decryption"].(string); ok {
				dec = strings.TrimSpace(dec)
				if dec != "" && dec != "none" {
					enc, _ := settings["encryption"].(string)
					if strings.TrimSpace(enc) == "" || strings.TrimSpace(enc) == "none" {
						settings["encryption"] = dec
					}
				}
				delete(settings, "decryption")
				changed = true
			}
			if enc, _ := settings["encryption"].(string); strings.TrimSpace(enc) == "" {
				settings["encryption"] = "none"
				changed = true
			}
		}

	case ProtoShadowsocks, ProtoSocks, ProtoHTTP, "trojan":
		if servers := getMapSlice(settings, "servers"); len(servers) > 0 {
			srv := servers[0]
			copyFieldIfAbsent(settings, srv, "address")
			copyFieldIfAbsent(settings, srv, "port")
			copyFieldIfAbsent(settings, srv, "level")
			copyFieldIfAbsent(settings, srv, "email")
			switch proto {
			case ProtoShadowsocks:
				copyFieldIfAbsent(settings, srv, "method")
				copyFieldIfAbsent(settings, srv, "password")
				copyFieldIfAbsent(settings, srv, "uot")
				copyFieldIfAbsent(settings, srv, "UoTVersion")
				copyFieldIfAbsent(settings, srv, "ivCheck")
			case "trojan":
				copyFieldIfAbsent(settings, srv, "password")
			case ProtoSocks, ProtoHTTP:
				if users := getMapSlice(srv, "users"); len(users) > 0 {
					copyFieldIfAbsent(settings, users[0], "user")
					copyFieldIfAbsent(settings, users[0], "pass")
				}
				if proto == ProtoSocks {
					delete(settings, "udp")
				}
			}
			delete(settings, "servers")
			changed = true
		}
	}

	return changed
}

func copyFieldIfAbsent(dst, src map[string]interface{}, key string) {
	if val, exists := src[key]; exists && val != nil {
		if existing, has := dst[key]; !has || existing == nil || existing == "" {
			dst[key] = val
		}
	}
}
