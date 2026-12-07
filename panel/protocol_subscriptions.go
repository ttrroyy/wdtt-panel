package panel

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ildarmaga/wdtt/pkg/paneldb"
)

type protocolSubscriptionConnection struct {
	Protocol       string   `json:"protocol"`
	Title          string   `json:"title"`
	Link           string   `json:"link"`
	WGConfig       string   `json:"wg_config"`
	ActiveSessions *int     `json:"active_sessions,omitempty"`
	ObservedAt     int64    `json:"observed_at,omitempty"`
	DeviceIDs      []string `json:"device_ids,omitempty"`
}

func (value protocolSubscription) boundDevices(native []string) []string {
	ids := append([]string{}, native...)
	for _, connection := range value.Connections {
		for _, id := range connection.DeviceIDs {
			if id != "" && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

func (value protocolSubscription) liveSessions(now time.Time) (int, bool) {
	count, available := 0, false
	for _, connection := range value.Connections {
		age := now.Unix() - connection.ObservedAt
		if connection.ActiveSessions != nil && *connection.ActiveSessions >= 0 && age >= 0 && age < 60 {
			count += *connection.ActiveSessions
			available = true
		}
	}
	return count, available
}

type protocolSubscription struct {
	Connections      []protocolSubscriptionConnection `json:"connections"`
	UpBytes          int64                            `json:"up_bytes"`
	DownBytes        int64                            `json:"down_bytes"`
	RemoteUpOffset   int64                            `json:"remote_up_offset"`
	RemoteDownOffset int64                            `json:"remote_down_offset"`
}

func readLocalProtocolSubscriptions() map[string]protocolSubscription {
	var all map[string]protocolSubscription
	data, err := os.ReadFile("/etc/wdtt/protocol-subscriptions.json")
	if err != nil || json.Unmarshal(data, &all) != nil {
		return nil
	}
	return all
}

func readProtocolSubscriptions(local map[string]protocolSubscription) map[string]protocolSubscription {
	if local == nil {
		local = make(map[string]protocolSubscription)
	}
	type traffic struct{ up, down int64 }
	remote := make(map[string]traffic)
	var snapshots map[string]struct {
		Subscriptions map[string]protocolSubscription `json:"subscriptions"`
		NativeLinks   map[string]string               `json:"native_links"`
		Users         struct {
			Rows []struct {
				SubID string `json:"sub_id"`
				Up    int64  `json:"up_bytes"`
				Down  int64  `json:"down_bytes"`
			} `json:"rows"`
		} `json:"users"`
	}
	if data, err := os.ReadFile(fleetDirectory + "/snapshots.json"); err == nil && json.Unmarshal(data, &snapshots) == nil {
		state, _ := readFleet()
		names := map[string]string{}
		for _, n := range state.Nodes {
			names[n.ID] = n.Name
		}
		for nodeID, snapshot := range snapshots {
			name, exists := names[nodeID]
			if !exists {
				continue
			}
			for _, u := range snapshot.Users.Rows {
				total := remote[u.SubID]
				remote[u.SubID] = traffic{total.up + u.Up, total.down + u.Down}
			}
			for id, bundle := range snapshot.Subscriptions {
				total := remote[id]
				remote[id] = traffic{total.up + bundle.UpBytes, total.down + bundle.DownBytes}
				value := local[id]
				for _, connection := range bundle.Connections {
					connection.Protocol = nodeID + "--" + connection.Protocol
					connection.Title = name + " · " + connection.Title
					value.Connections = append(value.Connections, connection)
				}
				local[id] = value
			}
			for id, link := range snapshot.NativeLinks {
				if link != "" {
					value := local[id]
					value.Connections = append(value.Connections, protocolSubscriptionConnection{Protocol: nodeID + "--wdtt", Title: name + " · WDTT", Link: link})
					local[id] = value
				}
			}
		}
	}
	for id, total := range remote {
		value := local[id]
		if total.up > value.RemoteUpOffset {
			value.UpBytes += total.up - value.RemoteUpOffset
		}
		if total.down > value.RemoteDownOffset {
			value.DownBytes += total.down - value.RemoteDownOffset
		}
		local[id] = value
	}
	return local
}

func (value protocolSubscription) selectedConnections(protocols []string) []protocolSubscriptionConnection {
	var connections []protocolSubscriptionConnection
	for _, connection := range value.Connections {
		if strings.TrimSpace(connection.Link) != "" && slices.Contains(protocols, connection.Protocol) {
			connections = append(connections, connection)
		}
	}
	return connections
}

func userHasProtocol(id, protocol string) bool {
	protocols, err := paneldb.UserProtocols(panelDB, id)
	if err != nil {
		return false
	}
	for _, name := range protocols {
		if name == protocol {
			return true
		}
	}
	return false
}
