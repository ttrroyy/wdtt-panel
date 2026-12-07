package panel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

type xrayTrafficPersist struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

var (
	xrayTrafficMu     sync.Mutex
	xrayPersistedUp   int64
	xrayPersistedDown int64
	xrayLastAPIUp     int64
	xrayLastAPIDown   int64
	xrayHasAPISample  bool
	xrayTrafficLoaded bool
	xrayTrafficDirty  bool
)

func xrayTrafficFile() string {
	return filepath.Join(wdttConfigDir, "xray_traffic.json")
}

func loadXrayTrafficPersist() {
	xrayTrafficMu.Lock()
	defer xrayTrafficMu.Unlock()
	if xrayTrafficLoaded {
		return
	}
	xrayTrafficLoaded = true
	var p xrayTrafficPersist
	if panelDBEnabled() {
		if np, ok, err := loadXrayTrafficNorm(); err == nil && ok {
			xrayPersistedUp = np.Up
			xrayPersistedDown = np.Down
			return
		}
	}
	data, err := os.ReadFile(xrayTrafficFile())
	if err != nil {
		return
	}
	if json.Unmarshal(data, &p) == nil {
		xrayPersistedUp = p.Up
		xrayPersistedDown = p.Down
		if panelDBEnabled() {
			_ = saveXrayTrafficNorm(p)
		}
	}
}

func saveXrayTrafficPersistLocked() {
	if !xrayTrafficDirty {
		return
	}
	p := xrayTrafficPersist{Up: xrayPersistedUp, Down: xrayPersistedDown}
	if panelDBEnabled() {
		_ = saveXrayTrafficNorm(p)
	}
	xrayTrafficDirty = false
}

// syncXrayTrafficTotals добавляет дельту из Xray API к сохранённым значениям.
// При перезапуске Xray счётчики API обнуляются — дельта не уходит в минус.
func syncXrayTrafficTotals() (up, down int64) {
	loadXrayTrafficPersist()

	traffics, err := getOutboundsTraffic()
	if err != nil || len(traffics) == 0 {
		xrayTrafficMu.Lock()
		up, down = xrayPersistedUp, xrayPersistedDown
		xrayTrafficMu.Unlock()
		return up, down
	}

	var apiUp, apiDown int64
	for _, t := range traffics {
		apiUp += t.Up
		apiDown += t.Down
	}

	xrayTrafficMu.Lock()
	defer xrayTrafficMu.Unlock()

	if !xrayHasAPISample && xrayPersistedUp == 0 && xrayPersistedDown == 0 {
		xrayPersistedUp, xrayPersistedDown = apiUp, apiDown
		xrayTrafficDirty = apiUp > 0 || apiDown > 0
	} else if xrayHasAPISample {
		upDelta, downDelta := apiUp, apiDown
		if apiUp >= xrayLastAPIUp {
			upDelta -= xrayLastAPIUp
		}
		if apiDown >= xrayLastAPIDown {
			downDelta -= xrayLastAPIDown
		}
		xrayPersistedUp += upDelta
		xrayPersistedDown += downDelta
		xrayTrafficDirty = xrayTrafficDirty || upDelta > 0 || downDelta > 0
	}
	xrayLastAPIUp, xrayLastAPIDown = apiUp, apiDown
	xrayHasAPISample = true
	saveXrayTrafficPersistLocked()
	return xrayPersistedUp, xrayPersistedDown
}

func dashboardVPNTraffic(db *PasswordsDB) (sent, recv uint64) {
	if db == nil {
		return vpnTrafficTotals()
	}
	up, down := passwordsTrafficTotals(db)
	bundles := readProtocolSubscriptions(readLocalProtocolSubscriptions())
	for _, entry := range db.Passwords {
		if entry == nil {
			continue
		}
		bundle := bundles[entry.SubID]
		up += bundle.UpBytes
		down += bundle.DownBytes
	}
	return uint64(up), uint64(down)
}
