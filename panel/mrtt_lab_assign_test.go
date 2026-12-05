package panel

import (
	"fmt"
	"testing"
)

func TestMRTTAssignEvenOverAccounts(t *testing.T) {
	providers := map[string]string{"max-1": "max", "max-2": "max", "max-3": "max", "vk-1": "vk"}
	pool := []string{"max-1", "max-2", "max-3", "vk-1"}
	var subs []string
	for i := 0; i < 10; i++ {
		subs = append(subs, fmt.Sprintf("sub-%d", i))
	}
	got := mrttAssignInbound(subs, pool, mrttLabConfig{}, providers)
	load := map[string]int{}
	for _, sub := range subs {
		if got[sub]["max"] == "" || got[sub]["vk"] != "vk-1" {
			t.Fatal("subscription left without an account", sub, got[sub])
		}
		load[got[sub]["max"]]++
	}
	if load["max-1"] < 3 || load["max-2"] < 3 || load["max-3"] < 3 {
		t.Fatal("uneven", load)
	}
	// One more subscription moves at most a few of the others.
	more := mrttAssignInbound(append(subs, "sub-new"), pool, mrttLabConfig{}, providers)
	moved := 0
	for _, sub := range subs {
		if more[sub]["max"] != got[sub]["max"] {
			moved++
		}
	}
	if moved > 3 {
		t.Fatal("too many moved", moved)
	}
}

func TestMRTTAssignChoicesCountTowardsTheLoad(t *testing.T) {
	providers := map[string]string{"max-1": "max", "max-2": "max"}
	cfg := mrttLabConfig{Users: map[string]map[string]string{"a": {"max": "max-1"}, "b": {"max": "max-1"}, "c": {"max": "-"}}}
	got := mrttAssignInbound([]string{"a", "b", "c", "d", "e"}, []string{"max-1", "max-2"}, cfg, providers)
	if got["a"]["max"] != "max-1" || got["b"]["max"] != "max-1" {
		t.Fatal("choice ignored", got)
	}
	if _, ok := got["c"]; ok {
		t.Fatal("opted-out subscription got an account", got["c"])
	}
	if got["d"]["max"] != "max-2" || got["e"]["max"] != "max-2" {
		t.Fatal("automatic subscriptions not sent to the free account", got)
	}
}

// A node whose inbound was never set up in the lab (new or reinstalled) hands out every account.
func TestMRTTPoolOfUnsetInboundIsEveryAccount(t *testing.T) {
	providers := map[string]string{"max-1": "max", "vk-1": "vk"}
	cfg := mrttLabConfig{Inbounds: map[string]mrttInboundLab{"mrtt": {Accounts: []string{"vk-1"}}, "off": {Accounts: []string{}}}}
	if pool := mrttPool("n-new--mrtt", cfg, providers); len(pool) != 2 {
		t.Fatal(pool)
	}
	if pool := mrttPool("mrtt", cfg, providers); len(pool) != 1 || pool[0] != "vk-1" {
		t.Fatal(pool)
	}
	if pool := mrttPool("off", cfg, providers); len(pool) != 0 {
		t.Fatal("an emptied list must stay empty", pool)
	}
}
