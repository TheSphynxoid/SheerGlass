package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestOldAssignmentJSONStillDecodes(t *testing.T) {
	old := `{"generation":3,"node_id":"n1","containers":[{"name":"c","image":"i","env":{"A":"1"},"mounts":null,"networks":null,"aliases":null,"labels":null,"cpus":0,"memory_mb":0,"ports":null,"health":null,"depends_on":null,"config_hash":"h"}],"networks":null,"volumes":null,"confirm_remove_all":false}`
	var a Assignment
	if err := json.Unmarshal([]byte(old), &a); err != nil {
		t.Fatal(err)
	}
	if a.SealedTo != "" || len(a.Containers[0].SecretEnv) != 0 || len(a.Containers[0].Sealed) != 0 {
		t.Fatalf("new fields not zero: %+v", a)
	}
	// Empty new fields do not appear when encoding, so old readers and
	// stored hashes see the same JSON as before.
	b, _ := json.Marshal(a)
	for _, k := range []string{"secret_env", "sealed", "sealed_to", "password_sealed"} {
		if strings.Contains(string(b), k) {
			t.Errorf("empty %s encoded: %s", k, b)
		}
	}
	bt, _ := json.Marshal(BackupTarget{Name: "t"})
	rg, _ := json.Marshal(RegistryAuth{Host: "h"})
	if strings.Contains(string(bt), "sealed") || strings.Contains(string(rg), "sealed") {
		t.Errorf("empty flags encoded: %s %s", bt, rg)
	}
	// And the new fields round-trip when set.
	a.SealedTo = "0011223344556677"
	a.Containers[0].SecretEnv = []string{"A"}
	a.Containers[0].Sealed = []string{"A"}
	b, _ = json.Marshal(a)
	var back Assignment
	if err := json.Unmarshal(b, &back); err != nil || back.SealedTo != a.SealedTo || back.Containers[0].Sealed[0] != "A" {
		t.Fatalf("round trip: %v %+v", err, back)
	}
}
