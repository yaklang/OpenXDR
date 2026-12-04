package ipdb

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestOfflineDatabaseRecovery(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.1")
	asn := Info{ASN: 64500, Org: "Example Net A"}
	full := asn
	full.Country = "AU"
	open := func(t *testing.T, names ...string) *DB {
		t.Helper()
		db := &DB{Dir: t.TempDir()}
		for _, f := range names {
			copyFile(t, filepath.Join("testdata", f), filepath.Join(db.Dir, f))
		}
		db.Refresh()
		t.Cleanup(db.Close)
		return db
	}
	t.Run("asn_only_then_country_arrives", func(t *testing.T) {
		db := open(t, ASNFile)
		if got := db.Lookup(ip); got != asn || !db.Ready() {
			t.Fatal(got)
		}
		copyFile(t, filepath.Join("testdata", CountryFile), filepath.Join(db.Dir, CountryFile))
		db.Refresh()
		if got := db.Lookup(ip); got != full {
			t.Fatal(got)
		}
	})
	t.Run("removed_file_remains_mapped", func(t *testing.T) {
		db := open(t, ASNFile, CountryFile)
		if err := os.Remove(filepath.Join(db.Dir, ASNFile)); err != nil {
			t.Fatal(err)
		}
		db.Refresh()
		if got := db.Lookup(ip); got != full {
			t.Fatal(got)
		}
	})
	t.Run("invalid_first_release_recovers_after_replacement", func(t *testing.T) {
		db := open(t)
		path := filepath.Join(db.Dir, ASNFile)
		if err := os.WriteFile(path, []byte("damaged"), 0600); err != nil {
			t.Fatal(err)
		}
		db.Refresh()
		if db.Ready() {
			t.Fatal("损坏的首版库被标成就绪")
		}
		copyFile(t, filepath.Join("testdata", ASNFile), path+".new")
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
		db.Refresh()
		if got := db.Lookup(ip); !db.Ready() || got != asn {
			t.Fatal(got)
		}
	})
	t.Run("failed_asn_refresh_still_loads_new_country", func(t *testing.T) {
		db := open(t, ASNFile)
		path := filepath.Join(db.Dir, ASNFile)
		if err := os.WriteFile(path+".new", []byte("invalid"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
		copyFile(t, filepath.Join("testdata", CountryFile), filepath.Join(db.Dir, CountryFile))
		db.Refresh()
		if got := db.Lookup(ip); got != full {
			t.Fatal(got)
		}
	})
	t.Run("close_drops_both_lookups", func(t *testing.T) {
		db := open(t, ASNFile, CountryFile)
		if got := db.Lookup(ip); got != full {
			t.Fatal(got)
		}
		db.Close()
		if got := db.Lookup(ip); db.Ready() || got != (Info{}) {
			t.Fatal(got)
		}
	})
}
