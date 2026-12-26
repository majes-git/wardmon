package main

import "testing"

func TestParseApt(t *testing.T) {
	u := parseApt(`NOTE: This is only a simulation!
Inst libssl3 [3.0.11-1~deb12u1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])
Inst base-files [12.4+deb12u4] (12.4+deb12u5 Debian:12.5/stable [amd64])
Inst linux-image-6.8 (6.8.0-31.31 Ubuntu:24.04/noble-security [amd64])
Conf libssl3 (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])`)
	if u.Total != 3 || u.Security != 2 || u.Names[0] != "libssl3" {
		t.Fatalf("%+v", u)
	}
}

func TestParseDnf(t *testing.T) {
	u := parseDnf(`
openssl-libs.x86_64      1:3.0.7-25.el9_3    baseos
python3-dnf.noarch       4.14.0-9.el9        baseos
Obsoleting Packages
old.x86_64               1-1                 baseos
`, `RHSA-2024:1234 Moderate/Sec. openssl-libs-1:3.0.7-25.el9_3.x86_64`)
	if u.Total != 2 || u.Security != 1 || u.Names[0] != "openssl-libs" {
		t.Fatalf("%+v", u)
	}
}
