package main

import (
	"os"
	"path/filepath"
	"testing"
)

const mitText = "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy..."

func TestClassify(t *testing.T) {
	cases := map[string][]File{
		"MIT":                {{Name: "LICENSE", Text: mitText}},
		"Apache-2.0":         {{Name: "LICENSE", Text: "Apache License\nVersion 2.0, January 2004"}},
		"MIT AND Apache-2.0": {{Name: "LICENSE", Text: "Apache License Version 2.0 ... " + mitText}},
		"MPL-2.0":            {{Name: "LICENSE", Text: "Mozilla Public License Version 2.0"}},
		"ISC":                {{Name: "LICENSE", Text: "Permission to use, copy, modify, and/or distribute this software"}},
		"BSD-3-Clause":       {{Name: "LICENSE", Text: "Redistribution and use in source and binary forms ... Neither the name of"}},
		"BSD-2-Clause":       {{Name: "LICENSE", Text: "Redistribution and use in source and binary forms, with or without"}},
		"see files":          {{Name: "LICENSE", Text: "something custom"}, {Name: "NOTICE", Text: mitText}},
	}
	for want, files := range cases {
		if got := classify(files); got != want {
			t.Errorf("classify = %q, want %q", got, want)
		}
	}
	if classify(nil) != "see files" {
		t.Error("no files")
	}
}

func TestLicenseFiles(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"LICENSE":           "a\r\nb",
		"LICENSE.md":        "md",
		"NOTICE.txt":        "n",
		"license-update.js": "skip me",
		"README.md":         "skip me too",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := licenseFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range files {
		got[f.Name] = f.Text
	}
	if len(got) != 3 || got["LICENSE"] != "a\nb" {
		t.Fatalf("%v", got)
	}
	if _, err := licenseFiles(filepath.Join(dir, "nope")); err == nil {
		t.Fatal("missing dir must fail")
	}
}
