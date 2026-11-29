// Copyright (c) 2025-2026 waldh4ri
// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause

// Package file detects directory entries hidden from userspace, such as
// files, directories and /proc process entries filtered out of getdents64().
package file

//go:generate go tool bpf2go -target amd64,arm64 -cflags "-Wall -Werror -Wno-missing-declarations" -type dirent_event file file.bpf.c -- -I../../bpf/include

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/waldh4ri/zygarde/internal/bpfutil"
	"github.com/waldh4ri/zygarde/internal/canary"
	"github.com/waldh4ri/zygarde/internal/core"
	"github.com/waldh4ri/zygarde/internal/fsutil"
	"github.com/waldh4ri/zygarde/internal/kernel"
	"github.com/waldh4ri/zygarde/internal/ktask"
)

// Cell lists sensitive directories in batches (under comm "ls" and with
// O_NOATIME, skipping network/FUSE mounts), comparing entries produced by
// filldir64 with what getdents64 returns, and checks binary/library
// directories for executable dot-entries.
//
// Hiding inside the filesystem's own operations table before filldir64 is
// covered by kernel_pointers and inline_hook.
type Cell struct{}

// New returns the hidden directory entry Cell.
func New() *Cell { return &Cell{} }

func (*Cell) ID() string             { return "hidden_file" }
func (*Cell) Name() string           { return "Hidden File Detection" }
func (*Cell) Timeout() time.Duration { return 60 * time.Second }
func (*Cell) Description() string {
	return "Lists sensitive directories and /proc, comparing entries produced by the filesystem (kprobe on filldir64) with what getdents64 returns"
}

func (*Cell) Supported(env *core.Env) error {
	// Without ring buffers (before Linux 5.8) the names go through a hash
	// map; the kprobe needs BTF either way (CO-RE reads of its arguments).
	if err := env.RequireBTF(); err != nil {
		return err
	}
	if env.Lockdown == "confidentiality" {
		return core.Skip("kernel lockdown (confidentiality)")
	}
	return nil
}

type objects struct {
	filePrograms
	fileMaps
}

func (o *objects) Close() {
	o.filePrograms.Close()
	o.fileMaps.Close()
}

func (c *Cell) Run(ctx context.Context, env *core.Env, rec *core.Recorder) error {
	ks, err := env.Kallsyms()
	if err != nil {
		if skip := core.SymbolsUnavailable(err); !errors.Is(skip, err) {
			return skip
		}
		return fmt.Errorf("reading /proc/kallsyms: %w", err)
	}
	symbol, ok := filldirSymbol(ks)
	if !ok {
		return core.Skip("filldir64 not found in /proc/kallsyms")
	}

	spec, err := loadFile()
	if err != nil {
		return err
	}
	if err := bpfutil.SetTarget(env, spec); err != nil {
		return err
	}
	// The names the filesystem produces reach userspace through a ring buffer,
	// or before Linux 5.8 a hash map (ktask.ForceEnv forces the map).
	var prog *ebpf.Program
	var drops *ebpf.Map
	var source func() ([]string, error)
	if ktask.Use(env, "bpf_ringbuf") {
		var objs struct {
			Prog    *ebpf.Program `ebpf:"on_filldir64_map"`
			Names   *ebpf.Map     `ebpf:"names"`
			Scratch *ebpf.Map     `ebpf:"key_scratch"`
			Drops   *ebpf.Map     `ebpf:"drops"`
		}
		if err := bpfutil.Load(env, spec, &objs); err != nil {
			return err
		}
		defer func() {
			objs.Prog.Close()
			objs.Names.Close()
			objs.Scratch.Close()
			objs.Drops.Close()
		}()
		prog, drops = objs.Prog, objs.Drops
		source = func() ([]string, error) { return drainMap(objs.Names) }
	} else {
		var objs objects
		if err := bpfutil.Load(env, spec, &objs); err != nil {
			return err
		}
		defer objs.Close()
		rd, err := ringbuf.NewReader(objs.Events)
		if err != nil {
			return core.WrapBPF("open ring buffer", err)
		}
		defer rd.Close()
		prog, drops = objs.OnFilldir64, objs.Drops
		source = func() ([]string, error) { return drain(rd) }
	}
	if id, err := bpfutil.ProgramID(prog); err == nil {
		rec.Footprint("bpf_prog_id", strconv.FormatUint(uint64(id), 10))
	}

	kp, err := link.Kprobe(symbol, prog, nil)
	if err != nil {
		return core.WrapBPF("attach kprobe "+symbol, err)
	}
	defer kp.Close()

	cf, err := canary.CreateFile(canary.ActiveFileDir())
	if err != nil {
		cf, err = canary.CreateFile(canary.FileDir)
		if err != nil {
			return fmt.Errorf("creating canary file: %w", err)
		}
	}
	defer cf.Remove()
	rec.Footprint("canary_file", cf.Path)

	system := map[string]bool{}
	for _, d := range systemDirs() {
		system[d] = true
	}
	seenSystem := map[string]bool{}

	l := lister{source: source, drops: drops}
	remote := remoteMounts()
	var skipped []string
	listed, hidden, stashed := 0, 0, 0
	for _, dir := range scanDirs() {
		if err := ctx.Err(); err != nil {
			return err
		}
		// A dead NFS server leaves listings stuck in uninterruptible sleep.
		if m := under(dir, remote); m != "" {
			skipped = append(skipped, dir+" ("+m+")")
			continue
		}
		produced, returned, lost, err := l.list(dir)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) || errors.Is(err, unix.ENOTDIR) {
			continue
		}
		if err != nil {
			return err
		}
		listed++
		if lost > 0 {
			rec.Limit("%d entries of %s were not recorded from filldir64 (ring buffer full); hidden entries there may be missed", lost, dir)
		}

		if dir == cf.Dir {
			name := filepath.Base(cf.Path)
			if lost == 0 || produced[name] {
				rec.Canary(cf.Path, "filesystem (filldir64)", produced[name])
			}
			rec.Canary(cf.Path, "getdents64 result", returned[name])
		}

		if system[dir] {
			all := map[string]bool{}
			for n := range produced {
				all[n] = true
			}
			for n := range returned {
				all[n] = true
			}
			stashed += dotEntries(rec, dir, all, seenSystem)
		}

		missing := diff(produced, returned)
		if len(missing) == 0 {
			continue
		}
		// An entry deleted between two getdents64 calls can be produced once
		// (when it didn't fit in the buffer) and never returned: list again
		// and keep only entries missing both times.
		produced2, returned2, _, err := l.list(dir)
		if err != nil {
			return err
		}
		for _, name := range intersect(missing, diff(produced2, returned2)) {
			hidden++
			path := filepath.Join(dir, name)
			details := map[string]string{"path": path, "directory": dir}
			fsutil.MergeMetadata(details, "", fsutil.FileMetadata(path))
			rec.Suspicious(core.Finding{
				Description: fmt.Sprintf("%s exists but is filtered out of directory listings", path),
				Details:     details,
				Why: "The filesystem returned this entry, but it was removed before the listing reached " +
					"userspace, so ls, find and file managers can't see it. Under /proc this hides a process.",
				Benign: "Rare: some security products hide their own files this way. Identify what owns the entry " +
					"(open it by name: hidden entries usually remain accessible).",
			})
		}
	}

	if len(skipped) > 0 {
		rec.Limit("Not listed, being on network or FUSE filesystems that can stall the scan: %s", strings.Join(truncated(skipped, 10), ", "))
	}

	switch {
	case hidden > 0 && stashed > 0:
		rec.Message("%d hidden entries, %d dot-executables in %d directories", hidden, stashed, listed)
	case hidden > 0:
		rec.Message("%d hidden directory entries in %d directories", hidden, listed)
	case stashed > 0:
		rec.Message("No hidden entries; %d dot-executables", stashed)
	default:
		rec.Message("No hidden entries in %d directories", listed)
	}
	return nil
}

// filldirSymbol finds filldir64 in kallsyms; LTO builds may suffix it.
func filldirSymbol(ks *kernel.Kallsyms) (string, bool) {
	if ks.Has("filldir64") {
		return "filldir64", true
	}
	return ks.FirstWithPrefix("filldir64.")
}

// lister lists directories while recording what filldir64 produced.
type lister struct {
	source func() ([]string, error) // names recorded since the last call
	drops  *ebpf.Map                // drops[0]: entries the BPF program could not record
}

// listBatch is how many entries are read per getdents64 round before the
// ring buffer is drained. One round produces a few hundred records at most,
// far below the ring buffer's capacity (about 15,000).
const listBatch = 512

func (l lister) list(dir string) (produced, returned map[string]bool, lost uint64, err error) {
	if _, err := l.source(); err != nil {
		return nil, nil, 0, err
	}
	before := l.dropped()
	f, err := fsutil.OpenDirNoAtime(dir)
	if err != nil {
		return nil, nil, 0, err
	}
	defer f.Close()

	produced, returned = map[string]bool{}, map[string]bool{}
	err = fsutil.WithComm("ls", func() error {
		for {
			names, rerr := f.Readdirnames(listBatch)
			for _, n := range names {
				returned[n] = true
			}
			got, derr := l.source()
			if derr != nil {
				return derr
			}
			for _, n := range got {
				if n != "." && n != ".." {
					produced[n] = true
				}
			}
			if errors.Is(rerr, io.EOF) || (rerr == nil && len(names) == 0) {
				return nil
			}
			if rerr != nil {
				return rerr
			}
		}
	})
	if err != nil {
		return nil, nil, 0, err
	}
	return produced, returned, l.dropped() - before, nil
}

func (l lister) dropped() uint64 {
	var n uint64
	if l.drops != nil {
		// Best effort: on failure n stays 0, which reads as "no drops".
		_ = l.drops.Lookup(uint32(0), &n)
	}
	return n
}

func remoteMountType(fstype string) bool {
	switch fstype {
	case "nfs", "nfs4", "cifs", "smb3", "smbfs", "ceph", "afs", "9p", "glusterfs", "lustre", "autofs", "davfs", "ncpfs", "coda":
		return true
	}
	return strings.HasPrefix(fstype, "fuse")
}

func remoteMounts() map[string]string {
	out := map[string]string{}
	data, err := fsutil.ReadFileNoAtime("/proc/self/mountinfo")
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		for i, f := range fields {
			if f == "-" && i+1 < len(fields) && len(fields) > 4 {
				if remoteMountType(fields[i+1]) {
					out[unescapeMount(fields[4])] = fields[i+1]
				}
				break
			}
		}
	}
	return out
}

func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func under(dir string, mounts map[string]string) string {
	for p := dir; ; p = filepath.Dir(p) {
		if t, ok := mounts[p]; ok {
			return t
		}
		if p == "/" || p == "." {
			return ""
		}
	}
}

func drain(rd *ringbuf.Reader) ([]string, error) {
	var names []string
	rd.SetDeadline(time.Now())
	for {
		record, err := rd.Read()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return names, nil
		}
		if err != nil {
			return names, fmt.Errorf("reading ring buffer: %w", err)
		}
		evs, err := bpfutil.Decode[fileDirentEvent](record.RawSample)
		if err != nil || len(evs) != 1 {
			return names, fmt.Errorf("decoding dirent event: %w", err)
		}
		n := int(evs[0].Namlen)
		if n <= 0 || n > len(evs[0].Name) {
			continue
		}
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(evs[0].Name[i])
		}
		names = append(names, string(b))
	}
}

// drainMap returns the names in the hash map and empties it.
func drainMap(m *ebpf.Map) ([]string, error) {
	var key [256]byte
	var val uint8
	var keys [][256]byte
	it := m.Iterate()
	for it.Next(&key, &val) {
		keys = append(keys, key)
	}
	if err := it.Err(); err != nil {
		return nil, core.WrapBPF("read the names map", err)
	}
	names := make([]string, 0, len(keys))
	for _, k := range keys {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil, core.WrapBPF("empty the names map", err)
		}
		n := bytes.IndexByte(k[:], 0)
		if n < 0 {
			n = len(k)
		}
		if n > 0 {
			names = append(names, string(k[:n]))
		}
	}
	return names, nil
}

func scanDirs() []string {
	dirs := []string{
		canary.ActiveFileDir(), canary.FileDir, "/proc", "/sys/module",
		"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
		"/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib",
		"/etc", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/init.d",
		"/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system",
		"/etc/profile.d", "/etc/ld.so.conf.d", "/etc/modules-load.d", "/etc/udev/rules.d",
		"/var/spool/cron", "/var/spool/cron/crontabs",
		"/root", "/root/.ssh", "/home", "/opt", "/srv",
		"/var/tmp", "/dev/shm", "/dev", "/run",
	}
	dirs = append(dirs, systemDirs()...)
	if rel := kernel.Release(); rel != "unknown" {
		dirs = append(dirs, "/lib/modules/"+rel, "/lib/modules/"+rel+"/extra", "/lib/modules/"+rel+"/updates")
	}
	for _, p := range strings.Split(os.Getenv("PATH"), ":") {
		if filepath.IsAbs(p) {
			dirs = append(dirs, filepath.Clean(p))
		}
	}
	if under("/home", remoteMounts()) != "" {
		return dedupe(dirs)
	}
	if homes, err := fsutil.ReadDirNoAtime("/home"); err == nil {
		for _, h := range homes {
			if h.IsDir() {
				dirs = append(dirs, filepath.Join("/home", h.Name()), filepath.Join("/home", h.Name(), ".ssh"))
			}
		}
	}
	return dedupe(dirs)
}

func dedupe(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func diff(a, b map[string]bool) []string {
	var out []string
	for n := range a {
		if !b[n] {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func intersect(a, b []string) []string {
	set := make(map[string]bool, len(b))
	for _, s := range b {
		set[s] = true
	}
	var out []string
	for _, s := range a {
		if set[s] {
			out = append(out, s)
		}
	}
	return out
}
