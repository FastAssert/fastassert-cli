//go:build linux || darwin

package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"syscall"
	"time"
)

// Start runs /bin/sh -c s.Cmd in s.Dir with exactly s.Env, in its own session (no controlling
// terminal; the group ID equals the pid). It waits for the package mutex, so only one probe
// child is live per process; the mutex is held until Close returns.
//
// ctx bounds only the start itself. Once the server runs, the caller's guard (mcpclient's
// session.guard) closes the Conn when its ctx ends (D5, F11); do not add a second kill path.
func Start(ctx context.Context, s Spec) (*Proc, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.Cmd == "" {
		return nil, errors.New("probe: empty server command")
	}
	select {
	case sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	p, err := start(ctx, s)
	if err != nil {
		<-sem
		return nil, err
	}
	p.held = true
	return p, nil
}

// A var so a test can make it fail.
var getsid = ownSid

func start(ctx context.Context, s Spec) (*Proc, error) {
	if err := setup(); err != nil {
		return nil, err
	}
	sid, err := getsid()
	if err != nil {
		return nil, fmt.Errorf("probe: containment: cannot read this process's session ID: %w", err)
	}
	excluded, err := preexisting()
	if err != nil {
		return nil, fmt.Errorf("probe: cannot list this process's children: %w", err)
	}
	var fds []*os.File
	closeAll := func() {
		for _, f := range fds {
			_ = f.Close()
		}
	}
	pipe := func() (r, w *os.File, err error) {
		if r, w, err = os.Pipe(); err == nil {
			fds = append(fds, r, w)
		}
		return r, w, err
	}
	inR, inW, err1 := pipe()
	outR, outW, err2 := pipe()
	errR, errW, err3 := pipe()
	if err := errors.Join(err1, err2, err3); err != nil {
		closeAll()
		return nil, fmt.Errorf("probe: %w", err)
	}
	env := s.Env
	if env == nil {
		env = []string{} // nil would inherit this process's environment
	}
	cmd := exec.Command("/bin/sh", "-c", s.Cmd) //nolint:gosec // G204: the user's own server command (--cmd), run by design
	cmd.Dir, cmd.Env = s.Dir, env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, errW
	cmd.SysProcAttr = sysProcAttr()
	if err := cmd.Start(); err != nil {
		closeAll()
		return nil, fmt.Errorf("probe: cannot start the server: %w", err)
	}
	// The child holds its own ends now; closing ours lets stdout and stderr reach EOF.
	_, _, _ = inR.Close(), outW.Close(), errW.Close()
	p := &Proc{
		cmd: cmd, pid: cmd.Process.Pid, start: childStart(cmd.Process.Pid),
		stdin: inW, stdout: outR, stderr: errR, secrets: s.Secrets, excluded: excluded,
		done: make(chan struct{}), drained: make(chan struct{}), sid: sid, group: true,
	}
	go func() { _ = cmd.Wait(); close(p.done) }()
	go func() { _, _ = io.Copy(&p.tail, errR); close(p.drained) }()
	if err := ctx.Err(); err != nil {
		p.once.Do(p.stop)
		return nil, errors.Join(err, p.Err())
	}
	return p, nil
}

// stop is Close's body (D9). Every wait is bounded by one deadline, killBound from now; past
// it, only instant steps run, so Close returns within killBound plus one process listing and the
// drainer join.
func (p *Proc) stop() {
	deadline := time.Now().Add(killBound)
	set := map[int]pinfo{} // every process seen in the tree, by pid
	add := func(tree map[int]pinfo) int {
		n := 0
		for pid, in := range tree {
			if _, ok := set[pid]; !ok {
				set[pid] = in
				n++
			}
		}
		return n
	}

	// 1. Enumerate. A failed walk still lets the group kill run below (T1).
	if snap, err := p.snap(deadline); err != nil {
		p.fail(err)
	} else {
		add(p.tree(snap))
	}

	// 2. SIGTERM, then up to termGrace for the tree to go, leaving a quarter of the bound for
	// the freeze, the kill and the waits.
	p.sendAll(set, syscall.SIGTERM)
	p.grace = min(termGrace, time.Until(deadline)-killBound/4)
	p.waitGone(set, time.Now().Add(p.grace))

	// 3. Freeze whatever is left, re-enumerate until nothing new appears, then SIGKILL all (S8).
	for range freezeRounds {
		if !time.Now().Before(deadline) {
			break
		}
		p.sendAll(set, syscall.SIGSTOP)
		snap, err := p.snap(deadline)
		if err != nil {
			p.fail(err)
			break
		}
		if add(p.tree(snap)) == 0 {
			break
		}
	}
	p.sendAll(set, syscall.SIGKILL)

	// 4. Close our pipe ends, which unblocks a pending Read or Write, and race Wait against
	// the bound (G1).
	_, _ = p.stdin.Close(), p.stdout.Close()
	if !waitFor(p.done, time.Until(deadline)) {
		p.fail(fmt.Errorf("probe: containment: the server (pid %d) did not exit within %v", p.pid, killBound))
	}

	// 5. Confirm nothing survived and reap adopted zombies (Linux).
	p.settle(set, deadline)

	// 6. stderr reaches EOF once every holder is dead. A holder left alive is a process the
	// walk could not see (a setsid double-fork orphan on macOS).
	if !waitFor(p.drained, time.Until(deadline)) {
		p.fail(errors.New("probe: containment: a process outside the tracked tree still holds the server's stderr open"))
	}
	_ = p.stderr.Close()
	if !waitFor(p.drained, drainJoin) {
		p.fail(errors.New("probe: the stderr reader did not stop"))
	}
}

// waitFor reports whether ch is closed within d. A channel already closed wins even when d is
// spent, so an expired bound never reports a process that has exited.
func waitFor(ch <-chan struct{}, d time.Duration) bool {
	select {
	case <-ch:
		return true
	default:
	}
	if d <= 0 {
		return false
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ch:
		return true
	case <-t.C:
		// select picks at random when both are ready; a close that raced the timer still wins.
		select {
		case <-ch:
			return true
		default:
			return false
		}
	}
}

// reapWait bounds snap's wait for done when the server's pid is missing from a listing.
const reapWait = 100 * time.Millisecond

// snap takes one process snapshot, through the test hook.
func (p *Proc) snap(deadline time.Time) (map[int]pinfo, error) {
	var m map[int]pinfo
	var err error
	if walkHook != nil {
		err = walkHook()
	}
	if err == nil {
		m, err = snapshot(deadline)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrListUnavailable, err)
	}
	if err := p.serverListed(m, deadline); err != nil {
		// A listing without the server cannot show its tree: the same refusal as an unreadable
		// table, so dump reports it as containment-unavailable (cli#82).
		return nil, fmt.Errorf("%w: %w", ErrListUnavailable, err)
	}
	p.see(m)
	return m, nil
}

// serverListed refuses a listing without the unreaped server: it is always listed (as a zombie
// once it exits), so a listing without it cannot show its tree. cmd.Wait reaps first and done
// closes a moment later in its goroutine, so a listing between the two misses the pid: wait up
// to reapWait for done before failing closed (cli#81).
//
// The refusal is latched: a later listing taken after the reap would pass, and its see would
// clear p.group, so the SIGKILL fallback would skip kill(-pid) and a SIGTERM-ignoring group
// member would survive. Every later listing on this Proc is refused like a listing error.
func (p *Proc) serverListed(m map[int]pinfo, deadline time.Time) error {
	if !p.unlisted {
		if _, ok := m[p.pid]; ok || waitFor(p.done, min(reapWait, time.Until(deadline))) {
			return nil
		}
		p.unlisted = true
	}
	return errors.New("probe: containment: the server's own process is missing from the listing")
}

// see records whether snap still shows a member of the server's process group.
func (p *Proc) see(snap map[int]pinfo) {
	p.group = false
	for _, in := range snap {
		if in.pgid == p.pid {
			p.group = true
			return
		}
	}
}

// tree returns the server's processes in snap: the direct child (while it is the same
// process), every member of its process group, and on Linux every orphan re-parented to us,
// plus all their descendants. Excluded pre-existing children and their descendants never count,
// nor does an orphan in our own session: a child another goroutine started (git, say) or the
// orphan of a pre-existing child; the server's processes are all in other sessions (Setsid).
func (p *Proc) tree(snap map[int]pinfo) map[int]pinfo {
	self := os.Getpid()
	kids := map[int][]int{}
	for pid, in := range snap {
		kids[in.ppid] = append(kids[in.ppid], pid)
	}
	out := map[int]pinfo{}
	var queue []int
	push := func(pid int) {
		in, ok := snap[pid]
		if !ok || pid <= 1 || pid == self {
			return
		}
		if _, seen := out[pid]; seen {
			return
		}
		if st, ok := p.excluded[pid]; ok && st == in.start {
			return
		}
		out[pid] = in
		queue = append(queue, pid)
	}
	if in, ok := snap[p.pid]; ok && !p.isDone() && (p.start == 0 || in.start == p.start) {
		push(p.pid)
	}
	for pid, in := range snap {
		if in.pgid == p.pid || adoptsOrphans && in.ppid == self && pid != p.pid && in.sid != p.sid {
			push(pid)
		}
	}
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		for _, c := range kids[pid] {
			push(c)
		}
	}
	return out
}

func (p *Proc) isDone() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// sendAll signals the process group (while it may still be ours), the direct child (through
// os.Process, which Go backs with a pidfd on Linux) and every other member of set. A failed
// member signal is a containment error, reported once.
func (p *Proc) sendAll(set map[int]pinfo, sig syscall.Signal) {
	live := !p.isDone()
	if live || p.group {
		_ = syscall.Kill(-p.pid, sig)
	}
	if live {
		_ = p.cmd.Process.Signal(sig)
	}
	for pid, in := range set {
		if pid == p.pid {
			continue
		}
		if err := signalMember(pid, in.start, sig); err != nil && !p.sigFailed {
			p.sigFailed = true
			p.fail(err)
		}
	}
}

// waitGone polls until the direct child has exited and every member of set is gone, or until.
func (p *Proc) waitGone(set map[int]pinfo, until time.Time) {
	for {
		gone := p.isDone()
		for pid, in := range set {
			if gone && pid != p.pid && alive(pid, in.start) {
				gone = false
			}
		}
		if gone || !time.Now().Before(until) {
			return
		}
		time.Sleep(pollEvery)
	}
}

// settle re-scans until two consecutive scans find no live member and no zombie of ours, killing
// late arrivals and reaping adopted zombies with wait4(pid) (never the direct child, never -1),
// so a zombie re-parented to us just after one scan is reaped by the next. Whatever is left at
// the deadline is a containment error. One scan always runs; past the deadline no second one.
func (p *Proc) settle(set map[int]pinfo, deadline time.Time) {
	self := os.Getpid()
	for clean := 0; ; {
		snap, err := p.snap(deadline)
		if err != nil {
			p.fail(err)
			return
		}
		cand := p.tree(snap)
		for pid, in := range set {
			if cur, ok := snap[pid]; ok && (in.start == 0 || cur.start == in.start) {
				if _, ok := cand[pid]; !ok && pid != p.pid {
					cand[pid] = cur
				}
			}
		}
		var live []int
		zombies := 0
		for pid, in := range cand {
			switch {
			case in.state != 'Z' && in.state != 'X':
				live = append(live, pid)
				set[pid] = in
			case adoptsOrphans && in.ppid == self && pid != p.pid:
				reap(pid)
				zombies++
			}
		}
		if len(live) == 0 && zombies == 0 {
			clean++
			if clean == 2 || !time.Now().Before(deadline) {
				return
			}
			sleep(pollEvery)
			if !time.Now().Before(deadline) {
				return // the tree was clean; a scan past the deadline could only fail (#52)
			}
			continue
		}
		clean = 0
		if len(live) > 0 {
			p.sendAll(set, syscall.SIGKILL)
		}
		if !time.Now().Before(deadline) {
			if len(live) > 0 {
				sort.Ints(live)
				p.fail(fmt.Errorf("probe: containment: %d server process(es) survived the kill: %v", len(live), live))
			}
			return
		}
		time.Sleep(pollEvery)
	}
}
