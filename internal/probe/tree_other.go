//go:build !linux && !darwin

package probe

import "context"

// Start is not available: there is no tree kill on this OS. dump exits 2 before it starts.
func Start(context.Context, Spec) (*Proc, error) { return nil, ErrUnsupported }

func (p *Proc) stop() {}
