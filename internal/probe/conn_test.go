package probe

import "github.com/FastAssert/fastassert-cli/internal/mcpclient"

// A *Proc is what dump's StartFunc returns. Asserted here, not in probe, so probe never
// imports mcpclient.
var _ mcpclient.Conn = (*Proc)(nil)
