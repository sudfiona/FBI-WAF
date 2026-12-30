package site

// SetDraining controls admission on this process. Existing requests keep running.
// Remote load balancers must also consume readiness to remove this node.
func (r *Runtime) SetDraining(on bool) { r.draining.Store(on) }
func (r *Runtime) Draining() bool      { return r.draining.Load() }
func (r *Runtime) InFlight() int64     { return r.inFlight.Load() }
