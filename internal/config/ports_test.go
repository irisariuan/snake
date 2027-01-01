package config

import "testing"

func TestRedirectPorts(t *testing.T) {
	pol := func(id int, name, rule string, devices ...string) Policy {
		return Policy{ID: id, Name: name, Enabled: true, Devices: devices, Domains: []string{"@rules 2.1", rule}}
	}
	const a, b = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
	c := &Config{Policies: []Policy{pol(1, "One", "a.example, 203.0.113.7 -> redirect(X.example, port: 8443)", a)}}
	if p := c.Expand(c.Policies[0]); p.Ports["x.example"] != 8443 || len(p.Ports) != 1 {
		t.Errorf("%+v", p)
	}
	for _, x := range []struct {
		p    Policy
		want int
	}{
		{pol(2, "Two", "b.example -> redirect(x.example, port: 8443)", a), 0},
		{pol(2, "Two", "b.example -> redirect(x.example, port: 9000)", a), 1},
		{pol(2, "Two", "b.example -> redirect(x.example)", a), 1},
		{pol(2, "Two", "b.example -> redirect(x.example)", b), 0},
		{pol(2, "Two", "b.example -> redirect(x.example)"), 1},
		{pol(2, "Two", "b.example -> redirect(x.example)", "192.168.1.0/24"), 1},
		{Policy{ID: 2, Name: "Two", Enabled: true, Domains: []string{"redirect:b.example;to:x.example"}}, 1},
		{Policy{ID: 2, Name: "Two", Domains: []string{"redirect:b.example;to:x.example"}}, 0},
	} {
		d := &Config{Policies: append(c.Policies[:1:1], x.p)}
		if got := d.portClashes(); len(got) != x.want {
			t.Errorf("%+v: %v", x.p, got)
		}
		x.p.ExcludeDevices = []string{a}
		d.Policies[1] = x.p
		if got := d.portClashes(); len(got) > 0 {
			t.Errorf("not for that device: %+v: %v", x.p, got)
		}
		x.p.ExcludeDevices = nil
		d.Policies[1] = x.p
		if err := d.refuseClashes(d); err != nil {
			t.Errorf("one from before: %v", err)
		}
		if err := d.refuseClashes(c); (err != nil) != (x.want > 0) {
			t.Errorf("%+v: %v", x.p, err)
		}
	}
	lan := Policy{Name: "LAN", Enabled: true, Domains: []string{"@rules 2.1", "a.example -> redirect(192.168.1.10, port: 8443)"}}
	if q := c.carry(lan); len(q.errs) != 1 || q.errs[0].Text != ErrPrivatePort {
		t.Errorf("%+v", q.errs)
	}
}
