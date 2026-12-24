package sim

import (
	"fmt"
	"sort"
	"time"
)

var hostNames = func() []string {
	var hs []string
	for h := range Hosts {
		hs = append(hs, h)
	}
	sort.Strings(hs)
	return hs
}()

func (g *gen) nextSes(host string) int {
	g.sesN[host]++
	return 9 + g.sesN[host]
}

func min2(d time.Duration) time.Duration { return d * time.Minute }

// noise writes three days of ordinary activity: cron, package updates, log
// rotation, admins, a developer building in /tmp, a deploy that rewrites many
// files, an operator who logs in often, a scanner that never gets in, and
// time-service traffic.
func (g *gen) noise() {
	// The web server starts once, and its worker runs as www-data.
	master, _ := g.exec(g.at(0.05), actor{host: "web1", pid: 1, uid: 0, auid: -1}, "/usr/sbin/nginx", "nginx", "-g", "daemon on;")
	g.worker, _ = g.execAs(g.at(0.051), master, 33, "/usr/sbin/nginx", "nginx: worker process")
	for d := 0; d < 3; d++ {
		day := time.Duration(d*24) * time.Hour
		for _, h := range hostNames {
			g.cron(h, day)
			g.logrotate(h, day)
			g.timeService(h, day)
		}
		g.syslog("web1", Start.Add(day+5*time.Hour+7*time.Minute), "CRON", g.pid("web1"), "pam_unix(cron:session): session opened for user www-data(uid=33) by (uid=0)")
		g.admin("web1", day+9*time.Hour+g.jitter(10*time.Minute, 100))
		g.admin("db1", day+9*time.Hour+30*time.Minute+g.jitter(10*time.Minute, 100))
		g.developer("app1", day+10*time.Hour+g.jitter(10*time.Minute, 100))
		g.deployJob("web1", day+14*time.Hour+g.jitter(10*time.Minute, 100))
		for _, hh := range []int{8, 12, 17} {
			g.operator("web1", day+time.Duration(hh)*time.Hour+g.jitter(10*time.Minute, 100))
		}
		g.scanner("web1", day)
		g.backupTraffic(day)
		g.backupJob(day)
	}
}

func (g *gen) cron(h string, day time.Duration) {
	for hr := 0; hr < 24; hr++ {
		t := Start.Add(day + time.Duration(hr)*time.Hour + time.Duration(g.rng.IntN(55)+1)*time.Minute)
		g.syslog(h, t, "CRON", g.pid(h), "(root) CMD (cd / && run-parts --report /etc/cron.hourly)")
	}
}

func (g *gen) logrotate(h string, day time.Duration) {
	t := Start.Add(day + 6*time.Hour + 25*time.Minute + time.Duration(g.rng.IntN(60))*time.Second)
	root := actor{host: h, pid: 1, uid: 0, auid: -1}
	lr, _ := g.exec(t, root, "/usr/sbin/logrotate", "logrotate", "/etc/logrotate.conf")
	g.rename(t.Add(time.Second), lr, "/var/log/syslog", "/var/log/syslog.1")
	g.unlink(t.Add(2*time.Second), lr, "/var/log/syslog.8.gz")
}

func (g *gen) timeService(h string, day time.Duration) {
	t := Start.Add(day + time.Duration(g.rng.IntN(600))*time.Second)
	for t.Before(Start.Add(day + 24*time.Hour)) {
		g.conn(t, g.host(h), 40000+g.rng.IntN(20000), "192.0.2.123", 123, "udp", 76, 76)
		t = t.Add(g.jitter(10*time.Minute, 20))
	}
}

func (g *gen) backupTraffic(day time.Duration) {
	t := Start.Add(day + 2*time.Hour + 15*time.Minute)
	g.conn(t, g.host("db1"), 50000, "192.0.2.77", 443, "tcp", int64(18+g.rng.IntN(4))<<20, 2000)
}

func (g *gen) admin(h string, at time.Duration) {
	t := Start.Add(at)
	sh, _ := g.login(h, t, "alice", "192.0.2.1", g.nextSes(h), "", false)
	bash, _ := g.exec(t.Add(2*time.Second), sh, "/bin/bash", "-bash")
	g.sudo(h, t.Add(min2(1)), "alice", "root", "/usr/bin/apt update", false)
	s, _ := g.exec(t.Add(min2(1)+time.Second), bash, "/usr/bin/sudo", "sudo", "apt", "update")
	g.execAs(t.Add(min2(1)+2*time.Second), s, 0, "/usr/bin/apt", "apt", "update")
	g.logout(t.Add(min2(25)), sh, "alice", "192.0.2.1")
}

func (g *gen) developer(h string, at time.Duration) {
	t := Start.Add(at)
	sh, _ := g.login(h, t, "bob", "192.0.2.2", g.nextSes(h), "", false)
	bash, _ := g.exec(t.Add(2*time.Second), sh, "/bin/bash", "-bash")
	cc, _ := g.exec(t.Add(min2(2)), bash, "/usr/bin/gcc", "gcc", "-o", "/tmp/build/a.out", "main.c")
	g.create(t.Add(min2(2)+time.Second), cc, "/tmp/build/a.out")
	for i := 0; i < 6; i++ {
		g.exec(t.Add(min2(time.Duration(3+i))), bash, "/tmp/build/a.out", "/tmp/build/a.out", fmt.Sprint(i))
	}
	g.logout(t.Add(min2(40)), sh, "bob", "192.0.2.2")
}

// deployJob rewrites many files in a few minutes, as a release does.
func (g *gen) deployJob(h string, at time.Duration) {
	t := Start.Add(at)
	sh, _ := g.login(h, t, "deploy", "192.0.2.3", g.nextSes(h), "", false)
	rs, _ := g.exec(t.Add(5*time.Second), sh, "/usr/bin/rsync", "rsync", "-a", "release/", "/srv/app/")
	for i := 0; i < 80; i++ {
		g.write(t.Add(10*time.Second+time.Duration(i)*time.Second), rs, fmt.Sprintf("/srv/app/release/f%02d.php", i))
	}
	g.logout(t.Add(min2(5)), sh, "deploy", "192.0.2.3")
}

func (g *gen) operator(h string, at time.Duration) {
	t := Start.Add(at)
	sh, _ := g.login(h, t, "carol", "192.0.2.4", g.nextSes(h), "", false)
	g.exec(t.Add(3*time.Second), sh, "/bin/ls", "ls", "-l", "/var/www")
	g.logout(t.Add(min2(6)), sh, "carol", "192.0.2.4")
}

// scanner makes bursts of failed logins, from an address that never gets in.
func (g *gen) scanner(h string, day time.Duration) {
	for burst := 0; burst < 3; burst++ {
		t := Start.Add(day + time.Duration(burst*7+g.rng.IntN(4))*time.Hour + time.Duration(g.rng.IntN(50))*time.Minute)
		for i := 0; i < 14; i++ {
			g.failedLogin(h, t, []string{"admin", "test", "oracle", "ubuntu"}[g.rng.IntN(4)], "198.51.100.200", true, false)
			t = t.Add(time.Duration(5+g.rng.IntN(25)) * time.Second)
		}
	}
}

// backupJob packs the database directory and uploads it to the backup service,
// every night: an archive and an upload that are routine.
func (g *gen) backupJob(day time.Duration) {
	t := Start.Add(day + 2*time.Hour + 5*time.Minute)
	root := actor{host: "db1", pid: 1, uid: 0, auid: -1}
	tar, _ := g.exec(t, root, "/bin/tar", "tar", "czf", "/var/backups/db.tgz", "/var/lib/db")
	for i := 0; i < 30; i++ {
		g.read(t.Add(time.Duration(i+1)*time.Second), tar, fmt.Sprintf("/var/lib/db/t%02d.ibd", i))
	}
	g.create(t.Add(time.Minute), tar, "/var/backups/db.tgz")
	up, _ := g.exec(t.Add(10*time.Minute), root, "/usr/bin/curl", "curl", "-T", "/var/backups/db.tgz", "https://192.0.2.77/in")
	g.connect(t.Add(10*time.Minute+time.Second), up, "192.0.2.77", 443)
}
