package audit

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

var facilities = map[string]int{
	"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6, "news": 7,
	"uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11,
	"local0": 16, "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23,
}

// Syslog forwards audit entries to a collector as RFC 5424 messages. Send queues the message
// and returns at once; a background goroutine writes it, reconnecting as needed. When the
// queue is full or the collector is unreachable the message is dropped, because the audit
// action it describes must never wait on the network.
type Syslog struct {
	network, address, app, host string
	facility                    int
	log                         *slog.Logger
	q                           chan []byte
	done                        chan struct{}
	once                        sync.Once
}

// NewSyslog starts a forwarder. network is "udp" (default) or "tcp"; an unknown facility falls
// back to authpriv.
func NewSyslog(network, address, facility, app string, log *slog.Logger) *Syslog {
	if strings.ToLower(network) != "tcp" {
		network = "udp"
	}
	f, ok := facilities[strings.ToLower(facility)]
	if !ok {
		f = facilities["authpriv"]
	}
	if app == "" {
		app = "ncc"
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "-"
	}
	if log == nil {
		log = slog.Default()
	}
	s := &Syslog{network: strings.ToLower(network), address: address, app: app, host: host, facility: f, log: log,
		q: make(chan []byte, 1024), done: make(chan struct{})}
	go s.run()
	return s
}

// sdEscape escapes the characters RFC 5424 reserves inside a structured-data value.
func sdEscape(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`).Replace(v)
}

// clean removes control characters so one entry is always one syslog line.
func clean(v string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, v)
}

// Format renders an entry as an RFC 5424 line (informational severity). The id, actor, action,
// target and hash travel as structured data; the detail is the free-text message.
func (s *Syslog) Format(e Entry) []byte {
	pri := s.facility*8 + 6
	sd := fmt.Sprintf(`[ncc@32473 id="%d" actor="%s" action="%s" target="%s" hash="%s"]`,
		e.ID, sdEscape(clean(e.Actor)), sdEscape(clean(e.Action)), sdEscape(clean(e.Target)), e.Hash)
	msg := fmt.Sprintf("<%d>1 %s %s %s - audit %s %s", pri, e.TS.UTC().Format(time.RFC3339Nano), s.host, s.app, sd, clean(e.Detail))
	return []byte(strings.TrimRight(msg, " "))
}

// Send queues an entry. It never blocks.
func (s *Syslog) Send(e Entry) {
	select {
	case s.q <- s.Format(e):
	default:
		s.log.Warn("audit syslog queue full; dropping message", "id", e.ID)
	}
}

// Close stops the forwarder after it has tried what is queued.
func (s *Syslog) Close() {
	s.once.Do(func() {
		close(s.q)
		select {
		case <-s.done:
		case <-time.After(3 * time.Second):
		}
	})
}

func (s *Syslog) run() {
	defer close(s.done)
	var conn net.Conn
	defer func() {
		if conn != nil {
			conn.Close()
		}
	}()
	for msg := range s.q {
		for attempt := 0; attempt < 2; attempt++ {
			if conn == nil {
				c, err := net.DialTimeout(s.network, s.address, 3*time.Second)
				if err != nil {
					s.log.Warn("audit syslog: cannot reach collector", "address", s.address, "err", err)
					break
				}
				conn = c
			}
			conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
			out := msg
			if s.network == "tcp" {
				// octet-counting framing (RFC 6587) keeps multi-line safe collectors happy
				out = []byte(fmt.Sprintf("%d %s", len(msg), msg))
			}
			if _, err := conn.Write(out); err != nil {
				conn.Close()
				conn = nil
				continue
			}
			break
		}
	}
}
