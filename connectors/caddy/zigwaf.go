// Package zigwaf integrates libzig-waf into Caddy v2 via the stable C ABI (WAF-45).
package zigwaf

/*
#cgo CFLAGS: -I../../include
#cgo LDFLAGS: -L../../zig-out/lib -lzig-waf
#include <stdlib.h>
#include "zig_waf.h"
*/
import "C"

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"unsafe"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	caddy.RegisterModule(&ZigWaf{})
	httpcaddyfile.RegisterHandlerDirective("zig_waf", parseCaddyfile)
	httpcaddyfile.RegisterDirectiveOrder("zig_waf", httpcaddyfile.Before, "reverse_proxy")
}

// ZigWaf is a Caddy HTTP handler backed by libzig-waf.
type ZigWaf struct {
	Rules         string `json:"rules,omitempty"`
	DetectionOnly bool   `json:"detection_only,omitempty"`
	waf           *C.zig_waf_t
}

func (*ZigWaf) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.zig_waf",
		New: func() caddy.Module { return new(ZigWaf) },
	}
}

func (m *ZigWaf) Provision(_ caddy.Context) error {
	var cfg C.zig_waf_config_t
	cfg.struct_size = C.uint32_t(unsafe.Sizeof(cfg))
	cfg.abi_version = C.ZIG_WAF_ABI_VERSION
	if m.DetectionOnly {
		cfg.mode = C.ZIG_WAF_MODE_DETECTION_ONLY
	} else {
		cfg.mode = C.ZIG_WAF_MODE_ENABLED
	}

	var st C.zig_waf_status_t
	if len(m.Rules) > 0 {
		raw := []byte(m.Rules)
		st = C.zig_waf_create_with_rules(&cfg, (*C.uint8_t)(unsafe.Pointer(&raw[0])), C.size_t(len(raw)), &m.waf)
	} else {
		st = C.zig_waf_create(&cfg, &m.waf)
	}
	if st != C.ZIG_WAF_OK {
		return fmt.Errorf("zig_waf: create failed with status %d", int(st))
	}
	return nil
}

func (m *ZigWaf) Cleanup() error {
	if m.waf != nil {
		C.zig_waf_destroy(m.waf)
		m.waf = nil
	}
	return nil
}

func (m *ZigWaf) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	var tx *C.zig_waf_transaction_t
	if st := C.zig_waf_transaction_create(m.waf, &tx); st != C.ZIG_WAF_OK {
		return fmt.Errorf("zig_waf: transaction create failed (%d)", int(st))
	}
	defer func() {
		C.zig_waf_transaction_process_logging(tx)
		C.zig_waf_transaction_evaluate_phase(tx, C.ZIG_WAF_PHASE_LOGGING)
		C.zig_waf_transaction_destroy(tx)
	}()

	host, portStr, _ := net.SplitHostPort(r.RemoteAddr)
	if host == "" {
		host = "127.0.0.1"
	}
	port, _ := strconv.Atoi(portStr)
	if port <= 0 {
		port = 1
	}
	caddr := []byte(host)
	saddr := []byte("127.0.0.1")
	C.zig_waf_transaction_process_connection(
		tx,
		(*C.uint8_t)(unsafe.Pointer(&caddr[0])), C.size_t(len(caddr)), C.uint16_t(port),
		(*C.uint8_t)(unsafe.Pointer(&saddr[0])), C.size_t(len(saddr)), C.uint16_t(80),
	)

	uri := []byte(r.RequestURI)
	method := []byte(r.Method)
	proto := []byte(r.Proto)
	C.zig_waf_transaction_process_uri(
		tx,
		(*C.uint8_t)(unsafe.Pointer(&uri[0])), C.size_t(len(uri)),
		(*C.uint8_t)(unsafe.Pointer(&method[0])), C.size_t(len(method)),
		(*C.uint8_t)(unsafe.Pointer(&proto[0])), C.size_t(len(proto)),
	)

	for k, vals := range r.Header {
		kb := []byte(k)
		for _, v := range vals {
			vb := []byte(v)
			if len(vb) == 0 {
				continue
			}
			C.zig_waf_transaction_add_request_header(
				tx,
				(*C.uint8_t)(unsafe.Pointer(&kb[0])), C.size_t(len(kb)),
				(*C.uint8_t)(unsafe.Pointer(&vb[0])), C.size_t(len(vb)),
			)
		}
	}

	C.zig_waf_transaction_process_request_headers(tx)
	C.zig_waf_transaction_evaluate_phase(tx, C.ZIG_WAF_PHASE_REQUEST_HEADERS)
	if status, blocked := checkIntervention(tx); blocked {
		w.WriteHeader(status)
		return nil
	}

	if r.Body != nil {
		bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 2*1024*1024))
		if err == nil && len(bodyBytes) > 0 {
			C.zig_waf_transaction_write_request_body(tx, (*C.uint8_t)(unsafe.Pointer(&bodyBytes[0])), C.size_t(len(bodyBytes)))
			r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		}
	}
	C.zig_waf_transaction_process_request_body(tx)
	C.zig_waf_transaction_evaluate_phase(tx, C.ZIG_WAF_PHASE_REQUEST_BODY)
	if status, blocked := checkIntervention(tx); blocked {
		w.WriteHeader(status)
		return nil
	}

	return next.ServeHTTP(w, r)
}

func checkIntervention(tx *C.zig_waf_transaction_t) (int, bool) {
	var it C.zig_waf_intervention_t
	it.struct_size = C.uint32_t(unsafe.Sizeof(it))
	it.abi_version = C.ZIG_WAF_ABI_VERSION
	if C.zig_waf_transaction_intervention(tx, &it) == C.ZIG_WAF_OK && it.enforced != 0 {
		status := int(it.status)
		if status == 0 {
			status = http.StatusForbidden
		}
		return status, true
	}
	return 0, false
}

func (m *ZigWaf) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		for d.NextBlock(0) {
			switch d.Val() {
			case "rules":
				if !d.NextArg() {
					return d.ArgErr()
				}
				m.Rules += d.Val() + "\n"
			case "detection_only":
				m.DetectionOnly = true
			default:
				return d.Errf("unknown zig_waf subdirective: %s", d.Val())
			}
		}
	}
	return nil
}

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var m ZigWaf
	err := m.UnmarshalCaddyfile(h.Dispenser)
	return &m, err
}

var (
	_ caddy.Provisioner           = (*ZigWaf)(nil)
	_ caddy.CleanerUpper          = (*ZigWaf)(nil)
	_ caddyhttp.MiddlewareHandler = (*ZigWaf)(nil)
	_ caddyfile.Unmarshaler       = (*ZigWaf)(nil)
)
