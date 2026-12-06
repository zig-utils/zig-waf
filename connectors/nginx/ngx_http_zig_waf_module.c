/*
 * Nginx dynamic module connector for zig-waf (WAF-44).
 *
 * Directives (valid in http, server, and location blocks with inheritance):
 *   zig_waf on | off;
 *   zig_waf_mode enabled | detection_only;
 *   zig_waf_rules_file /path/to/rules.conf;
 *   zig_waf_rules "SecRule ...";
 *   zig_waf_transaction_id $request_id;
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include "zig_waf.h"

typedef struct {
    ngx_flag_t enabled;
    ngx_uint_t mode;
    ngx_str_t rules_file;
    ngx_str_t inline_rules;
    ngx_http_complex_value_t *transaction_id;
    zig_waf_t *waf;
} ngx_http_zig_waf_loc_conf_t;

typedef struct {
    zig_waf_transaction_t *tx;
    ngx_uint_t intervened;
} ngx_http_zig_waf_ctx_t;

static void *ngx_http_zig_waf_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_zig_waf_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child);
static ngx_int_t ngx_http_zig_waf_init(ngx_conf_t *cf);
static ngx_int_t ngx_http_zig_waf_access_handler(ngx_http_request_t *r);

static ngx_command_t ngx_http_zig_waf_commands[] = {
    { ngx_string("zig_waf"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_zig_waf_loc_conf_t, enabled),
      NULL },
    { ngx_string("zig_waf_rules_file"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_zig_waf_loc_conf_t, rules_file),
      NULL },
    { ngx_string("zig_waf_rules"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_zig_waf_loc_conf_t, inline_rules),
      NULL },
    ngx_null_command
};

static ngx_http_module_t ngx_http_zig_waf_module_ctx = {
    NULL,
    ngx_http_zig_waf_init,
    NULL,
    NULL,
    NULL,
    NULL,
    ngx_http_zig_waf_create_loc_conf,
    ngx_http_zig_waf_merge_loc_conf
};

ngx_module_t ngx_http_zig_waf_module = {
    NGX_MODULE_V1,
    &ngx_http_zig_waf_module_ctx,
    ngx_http_zig_waf_commands,
    NGX_HTTP_MODULE,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NGX_MODULE_V1_PADDING
};

static void ngx_http_zig_waf_cleanup_waf(void *data) {
    zig_waf_t *waf = (zig_waf_t *)data;
    if (waf != NULL) {
        (void)zig_waf_destroy(waf);
    }
}

static void ngx_http_zig_waf_cleanup_tx(void *data) {
    ngx_http_zig_waf_ctx_t *ctx = (ngx_http_zig_waf_ctx_t *)data;
    if (ctx != NULL && ctx->tx != NULL) {
        (void)zig_waf_transaction_process_logging(ctx->tx);
        (void)zig_waf_transaction_evaluate_phase(ctx->tx, ZIG_WAF_PHASE_LOGGING);
        zig_waf_transaction_destroy(ctx->tx);
        ctx->tx = NULL;
    }
}

static void *ngx_http_zig_waf_create_loc_conf(ngx_conf_t *cf) {
    ngx_http_zig_waf_loc_conf_t *conf = ngx_pcalloc(cf->pool, sizeof(*conf));
    if (conf == NULL) return NULL;
    conf->enabled = NGX_CONF_UNSET;
    conf->mode = ZIG_WAF_MODE_ENABLED;
    return conf;
}

static char *ngx_http_zig_waf_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child) {
    ngx_http_zig_waf_loc_conf_t *prev = parent;
    ngx_http_zig_waf_loc_conf_t *conf = child;

    ngx_conf_merge_value(conf->enabled, prev->enabled, 0);
    ngx_conf_merge_str_value(conf->rules_file, prev->rules_file, "");
    ngx_conf_merge_str_value(conf->inline_rules, prev->inline_rules, "");

    if (!conf->enabled) {
        return NGX_CONF_OK;
    }

    zig_waf_config_t cfg;
    ngx_memzero(&cfg, sizeof(cfg));
    cfg.struct_size = sizeof(cfg);
    cfg.abi_version = ZIG_WAF_ABI_VERSION;
    cfg.mode = (uint32_t)conf->mode;

    zig_waf_status_t st;
    if (conf->inline_rules.len > 0) {
        st = zig_waf_create_with_rules(&cfg, conf->inline_rules.data, conf->inline_rules.len, &conf->waf);
    } else {
        st = zig_waf_create(&cfg, &conf->waf);
    }
    if (st != ZIG_WAF_OK) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "zig-waf: failed to initialize WAF (%d)", (int)st);
        return NGX_CONF_ERROR;
    }

    ngx_pool_cleanup_t *cln = ngx_pool_cleanup_add(cf->pool, 0);
    if (cln == NULL) {
        (void)zig_waf_destroy(conf->waf);
        conf->waf = NULL;
        return NGX_CONF_ERROR;
    }
    cln->handler = ngx_http_zig_waf_cleanup_waf;
    cln->data = conf->waf;
    return NGX_CONF_OK;
}

static ngx_int_t ngx_http_zig_waf_access_handler(ngx_http_request_t *r) {
    ngx_http_zig_waf_loc_conf_t *lcf = ngx_http_get_module_loc_conf(r, ngx_http_zig_waf_module);
    if (lcf == NULL || !lcf->enabled || lcf->waf == NULL) {
        return NGX_DECLINED;
    }

    ngx_http_zig_waf_ctx_t *ctx = ngx_pcalloc(r->pool, sizeof(*ctx));
    if (ctx == NULL) return NGX_HTTP_INTERNAL_SERVER_ERROR;

    if (zig_waf_transaction_create(lcf->waf, &ctx->tx) != ZIG_WAF_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    ngx_pool_cleanup_t *cln = ngx_pool_cleanup_add(r->pool, 0);
    if (cln == NULL) {
        zig_waf_transaction_destroy(ctx->tx);
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    cln->handler = ngx_http_zig_waf_cleanup_tx;
    cln->data = ctx;
    ngx_http_set_ctx(r, ctx, ngx_http_zig_waf_module);

    const char *caddr = (const char *)r->connection->addr_text.data;
    size_t caddr_len = r->connection->addr_text.len;
    if (caddr_len == 0) {
        caddr = "127.0.0.1";
        caddr_len = 9;
    }
    (void)zig_waf_transaction_process_connection(
        ctx->tx, (const uint8_t *)caddr, caddr_len, 1,
        (const uint8_t *)"127.0.0.1", 9, 80);

    (void)zig_waf_transaction_process_uri(
        ctx->tx,
        r->unparsed_uri.data, r->unparsed_uri.len,
        r->method_name.data, r->method_name.len,
        r->http_protocol.data, r->http_protocol.len);

    ngx_list_part_t *part = &r->headers_in.headers.part;
    ngx_table_elt_t *h = part->elts;
    for (ngx_uint_t i = 0;; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) break;
            part = part->next;
            h = part->elts;
            i = 0;
        }
        (void)zig_waf_transaction_add_request_header(
            ctx->tx, h[i].key.data, h[i].key.len, h[i].value.data, h[i].value.len);
    }

    (void)zig_waf_transaction_process_request_headers(ctx->tx);
    (void)zig_waf_transaction_evaluate_phase(ctx->tx, ZIG_WAF_PHASE_REQUEST_HEADERS);

    zig_waf_intervention_t it;
    ngx_memzero(&it, sizeof(it));
    it.struct_size = sizeof(it);
    it.abi_version = ZIG_WAF_ABI_VERSION;
    if (zig_waf_transaction_intervention(ctx->tx, &it) == ZIG_WAF_OK && it.enforced) {
        ctx->intervened = 1;
        return it.status != 0 ? (ngx_int_t)it.status : NGX_HTTP_FORBIDDEN;
    }
    return NGX_DECLINED;
}

static ngx_int_t ngx_http_zig_waf_init(ngx_conf_t *cf) {
    ngx_http_core_main_conf_t *cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    ngx_http_handler_pt *h = ngx_array_push(&cmcf->phases[NGX_HTTP_ACCESS_PHASE].handlers);
    if (h == NULL) return NGX_ERROR;
    *h = ngx_http_zig_waf_access_handler;
    return NGX_OK;
}
