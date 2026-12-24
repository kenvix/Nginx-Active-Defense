#ifndef NGX_HTTP_SOCKS_TRANSPORT_H
#define NGX_HTTP_SOCKS_TRANSPORT_H

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

/* All callbacks belong to the request's module and configuration cycle. */
typedef struct {
    ngx_int_t (*route)(ngx_http_request_t *r, ngx_http_upstream_t *u,
                       ngx_http_upstream_srv_conf_t **peer);
    ngx_int_t (*connect)(ngx_http_request_t *r, ngx_http_upstream_t *u);
    void (*start)(ngx_http_request_t *r, ngx_http_upstream_t *u, ngx_int_t rc);
#if (NGX_LINUX)
    void (*header)(ngx_http_request_t *r, ngx_http_upstream_t *u, ngx_int_t rc);
    ngx_http_upstream_handler_pt body;
#endif
} ngx_http_upstream_transport_t;

void ngx_http_upstream_attach_transport(ngx_http_request_t *r,
    ngx_http_upstream_transport_t *transport);
void ngx_http_upstream_resume_transport(ngx_http_request_t *r,
    ngx_http_upstream_t *u, ngx_int_t rc);

#endif
