#ifdef _WIN32

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "openconnect_shim.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <shlobj.h>
#include <sddl.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_MSC_VER) && !defined(__attribute__)
#define __attribute__(x)
#endif
#include <openconnect.h>

struct oc_shim_session {
    struct openconnect_info *vpninfo;
    SOCKET cmd_fd;
    oc_shim_log_fn log_fn;
    void *log_ctx;
    oc_shim_reconnect_fn reconnect_fn;
    void *reconnect_ctx;
    oc_shim_auth_challenge_fn auth_challenge_fn;
    void *auth_challenge_ctx;

    CRITICAL_SECTION lock;

    char username[OC_SHIM_MAX_USERNAME_BYTES + 1];
    char vpn_password[OC_SHIM_MAX_PASSWORD_BYTES + 1];
    char auth_group[OC_SHIM_MAX_GROUP_BYTES + 1];
    char otp[OC_SHIM_MAX_OTP_BYTES + 1];

    int authgroup_applied;
    int password_sent;
    int otp_sent;
    int otp_needed;
    int cert_failed;
    int auth_failed;
    int cancelled;
    int tun_opened;
    int mainloop_entered;
    int form_sequence;
    int password_change_submitted;
    int password_changed_confirmed;
    int last_status;
    char last_error[512];
};

static INIT_ONCE g_ssl_init_once = INIT_ONCE_STATIC_INIT;
static int g_ssl_init_result = 0;

static BOOL CALLBACK init_ssl_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)param; (void)ctx;
    (void)RegDisablePredefinedCache();
    WSADATA wsa;
    int wsa_rc = WSAStartup(MAKEWORD(2, 2), &wsa);
    if (wsa_rc != 0) {
        g_ssl_init_result = -1;
        return TRUE;
    }
    g_ssl_init_result = openconnect_init_ssl();
    return TRUE;
}

static void oc_secure_zero(void *ptr, size_t len) {
    if (ptr && len > 0) SecureZeroMemory(ptr, len);
}

static void copy_cstr(char *dst, size_t dst_size, const char *src) {
    if (!dst || dst_size == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    strncpy_s(dst, dst_size, src, _TRUNCATE);
}

static int validate_bounded_cstr(const char *s, size_t max_bytes) {
    if (!s) return 1;
    size_t len = strnlen(s, max_bytes + 1);
    return len <= max_bytes;
}

static int parse_valid_win_system_cert_uri(const char *uri, char out_key_uri[192]) {
    if (!uri || !out_key_uri) return 0;
    const char *prefix = "system:win:id=";
    const char *suffix = ";type=cert";
    size_t plen = strlen(prefix);
    size_t slen = strlen(suffix);
    size_t ulen = strlen(uri);
    if (ulen <= plen + slen) return 0;
    size_t hlen = ulen - plen - slen;
    if (hlen < 8 || hlen > 128 || (hlen % 2) != 0) return 0;
    if (strncmp(uri, prefix, plen) != 0) return 0;
    if (strcmp(uri + plen + hlen, suffix) != 0) return 0;
    char hex[129];
    for (size_t i = 0; i < hlen; i++) {
        char ch = uri[plen + i];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return 0;
        hex[i] = ch;
    }
    hex[hlen] = '\0';
    return snprintf(out_key_uri, 192, "system:win:id=%s;type=privkey", hex) > 0;
}

static void append_line(char *dst, size_t dst_size, const char *line, int *truncated) {
    if (!dst || dst_size == 0 || !line || line[0] == '\0') return;
    size_t cur = strlen(dst);
    size_t add = strlen(line);
    size_t need = (cur > 0 ? 1 : 0) + add;
    if (cur + need + 1 > dst_size) {
        if (truncated) *truncated = 1;
        return;
    }
    if (cur > 0) dst[cur++] = '\n';
    memcpy(dst + cur, line, add);
    dst[cur + add] = '\0';
}

static void resolve_ifname_to_guid(const char *ifname, char *out, size_t out_size) {
    if (!out || out_size == 0) return;
    out[0] = '\0';
    if (!ifname || ifname[0] == '\0') return;
    if (ifname[0] == '{') {
        copy_cstr(out, out_size, ifname);
        return;
    }
    wchar_t wname[256] = {0};
    if (MultiByteToWideChar(CP_UTF8, 0, ifname, -1, wname, _countof(wname)) > 0) {
        NET_LUID luid;
        ZeroMemory(&luid, sizeof(luid));
        if (ConvertInterfaceAliasToLuid(wname, &luid) == NO_ERROR) {
            GUID guid;
            ZeroMemory(&guid, sizeof(guid));
            if (ConvertInterfaceLuidToGuid(&luid, &guid) == NO_ERROR) {
                snprintf(out, out_size,
                         "{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
                         guid.Data1, guid.Data2, guid.Data3,
                         guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3],
                         guid.Data4[4], guid.Data4[5], guid.Data4[6], guid.Data4[7]);
                return;
            }
        }
    }
    copy_cstr(out, out_size, ifname);
}

static void populate_ip_info(struct openconnect_info *vpninfo, oc_shim_connect_result *out) {
    const struct oc_ip_info *ip = NULL;
    if (!vpninfo || !out) return;
    if (openconnect_get_ip_info(vpninfo, &ip, NULL, NULL) != 0 || !ip) return;

    int trunc = 0;
    if (ip->addr) copy_cstr(out->ip_addr, sizeof(out->ip_addr), ip->addr);
    if (ip->addr6) copy_cstr(out->ip6_addr, sizeof(out->ip6_addr), ip->addr6);
    if (ip->domain) copy_cstr(out->dns_domain, sizeof(out->dns_domain), ip->domain);
    out->negotiated_mtu = ip->mtu;

    if (ip->gateway_addr) copy_cstr(out->peer_addr, sizeof(out->peer_addr), ip->gateway_addr);

    const char *ifname = openconnect_get_ifname(vpninfo);
    if (ifname) resolve_ifname_to_guid(ifname, out->ifname, sizeof(out->ifname));

    for (int i = 0; i < 3; i++) {
        if (ip->dns[i]) append_line(out->dns_servers, sizeof(out->dns_servers), ip->dns[i], &trunc);
    }
    for (struct oc_split_include *inc = ip->split_includes; inc; inc = inc->next) {
        if (inc->route) append_line(out->routes, sizeof(out->routes), inc->route, &trunc);
    }
    for (struct oc_split_include *exc = ip->split_excludes; exc; exc = exc->next) {
        if (exc->route) append_line(out->exclude_routes, sizeof(out->exclude_routes), exc->route, &trunc);
    }
    for (struct oc_split_include *sd = ip->split_dns; sd; sd = sd->next) {
        if (sd->route) append_line(out->split_dns, sizeof(out->split_dns), sd->route, &trunc);
    }
    if (trunc) out->lists_truncated = 1;
}

static void shim_log(oc_shim_session *sess, int level, const char *fmt, ...) {
    if (!sess || !sess->log_fn || !fmt) return;
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf_s(buf, sizeof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    sess->log_fn(sess->log_ctx, level, buf);
}

static int cstr_contains_ci(const char *haystack, const char *needle) {
    if (!haystack || !needle || needle[0] == '\0') return 0;
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p; p++) {
        if (_strnicmp(p, needle, nlen) == 0) return 1;
    }
    return 0;
}

static void append_last_error_locked(oc_shim_session *sess, const char *msg) {
    if (!sess || !msg || msg[0] == '\0') return;
    char trimmed[512];
    copy_cstr(trimmed, sizeof(trimmed), msg);
    size_t tlen = strlen(trimmed);
    while (tlen > 0 && (trimmed[tlen - 1] == '\r' || trimmed[tlen - 1] == '\n' || trimmed[tlen - 1] == ' ')) {
        trimmed[--tlen] = '\0';
    }
    if (tlen == 0) return;
    size_t cur = strlen(sess->last_error);
    if (cur == 0) {
        copy_cstr(sess->last_error, sizeof(sess->last_error), trimmed);
        return;
    }
    if (cur + 3 + tlen < sizeof(sess->last_error)) {
        strncat_s(sess->last_error, sizeof(sess->last_error), " | ", _TRUNCATE);
        strncat_s(sess->last_error, sizeof(sess->last_error), trimmed, _TRUNCATE);
    }
}

static void progress_cb(void *privdata, int level, const char *fmt, ...) {
    oc_shim_session *sess = (oc_shim_session *)privdata;
    if (!sess || !fmt) return;
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf_s(buf, sizeof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    if (level == PRG_ERR) {
        EnterCriticalSection(&sess->lock);
        append_last_error_locked(sess, buf);
        LeaveCriticalSection(&sess->lock);
    }
    if (sess->log_fn) {
        sess->log_fn(sess->log_ctx, level, buf);
    }
}

static int validate_peer_cert_cb(void *privdata, const char *reason) {
    oc_shim_session *sess = (oc_shim_session *)privdata;
    if (sess) {
        EnterCriticalSection(&sess->lock);
        sess->cert_failed = 1;
        copy_cstr(sess->last_error, sizeof(sess->last_error), reason ? reason : "Untrusted server certificate");
        LeaveCriticalSection(&sess->lock);
    }
    return -1; /* Never disable certificate verification */
}

static int write_new_config_cb(void *privdata, const char *buf, int buflen) {
    (void)privdata; (void)buf; (void)buflen;
    return 0;
}

static int is_canonical_name(const char *name, const char *const *candidates, size_t count) {
    if (!name || name[0] == '\0') return 0;
    for (size_t i = 0; i < count; i++) {
        if (_stricmp(name, candidates[i]) == 0) return 1;
    }
    return 0;
}

int oc_shim_classify_auth_form(oc_shim_auth_form_info *form) {
    if (!form) return OC_SHIM_FORM_KIND_UNSUPPORTED;
    static const char *const k_user_names[] = { "username", "user" };
    static const char *const k_otp_names[] = { "secondary_password", "otp", "token", "answer", "passcode" };
    static const char *const k_new_pw_names[] = { "new_password", "newpassword", "new_pass", "password_new" };
    static const char *const k_confirm_pw_names[] = { "confirm_password", "confirmpassword", "verify_password", "password_confirm", "password2" };
    static const char *const k_curr_pw_names[] = { "current_password", "old_password", "oldpassword", "password" };

    if (form->auth_id[0] != '\0' &&
        (cstr_contains_ci(form->auth_id, "saml") ||
         cstr_contains_ci(form->auth_id, "sso") ||
         cstr_contains_ci(form->auth_id, "webauth"))) {
        form->kind = OC_SHIM_FORM_KIND_UNSUPPORTED;
        return form->kind;
    }

    int pw_indices[OC_SHIM_MAX_FORM_FIELDS];
    int pw_count = 0;
    int has_otp = 0;
    int has_user = 0;
    int has_new_name = 0;
    int has_confirm_name = 0;
    int has_sso = 0;
    int has_actionable = 0;

    for (int i = 0; i < form->field_count && i < OC_SHIM_MAX_FORM_FIELDS; i++) {
        oc_shim_auth_field *f = &form->fields[i];
        f->role = OC_SHIM_ROLE_OTHER;
        if (f->is_ignored) continue;

        if (f->type == OC_SHIM_FIELD_SSO) {
            has_sso = 1;
            continue;
        }
        if (f->type == OC_SHIM_FIELD_TOKEN) {
            f->role = OC_SHIM_ROLE_OTP;
            has_otp = 1;
            has_actionable = 1;
            continue;
        }
        if (f->type == OC_SHIM_FIELD_TEXT) {
            if (is_canonical_name(f->name, k_otp_names, _countof(k_otp_names))) {
                f->role = OC_SHIM_ROLE_OTP;
                has_otp = 1;
                has_actionable = 1;
            } else if (is_canonical_name(f->name, k_user_names, _countof(k_user_names))) {
                f->role = OC_SHIM_ROLE_USERNAME;
                has_user = 1;
                has_actionable = 1;
            }
            continue;
        }
        if (f->type == OC_SHIM_FIELD_PASSWORD) {
            if (is_canonical_name(f->name, k_otp_names, _countof(k_otp_names))) {
                f->role = OC_SHIM_ROLE_OTP;
                has_otp = 1;
                has_actionable = 1;
            } else {
                pw_indices[pw_count++] = i;
                has_actionable = 1;
                if (is_canonical_name(f->name, k_new_pw_names, _countof(k_new_pw_names))) has_new_name = 1;
                if (is_canonical_name(f->name, k_confirm_pw_names, _countof(k_confirm_pw_names))) has_confirm_name = 1;
            }
            continue;
        }
        if (f->type == OC_SHIM_FIELD_SELECT) {
            f->role = OC_SHIM_ROLE_AUTHGROUP;
        }
    }

    if (has_sso) {
        form->kind = OC_SHIM_FORM_KIND_UNSUPPORTED;
        return form->kind;
    }

    if (pw_count >= 3) {
        int curr_idx = -1, new_idx = -1, conf_idx = -1;
        for (int k = 0; k < 3; k++) {
            int idx = pw_indices[k];
            const char *nm = form->fields[idx].name;
            if (curr_idx < 0 && is_canonical_name(nm, k_curr_pw_names, _countof(k_curr_pw_names))) curr_idx = idx;
            else if (new_idx < 0 && is_canonical_name(nm, k_new_pw_names, _countof(k_new_pw_names))) new_idx = idx;
            else if (conf_idx < 0 && is_canonical_name(nm, k_confirm_pw_names, _countof(k_confirm_pw_names))) conf_idx = idx;
        }
        int pos = 0;
        for (int k = 0; k < 3; k++) {
            int idx = pw_indices[k];
            if (idx == curr_idx || idx == new_idx || idx == conf_idx) continue;
            if (curr_idx < 0 && pos == 0) { curr_idx = idx; }
            else if (new_idx < 0) { new_idx = idx; }
            else if (conf_idx < 0) { conf_idx = idx; }
            pos++;
        }
        if (curr_idx >= 0) form->fields[curr_idx].role = OC_SHIM_ROLE_CURRENT_PASSWORD;
        if (new_idx >= 0) form->fields[new_idx].role = OC_SHIM_ROLE_NEW_PASSWORD;
        if (conf_idx >= 0) form->fields[conf_idx].role = OC_SHIM_ROLE_CONFIRM_PASSWORD;
        form->kind = OC_SHIM_FORM_KIND_PASSWORD_CHANGE;
        return form->kind;
    }

    if (pw_count == 2 && has_new_name && has_confirm_name) {
        for (int k = 0; k < 2; k++) {
            int idx = pw_indices[k];
            if (is_canonical_name(form->fields[idx].name, k_new_pw_names, _countof(k_new_pw_names))) {
                form->fields[idx].role = OC_SHIM_ROLE_NEW_PASSWORD;
            } else {
                form->fields[idx].role = OC_SHIM_ROLE_CONFIRM_PASSWORD;
            }
        }
        form->kind = OC_SHIM_FORM_KIND_PASSWORD_CHANGE;
        return form->kind;
    }

    for (int k = 0; k < pw_count; k++) {
        form->fields[pw_indices[k]].role = OC_SHIM_ROLE_PASSWORD;
    }

    if (pw_count > 0 || has_user) {
        form->kind = OC_SHIM_FORM_KIND_CREDENTIALS;
        return form->kind;
    }
    if (has_otp) {
        form->kind = OC_SHIM_FORM_KIND_OTP;
        return form->kind;
    }
    form->kind = has_actionable ? OC_SHIM_FORM_KIND_CREDENTIALS : OC_SHIM_FORM_KIND_UNSUPPORTED;
    return form->kind;
}

static void build_form_info(const struct oc_auth_form *form, int seq, oc_shim_auth_form_info *info) {
    ZeroMemory(info, sizeof(*info));
    info->sequence = seq;
    if (form->auth_id) copy_cstr(info->auth_id, sizeof(info->auth_id), form->auth_id);
    if (form->banner) copy_cstr(info->banner, sizeof(info->banner), form->banner);
    if (form->message) copy_cstr(info->message, sizeof(info->message), form->message);
    if (form->error) copy_cstr(info->error, sizeof(info->error), form->error);

    for (struct oc_form_opt *opt = form->opts; opt && info->field_count < OC_SHIM_MAX_FORM_FIELDS; opt = opt->next) {
        oc_shim_auth_field *f = &info->fields[info->field_count++];
        if (opt->name) copy_cstr(f->name, sizeof(f->name), opt->name);
        if (opt->label) copy_cstr(f->label, sizeof(f->label), opt->label);
        f->is_ignored = (opt->flags & OC_FORM_OPT_IGNORE) ? 1 : 0;
        switch (opt->type) {
            case OC_FORM_OPT_TEXT: f->type = OC_SHIM_FIELD_TEXT; break;
            case OC_FORM_OPT_PASSWORD: f->type = OC_SHIM_FIELD_PASSWORD; break;
            case OC_FORM_OPT_TOKEN: f->type = OC_SHIM_FIELD_TOKEN; break;
            case OC_FORM_OPT_SELECT: {
                f->type = OC_SHIM_FIELD_SELECT;
                struct oc_form_opt_select *sel = (struct oc_form_opt_select *)opt;
                for (int c = 0; c < sel->nr_choices && c < OC_SHIM_MAX_SELECT_CHOICES; c++) {
                    if (sel->choices[c] && sel->choices[c]->name) {
                        copy_cstr(f->choices[f->choice_count++], sizeof(f->choices[0]), sel->choices[c]->name);
                    }
                }
                break;
            }
            case OC_FORM_OPT_SSO_TOKEN:
            case OC_FORM_OPT_SSO_USER:
                f->type = OC_SHIM_FIELD_SSO;
                break;
            default:
                f->type = OC_SHIM_FIELD_TEXT;
                f->is_ignored = 1;
                break;
        }
    }
    (void)oc_shim_classify_auth_form(info);
}

static int apply_challenge_response_to_form(
    struct oc_auth_form *form,
    const oc_shim_auth_form_info *info,
    const oc_shim_auth_challenge_response *resp
) {
    if (resp->outcome == OC_SHIM_CHALLENGE_NEWGROUP && form->authgroup_opt && resp->selected_auth_group[0] != '\0') {
        openconnect_set_option_value(&form->authgroup_opt->form, resp->selected_auth_group);
        return OC_FORM_RESULT_NEWGROUP;
    }
    for (struct oc_form_opt *opt = form->opts; opt; opt = opt->next) {
        if (!opt->name || (opt->flags & OC_FORM_OPT_IGNORE)) continue;
        int allowed = 0;
        for (int i = 0; i < info->field_count; i++) {
            if (!info->fields[i].is_ignored && _stricmp(info->fields[i].name, opt->name) == 0) {
                allowed = 1;
                break;
            }
        }
        if (!allowed) continue;
        for (int v = 0; v < resp->value_count && v < OC_SHIM_MAX_FORM_FIELDS; v++) {
            if (_stricmp(resp->values[v].name, opt->name) == 0) {
                openconnect_set_option_value(opt, resp->values[v].value);
                break;
            }
        }
    }
    return OC_FORM_RESULT_OK;
}

static int process_auth_form_cb(void *privdata, struct oc_auth_form *form) {
    oc_shim_session *sess = (oc_shim_session *)privdata;
    if (!sess || !form) return OC_FORM_RESULT_ERR;

    EnterCriticalSection(&sess->lock);
    if (sess->cancelled) {
        LeaveCriticalSection(&sess->lock);
        return OC_FORM_RESULT_CANCELLED;
    }

    /* Never route client certificate passphrases through interactive VPN auth forms. */
    if (form->auth_id &&
        (_stricmp(form->auth_id, "openconnect_pkcs12") == 0 ||
         _stricmp(form->auth_id, "openconnect_secondary_pkcs12") == 0 ||
         _stricmp(form->auth_id, "openconnect_pem") == 0)) {
        sess->cert_failed = 1;
        copy_cstr(sess->last_error, sizeof(sess->last_error), "Client certificate passphrase required");
        LeaveCriticalSection(&sess->lock);
        return OC_FORM_RESULT_CANCELLED;
    }

    if (form->authgroup_opt && sess->auth_group[0] != '\0' && !sess->authgroup_applied) {
        sess->authgroup_applied = 1;
        openconnect_set_option_value(&form->authgroup_opt->form, sess->auth_group);
        LeaveCriticalSection(&sess->lock);
        return OC_FORM_RESULT_NEWGROUP;
    }

    int seq = ++sess->form_sequence;
    oc_shim_auth_form_info info;
    build_form_info(form, seq, &info);

    int has_server_error = (form->error && form->error[0] != '\0');
    if (sess->password_change_submitted) {
        if (has_server_error || info.kind == OC_SHIM_FORM_KIND_PASSWORD_CHANGE) {
            sess->password_change_submitted = 0;
        } else {
            sess->password_changed_confirmed = 1;
            sess->password_change_submitted = 0;
        }
    }

    oc_shim_auth_challenge_fn challenge_fn = sess->auth_challenge_fn;
    void *challenge_ctx = sess->auth_challenge_ctx;

    /* Fast path for pre-supplied credentials / OTP when there is no error and form is not password-change/unsupported. */
    if (!has_server_error && (info.kind == OC_SHIM_FORM_KIND_CREDENTIALS || info.kind == OC_SHIM_FORM_KIND_OTP)) {
        int can_autofill = 1;
        int need_pw = 0, need_otp = 0;
        for (int i = 0; i < info.field_count; i++) {
            if (info.fields[i].is_ignored) continue;
            if (info.fields[i].role == OC_SHIM_ROLE_PASSWORD) {
                need_pw = 1;
                if (sess->vpn_password[0] == '\0' || sess->password_sent) can_autofill = 0;
            } else if (info.fields[i].role == OC_SHIM_ROLE_OTP) {
                need_otp = 1;
                if (sess->otp[0] == '\0' || sess->otp_sent) can_autofill = 0;
            }
        }
        if (can_autofill) {
            for (struct oc_form_opt *opt = form->opts; opt; opt = opt->next) {
                if (!opt->name || (opt->flags & OC_FORM_OPT_IGNORE)) continue;
                for (int i = 0; i < info.field_count; i++) {
                    if (info.fields[i].is_ignored || _stricmp(info.fields[i].name, opt->name) != 0) continue;
                    if (info.fields[i].role == OC_SHIM_ROLE_USERNAME && sess->username[0] != '\0') {
                        openconnect_set_option_value(opt, sess->username);
                    } else if (info.fields[i].role == OC_SHIM_ROLE_PASSWORD && need_pw) {
                        openconnect_set_option_value(opt, sess->vpn_password);
                    } else if (info.fields[i].role == OC_SHIM_ROLE_OTP && need_otp) {
                        openconnect_set_option_value(opt, sess->otp);
                    }
                    break;
                }
            }
            if (need_pw) sess->password_sent = 1;
            if (need_otp) sess->otp_sent = 1;
            LeaveCriticalSection(&sess->lock);
            return OC_FORM_RESULT_OK;
        }
    }

    if (challenge_fn != NULL) {
        LeaveCriticalSection(&sess->lock);
        oc_shim_auth_challenge_response resp;
        ZeroMemory(&resp, sizeof(resp));
        int cb_rc = challenge_fn(challenge_ctx, &info, &resp);
        EnterCriticalSection(&sess->lock);
        if (sess->cancelled || resp.outcome == OC_SHIM_CHALLENGE_CANCELLED) {
            oc_secure_zero(&resp, sizeof(resp));
            sess->cancelled = 1;
            LeaveCriticalSection(&sess->lock);
            return OC_FORM_RESULT_CANCELLED;
        }
        if (cb_rc != 0 || resp.outcome == OC_SHIM_CHALLENGE_TIMEOUT || resp.outcome == OC_SHIM_CHALLENGE_UNSUPPORTED) {
            oc_secure_zero(&resp, sizeof(resp));
            sess->auth_failed = 1;
            copy_cstr(sess->last_error, sizeof(sess->last_error),
                      info.kind == OC_SHIM_FORM_KIND_UNSUPPORTED
                          ? "Unsupported interactive authentication form"
                          : "Authentication challenge timed out");
            LeaveCriticalSection(&sess->lock);
            return OC_FORM_RESULT_CANCELLED;
        }
        int form_rc = apply_challenge_response_to_form(form, &info, &resp);
        oc_secure_zero(&resp, sizeof(resp));
        if (form_rc == OC_FORM_RESULT_OK && info.kind == OC_SHIM_FORM_KIND_PASSWORD_CHANGE) {
            sess->password_change_submitted = 1;
        }
        LeaveCriticalSection(&sess->lock);
        return form_rc;
    }

    /* Non-interactive fallback when no challenge handler is registered. */
    if (info.kind == OC_SHIM_FORM_KIND_OTP ||
        (has_server_error == 0 && sess->password_sent && !sess->otp_sent)) {
        sess->otp_needed = 1;
    } else {
        sess->auth_failed = 1;
    }
    if (has_server_error) {
        copy_cstr(sess->last_error, sizeof(sess->last_error), form->error);
    }
    LeaveCriticalSection(&sess->lock);
    return OC_FORM_RESULT_CANCELLED;
}

static void reconnected_cb(void *privdata) {
    oc_shim_session *sess = (oc_shim_session *)privdata;
    if (!sess) return;
    oc_shim_connect_result updated;
    ZeroMemory(&updated, sizeof(updated));
    updated.status = OC_SHIM_STATUS_OK;

    EnterCriticalSection(&sess->lock);
    oc_shim_reconnect_fn fn = sess->reconnect_fn;
    void *ctx = sess->reconnect_ctx;
    if (sess->vpninfo) {
        populate_ip_info(sess->vpninfo, &updated);
    }
    LeaveCriticalSection(&sess->lock);

    if (fn) fn(ctx, &updated);
}

static int get_private_cert_dir(char *buf, size_t buf_len) {
    PWSTR pdata = NULL;
    if (FAILED(SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_CREATE, NULL, &pdata)) || !pdata) {
        if (pdata) CoTaskMemFree(pdata);
        return -1;
    }
    wchar_t wdir[MAX_PATH];
    _snwprintf_s(wdir, _countof(wdir), _TRUNCATE, L"%s\\TunvireoVPN\\tmp", pdata);
    CoTaskMemFree(pdata);

    PSECURITY_DESCRIPTOR sd = NULL;
    (void)ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)", SDDL_REVISION_1, &sd, NULL
    );
    SECURITY_ATTRIBUTES sa = { sizeof(sa), sd, FALSE };
    (void)CreateDirectoryW(wdir, sd ? &sa : NULL);
    if (sd) LocalFree(sd);

    int needed = WideCharToMultiByte(CP_UTF8, 0, wdir, -1, buf, (int)buf_len, NULL, NULL);
    return needed > 0 ? 0 : -1;
}

static int write_temp_cert_file(const unsigned char *data, size_t len, wchar_t *out_wpath, size_t out_chars) {
    char dir_u8[MAX_PATH];
    if (get_private_cert_dir(dir_u8, sizeof(dir_u8)) != 0) return -1;
    wchar_t wdir[MAX_PATH];
    if (MultiByteToWideChar(CP_UTF8, 0, dir_u8, -1, wdir, _countof(wdir)) <= 0) return -1;

    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;

    _snwprintf_s(out_wpath, out_chars, _TRUNCATE, L"%s\\ocvpn-cert-pid%lu-t%llu.tmp",
                 wdir, (unsigned long)GetCurrentProcessId(), (unsigned long long)uli.QuadPart);

    PSECURITY_DESCRIPTOR sd = NULL;
    (void)ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd, NULL
    );
    SECURITY_ATTRIBUTES sa = { sizeof(sa), sd, FALSE };
    HANDLE h = CreateFileW(
        out_wpath, GENERIC_WRITE, 0, sd ? &sa : NULL,
        CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_OPEN_REPARSE_POINT, NULL
    );
    if (sd) LocalFree(sd);
    if (h == INVALID_HANDLE_VALUE) return -1;

    size_t written = 0;
    while (written < len) {
        DWORD chunk = (DWORD)((len - written > 65536) ? 65536 : (len - written));
        DWORD put = 0;
        if (!WriteFile(h, data + written, chunk, &put, NULL) || put == 0) {
            CloseHandle(h);
            DeleteFileW(out_wpath);
            return -1;
        }
        written += put;
    }
    FlushFileBuffers(h);
    CloseHandle(h);
    return 0;
}

static int secure_delete_temp_file(const wchar_t *wpath) {
    HANDLE h = CreateFileW(wpath, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER fsize;
        if (GetFileSizeEx(h, &fsize) && fsize.QuadPart > 0) {
            unsigned char zeros[4096];
            ZeroMemory(zeros, sizeof(zeros));
            SetFilePointer(h, 0, NULL, FILE_BEGIN);
            LONGLONG rem = fsize.QuadPart;
            while (rem > 0) {
                DWORD put = 0;
                DWORD n = (DWORD)(rem > (LONGLONG)sizeof(zeros) ? sizeof(zeros) : rem);
                if (!WriteFile(h, zeros, n, &put, NULL) || put == 0) break;
                rem -= put;
            }
            FlushFileBuffers(h);
        }
        CloseHandle(h);
    }
    return DeleteFileW(wpath) ? 0 : -1;
}

const char *oc_shim_library_version(void) {
    return openconnect_get_version();
}

int oc_shim_classify_connect_error(
    int lib_ret,
    int cancelled,
    int otp_needed,
    int cert_failed,
    int auth_failed
) {
    if (cancelled) return OC_SHIM_STATUS_CANCELLED;
    if (otp_needed) return OC_SHIM_STATUS_OTP_REQUIRED;
    if (cert_failed) return OC_SHIM_STATUS_CERT_ERROR;
    if (auth_failed || lib_ret == -EACCES) return OC_SHIM_STATUS_AUTH_FAILED;
    if (lib_ret == 0) return OC_SHIM_STATUS_OK;
    if (lib_ret == -ETIMEDOUT || lib_ret == -ECONNREFUSED || lib_ret == -ENETUNREACH ||
        lib_ret == -EHOSTUNREACH || lib_ret == -ECONNRESET || lib_ret == -EPIPE ||
        lib_ret == -ENOTCONN || lib_ret == -WSAETIMEDOUT ||
        lib_ret == -WSAECONNREFUSED || lib_ret == -WSAENETUNREACH || lib_ret == -WSAECONNRESET) {
        return OC_SHIM_STATUS_NETWORK_ERROR;
    }
    return OC_SHIM_STATUS_OTHER;
}

oc_shim_session *oc_shim_create(oc_shim_log_fn log_fn, void *log_ctx) {
    InitOnceExecuteOnce(&g_ssl_init_once, init_ssl_cb, NULL, NULL);
    if (g_ssl_init_result != 0) return NULL;

    oc_shim_session *sess = (oc_shim_session *)calloc(1, sizeof(oc_shim_session));
    if (!sess) return NULL;
    InitializeCriticalSection(&sess->lock);
    sess->cmd_fd = INVALID_SOCKET;
    sess->log_fn = log_fn;
    sess->log_ctx = log_ctx;

    sess->vpninfo = openconnect_vpninfo_new(
        "TunvireoVPN-Windows/1.0",
        validate_peer_cert_cb,
        write_new_config_cb,
        process_auth_form_cb,
        progress_cb,
        sess
    );
    if (!sess->vpninfo) {
        DeleteCriticalSection(&sess->lock);
        free(sess);
        return NULL;
    }

    sess->cmd_fd = openconnect_setup_cmd_pipe(sess->vpninfo);
    if (sess->cmd_fd == INVALID_SOCKET) {
        int wsa_err = WSAGetLastError();
        shim_log(sess, PRG_ERR, "openconnect_setup_cmd_pipe failed (WSA error %d)", wsa_err);
        openconnect_vpninfo_free(sess->vpninfo);
        sess->vpninfo = NULL;
        DeleteCriticalSection(&sess->lock);
        free(sess);
        return NULL;
    }
    openconnect_set_reconnected_handler(sess->vpninfo, reconnected_cb);
    return sess;
}

void oc_shim_set_reconnect_handler(
    oc_shim_session *session,
    oc_shim_reconnect_fn fn,
    void *ctx
) {
    if (!session) return;
    EnterCriticalSection(&session->lock);
    session->reconnect_fn = fn;
    session->reconnect_ctx = ctx;
    LeaveCriticalSection(&session->lock);
}

void oc_shim_set_auth_challenge_handler(
    oc_shim_session *session,
    oc_shim_auth_challenge_fn fn,
    void *ctx
) {
    if (!session) return;
    EnterCriticalSection(&session->lock);
    session->auth_challenge_fn = fn;
    session->auth_challenge_ctx = ctx;
    LeaveCriticalSection(&session->lock);
}

int oc_shim_connect(
    oc_shim_session *session,
    const oc_shim_config *config,
    oc_shim_connect_result *out_result
) {
    if (!session || !config || !out_result) return OC_SHIM_STATUS_VALIDATION;
    ZeroMemory(out_result, sizeof(*out_result));

    /* Never accept user-supplied raw cert paths in privileged helper */
    if (config->cert_path && config->cert_path[0] != '\0') {
        out_result->status = OC_SHIM_STATUS_CERT_ERROR;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Raw cert_path is forbidden");
        return OC_SHIM_STATUS_CERT_ERROR;
    }
    if (config->cert_data_len > OC_SHIM_MAX_CERT_BYTES) {
        out_result->status = OC_SHIM_STATUS_CERT_ERROR;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Certificate exceeds 512 KiB limit");
        return OC_SHIM_STATUS_CERT_ERROR;
    }
    if (!validate_bounded_cstr(config->username, OC_SHIM_MAX_USERNAME_BYTES) ||
        !validate_bounded_cstr(config->auth_group, OC_SHIM_MAX_GROUP_BYTES) ||
        !validate_bounded_cstr(config->vpn_password, OC_SHIM_MAX_PASSWORD_BYTES) ||
        !validate_bounded_cstr(config->cert_password, OC_SHIM_MAX_PASSWORD_BYTES) ||
        !validate_bounded_cstr(config->otp, OC_SHIM_MAX_OTP_BYTES)) {
        out_result->status = OC_SHIM_STATUS_VALIDATION;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Credential field exceeds UTF-8 byte limit");
        return OC_SHIM_STATUS_VALIDATION;
    }
    if (!config->server_url || config->server_url[0] == '\0') {
        out_result->status = OC_SHIM_STATUS_VALIDATION;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Server URL is empty");
        return OC_SHIM_STATUS_VALIDATION;
    }

    EnterCriticalSection(&session->lock);
    copy_cstr(session->username, sizeof(session->username), config->username);
    copy_cstr(session->vpn_password, sizeof(session->vpn_password), config->vpn_password);
    copy_cstr(session->auth_group, sizeof(session->auth_group), config->auth_group);
    copy_cstr(session->otp, sizeof(session->otp), config->otp);
    session->authgroup_applied = 0;
    session->password_sent = 0;
    session->otp_sent = 0;
    session->otp_needed = 0;
    session->cert_failed = 0;
    session->auth_failed = 0;
    session->form_sequence = 0;
    session->password_change_submitted = 0;
    session->password_changed_confirmed = 0;
    session->last_error[0] = '\0';
    LeaveCriticalSection(&session->lock);

    if (config->protocol_name && config->protocol_name[0] != '\0') {
        if (openconnect_set_protocol(session->vpninfo, config->protocol_name) != 0) {
            out_result->status = OC_SHIM_STATUS_VALIDATION;
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Unsupported VPN protocol");
            return OC_SHIM_STATUS_VALIDATION;
        }
    }

    wchar_t temp_cert_w[MAX_PATH] = {0};
    int have_temp_cert = 0;
    int using_system_cert = 0;
    if (config->system_cert_uri && config->system_cert_uri[0] != '\0') {
        char key_uri[192];
        if (!parse_valid_win_system_cert_uri(config->system_cert_uri, key_uri)) {
            out_result->status = OC_SHIM_STATUS_VALIDATION;
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Invalid system certificate URI");
            return OC_SHIM_STATUS_VALIDATION;
        }
        using_system_cert = 1;
        openconnect_set_system_trust(session->vpninfo, 1);
        openconnect_set_client_cert(session->vpninfo, config->system_cert_uri, key_uri);
    } else if (config->cert_data && config->cert_data_len > 0) {
        if (write_temp_cert_file(config->cert_data, config->cert_data_len, temp_cert_w, _countof(temp_cert_w)) != 0) {
            out_result->status = OC_SHIM_STATUS_CERT_ERROR;
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Failed to stage client certificate");
            return OC_SHIM_STATUS_CERT_ERROR;
        }
        have_temp_cert = 1;
        char cert_path_u8[MAX_PATH * 3];
        if (WideCharToMultiByte(CP_UTF8, 0, temp_cert_w, -1, cert_path_u8, sizeof(cert_path_u8), NULL, NULL) <= 0) {
            if (secure_delete_temp_file(temp_cert_w) != 0) out_result->cert_cleanup_failed = 1;
            out_result->status = OC_SHIM_STATUS_CERT_ERROR;
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Failed to encode temp certificate path");
            return OC_SHIM_STATUS_CERT_ERROR;
        }
        openconnect_set_client_cert(session->vpninfo, cert_path_u8, NULL);
        if (config->cert_password && config->cert_password[0] != '\0') {
            openconnect_set_key_password(session->vpninfo, config->cert_password);
        }
    }

    if (openconnect_parse_url(session->vpninfo, config->server_url) != 0) {
        if (have_temp_cert && secure_delete_temp_file(temp_cert_w) != 0) out_result->cert_cleanup_failed = 1;
        out_result->status = OC_SHIM_STATUS_VALIDATION;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Invalid server URL");
        return OC_SHIM_STATUS_VALIDATION;
    }

    if (config->mtu > 0) {
        openconnect_set_reqmtu(session->vpninfo, config->mtu);
    }

    /* Impersonate user ONLY for CurrentUser\My TLS authentication; always revert before TUN setup. */
    int impersonated = 0;
    if (using_system_cert && !config->cert_store_local_machine) {
        if (config->impersonation_token == NULL) {
            out_result->status = OC_SHIM_STATUS_CERT_ERROR;
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg),
                      "Missing client impersonation token for CurrentUser\\My certificate store");
            return OC_SHIM_STATUS_CERT_ERROR;
        }
        (void)RegDisablePredefinedCache();
        if (SetThreadToken(NULL, (HANDLE)config->impersonation_token)) {
            impersonated = 1;
        } else {
            DWORD win_err = GetLastError();
            out_result->status = OC_SHIM_STATUS_CERT_ERROR;
            snprintf(out_result->error_msg, sizeof(out_result->error_msg),
                     "Failed to impersonate user for system certificate store (win32=%lu)",
                     (unsigned long)win_err);
            return OC_SHIM_STATUS_CERT_ERROR;
        }
    }

    int ret = openconnect_obtain_cookie(session->vpninfo);
    if (ret == 0) {
        EnterCriticalSection(&session->lock);
        if (session->password_change_submitted) {
            session->password_changed_confirmed = 1;
            session->password_change_submitted = 0;
        }
        LeaveCriticalSection(&session->lock);
        ret = openconnect_make_cstp_connection(session->vpninfo);
    }
    if (impersonated) {
        if (!SetThreadToken(NULL, NULL) && !RevertToSelf()) {
            out_result->status = OC_SHIM_STATUS_CERT_ERROR;
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Failed to restore service security context");
            return OC_SHIM_STATUS_CERT_ERROR;
        }
        impersonated = 0;
    }
    if (ret == 0) {
        /* Never invoke vpnc-script on Windows; IP, routes, and DNS are applied natively via IP Helper / NRPT. */
        ret = openconnect_setup_tun_device(session->vpninfo, NULL, NULL);
        if (ret == 0) {
            session->tun_opened = 1;
            populate_ip_info(session->vpninfo, out_result);
        }
    }

    if (have_temp_cert) {
        if (secure_delete_temp_file(temp_cert_w) != 0) {
            out_result->cert_cleanup_failed = 1;
        }
    }

    EnterCriticalSection(&session->lock);
    oc_secure_zero(session->vpn_password, sizeof(session->vpn_password));
    oc_secure_zero(session->otp, sizeof(session->otp));
    if (using_system_cert && ret != 0 && !session->cancelled && !session->otp_needed && !session->auth_failed) {
        if (cstr_contains_ci(session->last_error, "Loading certificate failed") ||
            cstr_contains_ci(session->last_error, "Failed to open") ||
            cstr_contains_ci(session->last_error, "certificate")) {
            session->cert_failed = 1;
        }
    }
    int status = oc_shim_classify_connect_error(
        ret, session->cancelled, session->otp_needed, session->cert_failed, session->auth_failed
    );
    out_result->status = status;
    out_result->password_changed_confirmed = session->password_changed_confirmed;
    if (status != OC_SHIM_STATUS_OK && out_result->error_msg[0] == '\0') {
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg),
                  session->last_error[0] ? session->last_error : "libopenconnect connection failed");
    }
    session->last_status = status;
    LeaveCriticalSection(&session->lock);

    return status;
}

int oc_shim_run_mainloop(oc_shim_session *session) {
    if (!session || !session->vpninfo) return -1;
    EnterCriticalSection(&session->lock);
    session->mainloop_entered = 1;
    LeaveCriticalSection(&session->lock);
    int rc = openconnect_mainloop(session->vpninfo, 30, 10);
    shim_log(session, PRG_INFO, "openconnect_mainloop exited: %d", rc);
    return rc;
}

int oc_shim_cancel(oc_shim_session *session) {
    if (!session) return -1;
    SOCKET fd = INVALID_SOCKET;
    EnterCriticalSection(&session->lock);
    session->cancelled = 1;
    fd = session->cmd_fd;
    LeaveCriticalSection(&session->lock);
    if (fd != INVALID_SOCKET) {
        char cmd = OC_CMD_CANCEL;
        int sent = send(fd, &cmd, 1, 0);
        return (sent == 1) ? 0 : -1;
    }
    return 0;
}

void oc_shim_destroy(oc_shim_session *session) {
    if (!session) return;
    EnterCriticalSection(&session->lock);
    session->cancelled = 1;
    session->cmd_fd = INVALID_SOCKET;
    oc_secure_zero(session->vpn_password, sizeof(session->vpn_password));
    oc_secure_zero(session->otp, sizeof(session->otp));
    oc_secure_zero(session->username, sizeof(session->username));
    oc_secure_zero(session->auth_group, sizeof(session->auth_group));
    session->reconnect_fn = NULL;
    session->reconnect_ctx = NULL;
    session->auth_challenge_fn = NULL;
    session->auth_challenge_ctx = NULL;
    LeaveCriticalSection(&session->lock);

    if (session->vpninfo) {
        openconnect_vpninfo_free(session->vpninfo);
        session->vpninfo = NULL;
    }
    DeleteCriticalSection(&session->lock);
    free(session);
}

int oc_shim_cleanup_stale_certs_in_dir_ex(const char *dir_path, oc_shim_cleanup_report *out_report) {
    if (out_report) ZeroMemory(out_report, sizeof(*out_report));
    if (!dir_path || dir_path[0] == '\0') return 0;

    wchar_t wdir[MAX_PATH];
    if (MultiByteToWideChar(CP_UTF8, 0, dir_path, -1, wdir, _countof(wdir)) <= 0) return -1;
    wchar_t pattern[MAX_PATH + 8];
    _snwprintf_s(pattern, _countof(pattern), _TRUNCATE, L"%s\\ocvpn-cert-pid*", wdir);

    WIN32_FIND_DATAW fd;
    HANDLE hfind = FindFirstFileW(pattern, &fd);
    if (hfind == INVALID_HANDLE_VALUE) return 0;

    int removed = 0, failed = 0, deferred = 0;
    DWORD last_err = 0;
    DWORD self_pid = GetCurrentProcessId();

    do {
        if (fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) {
            continue;
        }
        unsigned long fpid = 0;
        if (swscanf_s(fd.cFileName, L"ocvpn-cert-pid%lu-", &fpid) != 1) {
            continue;
        }
        if ((DWORD)fpid == self_pid) {
            /* Check optional epoch timestamp `t<unix_seconds>-` for PID reuse protection */
            const wchar_t *tpos = wcsstr(fd.cFileName, L"-t");
            unsigned long long file_ts = 0;
            if (tpos && swscanf_s(tpos + 2, L"%llu-", &file_ts) == 1 && file_ts > 0) {
                FILETIME create_ft, exit_ft, kernel_ft, user_ft;
                if (GetProcessTimes(GetCurrentProcess(), &create_ft, &exit_ft, &kernel_ft, &user_ft)) {
                    ULARGE_INTEGER uli;
                    uli.LowPart = create_ft.dwLowDateTime;
                    uli.HighPart = create_ft.dwHighDateTime;
                    /* Convert Windows FILETIME (100ns since 1601) to Unix seconds */
                    const unsigned long long EPOCH_DIFF = 11644473600ULL;
                    unsigned long long proc_start_unix = (uli.QuadPart / 10000000ULL);
                    if (proc_start_unix > EPOCH_DIFF) {
                        proc_start_unix -= EPOCH_DIFF;
                        if (file_ts + 5 < proc_start_unix) {
                            /* File predates current process start -> reused PID, safe to remove */
                            wchar_t full[MAX_PATH * 2];
                            _snwprintf_s(full, _countof(full), _TRUNCATE, L"%s\\%s", wdir, fd.cFileName);
                            if (secure_delete_temp_file(full) == 0) {
                                removed++;
                            } else {
                                failed++;
                                last_err = GetLastError();
                            }
                            continue;
                        }
                    }
                }
            }
            deferred++;
            continue;
        }
        HANDLE ph = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)fpid);
        if (ph) {
            DWORD exit_code = 0;
            BOOL still_active = GetExitCodeProcess(ph, &exit_code) && exit_code == STILL_ACTIVE;
            CloseHandle(ph);
            if (still_active) {
                deferred++;
                continue;
            }
        }
        wchar_t full[MAX_PATH * 2];
        _snwprintf_s(full, _countof(full), _TRUNCATE, L"%s\\%s", wdir, fd.cFileName);
        if (secure_delete_temp_file(full) == 0) {
            removed++;
        } else {
            failed++;
            last_err = GetLastError();
        }
    } while (FindNextFileW(hfind, &fd));

    FindClose(hfind);
    if (out_report) {
        out_report->removed_count = removed;
        out_report->failed_count = failed;
        out_report->deferred_count = deferred;
        out_report->last_errno = (int)last_err;
    }
    return failed > 0 ? -1 : removed;
}

int oc_shim_cleanup_stale_certs_ex(oc_shim_cleanup_report *out_report) {
    char dir[MAX_PATH];
    if (get_private_cert_dir(dir, sizeof(dir)) != 0) return 0;
    return oc_shim_cleanup_stale_certs_in_dir_ex(dir, out_report);
}

int oc_shim_cleanup_stale_certs_in_dir(const char *dir_path) {
    oc_shim_cleanup_report report;
    int rc = oc_shim_cleanup_stale_certs_in_dir_ex(dir_path, &report);
    return (rc < 0) ? rc : report.removed_count;
}

int oc_shim_cleanup_stale_certs(void) {
    return oc_shim_cleanup_stale_certs_ex(NULL);
}

void oc_shim_set_ext_sign_handler(
    oc_shim_session *session,
    oc_shim_ext_sign_fn fn,
    void *ctx
) {
    (void)session;
    (void)fn;
    (void)ctx;
}

#endif /* _WIN32 */
