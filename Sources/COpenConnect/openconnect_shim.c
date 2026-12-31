#ifndef _WIN32
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#define __STDC_WANT_LIB_EXT1__ 1

#include "openconnect_shim.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#if defined(__APPLE__)
#include <libproc.h>
#endif
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <openconnect.h>
#if defined(__linux__)
#include <gnutls/gnutls.h>
#include <gnutls/pkcs12.h>
#elif defined(__APPLE__)
#include <gnutls/gnutls.h>
#include <gnutls/abstract.h>
#include <gnutls/x509.h>
#include <gnutls/urls.h>
#include <sys/socket.h>
#endif

#if defined(__APPLE__)
struct mac_extkey_entry;
#endif

struct oc_shim_session {
    struct openconnect_info *vpninfo;
    int cmd_fd;
    oc_shim_log_fn log_fn;
    void *log_ctx;
    oc_shim_reconnect_fn reconnect_fn;
    void *reconnect_ctx;
    oc_shim_auth_challenge_fn auth_challenge_fn;
    void *auth_challenge_ctx;
    oc_shim_ext_sign_fn ext_sign_fn;
    void *ext_sign_ctx;
#if defined(__APPLE__)
    struct mac_extkey_entry *extkey_entry;
    char public_cert_temp_path[PATH_MAX];
#endif

    pthread_mutex_t lock;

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

static pthread_once_t g_ssl_init_once = PTHREAD_ONCE_INIT;
static int g_ssl_init_result = 0;

#if defined(__APPLE__)
static int register_mac_keychain_custom_url(void);
#endif

static void init_ssl_once(void) {
    g_ssl_init_result = openconnect_init_ssl();
#if defined(__APPLE__)
    if (g_ssl_init_result == 0) {
        (void)register_mac_keychain_custom_url();
    }
#endif
}

static void oc_secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }
#if defined(__APPLE__) || defined(__STDC_LIB_EXT1__)
    (void)memset_s(ptr, len, 0, len);
#elif defined(__linux__)
    explicit_bzero(ptr, len);
#else
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
#endif
}

static void copy_cstr(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t len = strnlen(src, dst_size - 1);
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/* AUD-11: Strict bounded copy rejecting inputs that would be truncated. */
static int copy_cstr_strict(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0) {
        return -EINVAL;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return 0;
    }
    size_t len = strnlen(src, dst_size);
    if (len >= dst_size) {
        dst[0] = '\0';
        return -EOVERFLOW;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
    return 0;
}

static void append_cstr(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0 || src == NULL) {
        return;
    }
    size_t cur = strnlen(dst, dst_size - 1);
    if (cur >= dst_size - 1) {
        return;
    }
    size_t rem = (dst_size - 1) - cur;
    size_t src_len = strnlen(src, rem);
    memcpy(dst + cur, src, src_len);
    dst[cur + src_len] = '\0';
}

static int str_contains_ci(const char *haystack, const char *needle) {
    if (haystack == NULL || needle == NULL || needle[0] == '\0') {
        return 0;
    }
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p != '\0'; p++) {
        if (strncasecmp(p, needle, nlen) == 0) {
            return 1;
        }
    }
    return 0;
}

static void set_error_locked(oc_shim_session *sess, int status, const char *msg) {
    if (sess->last_status == OC_SHIM_STATUS_OK || sess->last_status == OC_SHIM_STATUS_OTHER) {
        sess->last_status = status;
    }
    if (msg != NULL && msg[0] != '\0') {
        copy_cstr(sess->last_error, sizeof(sess->last_error), msg);
    }
}

static void emit_log(oc_shim_session *sess, int level, const char *msg) {
    if (sess != NULL && sess->log_fn != NULL && msg != NULL && msg[0] != '\0') {
        sess->log_fn(sess->log_ctx, level, msg);
    }
}

static int is_otp_prompt(const struct oc_form_opt *opt) {
    if (opt == NULL) {
        return 0;
    }
    if (opt->type == OC_FORM_OPT_TOKEN) {
        return 1;
    }
    const char *name = opt->name ? opt->name : "";
    const char *label = opt->label ? opt->label : "";
    return str_contains_ci(name, "otp") ||
           str_contains_ci(name, "token") ||
           str_contains_ci(name, "answer") ||
           str_contains_ci(name, "passcode") ||
           str_contains_ci(name, "second") ||
           str_contains_ci(label, "otp") ||
           str_contains_ci(label, "token") ||
           str_contains_ci(label, "passcode") ||
           str_contains_ci(label, "2fa") ||
           str_contains_ci(label, "mfa") ||
           str_contains_ci(label, "verification") ||
           str_contains_ci(label, "code");
}

static int cb_validate_peer_cert(void *privdata, const char *reason) {
    oc_shim_session *sess = (oc_shim_session *)privdata;
    if (sess == NULL) {
        return 1;
    }
    const char *msg = (reason && reason[0] != '\0')
        ? reason
        : "Сертификат сервера не прошёл проверку доверия";
    pthread_mutex_lock(&sess->lock);
    sess->cert_failed = 1;
    set_error_locked(sess, OC_SHIM_STATUS_CERT_ERROR, msg);
    pthread_mutex_unlock(&sess->lock);

    emit_log(sess, PRG_ERR, msg);
    return 1;
}

static int cb_write_new_config(void *privdata, const char *buf, int buflen) {
    (void)privdata;
    (void)buf;
    (void)buflen;
    return 0;
}

static int is_canonical_name_posix(const char *name, const char *const *candidates, size_t count) {
    if (name == NULL || name[0] == '\0') return 0;
    for (size_t i = 0; i < count; i++) {
        if (strcasecmp(name, candidates[i]) == 0) return 1;
    }
    return 0;
}

int oc_shim_classify_auth_form(oc_shim_auth_form_info *form) {
    if (form == NULL) return OC_SHIM_FORM_KIND_UNSUPPORTED;
    static const char *const k_user_names[] = { "username", "user" };
    static const char *const k_otp_names[] = { "secondary_password", "otp", "token", "answer", "passcode" };
    static const char *const k_new_pw_names[] = { "new_password", "newpassword", "new_pass", "password_new" };
    static const char *const k_confirm_pw_names[] = { "confirm_password", "confirmpassword", "verify_password", "password_confirm", "password2" };
    static const char *const k_curr_pw_names[] = { "current_password", "old_password", "oldpassword", "password" };

    if (form->auth_id[0] != '\0' &&
        (str_contains_ci(form->auth_id, "saml") ||
         str_contains_ci(form->auth_id, "sso") ||
         str_contains_ci(form->auth_id, "webauth"))) {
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
            if (is_canonical_name_posix(f->name, k_otp_names, sizeof(k_otp_names) / sizeof(k_otp_names[0]))) {
                f->role = OC_SHIM_ROLE_OTP;
                has_otp = 1;
                has_actionable = 1;
            } else if (is_canonical_name_posix(f->name, k_user_names, sizeof(k_user_names) / sizeof(k_user_names[0]))) {
                f->role = OC_SHIM_ROLE_USERNAME;
                has_user = 1;
                has_actionable = 1;
            }
            continue;
        }
        if (f->type == OC_SHIM_FIELD_PASSWORD) {
            if (is_canonical_name_posix(f->name, k_otp_names, sizeof(k_otp_names) / sizeof(k_otp_names[0]))) {
                f->role = OC_SHIM_ROLE_OTP;
                has_otp = 1;
                has_actionable = 1;
            } else {
                pw_indices[pw_count++] = i;
                has_actionable = 1;
                if (is_canonical_name_posix(f->name, k_new_pw_names, sizeof(k_new_pw_names) / sizeof(k_new_pw_names[0]))) has_new_name = 1;
                if (is_canonical_name_posix(f->name, k_confirm_pw_names, sizeof(k_confirm_pw_names) / sizeof(k_confirm_pw_names[0]))) has_confirm_name = 1;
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
            if (curr_idx < 0 && is_canonical_name_posix(nm, k_curr_pw_names, sizeof(k_curr_pw_names) / sizeof(k_curr_pw_names[0]))) curr_idx = idx;
            else if (new_idx < 0 && is_canonical_name_posix(nm, k_new_pw_names, sizeof(k_new_pw_names) / sizeof(k_new_pw_names[0]))) new_idx = idx;
            else if (conf_idx < 0 && is_canonical_name_posix(nm, k_confirm_pw_names, sizeof(k_confirm_pw_names) / sizeof(k_confirm_pw_names[0]))) conf_idx = idx;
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
            if (is_canonical_name_posix(form->fields[idx].name, k_new_pw_names, sizeof(k_new_pw_names) / sizeof(k_new_pw_names[0]))) {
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

static void build_form_info_posix(const struct oc_auth_form *form, int seq, oc_shim_auth_form_info *info) {
    memset(info, 0, sizeof(*info));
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
#ifdef OC_FORM_OPT_SSO_TOKEN
            case OC_FORM_OPT_SSO_TOKEN:
            case OC_FORM_OPT_SSO_USER:
                f->type = OC_SHIM_FIELD_SSO;
                break;
#endif
            default:
                f->type = OC_SHIM_FIELD_TEXT;
                f->is_ignored = 1;
                break;
        }
    }
    (void)oc_shim_classify_auth_form(info);
}

static int apply_challenge_response_posix(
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
            if (!info->fields[i].is_ignored && strcasecmp(info->fields[i].name, opt->name) == 0) {
                allowed = 1;
                break;
            }
        }
        if (!allowed) continue;
        for (int v = 0; v < resp->value_count && v < OC_SHIM_MAX_FORM_FIELDS; v++) {
            if (strcasecmp(resp->values[v].name, opt->name) == 0) {
                openconnect_set_option_value(opt, resp->values[v].value);
                break;
            }
        }
    }
    return OC_FORM_RESULT_OK;
}

static int cb_process_auth_form(void *privdata, struct oc_auth_form *form) {
    oc_shim_session *sess = (oc_shim_session *)privdata;
    if (sess == NULL || form == NULL) {
        return OC_FORM_RESULT_CANCELLED;
    }

    pthread_mutex_lock(&sess->lock);
    if (sess->cancelled) {
        set_error_locked(sess, OC_SHIM_STATUS_CANCELLED, "Подключение отменено пользователем");
        pthread_mutex_unlock(&sess->lock);
        return OC_FORM_RESULT_CANCELLED;
    }

    /* The key password was supplied via openconnect_set_key_password.
     * A passphrase retry means it was missing or rejected. Never substitute VPN/OTP secrets. */
    if (form->auth_id != NULL &&
        (!strcmp(form->auth_id, "openconnect_pkcs12") ||
         !strcmp(form->auth_id, "openconnect_secondary_pkcs12") ||
         !strcmp(form->auth_id, "openconnect_pem"))) {
        sess->cert_failed = 1;
        set_error_locked(sess, OC_SHIM_STATUS_CERT_ERROR, "Требуется правильный пароль клиентского сертификата (PKCS#12/PEM)");
        pthread_mutex_unlock(&sess->lock);
        return OC_FORM_RESULT_CANCELLED;
    }

    if (form->authgroup_opt != NULL && sess->auth_group[0] != '\0' && !sess->authgroup_applied) {
        int target_idx = -1;
        for (int i = 0; i < form->authgroup_opt->nr_choices; i++) {
            struct oc_choice *choice = form->authgroup_opt->choices[i];
            if (choice == NULL) continue;
            if ((choice->name && strcmp(choice->name, sess->auth_group) == 0) ||
                (choice->label && strcmp(choice->label, sess->auth_group) == 0)) {
                target_idx = i;
                break;
            }
        }
        if (target_idx >= 0) {
            sess->authgroup_applied = 1;
            if (target_idx != form->authgroup_selection) {
                const char *choice_name = form->authgroup_opt->choices[target_idx]->name;
                openconnect_set_option_value(&form->authgroup_opt->form, choice_name);
                pthread_mutex_unlock(&sess->lock);
                return OC_FORM_RESULT_NEWGROUP;
            }
        }
    }

    int seq = ++sess->form_sequence;
    oc_shim_auth_form_info info;
    build_form_info_posix(form, seq, &info);

    int has_server_error = (form->error != NULL && form->error[0] != '\0');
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
            int filled_any = 0;
            for (struct oc_form_opt *opt = form->opts; opt != NULL; opt = opt->next) {
                if (!opt->name || (opt->flags & OC_FORM_OPT_IGNORE)) continue;
                for (int i = 0; i < info.field_count; i++) {
                    if (info.fields[i].is_ignored || strcasecmp(info.fields[i].name, opt->name) != 0) continue;
                    if (info.fields[i].role == OC_SHIM_ROLE_USERNAME && sess->username[0] != '\0') {
                        openconnect_set_option_value(opt, sess->username);
                        filled_any = 1;
                    } else if (info.fields[i].role == OC_SHIM_ROLE_PASSWORD && need_pw) {
                        openconnect_set_option_value(opt, sess->vpn_password);
                        filled_any = 1;
                    } else if (info.fields[i].role == OC_SHIM_ROLE_OTP && need_otp) {
                        openconnect_set_option_value(opt, sess->otp);
                        filled_any = 1;
                    }
                    break;
                }
            }
            if (filled_any) {
                if (need_pw) sess->password_sent = 1;
                if (need_otp) sess->otp_sent = 1;
                pthread_mutex_unlock(&sess->lock);
                return OC_FORM_RESULT_OK;
            }
        }
    }

    if (challenge_fn != NULL) {
        pthread_mutex_unlock(&sess->lock);
        oc_shim_auth_challenge_response resp;
        memset(&resp, 0, sizeof(resp));
        int cb_rc = challenge_fn(challenge_ctx, &info, &resp);
        pthread_mutex_lock(&sess->lock);
        if (sess->cancelled || resp.outcome == OC_SHIM_CHALLENGE_CANCELLED) {
            oc_secure_zero(&resp, sizeof(resp));
            sess->cancelled = 1;
            set_error_locked(sess, OC_SHIM_STATUS_CANCELLED, "Подключение отменено пользователем");
            pthread_mutex_unlock(&sess->lock);
            return OC_FORM_RESULT_CANCELLED;
        }
        if (cb_rc != 0 || resp.outcome == OC_SHIM_CHALLENGE_TIMEOUT || resp.outcome == OC_SHIM_CHALLENGE_UNSUPPORTED) {
            oc_secure_zero(&resp, sizeof(resp));
            sess->auth_failed = 1;
            set_error_locked(
                sess,
                OC_SHIM_STATUS_AUTH_FAILED,
                info.kind == OC_SHIM_FORM_KIND_UNSUPPORTED
                    ? "Сервер запросил неподдерживаемую форму аутентификации"
                    : "Превышено время ожидания ввода учётных данных"
            );
            pthread_mutex_unlock(&sess->lock);
            return OC_FORM_RESULT_CANCELLED;
        }
        int form_rc = apply_challenge_response_posix(form, &info, &resp);
        oc_secure_zero(&resp, sizeof(resp));
        if (form_rc == OC_FORM_RESULT_OK && info.kind == OC_SHIM_FORM_KIND_PASSWORD_CHANGE) {
            sess->password_change_submitted = 1;
        }
        pthread_mutex_unlock(&sess->lock);
        return form_rc;
    }

    if (has_server_error) {
        sess->auth_failed = 1;
        set_error_locked(sess, OC_SHIM_STATUS_AUTH_FAILED, form->error);
        pthread_mutex_unlock(&sess->lock);
        return OC_FORM_RESULT_CANCELLED;
    }
    if (info.kind == OC_SHIM_FORM_KIND_OTP || (sess->password_sent && !sess->otp_sent)) {
        sess->otp_needed = 1;
        set_error_locked(sess, OC_SHIM_STATUS_OTP_REQUIRED, "Сервер запросил дополнительный ввод (OTP / 2FA)");
    } else {
        sess->auth_failed = 1;
        set_error_locked(sess, OC_SHIM_STATUS_AUTH_FAILED, "Требуется пароль VPN");
    }
    pthread_mutex_unlock(&sess->lock);
    return OC_FORM_RESULT_CANCELLED;
}

static void __attribute__((format(printf, 3, 4)))
cb_progress(void *privdata, int level, const char *fmt, ...) {
    oc_shim_session *sess = (oc_shim_session *)privdata;
    if (sess == NULL || fmt == NULL) {
        return;
    }

    char buf[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
        buf[--len] = '\0';
    }
    if (len == 0) {
        return;
    }

    if (level <= PRG_ERR) {
        pthread_mutex_lock(&sess->lock);
        if (str_contains_ci(buf, "pkcs#12") ||
            str_contains_ci(buf, "pkcs12") ||
            str_contains_ci(buf, "certificate") ||
            str_contains_ci(buf, "decrypt") ||
            str_contains_ci(buf, "private key") ||
            str_contains_ci(buf, "key password") ||
            str_contains_ci(buf, "pass phrase")) {
            sess->cert_failed = 1;
            /* The GnuTLS terminal summary follows the specific load/decrypt error. */
            if (strcmp(buf, "Loading certificate failed. Aborting.") != 0 ||
                sess->last_status != OC_SHIM_STATUS_CERT_ERROR || sess->last_error[0] == '\0') {
                set_error_locked(sess, OC_SHIM_STATUS_CERT_ERROR, buf);
            }
        } else if (str_contains_ci(buf, "authentication failed") ||
                   str_contains_ci(buf, "login failed")) {
            sess->auth_failed = 1;
            set_error_locked(sess, OC_SHIM_STATUS_AUTH_FAILED, buf);
        } else if (sess->last_error[0] == '\0') {
            copy_cstr(sess->last_error, sizeof(sess->last_error), buf);
        }
        pthread_mutex_unlock(&sess->lock);
    }

    emit_log(sess, level, buf);
}

/* NEW-09: Only treat explicitly confirmed transient socket/network errno codes as retryable. */
int oc_shim_classify_connect_error(
    int lib_ret,
    int cancelled,
    int otp_needed,
    int cert_failed,
    int auth_failed
) {
    if (cancelled) {
        return OC_SHIM_STATUS_CANCELLED;
    }
    if (otp_needed) {
        return OC_SHIM_STATUS_OTP_REQUIRED;
    }
    if (cert_failed) {
        return OC_SHIM_STATUS_CERT_ERROR;
    }
    if (auth_failed) {
        return OC_SHIM_STATUS_AUTH_FAILED;
    }
    if (lib_ret == -EACCES) {
        return OC_SHIM_STATUS_AUTH_FAILED;
    }
    switch (lib_ret) {
    case -ENETUNREACH:
    case -EHOSTUNREACH:
    case -ENETDOWN:
    case -ETIMEDOUT:
    case -ECONNREFUSED:
    case -ECONNRESET:
    case -ECONNABORTED:
    case -EPIPE:
    case -ENOTCONN:
    case -EAGAIN:
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
    case -EWOULDBLOCK:
#endif
        return OC_SHIM_STATUS_NETWORK_ERROR;
    default:
        return OC_SHIM_STATUS_OTHER;
    }
}

static void resolve_private_cert_dir(char *dir_path, size_t dir_path_size) {
    uid_t my_uid = geteuid();
#if defined(__linux__)
    const char *runtime_dir = getenv("RUNTIME_DIRECTORY");
    if (runtime_dir != NULL && runtime_dir[0] == '/') {
        copy_cstr(dir_path, dir_path_size, runtime_dir);
        return;
    }
    if (my_uid == 0) {
        copy_cstr(dir_path, dir_path_size, "/run/tunvireo-vpn-helper");
        return;
    }
#else
    if (my_uid == 0) {
        copy_cstr(dir_path, dir_path_size, "/var/run/tunvireo-vpn-helper");
        return;
    }
#endif
    const char *tmp = getenv("TMPDIR");
    if (tmp == NULL || tmp[0] == '\0') {
        tmp = "/tmp";
    }
    snprintf(dir_path, dir_path_size, "%s/ocvpn-helper-%u", tmp, (unsigned int)my_uid);
}

/* Anchor operations to a verified directory descriptor. Other users must not
 * be able to replace entries between opening a file and unlinking its name. */
static int open_private_cert_dir(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        return -err;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0022) != 0) {
        close(fd);
        return -EPERM;
    }
    return fd;
}

static int is_private_cert_file(const struct stat *st) {
    return S_ISREG(st->st_mode) && st->st_uid == geteuid() && st->st_nlink == 1;
}

/* Verify the actual opened file before writing. Hard links must never be wiped. */
static int secure_remove_file_at(int dir_fd, const char *name, size_t size_hint) {
    int fd = openat(dir_fd, name, O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return errno == ENOENT ? 0 : -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        return -err;
    }
    if (!is_private_cert_file(&st)) {
        close(fd);
        return -EPERM;
    }

    /* Unlink from the verified directory while the descriptor is still open. */
    if (unlinkat(dir_fd, name, 0) != 0 && errno != ENOENT) {
        int err = errno;
        close(fd);
        return -err;
    }

    unsigned char zeros[4096] = {0};
    size_t remaining = st.st_size > 0 ? (size_t)st.st_size : size_hint;
    int ret = 0;
    while (remaining > 0) {
        size_t chunk = remaining < sizeof(zeros) ? remaining : sizeof(zeros);
        ssize_t written = write(fd, zeros, chunk);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            ret = written == 0 ? -EIO : -errno;
            break;
        }
        remaining -= (size_t)written;
    }
    if (ftruncate(fd, 0) != 0 && ret == 0) {
        ret = -errno;
    }
    if (fsync(fd) != 0 && ret == 0) {
        ret = -errno;
    }
    close(fd);
    return ret;
}

static int secure_remove_file(char *path, size_t size_hint) {
    if (path == NULL || path[0] == '\0') {
        return 0;
    }
    char *name = strrchr(path, '/');
    if (name == NULL || name == path || name[1] == '\0') {
        path[0] = '\0';
        return -EINVAL;
    }
    *name++ = '\0';
    int dir_fd = open_private_cert_dir(path);
    int ret = dir_fd;
    if (dir_fd >= 0) {
        ret = secure_remove_file_at(dir_fd, name, size_hint);
        close(dir_fd);
    } else if (dir_fd == -ENOENT) {
        ret = 0;
    }
    path[0] = '\0';
    return ret;
}

static int get_proc_start_sec(pid_t pid, uint64_t *out_sec) {
    if (out_sec == NULL || pid <= 0) {
        return -1;
    }
#if defined(__APPLE__)
    struct proc_bsdinfo info;
    int n = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, (int)sizeof(info));
    if (n != (int)sizeof(info)) {
        return -1;
    }
    *out_sec = info.pbi_start_tvsec;
    return 0;
#elif defined(__linux__)
    char stat_path[64];
    snprintf(stat_path, sizeof(stat_path), "/proc/%d/stat", (int)pid);
    FILE *fp = fopen(stat_path, "r");
    if (fp == NULL) {
        return -1;
    }
    char buf[2048];
    size_t r = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    if (r == 0) {
        return -1;
    }
    buf[r] = '\0';
    char *rparen = strrchr(buf, ')');
    if (rparen == NULL || rparen[1] != ' ') {
        return -1;
    }
    /* Field 3 starts after ") "; field 22 is starttime (index 19 after state). */
    char *p = rparen + 2;
    unsigned long long starttime_ticks = 0;
    int field = 3;
    while (*p != '\0') {
        while (*p == ' ') p++;
        if (field == 22) {
            errno = 0;
            char *endp = NULL;
            starttime_ticks = strtoull(p, &endp, 10);
            if (errno != 0 || endp == p) {
                return -1;
            }
            break;
        }
        while (*p != '\0' && *p != ' ') p++;
        field++;
    }
    if (field != 22) {
        return -1;
    }
    FILE *sfp = fopen("/proc/stat", "r");
    if (sfp == NULL) {
        return -1;
    }
    char line[512];
    unsigned long long btime = 0;
    int found_btime = 0;
    while (fgets(line, sizeof(line), sfp) != NULL) {
        if (strncmp(line, "btime ", 6) == 0) {
            if (sscanf(line + 6, "%llu", &btime) == 1) {
                found_btime = 1;
            }
            break;
        }
    }
    fclose(sfp);
    long ticks_per_sec = sysconf(_SC_CLK_TCK);
    if (!found_btime || ticks_per_sec <= 0) {
        return -1;
    }
    *out_sec = (uint64_t)(btime + (starttime_ticks / (unsigned long long)ticks_per_sec));
    return 0;
#else
    return -1;
#endif
}

/* AUD-05 / REV-09: Cleans ONLY regular files matching ocvpn-cert-pid<pid>[-t<epoch>]-* owned by EUID
 * whose creating PID is dead or demonstrably reused (process start time newer than file timestamp). */
int oc_shim_cleanup_stale_certs_in_dir_ex(const char *dir_path, oc_shim_cleanup_report *out_report) {
    if (out_report != NULL) {
        memset(out_report, 0, sizeof(*out_report));
    }
    if (dir_path == NULL || dir_path[0] == '\0') {
        if (out_report != NULL) {
            out_report->failed_count = 1;
            out_report->last_errno = EINVAL;
        }
        return -EINVAL;
    }
    int dir_fd = open_private_cert_dir(dir_path);
    if (dir_fd < 0) {
        if (dir_fd == -ENOENT) {
            return 0;
        }
        if (out_report != NULL) {
            out_report->failed_count = 1;
            out_report->last_errno = -dir_fd;
        }
        return dir_fd;
    }
    DIR *dir = fdopendir(dir_fd);
    if (dir == NULL) {
        int err = errno;
        close(dir_fd);
        if (out_report != NULL) {
            out_report->failed_count = 1;
            out_report->last_errno = err;
        }
        return -err;
    }

    int removed = 0;
    int failed = 0;
    int deferred = 0;
    int last_err = 0;
    pid_t my_pid = getpid();
    uint64_t my_start = 0;
    int have_my_start = (get_proc_start_sec(my_pid, &my_start) == 0);
    const char *prefix = "ocvpn-cert-pid";
    size_t prefix_len = strlen(prefix);
    struct dirent *entry;

    while ((entry = readdir(dir)) != NULL) {
        const char *name = entry->d_name;
        if (strncmp(name, prefix, prefix_len) != 0) {
            continue;
        }
        char *endptr = NULL;
        errno = 0;
        long parsed_pid = strtol(name + prefix_len, &endptr, 10);
        if (errno != 0 || endptr == name + prefix_len || *endptr != '-' || parsed_pid <= 0 || parsed_pid > INT_MAX) {
            continue;
        }
        pid_t owner_pid = (pid_t)parsed_pid;

        int has_ts = 0;
        uint64_t file_ts = 0;
        const char *after_dash = endptr + 1;
        if (after_dash[0] == 't') {
            char *ts_end = NULL;
            errno = 0;
            unsigned long long parsed_ts = strtoull(after_dash + 1, &ts_end, 10);
            if (errno == 0 && ts_end != after_dash + 1 && *ts_end == '-') {
                has_ts = 1;
                file_ts = (uint64_t)parsed_ts;
            }
        }

        /* Filter entries before inspecting PID ownership; removal verifies the
         * opened descriptor independently of this directory entry. */
        struct stat st;
        if (fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            int err = errno;
            if (err != ENOENT) {
                failed++;
                last_err = err;
            }
            continue;
        }
        if (!is_private_cert_file(&st)) {
            continue;
        }

        int can_reclaim = 0;
        if (owner_pid == my_pid) {
            /* Reclaim only if timestamp strictly precedes this process's start (PID reuse after crash) */
            if (has_ts && have_my_start && file_ts < my_start) {
                can_reclaim = 1;
            } else {
                deferred++;
                continue;
            }
        } else {
            if (kill(owner_pid, 0) == -1 && errno == ESRCH) {
                can_reclaim = 1;
            } else if (has_ts) {
                uint64_t owner_start = 0;
                if (get_proc_start_sec(owner_pid, &owner_start) == 0 && owner_start > file_ts) {
                    can_reclaim = 1;
                }
            }
            if (!can_reclaim) {
                deferred++;
                continue;
            }
        }

        int rm_ret = secure_remove_file_at(dir_fd, name, 0);
        if (rm_ret == 0) {
            removed++;
        } else {
            failed++;
            last_err = -rm_ret;
        }
    }

    closedir(dir);
    if (out_report != NULL) {
        out_report->removed_count = removed;
        out_report->failed_count = failed;
        out_report->deferred_count = deferred;
        out_report->last_errno = last_err;
    }
    return failed == 0 ? removed : -(last_err > 0 ? last_err : EIO);
}

int oc_shim_cleanup_stale_certs_ex(oc_shim_cleanup_report *out_report) {
    char dir_path[PATH_MAX];
    resolve_private_cert_dir(dir_path, sizeof(dir_path));
    return oc_shim_cleanup_stale_certs_in_dir_ex(dir_path, out_report);
}

int oc_shim_cleanup_stale_certs_in_dir(const char *dir_path) {
    oc_shim_cleanup_report rep;
    return oc_shim_cleanup_stale_certs_in_dir_ex(dir_path, &rep);
}

int oc_shim_cleanup_stale_certs(void) {
    oc_shim_cleanup_report rep;
    return oc_shim_cleanup_stale_certs_ex(&rep);
}

/* NEW-05 / AUD-05 / REV-09: Materialize IPC-delivered certificate bytes into a private 0700 dir / 0600 file
 * tagged with creating PID and creation epoch so crashed/reused-PID remnants can be safely reclaimed. */
static int materialize_private_cert(
    const unsigned char *data,
    size_t len,
    char *out_path,
    size_t out_path_size,
    int *out_cleanup_failed
) {
    if (out_cleanup_failed != NULL) {
        *out_cleanup_failed = 0;
    }
    if (data == NULL || len == 0 || len > OC_SHIM_MAX_CERT_BYTES || out_path == NULL || out_path_size < 80) {
        return -EINVAL;
    }

    char dir_path[PATH_MAX];
    resolve_private_cert_dir(dir_path, sizeof(dir_path));
    if (mkdir(dir_path, 0700) != 0 && errno != EEXIST) {
        return -errno;
    }
    int dir_fd = open_private_cert_dir(dir_path);
    if (dir_fd < 0) {
        return dir_fd;
    }
    if (fchmod(dir_fd, 0700) != 0) {
        int err = errno;
        close(dir_fd);
        return -err;
    }

    unsigned long long now_sec = (unsigned long long)time(NULL);
    char name[96];
    int fd = -1;
    for (int attempt = 0; attempt < 10; attempt++) {
        unsigned long long random_suffix;
        arc4random_buf(&random_suffix, sizeof(random_suffix));
        snprintf(name, sizeof(name), "ocvpn-cert-pid%d-t%llu-%016llx",
                 (int)getpid(), now_sec, random_suffix);
        fd = openat(dir_fd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0 || errno != EEXIST) {
            break;
        }
    }
    if (fd < 0) {
        int err = errno;
        close(dir_fd);
        return -err;
    }
    int n = snprintf(out_path, out_path_size, "%s/%s", dir_path, name);
    if (n <= 0 || (size_t)n >= out_path_size) {
        close(fd);
        if (secure_remove_file_at(dir_fd, name, 0) != 0 && out_cleanup_failed != NULL) {
            *out_cleanup_failed = 1;
        }
        close(dir_fd);
        out_path[0] = '\0';
        return -ENAMETOOLONG;
    }

    if (fchmod(fd, 0600) != 0) {
        int err = errno;
        close(fd);
        if (secure_remove_file_at(dir_fd, name, 0) != 0 && out_cleanup_failed != NULL) {
            *out_cleanup_failed = 1;
        }
        close(dir_fd);
        out_path[0] = '\0';
        return -err;
    }

    size_t written_total = 0;
    while (written_total < len) {
        ssize_t w = write(fd, data + written_total, len - written_total);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) {
                continue;
            }
            int saved_err = w == 0 ? EIO : errno;
            close(fd);
            if (secure_remove_file_at(dir_fd, name, written_total) != 0 && out_cleanup_failed != NULL) {
                *out_cleanup_failed = 1;
            }
            close(dir_fd);
            out_path[0] = '\0';
            return -saved_err;
        }
        written_total += (size_t)w;
    }

    (void)fsync(fd);
    close(fd);
    close(dir_fd);
    return 0;
}

const char *oc_shim_library_version(void) {
    const char *v = openconnect_get_version();
    return v ? v : "";
}

oc_shim_session *oc_shim_create(oc_shim_log_fn log_fn, void *log_ctx) {
    pthread_once(&g_ssl_init_once, init_ssl_once);
    if (g_ssl_init_result != 0) {
        return NULL;
    }

    oc_shim_session *sess = (oc_shim_session *)calloc(1, sizeof(oc_shim_session));
    if (sess == NULL) {
        return NULL;
    }

    sess->cmd_fd = -1;
    sess->log_fn = log_fn;
    sess->log_ctx = log_ctx;
    sess->last_status = OC_SHIM_STATUS_OTHER;

    if (pthread_mutex_init(&sess->lock, NULL) != 0) {
        free(sess);
        return NULL;
    }

#if defined(__APPLE__)
    sess->vpninfo = openconnect_vpninfo_new(
        "Tunvireo VPN macOS Client",
        cb_validate_peer_cert,
        cb_write_new_config,
        cb_process_auth_form,
        cb_progress,
        sess
    );
#else
    sess->vpninfo = openconnect_vpninfo_new(
        "Tunvireo VPN Linux Client",
        cb_validate_peer_cert,
        cb_write_new_config,
        cb_process_auth_form,
        cb_progress,
        sess
    );
#endif
    if (sess->vpninfo == NULL) {
        pthread_mutex_destroy(&sess->lock);
        free(sess);
        return NULL;
    }

    openconnect_set_loglevel(sess->vpninfo, PRG_INFO);
    openconnect_set_system_trust(sess->vpninfo, 1);

    int cmd_fd = openconnect_setup_cmd_pipe(sess->vpninfo);
    if (cmd_fd >= 0) {
        sess->cmd_fd = cmd_fd;
    }

    return sess;
}

static void clear_session_secrets(oc_shim_session *sess) {
    if (sess == NULL) {
        return;
    }
    pthread_mutex_lock(&sess->lock);
    oc_secure_zero(sess->vpn_password, sizeof(sess->vpn_password));
    oc_secure_zero(sess->otp, sizeof(sess->otp));
    struct openconnect_info *vpninfo = sess->vpninfo;
    pthread_mutex_unlock(&sess->lock);

    if (vpninfo != NULL) {
        (void)openconnect_set_key_password(vpninfo, NULL);
    }
}

/* VPN-02: Returns 1 if any entry was truncated due to buffer capacity. */
static int append_split_list(char *dst, size_t dst_size, const struct oc_split_include *list) {
    int truncated = 0;
    for (const struct oc_split_include *inc = list; inc != NULL; inc = inc->next) {
        if (inc->route != NULL && inc->route[0] != '\0') {
            size_t cur_len = strlen(dst);
            size_t item_len = strlen(inc->route);
            size_t sep_len = (cur_len > 0) ? 1 : 0;
            if (cur_len + sep_len + item_len + 1 > dst_size) {
                truncated = 1;
                break;
            }
            if (sep_len > 0) {
                append_cstr(dst, dst_size, "\n");
            }
            append_cstr(dst, dst_size, inc->route);
        }
    }
    return truncated;
}

static void populate_ip_info(struct openconnect_info *vpninfo, oc_shim_connect_result *out_result);

#if defined(__linux__)
/* Ubuntu's libopenconnect uses GnuTLS. Validate recognized PKCS#12 containers
 * with the same backend before a network connection or temporary key file. */
static int validate_linux_pkcs12(const unsigned char *data, size_t len,
                                 const char *password, char *message, size_t message_size) {
    gnutls_datum_t input = { .data = (unsigned char *)data, .size = (unsigned int)len };
    gnutls_pkcs12_t bundle;
    int ret = gnutls_pkcs12_init(&bundle);
    if (ret < 0) goto failed;
    ret = gnutls_pkcs12_import(bundle, &input, GNUTLS_X509_FMT_DER, 0);
    gnutls_pkcs12_deinit(bundle);
    if (ret < 0) return 0; /* Other formats (including PEM) remain handled by libopenconnect. */

    gnutls_certificate_credentials_t credentials;
    ret = gnutls_certificate_allocate_credentials(&credentials);
    if (ret < 0) goto failed;
    ret = gnutls_certificate_set_x509_simple_pkcs12_mem(credentials, &input, GNUTLS_X509_FMT_DER,
                                                       password ? password : "");
    if (ret == GNUTLS_E_MAC_VERIFY_FAILED && (!password || !password[0])) {
        ret = gnutls_certificate_set_x509_simple_pkcs12_mem(credentials, &input, GNUTLS_X509_FMT_DER, NULL);
    }
    gnutls_certificate_free_credentials(credentials);
    if (ret >= 0) return 0;
    if (ret == GNUTLS_E_MAC_VERIFY_FAILED || ret == GNUTLS_E_DECRYPTION_FAILED) {
        snprintf(message, message_size, "Не удалось расшифровать PKCS#12: проверьте пароль сертификата (%s)", gnutls_strerror(ret));
        return ret;
    }
failed:
    snprintf(message, message_size, "Не удалось загрузить PKCS#12 в GnuTLS: %s", gnutls_strerror(ret));
    return ret;
}
#endif

#if defined(__APPLE__)
#define OC_MAC_EXTKEY_URL_SCHEME "tunvireo-keychain:"
#define OC_MAC_EXTKEY_URL_SCHEME_LEN 18
#define OC_MAC_EXTKEY_MAX_CERTS 8
#define OC_MAC_EXTKEY_MAX_SIGNS 64
#define OC_MAC_EXTKEY_MAX_ENTRIES 32

typedef struct mac_extkey_cert {
    unsigned char *der;
    size_t der_len;
} mac_extkey_cert;

struct mac_extkey_entry {
    char url[64];
    int refcount;
    int registered;
    int cancelled;
    int sign_count;
    gnutls_pk_algorithm_t pk_algo;
    unsigned int pk_bits;
    gnutls_ecc_curve_t ecc_curve;
    mac_extkey_cert certs[OC_MAC_EXTKEY_MAX_CERTS];
    size_t cert_count;
    oc_shim_ext_sign_fn sign_fn;
    void *sign_ctx;
    oc_shim_session *owner_session;
    pthread_mutex_t lock;
};

static pthread_mutex_t g_extkey_registry_lock = PTHREAD_MUTEX_INITIALIZER;
static struct mac_extkey_entry *g_extkey_entries[OC_MAC_EXTKEY_MAX_ENTRIES];
static int g_extkey_url_registered = 0;

static void mac_extkey_entry_retain(struct mac_extkey_entry *entry) {
    if (!entry) return;
    pthread_mutex_lock(&entry->lock);
    entry->refcount++;
    pthread_mutex_unlock(&entry->lock);
}

static void mac_extkey_entry_release(struct mac_extkey_entry *entry) {
    if (!entry) return;
    int should_free = 0;
    pthread_mutex_lock(&entry->lock);
    if (entry->refcount > 0) {
        entry->refcount--;
    }
    if (entry->refcount == 0 && !entry->registered) {
        should_free = 1;
    }
    pthread_mutex_unlock(&entry->lock);
    if (should_free) {
        for (size_t i = 0; i < entry->cert_count; i++) {
            free(entry->certs[i].der);
            entry->certs[i].der = NULL;
            entry->certs[i].der_len = 0;
        }
        pthread_mutex_destroy(&entry->lock);
        free(entry);
    }
}

static struct mac_extkey_entry *mac_extkey_lookup_and_retain(const char *url) {
    if (!url || strncmp(url, OC_MAC_EXTKEY_URL_SCHEME, OC_MAC_EXTKEY_URL_SCHEME_LEN) != 0) {
        return NULL;
    }
    struct mac_extkey_entry *found = NULL;
    pthread_mutex_lock(&g_extkey_registry_lock);
    for (int i = 0; i < OC_MAC_EXTKEY_MAX_ENTRIES; i++) {
        struct mac_extkey_entry *e = g_extkey_entries[i];
        if (e != NULL && strcmp(e->url, url) == 0) {
            pthread_mutex_lock(&e->lock);
            if (!e->cancelled) {
                e->refcount++;
                found = e;
            }
            pthread_mutex_unlock(&e->lock);
            break;
        }
    }
    pthread_mutex_unlock(&g_extkey_registry_lock);
    return found;
}

static int mac_extkey_register_entry(struct mac_extkey_entry *entry) {
    unsigned char rnd[16];
    arc4random_buf(rnd, sizeof(rnd));
    static const char hex[] = "0123456789abcdef";
    memcpy(entry->url, OC_MAC_EXTKEY_URL_SCHEME, OC_MAC_EXTKEY_URL_SCHEME_LEN);
    for (size_t i = 0; i < sizeof(rnd); i++) {
        entry->url[OC_MAC_EXTKEY_URL_SCHEME_LEN + i * 2] = hex[(rnd[i] >> 4) & 0x0F];
        entry->url[OC_MAC_EXTKEY_URL_SCHEME_LEN + i * 2 + 1] = hex[rnd[i] & 0x0F];
    }
    entry->url[OC_MAC_EXTKEY_URL_SCHEME_LEN + sizeof(rnd) * 2] = '\0';

    pthread_mutex_lock(&g_extkey_registry_lock);
    int slot = -1;
    for (int i = 0; i < OC_MAC_EXTKEY_MAX_ENTRIES; i++) {
        if (g_extkey_entries[i] == NULL) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&g_extkey_registry_lock);
        return -ENOMEM;
    }
    pthread_mutex_lock(&entry->lock);
    entry->registered = 1;
    entry->refcount = 1;
    pthread_mutex_unlock(&entry->lock);
    g_extkey_entries[slot] = entry;
    pthread_mutex_unlock(&g_extkey_registry_lock);
    return 0;
}

static void mac_extkey_unregister_and_release(struct mac_extkey_entry *entry) {
    if (!entry) return;
    pthread_mutex_lock(&g_extkey_registry_lock);
    for (int i = 0; i < OC_MAC_EXTKEY_MAX_ENTRIES; i++) {
        if (g_extkey_entries[i] == entry) {
            g_extkey_entries[i] = NULL;
            break;
        }
    }
    pthread_mutex_lock(&entry->lock);
    entry->registered = 0;
    entry->cancelled = 1;
    entry->owner_session = NULL;
    pthread_mutex_unlock(&entry->lock);
    pthread_mutex_unlock(&g_extkey_registry_lock);
    mac_extkey_entry_release(entry);
}

static int mac_extkey_map_sign_algo(gnutls_sign_algorithm_t algo, int pk_algo, gnutls_ecc_curve_t curve, unsigned int pk_bits, size_t *out_digest_len) {
    if (out_digest_len) *out_digest_len = 0;
    if (pk_algo == GNUTLS_PK_RSA) {
        switch (algo) {
            case GNUTLS_SIGN_RSA_RAW:
                if (out_digest_len) *out_digest_len = 0; /* variable DigestInfo length */
                return 0; /* handled explicitly in mac_extkey_invoke_sign */
            case GNUTLS_SIGN_RSA_SHA1:
                if (out_digest_len) *out_digest_len = 20;
                return OC_SHIM_SIGN_ALG_RSA_PKCS1_SHA1;
            case GNUTLS_SIGN_RSA_SHA256:
                if (out_digest_len) *out_digest_len = 32;
                return OC_SHIM_SIGN_ALG_RSA_PKCS1_SHA256;
            case GNUTLS_SIGN_RSA_SHA384:
                if (out_digest_len) *out_digest_len = 48;
                return OC_SHIM_SIGN_ALG_RSA_PKCS1_SHA384;
            case GNUTLS_SIGN_RSA_SHA512:
                if (out_digest_len) *out_digest_len = 64;
                return OC_SHIM_SIGN_ALG_RSA_PKCS1_SHA512;
            case GNUTLS_SIGN_RSA_PSS_RSAE_SHA256:
            case GNUTLS_SIGN_RSA_PSS_SHA256:
                if (pk_bits < (2 * 32 * 8 + 16)) return 0;
                if (out_digest_len) *out_digest_len = 32;
                return OC_SHIM_SIGN_ALG_RSA_PSS_SHA256;
            case GNUTLS_SIGN_RSA_PSS_RSAE_SHA384:
            case GNUTLS_SIGN_RSA_PSS_SHA384:
                if (pk_bits < (2 * 48 * 8 + 16)) return 0;
                if (out_digest_len) *out_digest_len = 48;
                return OC_SHIM_SIGN_ALG_RSA_PSS_SHA384;
            case GNUTLS_SIGN_RSA_PSS_RSAE_SHA512:
            case GNUTLS_SIGN_RSA_PSS_SHA512:
                if (pk_bits < (2 * 64 * 8 + 16)) return 0;
                if (out_digest_len) *out_digest_len = 64;
                return OC_SHIM_SIGN_ALG_RSA_PSS_SHA512;
            default:
                return 0;
        }
    }
    if (pk_algo == GNUTLS_PK_ECDSA) {
        switch (algo) {
            case GNUTLS_SIGN_ECDSA_SHA1:
                if (out_digest_len) *out_digest_len = 20;
                return OC_SHIM_SIGN_ALG_ECDSA_SHA1;
            case GNUTLS_SIGN_ECDSA_SHA256:
                if (out_digest_len) *out_digest_len = 32;
                return OC_SHIM_SIGN_ALG_ECDSA_SHA256;
            case GNUTLS_SIGN_ECDSA_SHA384:
                if (out_digest_len) *out_digest_len = 48;
                return OC_SHIM_SIGN_ALG_ECDSA_SHA384;
            case GNUTLS_SIGN_ECDSA_SHA512:
                if (out_digest_len) *out_digest_len = 64;
                return OC_SHIM_SIGN_ALG_ECDSA_SHA512;
            case GNUTLS_SIGN_ECDSA_SECP256R1_SHA256:
                if (curve != GNUTLS_ECC_CURVE_SECP256R1) return 0;
                if (out_digest_len) *out_digest_len = 32;
                return OC_SHIM_SIGN_ALG_ECDSA_SHA256;
            case GNUTLS_SIGN_ECDSA_SECP384R1_SHA384:
                if (curve != GNUTLS_ECC_CURVE_SECP384R1) return 0;
                if (out_digest_len) *out_digest_len = 48;
                return OC_SHIM_SIGN_ALG_ECDSA_SHA384;
            case GNUTLS_SIGN_ECDSA_SECP521R1_SHA512:
                if (curve != GNUTLS_ECC_CURVE_SECP521R1) return 0;
                if (out_digest_len) *out_digest_len = 64;
                return OC_SHIM_SIGN_ALG_ECDSA_SHA512;
            default:
                return 0;
        }
    }
    return 0;
}

static int mac_extkey_unwrap_rsa_digest_info(
    const unsigned char *in,
    size_t in_len,
    int *out_alg,
    const unsigned char **out_digest,
    size_t *out_digest_len
) {
    static const unsigned char pfx_sha1[] = {
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14
    };
    static const unsigned char pfx_sha256[] = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
    };
    static const unsigned char pfx_sha384[] = {
        0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30
    };
    static const unsigned char pfx_sha512[] = {
        0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40
    };
    if (!in || !out_alg || !out_digest || !out_digest_len) return 0;
    if (in_len == sizeof(pfx_sha256) + 32 && memcmp(in, pfx_sha256, sizeof(pfx_sha256)) == 0) {
        *out_alg = OC_SHIM_SIGN_ALG_RSA_PKCS1_SHA256;
        *out_digest = in + sizeof(pfx_sha256);
        *out_digest_len = 32;
        return 1;
    }
    if (in_len == sizeof(pfx_sha384) + 48 && memcmp(in, pfx_sha384, sizeof(pfx_sha384)) == 0) {
        *out_alg = OC_SHIM_SIGN_ALG_RSA_PKCS1_SHA384;
        *out_digest = in + sizeof(pfx_sha384);
        *out_digest_len = 48;
        return 1;
    }
    if (in_len == sizeof(pfx_sha512) + 64 && memcmp(in, pfx_sha512, sizeof(pfx_sha512)) == 0) {
        *out_alg = OC_SHIM_SIGN_ALG_RSA_PKCS1_SHA512;
        *out_digest = in + sizeof(pfx_sha512);
        *out_digest_len = 64;
        return 1;
    }
    if (in_len == sizeof(pfx_sha1) + 20 && memcmp(in, pfx_sha1, sizeof(pfx_sha1)) == 0) {
        *out_alg = OC_SHIM_SIGN_ALG_RSA_PKCS1_SHA1;
        *out_digest = in + sizeof(pfx_sha1);
        *out_digest_len = 20;
        return 1;
    }
    return 0;
}

static int mac_extkey_invoke_sign(
    struct mac_extkey_entry *entry,
    gnutls_sign_algorithm_t algo,
    int input_kind,
    const gnutls_datum_t *input,
    gnutls_datum_t *signature
) {
    if (!entry || !input || !input->data || !signature) {
        return GNUTLS_E_INVALID_REQUEST;
    }
    const unsigned char *effective_payload = input->data;
    size_t effective_len = input->size;
    int mapped = 0;

    if (entry->pk_algo == GNUTLS_PK_RSA && algo == GNUTLS_SIGN_RSA_RAW && input_kind == OC_SHIM_SIGN_INPUT_HASH) {
        if (!mac_extkey_unwrap_rsa_digest_info(input->data, input->size, &mapped, &effective_payload, &effective_len)) {
            return GNUTLS_E_UNSUPPORTED_SIGNATURE_ALGORITHM;
        }
    } else {
        size_t expected_digest = 0;
        mapped = mac_extkey_map_sign_algo(algo, entry->pk_algo, entry->ecc_curve, entry->pk_bits, &expected_digest);
        if (mapped == 0) {
            return GNUTLS_E_UNSUPPORTED_SIGNATURE_ALGORITHM;
        }
        if (input_kind == OC_SHIM_SIGN_INPUT_DATA) {
            if (input->size == 0 || input->size > OC_SHIM_MAX_SIGN_PAYLOAD_BYTES) {
                return GNUTLS_E_INVALID_REQUEST;
            }
        } else if (input_kind == OC_SHIM_SIGN_INPUT_HASH) {
            if (input->size != expected_digest) {
                return GNUTLS_E_INVALID_REQUEST;
            }
        } else {
            return GNUTLS_E_INVALID_REQUEST;
        }
    }

    pthread_mutex_lock(&entry->lock);
    if (entry->cancelled || entry->sign_fn == NULL) {
        pthread_mutex_unlock(&entry->lock);
        return GNUTLS_E_PK_SIGN_FAILED;
    }
    if (entry->sign_count >= OC_MAC_EXTKEY_MAX_SIGNS) {
        oc_shim_session *sess = entry->owner_session;
        pthread_mutex_unlock(&entry->lock);
        if (sess) {
            pthread_mutex_lock(&sess->lock);
            sess->cert_failed = 1;
            set_error_locked(sess, OC_SHIM_STATUS_CERT_ERROR, "Keychain signing operation limit exceeded");
            pthread_mutex_unlock(&sess->lock);
        }
        return GNUTLS_E_PK_SIGN_FAILED;
    }
    entry->sign_count++;
    oc_shim_ext_sign_fn fn = entry->sign_fn;
    void *ctx = entry->sign_ctx;
    oc_shim_session *owner = entry->owner_session;
    pthread_mutex_unlock(&entry->lock);

    unsigned char sig_buf[OC_SHIM_MAX_SIGNATURE_BYTES];
    size_t sig_len = sizeof(sig_buf);
    char err_buf[256];
    memset(err_buf, 0, sizeof(err_buf));

    int rc = fn(ctx, mapped, input_kind, effective_payload, effective_len, sig_buf, &sig_len, err_buf, sizeof(err_buf));
    if (rc != OC_SHIM_SIGN_OK || sig_len == 0 || sig_len > OC_SHIM_MAX_SIGNATURE_BYTES) {
        oc_secure_zero(sig_buf, sizeof(sig_buf));
        if (owner) {
            pthread_mutex_lock(&owner->lock);
            if (rc == OC_SHIM_SIGN_ERR_CANCELLED) {
                owner->cancelled = 1;
                set_error_locked(owner, OC_SHIM_STATUS_CANCELLED, err_buf[0] ? err_buf : "Подключение отменено пользователем");
            } else {
                owner->cert_failed = 1;
                set_error_locked(owner, OC_SHIM_STATUS_CERT_ERROR, err_buf[0] ? err_buf : "Keychain signing failed");
            }
            pthread_mutex_unlock(&owner->lock);
        }
        return GNUTLS_E_PK_SIGN_FAILED;
    }

    unsigned char *out = (unsigned char *)gnutls_malloc(sig_len);
    if (!out) {
        oc_secure_zero(sig_buf, sizeof(sig_buf));
        return GNUTLS_E_MEMORY_ERROR;
    }
    memcpy(out, sig_buf, sig_len);
    oc_secure_zero(sig_buf, sizeof(sig_buf));
    signature->data = out;
    signature->size = (unsigned int)sig_len;
    return 0;
}

static int mac_extkey_sign_data(
    gnutls_privkey_t key,
    gnutls_sign_algorithm_t algo,
    void *userdata,
    unsigned int flags,
    const gnutls_datum_t *data,
    gnutls_datum_t *signature
) {
    (void)key;
    (void)flags;
    return mac_extkey_invoke_sign((struct mac_extkey_entry *)userdata, algo, OC_SHIM_SIGN_INPUT_DATA, data, signature);
}

static int mac_extkey_sign_hash(
    gnutls_privkey_t key,
    gnutls_sign_algorithm_t algo,
    void *userdata,
    unsigned int flags,
    const gnutls_datum_t *hash,
    gnutls_datum_t *signature
) {
    (void)key;
    (void)flags;
    return mac_extkey_invoke_sign((struct mac_extkey_entry *)userdata, algo, OC_SHIM_SIGN_INPUT_HASH, hash, signature);
}

static void mac_extkey_deinit(gnutls_privkey_t key, void *userdata) {
    (void)key;
    mac_extkey_entry_release((struct mac_extkey_entry *)userdata);
}

static int mac_extkey_info(gnutls_privkey_t key, unsigned int flags, void *userdata) {
    (void)key;
    struct mac_extkey_entry *entry = (struct mac_extkey_entry *)userdata;
    if (!entry) return GNUTLS_E_INVALID_REQUEST;
    if (flags & GNUTLS_PRIVKEY_INFO_PK_ALGO) {
        return (int)entry->pk_algo;
    }
    if (flags & GNUTLS_PRIVKEY_INFO_PK_ALGO_BITS) {
        return (int)entry->pk_bits;
    }
    if (flags & GNUTLS_PRIVKEY_INFO_SIGN_ALGO) {
        if (entry->pk_algo == GNUTLS_PK_RSA) {
            return GNUTLS_SIGN_RSA_SHA256;
        }
        if (entry->pk_algo == GNUTLS_PK_ECDSA) {
            switch (entry->ecc_curve) {
                case GNUTLS_ECC_CURVE_SECP384R1: return GNUTLS_SIGN_ECDSA_SECP384R1_SHA384;
                case GNUTLS_ECC_CURVE_SECP521R1: return GNUTLS_SIGN_ECDSA_SECP521R1_SHA512;
                default: return GNUTLS_SIGN_ECDSA_SECP256R1_SHA256;
            }
        }
        return 0;
    }
    if (flags & GNUTLS_PRIVKEY_INFO_HAVE_SIGN_ALGO) {
        unsigned int sig = GNUTLS_FLAGS_TO_SIGN_ALGO(flags);
        return mac_extkey_map_sign_algo((gnutls_sign_algorithm_t)sig, entry->pk_algo, entry->ecc_curve, entry->pk_bits, NULL) != 0 ? 1 : 0;
    }
    return -1;
}

static int mac_extkey_import_key_url(gnutls_privkey_t pkey, const char *url, unsigned flags) {
    (void)flags;
    struct mac_extkey_entry *entry = mac_extkey_lookup_and_retain(url);
    if (!entry) {
        return GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE;
    }
    int ret = gnutls_privkey_import_ext4(
        pkey,
        entry,
        mac_extkey_sign_data,
        mac_extkey_sign_hash,
        NULL,
        mac_extkey_deinit,
        mac_extkey_info,
        0
    );
    if (ret < 0) {
        mac_extkey_entry_release(entry);
    }
    return ret;
}

static int mac_extkey_import_crt_url(gnutls_x509_crt_t crt, const char *url, unsigned flags) {
    (void)flags;
    struct mac_extkey_entry *entry = mac_extkey_lookup_and_retain(url);
    if (!entry || entry->cert_count == 0) {
        mac_extkey_entry_release(entry);
        return GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE;
    }
    gnutls_datum_t der = { .data = entry->certs[0].der, .size = (unsigned int)entry->certs[0].der_len };
    int ret = gnutls_x509_crt_import(crt, &der, GNUTLS_X509_FMT_DER);
    mac_extkey_entry_release(entry);
    return ret;
}

static int mac_extkey_get_issuer_url(const char *url, gnutls_x509_crt_t crt, gnutls_datum_t *issuer_der, unsigned flags) {
    (void)flags;
    if (!issuer_der) return GNUTLS_E_INVALID_REQUEST;
    struct mac_extkey_entry *entry = mac_extkey_lookup_and_retain(url);
    if (!entry) {
        return GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE;
    }
    int ret = GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE;
    for (size_t i = 1; i < entry->cert_count; i++) {
        gnutls_x509_crt_t cand = NULL;
        if (gnutls_x509_crt_init(&cand) < 0) continue;
        gnutls_datum_t d = { .data = entry->certs[i].der, .size = (unsigned int)entry->certs[i].der_len };
        if (gnutls_x509_crt_import(cand, &d, GNUTLS_X509_FMT_DER) >= 0 &&
            gnutls_x509_crt_check_issuer(crt, cand) != 0) {
            unsigned char *copy = (unsigned char *)gnutls_malloc(entry->certs[i].der_len);
            if (copy) {
                memcpy(copy, entry->certs[i].der, entry->certs[i].der_len);
                issuer_der->data = copy;
                issuer_der->size = (unsigned int)entry->certs[i].der_len;
                ret = 0;
            } else {
                ret = GNUTLS_E_MEMORY_ERROR;
            }
            gnutls_x509_crt_deinit(cand);
            break;
        }
        gnutls_x509_crt_deinit(cand);
    }
    mac_extkey_entry_release(entry);
    return ret;
}

static const gnutls_custom_url_st g_mac_keychain_url_spec = {
    .name = OC_MAC_EXTKEY_URL_SCHEME,
    .name_size = OC_MAC_EXTKEY_URL_SCHEME_LEN,
    .import_key = mac_extkey_import_key_url,
    .import_crt = mac_extkey_import_crt_url,
    .import_pubkey = NULL,
    .get_issuer = mac_extkey_get_issuer_url,
    .future1 = NULL,
    .future2 = NULL
};

static int register_mac_keychain_custom_url(void) {
    if (g_extkey_url_registered) {
        return 0;
    }
    int rc = gnutls_register_custom_url(&g_mac_keychain_url_spec);
    if (rc == 0) {
        g_extkey_url_registered = 1;
    }
    return rc;
}

static int parse_mac_sha256_uri(const char *uri, unsigned char out_hash[32]) {
    const char *prefix = "system:mac:sha256=";
    size_t plen = strlen(prefix);
    if (!uri || strlen(uri) != plen + 64 || strncmp(uri, prefix, plen) != 0) {
        return 0;
    }
    for (int i = 0; i < 32; i++) {
        char hi = uri[plen + i * 2];
        char lo = uri[plen + i * 2 + 1];
        int hv = -1, lv = -1;
        if (hi >= '0' && hi <= '9') hv = hi - '0';
        else if (hi >= 'a' && hi <= 'f') hv = 10 + (hi - 'a');
        if (lo >= '0' && lo <= '9') lv = lo - '0';
        else if (lo >= 'a' && lo <= 'f') lv = 10 + (lo - 'a');
        if (hv < 0 || lv < 0) return 0;
        out_hash[i] = (unsigned char)((hv << 4) | lv);
    }
    return 1;
}

static int pem_contains_private_key_marker(const unsigned char *data, size_t len) {
    if (!data || len == 0) return 0;
    char *copy = (char *)malloc(len + 1);
    if (!copy) return 1;
    memcpy(copy, data, len);
    copy[len] = '\0';
    int found = (strstr(copy, "PRIVATE KEY") != NULL);
    free(copy);
    return found;
}

static int build_mac_extkey_entry_from_chain(
    const unsigned char *chain_pem,
    size_t chain_pem_len,
    const char *system_cert_uri,
    oc_shim_ext_sign_fn sign_fn,
    void *sign_ctx,
    oc_shim_session *owner_session,
    struct mac_extkey_entry **out_entry,
    char *out_err,
    size_t out_err_size
) {
    if (!out_entry) return -EINVAL;
    *out_entry = NULL;

    unsigned char expected_sha256[32];
    if (!parse_mac_sha256_uri(system_cert_uri, expected_sha256)) {
        copy_cstr(out_err, out_err_size, "Invalid macOS Keychain certificate URI format");
        return -EINVAL;
    }
    if (!chain_pem || chain_pem_len == 0 || chain_pem_len > OC_SHIM_MAX_PUBLIC_CHAIN_BYTES) {
        copy_cstr(out_err, out_err_size, "Invalid public certificate chain payload");
        return -EINVAL;
    }
    if (memchr(chain_pem, '\0', chain_pem_len) != NULL || pem_contains_private_key_marker(chain_pem, chain_pem_len)) {
        copy_cstr(out_err, out_err_size, "Private key material is forbidden in public certificate chain");
        return -EINVAL;
    }
    if (!sign_fn) {
        copy_cstr(out_err, out_err_size, "External Keychain signing handler is not registered");
        return -EINVAL;
    }

    gnutls_x509_crt_t certs[OC_MAC_EXTKEY_MAX_CERTS];
    memset(certs, 0, sizeof(certs));
    unsigned int cert_count = OC_MAC_EXTKEY_MAX_CERTS;
    gnutls_datum_t pem_datum = { .data = (unsigned char *)chain_pem, .size = (unsigned int)chain_pem_len };
    int ret = gnutls_x509_crt_list_import(certs, &cert_count, &pem_datum, GNUTLS_X509_FMT_PEM, 0);
    if (ret < 0 || cert_count == 0) {
        copy_cstr(out_err, out_err_size, "Failed to parse client public certificate chain");
        return -EINVAL;
    }

    unsigned char leaf_fp[32];
    size_t leaf_fp_len = sizeof(leaf_fp);
    ret = gnutls_x509_crt_get_fingerprint(certs[0], GNUTLS_DIG_SHA256, leaf_fp, &leaf_fp_len);
    if (ret < 0 || leaf_fp_len != 32 || memcmp(leaf_fp, expected_sha256, 32) != 0) {
        for (unsigned int i = 0; i < cert_count; i++) gnutls_x509_crt_deinit(certs[i]);
        copy_cstr(out_err, out_err_size, "Certificate chain fingerprint does not match selected Keychain identity");
        return -EINVAL;
    }

    unsigned int pk_bits = 0;
    int pk_algo = gnutls_x509_crt_get_pk_algorithm(certs[0], &pk_bits);
    gnutls_ecc_curve_t ecc_curve = GNUTLS_ECC_CURVE_INVALID;
    if (pk_algo == GNUTLS_PK_RSA) {
        if (pk_bits < 1024) {
            for (unsigned int i = 0; i < cert_count; i++) gnutls_x509_crt_deinit(certs[i]);
            copy_cstr(out_err, out_err_size, "Unsupported RSA key size");
            return -EINVAL;
        }
    } else if (pk_algo == GNUTLS_PK_ECDSA) {
        gnutls_datum_t dx = {0}, dy = {0};
        if (gnutls_x509_crt_get_pk_ecc_raw(certs[0], &ecc_curve, &dx, &dy) < 0) {
            for (unsigned int i = 0; i < cert_count; i++) gnutls_x509_crt_deinit(certs[i]);
            copy_cstr(out_err, out_err_size, "Failed to read ECDSA curve from certificate");
            return -EINVAL;
        }
        gnutls_free(dx.data);
        gnutls_free(dy.data);
        if (ecc_curve == GNUTLS_ECC_CURVE_SECP256R1) pk_bits = 256;
        else if (ecc_curve == GNUTLS_ECC_CURVE_SECP384R1) pk_bits = 384;
        else if (ecc_curve == GNUTLS_ECC_CURVE_SECP521R1) pk_bits = 521;
        else {
            for (unsigned int i = 0; i < cert_count; i++) gnutls_x509_crt_deinit(certs[i]);
            copy_cstr(out_err, out_err_size, "Unsupported ECDSA curve");
            return -EINVAL;
        }
    } else {
        for (unsigned int i = 0; i < cert_count; i++) gnutls_x509_crt_deinit(certs[i]);
        copy_cstr(out_err, out_err_size, "Unsupported client certificate key algorithm");
        return -EINVAL;
    }

    struct mac_extkey_entry *entry = (struct mac_extkey_entry *)calloc(1, sizeof(struct mac_extkey_entry));
    if (!entry) {
        for (unsigned int i = 0; i < cert_count; i++) gnutls_x509_crt_deinit(certs[i]);
        copy_cstr(out_err, out_err_size, "Out of memory");
        return -ENOMEM;
    }
    if (pthread_mutex_init(&entry->lock, NULL) != 0) {
        free(entry);
        for (unsigned int i = 0; i < cert_count; i++) gnutls_x509_crt_deinit(certs[i]);
        copy_cstr(out_err, out_err_size, "Mutex initialization failed");
        return -ENOMEM;
    }
    entry->pk_algo = (gnutls_pk_algorithm_t)pk_algo;
    entry->pk_bits = pk_bits;
    entry->ecc_curve = ecc_curve;
    entry->sign_fn = sign_fn;
    entry->sign_ctx = sign_ctx;
    entry->owner_session = owner_session;

    for (unsigned int i = 0; i < cert_count; i++) {
        gnutls_datum_t der = {0};
        if (gnutls_x509_crt_export2(certs[i], GNUTLS_X509_FMT_DER, &der) < 0 || !der.data || der.size == 0) {
            for (unsigned int j = 0; j < cert_count; j++) gnutls_x509_crt_deinit(certs[j]);
            for (size_t k = 0; k < entry->cert_count; k++) free(entry->certs[k].der);
            pthread_mutex_destroy(&entry->lock);
            free(entry);
            copy_cstr(out_err, out_err_size, "Failed to export DER certificate from chain");
            return -EINVAL;
        }
        entry->certs[i].der = (unsigned char *)malloc(der.size);
        if (!entry->certs[i].der) {
            gnutls_free(der.data);
            for (unsigned int j = 0; j < cert_count; j++) gnutls_x509_crt_deinit(certs[j]);
            for (size_t k = 0; k < entry->cert_count; k++) free(entry->certs[k].der);
            pthread_mutex_destroy(&entry->lock);
            free(entry);
            copy_cstr(out_err, out_err_size, "Out of memory");
            return -ENOMEM;
        }
        memcpy(entry->certs[i].der, der.data, der.size);
        entry->certs[i].der_len = der.size;
        entry->cert_count++;
        gnutls_free(der.data);
    }
    for (unsigned int i = 0; i < cert_count; i++) {
        gnutls_x509_crt_deinit(certs[i]);
    }

    int reg_rc = mac_extkey_register_entry(entry);
    if (reg_rc != 0) {
        for (size_t k = 0; k < entry->cert_count; k++) free(entry->certs[k].der);
        pthread_mutex_destroy(&entry->lock);
        free(entry);
        copy_cstr(out_err, out_err_size, "Keychain URL registry full");
        return reg_rc;
    }
    *out_entry = entry;
    return 0;
}
#endif /* __APPLE__ */

int oc_shim_connect(
    oc_shim_session *sess,
    const oc_shim_config *config,
    oc_shim_connect_result *out_result
) {
    if (out_result != NULL) {
        memset(out_result, 0, sizeof(*out_result));
        out_result->status = OC_SHIM_STATUS_OTHER;
    }
    if (sess == NULL || sess->vpninfo == NULL || config == NULL || out_result == NULL) {
        if (out_result != NULL) {
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Некорректные параметры сеанса libopenconnect");
        }
        return OC_SHIM_STATUS_OTHER;
    }

    if (config->server_url == NULL || config->server_url[0] == '\0') {
        out_result->status = OC_SHIM_STATUS_VALIDATION;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Не указан адрес VPN-сервера");
        return out_result->status;
    }

    /* NEW-05: Refuse raw client-supplied filesystem paths so helper never opens user paths as root */
    if (config->cert_path != NULL && config->cert_path[0] != '\0') {
        out_result->status = OC_SHIM_STATUS_CERT_ERROR;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Прямое открытие пути сертификата в helper запрещено; передавайте данные сертификата");
        return out_result->status;
    }
    if (config->cert_data != NULL && (config->cert_data_len == 0 || config->cert_data_len > OC_SHIM_MAX_CERT_BYTES)) {
        out_result->status = OC_SHIM_STATUS_CERT_ERROR;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Некорректный размер данных клиентского сертификата");
        return out_result->status;
    }

    /* AUD-11: Reject oversized inputs instead of silently truncating them */
    if (config->cert_password != NULL && strnlen(config->cert_password, OC_SHIM_MAX_PASSWORD_BYTES + 1) > OC_SHIM_MAX_PASSWORD_BYTES) {
        out_result->status = OC_SHIM_STATUS_VALIDATION;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Пароль сертификата превышает допустимую длину (511 байт UTF-8)");
        return out_result->status;
    }

#if defined(__linux__)
    if (config->cert_data != NULL && config->cert_data_len > 0) {
        if (validate_linux_pkcs12(config->cert_data, config->cert_data_len, config->cert_password,
                                  out_result->error_msg, sizeof(out_result->error_msg)) < 0) {
            out_result->status = OC_SHIM_STATUS_CERT_ERROR;
            return out_result->status;
        }
    }
#endif

    pthread_mutex_lock(&sess->lock);
    if (sess->cancelled) {
        pthread_mutex_unlock(&sess->lock);
        out_result->status = OC_SHIM_STATUS_CANCELLED;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Подключение отменено пользователем");
        return out_result->status;
    }
    if (copy_cstr_strict(sess->username, sizeof(sess->username), config->username) != 0) {
        oc_secure_zero(sess->vpn_password, sizeof(sess->vpn_password));
        oc_secure_zero(sess->otp, sizeof(sess->otp));
        pthread_mutex_unlock(&sess->lock);
        out_result->status = OC_SHIM_STATUS_VALIDATION;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Логин превышает допустимую длину (255 байт UTF-8)");
        return out_result->status;
    }
    if (copy_cstr_strict(sess->vpn_password, sizeof(sess->vpn_password), config->vpn_password) != 0) {
        oc_secure_zero(sess->vpn_password, sizeof(sess->vpn_password));
        oc_secure_zero(sess->otp, sizeof(sess->otp));
        pthread_mutex_unlock(&sess->lock);
        out_result->status = OC_SHIM_STATUS_VALIDATION;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Пароль VPN превышает допустимую длину (511 байт UTF-8)");
        return out_result->status;
    }
    if (copy_cstr_strict(sess->auth_group, sizeof(sess->auth_group), config->auth_group) != 0) {
        oc_secure_zero(sess->vpn_password, sizeof(sess->vpn_password));
        oc_secure_zero(sess->otp, sizeof(sess->otp));
        pthread_mutex_unlock(&sess->lock);
        out_result->status = OC_SHIM_STATUS_VALIDATION;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Группа превышает допустимую длину (255 байт UTF-8)");
        return out_result->status;
    }
    if (copy_cstr_strict(sess->otp, sizeof(sess->otp), config->otp) != 0) {
        oc_secure_zero(sess->vpn_password, sizeof(sess->vpn_password));
        oc_secure_zero(sess->otp, sizeof(sess->otp));
        pthread_mutex_unlock(&sess->lock);
        out_result->status = OC_SHIM_STATUS_VALIDATION;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Код OTP превышает допустимую длину (127 байт UTF-8)");
        return out_result->status;
    }
    sess->authgroup_applied = 0;
    sess->password_sent = 0;
    sess->otp_sent = 0;
    sess->otp_needed = 0;
    sess->cert_failed = 0;
    sess->auth_failed = 0;
    sess->form_sequence = 0;
    sess->password_change_submitted = 0;
    sess->password_changed_confirmed = 0;
    sess->last_status = OC_SHIM_STATUS_OTHER;
    sess->last_error[0] = '\0';
    pthread_mutex_unlock(&sess->lock);

    if (config->protocol_name != NULL && config->protocol_name[0] != '\0') {
        int proto_ret = openconnect_set_protocol(sess->vpninfo, config->protocol_name);
        if (proto_ret != 0) {
            clear_session_secrets(sess);
            out_result->status = OC_SHIM_STATUS_OTHER;
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Неподдерживаемый протокол VPN");
            return out_result->status;
        }
    }

    int url_ret = openconnect_parse_url(sess->vpninfo, config->server_url);
    if (url_ret != 0) {
        clear_session_secrets(sess);
        out_result->status = OC_SHIM_STATUS_OTHER;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Не удалось разобрать URL VPN-сервера");
        return out_result->status;
    }

    char temp_cert_path[PATH_MAX];
    temp_cert_path[0] = '\0';
    if (config->system_cert_uri != NULL && config->system_cert_uri[0] != '\0') {
#if defined(__APPLE__)
        if (config->cert_store_local_machine != 0) {
            clear_session_secrets(sess);
            out_result->status = OC_SHIM_STATUS_VALIDATION;
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "LocalMachine certificate store is not supported on macOS");
            return out_result->status;
        }
        if (config->cert_password != NULL && config->cert_password[0] != '\0') {
            clear_session_secrets(sess);
            out_result->status = OC_SHIM_STATUS_VALIDATION;
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Certificate password must be empty in Keychain mode");
            return out_result->status;
        }
        pthread_mutex_lock(&sess->lock);
        oc_shim_ext_sign_fn sign_fn = sess->ext_sign_fn;
        void *sign_ctx = sess->ext_sign_ctx;
        pthread_mutex_unlock(&sess->lock);

        struct mac_extkey_entry *entry = NULL;
        int build_rc = build_mac_extkey_entry_from_chain(
            config->cert_data,
            config->cert_data_len,
            config->system_cert_uri,
            sign_fn,
            sign_ctx,
            sess,
            &entry,
            out_result->error_msg,
            sizeof(out_result->error_msg)
        );
        if (build_rc != 0 || entry == NULL) {
            clear_session_secrets(sess);
            out_result->status = OC_SHIM_STATUS_CERT_ERROR;
            return out_result->status;
        }

        pthread_mutex_lock(&sess->lock);
        if (sess->extkey_entry != NULL) {
            struct mac_extkey_entry *old = sess->extkey_entry;
            sess->extkey_entry = NULL;
            pthread_mutex_unlock(&sess->lock);
            mac_extkey_unregister_and_release(old);
            pthread_mutex_lock(&sess->lock);
        }
        sess->extkey_entry = entry;
        pthread_mutex_unlock(&sess->lock);

        const char *cert_arg = entry->url;
        if (entry->cert_count > 1) {
            int mat_cleanup_failed = 0;
            int mat_ret = materialize_private_cert(
                config->cert_data,
                config->cert_data_len,
                sess->public_cert_temp_path,
                sizeof(sess->public_cert_temp_path),
                &mat_cleanup_failed
            );
            if (mat_cleanup_failed) {
                out_result->cert_cleanup_failed = 1;
            }
            if (mat_ret != 0) {
                pthread_mutex_lock(&sess->lock);
                sess->extkey_entry = NULL;
                pthread_mutex_unlock(&sess->lock);
                mac_extkey_unregister_and_release(entry);
                clear_session_secrets(sess);
                out_result->status = OC_SHIM_STATUS_CERT_ERROR;
                copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Failed to stage public certificate chain");
                return out_result->status;
            }
            cert_arg = sess->public_cert_temp_path;
        }

        int cert_ret = openconnect_set_client_cert(sess->vpninfo, cert_arg, entry->url);
        if (cert_ret != 0) {
            if (sess->public_cert_temp_path[0] != '\0') {
                if (secure_remove_file(sess->public_cert_temp_path, config->cert_data_len) != 0) {
                    out_result->cert_cleanup_failed = 1;
                }
            }
            pthread_mutex_lock(&sess->lock);
            sess->extkey_entry = NULL;
            pthread_mutex_unlock(&sess->lock);
            mac_extkey_unregister_and_release(entry);
            clear_session_secrets(sess);
            out_result->status = OC_SHIM_STATUS_CERT_ERROR;
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Ошибка настройки клиентского сертификата Keychain");
            return out_result->status;
        }
#else
        clear_session_secrets(sess);
        out_result->status = OC_SHIM_STATUS_CERT_ERROR;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "System certificate store URI is not supported by this helper build");
        return out_result->status;
#endif
    } else if (config->cert_data != NULL && config->cert_data_len > 0) {
        int mat_cleanup_failed = 0;
        int mat_ret = materialize_private_cert(
            config->cert_data,
            config->cert_data_len,
            temp_cert_path,
            sizeof(temp_cert_path),
            &mat_cleanup_failed
        );
        if (mat_cleanup_failed) {
            out_result->cert_cleanup_failed = 1;
            emit_log(sess, PRG_ERR, "Ошибка удаления временной копии сертификата при подготовке");
        }
        if (mat_ret != 0) {
            clear_session_secrets(sess);
            out_result->status = OC_SHIM_STATUS_CERT_ERROR;
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Не удалось безопасно подготовить данные сертификата");
            return out_result->status;
        }

        int cert_ret = openconnect_set_client_cert(sess->vpninfo, temp_cert_path, NULL);
        if (cert_ret != 0) {
            int rm_err = secure_remove_file(temp_cert_path, config->cert_data_len);
            if (rm_err != 0) {
                out_result->cert_cleanup_failed = 1;
                emit_log(sess, PRG_ERR, "Не удалось удалить временную копию сертификата");
            }
            clear_session_secrets(sess);
            out_result->status = OC_SHIM_STATUS_CERT_ERROR;
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Ошибка настройки клиентского сертификата");
            return out_result->status;
        }
        if (config->cert_password != NULL && config->cert_password[0] != '\0') {
            char cert_pass_buf[OC_SHIM_MAX_PASSWORD_BYTES + 1];
            if (copy_cstr_strict(cert_pass_buf, sizeof(cert_pass_buf), config->cert_password) != 0) {
                if (secure_remove_file(temp_cert_path, config->cert_data_len) != 0) {
                    out_result->cert_cleanup_failed = 1;
                    emit_log(sess, PRG_ERR, "Ошибка удаления временной копии сертификата");
                }
                clear_session_secrets(sess);
                out_result->status = OC_SHIM_STATUS_VALIDATION;
                copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Пароль сертификата превышает допустимую длину (511 байт UTF-8)");
                return out_result->status;
            }
            int kp_ret = openconnect_set_key_password(sess->vpninfo, cert_pass_buf);
            oc_secure_zero(cert_pass_buf, sizeof(cert_pass_buf));
            if (kp_ret != 0) {
                if (secure_remove_file(temp_cert_path, config->cert_data_len) != 0) {
                    out_result->cert_cleanup_failed = 1;
                    emit_log(sess, PRG_ERR, "Ошибка удаления временной копии сертификата");
                }
                clear_session_secrets(sess);
                out_result->status = OC_SHIM_STATUS_CERT_ERROR;
                copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Ошибка передачи пароля сертификата в libopenconnect");
                return out_result->status;
            }
        }
    }

    if (config->mtu > 0) {
        openconnect_set_reqmtu(sess->vpninfo, config->mtu);
    }

    int cookie_ret = openconnect_obtain_cookie(sess->vpninfo);

    pthread_mutex_lock(&sess->lock);
    if (cookie_ret == 0 && sess->password_change_submitted) {
        sess->password_changed_confirmed = 1;
        sess->password_change_submitted = 0;
    }
    out_result->password_changed_confirmed = sess->password_changed_confirmed;
    pthread_mutex_unlock(&sess->lock);

    /* Immediately wipe private temp certificate file and verify removal result (AUD-05, REV-09) */
    if (temp_cert_path[0] != '\0') {
        int rm_err = secure_remove_file(temp_cert_path, config->cert_data_len);
        if (rm_err != 0) {
            out_result->cert_cleanup_failed = 1;
            emit_log(sess, PRG_ERR, "Ошибка удаления временной копии сертификата после аутентификации");
        }
    }
    clear_session_secrets(sess);

    if (cookie_ret != 0) {
        pthread_mutex_lock(&sess->lock);
        int classified = oc_shim_classify_connect_error(
            cookie_ret,
            sess->cancelled,
            sess->otp_needed,
            sess->cert_failed,
            sess->auth_failed
        );
        out_result->status = classified;
        if (classified == OC_SHIM_STATUS_CANCELLED) {
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Подключение отменено пользователем");
        } else if (sess->last_error[0] != '\0') {
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), sess->last_error);
        } else if (classified == OC_SHIM_STATUS_OTP_REQUIRED) {
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Сервер запросил дополнительный ввод (OTP / 2FA)");
        } else if (classified == OC_SHIM_STATUS_CERT_ERROR) {
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Ошибка клиентского или серверного сертификата");
        } else if (classified == OC_SHIM_STATUS_AUTH_FAILED) {
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Неверный логин или пароль");
        } else if (classified == OC_SHIM_STATUS_NETWORK_ERROR) {
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Сетевая ошибка при подключении к VPN-серверу");
        } else {
            snprintf(out_result->error_msg, sizeof(out_result->error_msg), "Ошибка аутентификации или протокола VPN (код %d)", cookie_ret);
        }
        pthread_mutex_unlock(&sess->lock);
        return out_result->status;
    }

    pthread_mutex_lock(&sess->lock);
    int was_cancelled = sess->cancelled;
    pthread_mutex_unlock(&sess->lock);
    if (was_cancelled) {
        out_result->status = OC_SHIM_STATUS_CANCELLED;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Подключение отменено пользователем");
        return out_result->status;
    }

    int cstp_ret = openconnect_make_cstp_connection(sess->vpninfo);
    if (cstp_ret != 0) {
        pthread_mutex_lock(&sess->lock);
        int classified = oc_shim_classify_connect_error(
            cstp_ret,
            sess->cancelled,
            0,
            sess->cert_failed,
            0
        );
        out_result->status = classified;
        if (classified == OC_SHIM_STATUS_CANCELLED) {
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), "Подключение отменено пользователем");
        } else if (sess->last_error[0] != '\0') {
            copy_cstr(out_result->error_msg, sizeof(out_result->error_msg), sess->last_error);
        } else {
            snprintf(out_result->error_msg, sizeof(out_result->error_msg), "Не удалось установить CSTP-соединение (код %d)", cstp_ret);
        }
        pthread_mutex_unlock(&sess->lock);
        return out_result->status;
    }

    int dtls_ret = openconnect_setup_dtls(sess->vpninfo, 60);
    if (dtls_ret != 0) {
        emit_log(sess, PRG_INFO, "DTLS недоступен; используется CSTP (TCP)");
    }

    populate_ip_info(sess->vpninfo, out_result);

    /* VPN-05: Never invoke vpnc-script in coexistence mode (zero transient default-route/global-DNS capture). */
    const char *script = NULL;
    if (!config->skip_vpnc_script && config->vpnc_script && config->vpnc_script[0] != '\0') {
        script = config->vpnc_script;
    }
    int tun_ret = openconnect_setup_tun_device(sess->vpninfo, script, NULL);
    if (tun_ret != 0) {
        pthread_mutex_lock(&sess->lock);
        out_result->status = sess->cancelled ? OC_SHIM_STATUS_CANCELLED : OC_SHIM_STATUS_OTHER;
        copy_cstr(out_result->error_msg, sizeof(out_result->error_msg),
                  sess->last_error[0] ? sess->last_error : "Не удалось настроить TUN-интерфейс");
        pthread_mutex_unlock(&sess->lock);
        return out_result->status;
    }

    pthread_mutex_lock(&sess->lock);
    sess->tun_opened = 1;
    pthread_mutex_unlock(&sess->lock);

    const char *ifname = openconnect_get_ifname(sess->vpninfo);
    if (ifname != NULL) {
        copy_cstr(out_result->ifname, sizeof(out_result->ifname), ifname);
    }

    out_result->status = OC_SHIM_STATUS_OK;
    return OC_SHIM_STATUS_OK;
}

static void populate_ip_info(struct openconnect_info *vpninfo, oc_shim_connect_result *out_result) {
    if (vpninfo == NULL || out_result == NULL) {
        return;
    }
    const struct oc_ip_info *ip_info = NULL;
    if (openconnect_get_ip_info(vpninfo, &ip_info, NULL, NULL) == 0 && ip_info != NULL) {
        if (ip_info->addr != NULL) {
            copy_cstr(out_result->ip_addr, sizeof(out_result->ip_addr), ip_info->addr);
        }
        if (ip_info->addr6 != NULL) {
            copy_cstr(out_result->ip6_addr, sizeof(out_result->ip6_addr), ip_info->addr6);
        }
        if (ip_info->gateway_addr != NULL) {
            copy_cstr(out_result->peer_addr, sizeof(out_result->peer_addr), ip_info->gateway_addr);
        }
        if (ip_info->mtu > 0) {
            out_result->negotiated_mtu = ip_info->mtu;
        }
        if (ip_info->domain != NULL) {
            copy_cstr(out_result->dns_domain, sizeof(out_result->dns_domain), ip_info->domain);
        }
        for (int i = 0; i < 3; i++) {
            if (ip_info->dns[i] != NULL && ip_info->dns[i][0] != '\0') {
                size_t cur_len = strlen(out_result->dns_servers);
                size_t item_len = strlen(ip_info->dns[i]);
                size_t sep_len = (cur_len > 0) ? 1 : 0;
                if (cur_len + sep_len + item_len + 1 > sizeof(out_result->dns_servers)) {
                    out_result->lists_truncated = 1;
                    break;
                }
                if (sep_len > 0) {
                    append_cstr(out_result->dns_servers, sizeof(out_result->dns_servers), "\n");
                }
                append_cstr(out_result->dns_servers, sizeof(out_result->dns_servers), ip_info->dns[i]);
            }
        }
        if (append_split_list(out_result->routes, sizeof(out_result->routes), ip_info->split_includes)) {
            out_result->lists_truncated = 1;
        }
        if (append_split_list(out_result->exclude_routes, sizeof(out_result->exclude_routes), ip_info->split_excludes)) {
            out_result->lists_truncated = 1;
        }
        if (append_split_list(out_result->split_dns, sizeof(out_result->split_dns), ip_info->split_dns)) {
            out_result->lists_truncated = 1;
        }
    }
    const char *ifname = openconnect_get_ifname(vpninfo);
    if (ifname != NULL) {
        copy_cstr(out_result->ifname, sizeof(out_result->ifname), ifname);
    }
}

static void shim_reconnected_cb(void *privdata) {
    oc_shim_session *sess = (oc_shim_session *)privdata;
    if (sess == NULL) {
        return;
    }
    pthread_mutex_lock(&sess->lock);
    oc_shim_reconnect_fn fn = sess->reconnect_fn;
    void *ctx = sess->reconnect_ctx;
    struct openconnect_info *vpninfo = sess->vpninfo;
    pthread_mutex_unlock(&sess->lock);
    if (fn == NULL || vpninfo == NULL) {
        return;
    }
    oc_shim_connect_result updated;
    memset(&updated, 0, sizeof(updated));
    updated.status = OC_SHIM_STATUS_OK;
    populate_ip_info(vpninfo, &updated);
    fn(ctx, &updated);
}

void oc_shim_set_reconnect_handler(
    oc_shim_session *sess,
    oc_shim_reconnect_fn fn,
    void *ctx
) {
    if (sess == NULL) {
        return;
    }
    pthread_mutex_lock(&sess->lock);
    sess->reconnect_fn = fn;
    sess->reconnect_ctx = ctx;
    if (sess->vpninfo != NULL) {
        openconnect_set_reconnected_handler(sess->vpninfo, fn != NULL ? shim_reconnected_cb : NULL);
    }
    pthread_mutex_unlock(&sess->lock);
}

void oc_shim_set_auth_challenge_handler(
    oc_shim_session *sess,
    oc_shim_auth_challenge_fn fn,
    void *ctx
) {
    if (sess == NULL) {
        return;
    }
    pthread_mutex_lock(&sess->lock);
    sess->auth_challenge_fn = fn;
    sess->auth_challenge_ctx = ctx;
    pthread_mutex_unlock(&sess->lock);
}

void oc_shim_set_ext_sign_handler(
    oc_shim_session *sess,
    oc_shim_ext_sign_fn fn,
    void *ctx
) {
    if (sess == NULL) {
        return;
    }
    pthread_mutex_lock(&sess->lock);
    sess->ext_sign_fn = fn;
    sess->ext_sign_ctx = ctx;
    pthread_mutex_unlock(&sess->lock);
}

#if defined(__APPLE__)
typedef struct extkey_hs_server_args {
    int fd;
    const unsigned char *cert_pem;
    size_t cert_pem_len;
    const unsigned char *key_pem;
    size_t key_pem_len;
    const unsigned char *ca_pem;
    size_t ca_pem_len;
    const char *priority;
    int result;
    char err[256];
} extkey_hs_server_args;

static void *extkey_hs_server_thread(void *arg) {
    extkey_hs_server_args *a = (extkey_hs_server_args *)arg;
    gnutls_certificate_credentials_t cred = NULL;
    gnutls_session_t srv = NULL;
    int ret = -1;

    ret = gnutls_certificate_allocate_credentials(&cred);
    if (ret < 0) goto done;

    gnutls_datum_t sc = { .data = (unsigned char *)a->cert_pem, .size = (unsigned int)a->cert_pem_len };
    gnutls_datum_t sk = { .data = (unsigned char *)a->key_pem, .size = (unsigned int)a->key_pem_len };
    gnutls_datum_t ca = { .data = (unsigned char *)a->ca_pem, .size = (unsigned int)a->ca_pem_len };
    ret = gnutls_certificate_set_x509_key_mem(cred, &sc, &sk, GNUTLS_X509_FMT_PEM);
    if (ret < 0) goto done;
    ret = gnutls_certificate_set_x509_trust_mem(cred, &ca, GNUTLS_X509_FMT_PEM);
    if (ret < 0) goto done;

    ret = gnutls_init(&srv, GNUTLS_SERVER);
    if (ret < 0) goto done;
    ret = gnutls_priority_set_direct(srv, a->priority ? a->priority : "NORMAL", NULL);
    if (ret < 0) goto done;
    ret = gnutls_credentials_set(srv, GNUTLS_CRD_CERTIFICATE, cred);
    if (ret < 0) goto done;
    gnutls_certificate_server_set_request(srv, GNUTLS_CERT_REQUIRE);
    gnutls_transport_set_int(srv, a->fd);
    gnutls_handshake_set_timeout(srv, 5000);

    do {
        ret = gnutls_handshake(srv);
    } while (ret < 0 && gnutls_error_is_fatal(ret) == 0);
    if (ret < 0) goto done;

    /* Exchange one post-handshake record so TLS 1.3 client CertificateVerify failures propagate reliably. */
    char ping = 'P';
    (void)gnutls_record_send(srv, &ping, 1);
    char pong = 0;
    ssize_t rlen = gnutls_record_recv(srv, &pong, 1);
    if (rlen <= 0) {
        ret = (int)(rlen < 0 ? rlen : GNUTLS_E_UNEXPECTED_PACKET_LENGTH);
        goto done;
    }

    unsigned int status = 0;
    ret = gnutls_certificate_verify_peers2(srv, &status);
    if (ret < 0 || status != 0) {
        snprintf(a->err, sizeof(a->err), "Server rejected client certificate (ret=%d, status=0x%x)", ret, status);
        ret = ret < 0 ? ret : GNUTLS_E_CERTIFICATE_ERROR;
        goto done;
    }
    (void)gnutls_bye(srv, GNUTLS_SHUT_RDWR);
    ret = 0;

done:
    if (ret < 0 && a->err[0] == '\0') {
        snprintf(a->err, sizeof(a->err), "Server handshake error: %s", gnutls_strerror(ret));
    }
    if (srv) gnutls_deinit(srv);
    if (cred) gnutls_certificate_free_credentials(cred);
    a->result = ret;
    return NULL;
}

int oc_shim_verify_extkey_gnutls_handshake(
    const unsigned char *client_chain_pem,
    size_t client_chain_pem_len,
    const char *system_cert_uri,
    const unsigned char *server_cert_pem,
    size_t server_cert_pem_len,
    const unsigned char *server_key_pem,
    size_t server_key_pem_len,
    const unsigned char *ca_cert_pem,
    size_t ca_cert_pem_len,
    const char *priority_string,
    oc_shim_ext_sign_fn sign_fn,
    void *sign_ctx,
    char *out_err,
    size_t out_err_size
) {
    if (out_err && out_err_size > 0) out_err[0] = '\0';
    pthread_once(&g_ssl_init_once, init_ssl_once);
    if (g_ssl_init_result != 0) {
        copy_cstr(out_err, out_err_size, "SSL initialization failed");
        return -1;
    }

    struct mac_extkey_entry *entry = NULL;
    char build_err[256] = {0};
    if (build_mac_extkey_entry_from_chain(
            client_chain_pem, client_chain_pem_len, system_cert_uri,
            sign_fn, sign_ctx, NULL, &entry, build_err, sizeof(build_err)) != 0 || !entry) {
        copy_cstr(out_err, out_err_size, build_err[0] ? build_err : "Failed to register Keychain URL");
        return -1;
    }

    int fds[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        mac_extkey_unregister_and_release(entry);
        copy_cstr(out_err, out_err_size, "socketpair failed");
        return -1;
    }
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    (void)setsockopt(fds[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fds[0], SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fds[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fds[1], SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    extkey_hs_server_args sargs;
    memset(&sargs, 0, sizeof(sargs));
    sargs.fd = fds[1];
    sargs.cert_pem = server_cert_pem;
    sargs.cert_pem_len = server_cert_pem_len;
    sargs.key_pem = server_key_pem;
    sargs.key_pem_len = server_key_pem_len;
    sargs.ca_pem = ca_cert_pem;
    sargs.ca_pem_len = ca_cert_pem_len;
    sargs.priority = priority_string;

    pthread_t srv_tid;
    if (pthread_create(&srv_tid, NULL, extkey_hs_server_thread, &sargs) != 0) {
        close(fds[0]);
        close(fds[1]);
        mac_extkey_unregister_and_release(entry);
        copy_cstr(out_err, out_err_size, "pthread_create failed");
        return -1;
    }

    gnutls_certificate_credentials_t ccred = NULL;
    gnutls_session_t cli = NULL;
    gnutls_x509_crt_t leaf_crt = NULL;
    gnutls_privkey_t pkey = NULL;
    gnutls_pcert_st pcerts[OC_MAC_EXTKEY_MAX_CERTS];
    memset(pcerts, 0, sizeof(pcerts));
    size_t pcert_count = 0;
    int cret = -1;
    int pkey_transferred = 0;

    if (!gnutls_url_is_supported(entry->url)) {
        copy_cstr(out_err, out_err_size, "Custom GnuTLS URL scheme is not supported");
        goto cli_done;
    }

    cret = gnutls_x509_crt_init(&leaf_crt);
    if (cret < 0) goto cli_done;
    cret = gnutls_x509_crt_import_url(leaf_crt, entry->url, 0);
    if (cret < 0) goto cli_done;

    cret = gnutls_pcert_import_x509(&pcerts[0], leaf_crt, 0);
    if (cret < 0) goto cli_done;
    pcert_count = 1;
    for (size_t i = 1; i < entry->cert_count; i++) {
        gnutls_datum_t ider = { .data = entry->certs[i].der, .size = (unsigned int)entry->certs[i].der_len };
        cret = gnutls_pcert_import_x509_raw(&pcerts[pcert_count], &ider, GNUTLS_X509_FMT_DER, 0);
        if (cret < 0) goto cli_done;
        pcert_count++;
    }

    cret = gnutls_privkey_init(&pkey);
    if (cret < 0) goto cli_done;
    cret = gnutls_privkey_import_url(pkey, entry->url, 0);
    if (cret < 0) goto cli_done;

    cret = gnutls_certificate_allocate_credentials(&ccred);
    if (cret < 0) goto cli_done;
    gnutls_datum_t ca = { .data = (unsigned char *)ca_cert_pem, .size = (unsigned int)ca_cert_pem_len };
    cret = gnutls_certificate_set_x509_trust_mem(ccred, &ca, GNUTLS_X509_FMT_PEM);
    if (cret < 0) goto cli_done;
    cret = gnutls_certificate_set_key(ccred, NULL, 0, pcerts, (int)pcert_count, pkey);
    if (cret < 0) goto cli_done;
    pkey_transferred = 1;

    cret = gnutls_init(&cli, GNUTLS_CLIENT);
    if (cret < 0) goto cli_done;
    cret = gnutls_priority_set_direct(cli, priority_string ? priority_string : "NORMAL", NULL);
    if (cret < 0) goto cli_done;
    cret = gnutls_credentials_set(cli, GNUTLS_CRD_CERTIFICATE, ccred);
    if (cret < 0) goto cli_done;
    gnutls_transport_set_int(cli, fds[0]);
    gnutls_handshake_set_timeout(cli, 5000);

    do {
        cret = gnutls_handshake(cli);
    } while (cret < 0 && gnutls_error_is_fatal(cret) == 0);
    if (cret < 0) goto cli_done;

    char buf = 0;
    ssize_t rlen = gnutls_record_recv(cli, &buf, 1);
    if (rlen <= 0) {
        cret = (int)(rlen < 0 ? rlen : GNUTLS_E_UNEXPECTED_PACKET_LENGTH);
        goto cli_done;
    }
    char reply = 'Q';
    (void)gnutls_record_send(cli, &reply, 1);
    (void)gnutls_bye(cli, GNUTLS_SHUT_RDWR);
    cret = 0;

cli_done:
    if (cret < 0 && out_err && out_err_size > 0 && out_err[0] == '\0') {
        snprintf(out_err, out_err_size, "Client handshake error: %s", gnutls_strerror(cret));
    }
    if (cli) gnutls_deinit(cli);
    close(fds[0]);
    pthread_join(srv_tid, NULL);
    close(fds[1]);
    if (ccred) gnutls_certificate_free_credentials(ccred);
    if (!pkey_transferred) {
        if (pkey) gnutls_privkey_deinit(pkey);
        for (size_t i = 0; i < pcert_count; i++) gnutls_pcert_deinit(&pcerts[i]);
    }
    if (leaf_crt) gnutls_x509_crt_deinit(leaf_crt);
    mac_extkey_unregister_and_release(entry);

    if (cret != 0) return cret;
    if (sargs.result != 0) {
        copy_cstr(out_err, out_err_size, sargs.err);
        return sargs.result;
    }
    return 0;
}
#endif

int oc_shim_run_mainloop(oc_shim_session *sess) {
    if (sess == NULL || sess->vpninfo == NULL) {
        return -EINVAL;
    }
    pthread_mutex_lock(&sess->lock);
    sess->mainloop_entered = 1;
    struct openconnect_info *vpninfo = sess->vpninfo;
    pthread_mutex_unlock(&sess->lock);
    return openconnect_mainloop(vpninfo, 180, RECONNECT_INTERVAL_MIN);
}

int oc_shim_cancel(oc_shim_session *sess) {
    if (sess == NULL) {
        return -EINVAL;
    }
    pthread_mutex_lock(&sess->lock);
    sess->cancelled = 1;
#if defined(__APPLE__)
    struct mac_extkey_entry *extkey = sess->extkey_entry;
    if (extkey != NULL) {
        pthread_mutex_lock(&extkey->lock);
        extkey->cancelled = 1;
        pthread_mutex_unlock(&extkey->lock);
    }
#endif
    int fd = sess->cmd_fd;
    if (fd < 0) {
        pthread_mutex_unlock(&sess->lock);
        return 0;
    }
    const char cmd = OC_CMD_CANCEL;
    ssize_t written;
    do {
        written = write(fd, &cmd, 1);
    } while (written < 0 && errno == EINTR);
    int err = (written < 0 && errno != EAGAIN && errno != EWOULDBLOCK) ? -errno : 0;
    pthread_mutex_unlock(&sess->lock);
    return err;
}

void oc_shim_destroy(oc_shim_session *sess) {
    if (sess == NULL) {
        return;
    }
    clear_session_secrets(sess);

    pthread_mutex_lock(&sess->lock);
    int tun_opened = sess->tun_opened;
    int mainloop_entered = sess->mainloop_entered;
    int was_cancelled = sess->cancelled;
    int cmd_fd = sess->cmd_fd;
    sess->cancelled = 1;
    sess->cmd_fd = -1;
    struct openconnect_info *vpninfo = sess->vpninfo;
    sess->vpninfo = NULL;
#if defined(__APPLE__)
    struct mac_extkey_entry *extkey = sess->extkey_entry;
    sess->extkey_entry = NULL;
    char pub_cert_path[PATH_MAX];
    copy_cstr(pub_cert_path, sizeof(pub_cert_path), sess->public_cert_temp_path);
    sess->public_cert_temp_path[0] = '\0';
#endif
    pthread_mutex_unlock(&sess->lock);

#if defined(__APPLE__)
    if (extkey != NULL) {
        mac_extkey_unregister_and_release(extkey);
    }
    if (pub_cert_path[0] != '\0') {
        (void)secure_remove_file(pub_cert_path, 0);
    }
#endif

    if (vpninfo != NULL) {
        /* openconnect_vpninfo_free() does NOT close tun_fd or invoke os_shutdown_tun();
         * only openconnect_mainloop() shuts down the TUN device when OC_CMD_CANCEL is queued. */
        if (tun_opened && !mainloop_entered) {
            if (!was_cancelled && cmd_fd >= 0) {
                const char cmd = OC_CMD_CANCEL;
                ssize_t written;
                do {
                    written = write(cmd_fd, &cmd, 1);
                } while (written < 0 && errno == EINTR);
            }
            (void)openconnect_mainloop(vpninfo, 0, RECONNECT_INTERVAL_MIN);
        }
        openconnect_vpninfo_free(vpninfo);
    }

    oc_secure_zero(sess->username, sizeof(sess->username));
    oc_secure_zero(sess->auth_group, sizeof(sess->auth_group));
    oc_secure_zero(sess->last_error, sizeof(sess->last_error));
    pthread_mutex_destroy(&sess->lock);
    free(sess);
}
#endif /* !_WIN32 */
