#ifndef LINUX_GTK_SHIM_H
#define LINUX_GTK_SHIM_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct oc_gtk_app oc_gtk_app;

typedef void (*oc_gtk_action_cb)(void *ctx);
typedef int  (*oc_gtk_close_cb)(void *ctx); /* returns 1 to defer close, 0 to allow close */
typedef void (*oc_gtk_text_cb)(void *ctx, const char *value);
typedef void (*oc_gtk_index_cb)(void *ctx, int index);
typedef void (*oc_gtk_bool_cb)(void *ctx, int value);
typedef void (*oc_gtk_idle_cb)(void *ctx);
typedef void (*oc_gtk_drain_fn)(void);

/* Credential prompt dialog modes */
#define OC_GTK_CRED_MODE_PASSWORD        0
#define OC_GTK_CRED_MODE_OTP             1
#define OC_GTK_CRED_MODE_PASSWORD_CHANGE 2

typedef struct oc_gtk_credential_prompt_params {
    int mode;
    int is_error;
    int allow_save_password;
    int default_save_password;
    const char *title;
    const char *info;
    const char *message;
    const char *lbl_password;
    const char *lbl_new_password;
    const char *lbl_confirm_password;
    const char *lbl_otp;
    const char *lbl_save;
    const char *lbl_submit;
    const char *lbl_cancel;
    const char *lbl_mismatch;
    const char *lbl_empty_new;
} oc_gtk_credential_prompt_params;

typedef struct oc_gtk_credential_prompt_result {
    int submitted;
    int save_password;
    char password[512];
    char new_password[512];
    char confirm_password[512];
    char otp[128];
} oc_gtk_credential_prompt_result;

typedef void (*oc_gtk_cred_done_cb)(void *ctx, const oc_gtk_credential_prompt_result *result);

typedef struct oc_gtk_labels {
    const char *window_title;
    const char *connect_btn;
    const char *connect_onetime_btn;
    const char *cancel_btn;
    const char *disconnect_btn;
    const char *save_btn;
    const char *export_btn;
    const char *import_btn;
    const char *check_conflicts_btn;
    const char *view_routes_btn;
    const char *tray_hide_btn;
    const char *tray_minimize_btn;
    const char *tray_show;
    const char *tray_quit;
    const char *section_connection;
    const char *section_routing;
    const char *section_system;
    const char *section_logs;
    const char *lbl_name;
    const char *lbl_server;
    const char *lbl_backup;
    const char *lbl_port;
    const char *lbl_protocol;
    const char *lbl_username;
    const char *lbl_vpn_password;
    const char *lbl_otp;
    const char *lbl_authgroup;
    const char *lbl_cert_path;
    const char *cert_choose_btn;
    const char *lbl_cert_password;
    const char *lbl_mtu;
    const char *lbl_routing_mode;
    const char *lbl_allowed_cidrs;
    const char *lbl_extra_excludes;
    const char *lbl_dns_domains;
    const char *lbl_language;
    const char *chk_remember;
    const char *chk_backup_consent;
    const char *chk_allow_extra_dns;
    const char *chk_autostart;
    const char *chk_autoconnect;
    const char *chk_autoreconnect;
    const char *chk_disconnect_on_close;
    const char *chk_minimize_on_connect;
    const char *mode_server_default;
    const char *mode_server_routes;
    const char *mode_custom_routes;
    const char *add_profile_btn;
    const char *delete_profile_btn;
    const char *menu_btn_tooltip;
} oc_gtk_labels;

typedef struct oc_gtk_callbacks {
    void *ctx;
    oc_gtk_action_cb on_ready;
    oc_gtk_action_cb on_check_updates;
    oc_gtk_action_cb on_connect;
    oc_gtk_action_cb on_connect_onetime;
    oc_gtk_action_cb on_disconnect;
    oc_gtk_action_cb on_cancel;
    oc_gtk_action_cb on_save;
    oc_gtk_action_cb on_add_profile;
    oc_gtk_action_cb on_delete_profile;
    oc_gtk_action_cb on_check_conflicts;
    oc_gtk_action_cb on_view_routes;
    oc_gtk_close_cb  on_close_request;
    oc_gtk_action_cb on_quit_request;
    oc_gtk_action_cb on_context_edited;
    oc_gtk_index_cb  on_profile_selected;
    oc_gtk_index_cb  on_routing_mode_changed;
    oc_gtk_index_cb  on_protocol_changed;
    oc_gtk_index_cb  on_language_changed;
    oc_gtk_bool_cb   on_autostart_toggled;
    oc_gtk_bool_cb   on_autoconnect_toggled;
    oc_gtk_bool_cb   on_autoreconnect_toggled;
    oc_gtk_bool_cb   on_disconnect_on_close_toggled;
    oc_gtk_bool_cb   on_minimize_on_connect_toggled;
    oc_gtk_bool_cb   on_remember_passwords_toggled;
    oc_gtk_bool_cb   on_backup_consent_toggled;
    oc_gtk_bool_cb   on_allow_extra_dns_toggled;
    oc_gtk_text_cb   on_cert_picked;
    oc_gtk_text_cb   on_export_to_path;
    oc_gtk_text_cb   on_import_from_path;
} oc_gtk_callbacks;

oc_gtk_app *oc_gtk_app_create(const char *app_id, const char *window_title, const oc_gtk_callbacks *cbs);
int oc_gtk_app_run(oc_gtk_app *app, int argc, char **argv);
void oc_gtk_app_destroy(oc_gtk_app *app);

/* LNX-02: Bridge libdispatch main queue eventfd into GLib default main context.
 * IMPORTANT: reads uint64_t from eventfd BEFORE invoking drain_fn so wakeups re-arm cleanly. */
int oc_gtk_dispatch_bridge_start(int eventfd, oc_gtk_drain_fn drain_fn);
void oc_gtk_dispatch_bridge_stop(void);
void oc_gtk_dispatch_idle(oc_gtk_idle_cb cb, void *ctx);

/* T61 helper: run default GLib MainLoop for up to timeout_ms (or until quit_fn stops it). */
void oc_gtk_test_loop_run_ms(int timeout_ms);
void oc_gtk_test_loop_quit(void);

/* UI update setters (must be called on GLib main thread). Safe no-ops after window destroy. */
void oc_gtk_apply_labels(oc_gtk_app *app, const oc_gtk_labels *labels);
void oc_gtk_set_update_label(oc_gtk_app *app, const char *label);
void oc_gtk_confirm_update(oc_gtk_app *app, const char *message, const char *install_label,
                           const char *cancel_label, oc_gtk_bool_cb callback, void *ctx);
void oc_gtk_set_about(oc_gtk_app *app, const char *title, const char *body, const char *close_label);
void oc_gtk_show_routes_window(oc_gtk_app *app, const char *title, const char *body, const char *close_label);
void oc_gtk_set_minimize_on_connect(oc_gtk_app *app, int enabled);
void oc_gtk_set_status(oc_gtk_app *app, const char *title, const char *subtitle, int is_connected, int is_busy);
void oc_gtk_set_banner(oc_gtk_app *app, const char *message, int is_error);
void oc_gtk_set_conflict_report(oc_gtk_app *app, const char *report_text);
void oc_gtk_set_log_text(oc_gtk_app *app, const char *log_text);
void oc_gtk_set_profiles(oc_gtk_app *app, const char *const *names, int count, int selected_index);
void oc_gtk_set_form_fields(
    oc_gtk_app *app,
    const char *name,
    const char *server,
    const char *backup_server,
    const char *port,
    int protocol_index,
    const char *username,
    const char *authgroup,
    const char *cert_path,
    const char *mtu,
    int remember_passwords,
    int backup_consent,
    int routing_mode_index,
    const char *custom_includes,
    const char *custom_excludes,
    const char *custom_domains,
    int allow_extra_dns
);
void oc_gtk_set_system_toggles(
    oc_gtk_app *app,
    int autostart,
    int autoconnect,
    int autoreconnect,
    int disconnect_on_close,
    int language_index
);
void oc_gtk_set_password_placeholders(oc_gtk_app *app, const char *vpn, const char *certificate, const char *otp);
void oc_gtk_clear_secret_entries(oc_gtk_app *app);
void oc_gtk_close_window_now(oc_gtk_app *app);
void oc_gtk_hide_window(oc_gtk_app *app);
void oc_gtk_show_window(oc_gtk_app *app);

/* Field getters (caller must free with oc_gtk_free_string). */
char *oc_gtk_get_entry_text(oc_gtk_app *app, const char *field_id);
void oc_gtk_free_string(char *s);

void oc_gtk_prompt_credentials(
    oc_gtk_app *app,
    const oc_gtk_credential_prompt_params *params,
    oc_gtk_cred_done_cb on_done,
    void *ctx
);
void oc_gtk_close_credential_prompt(oc_gtk_app *app);

#ifdef __cplusplus
}
#endif

#endif /* LINUX_GTK_SHIM_H */
