#ifndef OC_WINDOWS_UI_H
#define OC_WINDOWS_UI_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct oc_win_ui_app oc_win_ui_app;

typedef void (*oc_win_ui_event_fn)(void *ctx, int event_id, int int_arg, const char *str_arg);
typedef void (*oc_win_ui_drain_fn)(void);

/* Event IDs dispatched on UI thread */
#define OC_WIN_UI_EVT_READY                1
#define OC_WIN_UI_EVT_CONNECT              2
#define OC_WIN_UI_EVT_DISCONNECT           3
#define OC_WIN_UI_EVT_CANCEL               4
#define OC_WIN_UI_EVT_SAVE                 5
#define OC_WIN_UI_EVT_ADD_PROFILE          6
#define OC_WIN_UI_EVT_DELETE_PROFILE       7
#define OC_WIN_UI_EVT_PROFILE_SELECTED     8
#define OC_WIN_UI_EVT_CHECK_CONFLICTS      9
#define OC_WIN_UI_EVT_CLOSE_REQUEST        10
#define OC_WIN_UI_EVT_QUIT_REQUEST         11
#define OC_WIN_UI_EVT_PICK_CERT            12
#define OC_WIN_UI_EVT_MAIN_THREAD_DRAIN    13
#define OC_WIN_UI_EVT_LANG_CHANGED         14
#define OC_WIN_UI_EVT_MODE_CHANGED         15
#define OC_WIN_UI_EVT_PROTO_CHANGED        16
#define OC_WIN_UI_EVT_CLEAR_LOGS           17
#define OC_WIN_UI_EVT_COPY_LOGS            18
#define OC_WIN_UI_EVT_TOGGLE_AUTOSTART     19
#define OC_WIN_UI_EVT_TOGGLE_AUTOCONN      20
#define OC_WIN_UI_EVT_TOGGLE_AUTORECON     21
#define OC_WIN_UI_EVT_TOGGLE_DISC_CLOSE    22
#define OC_WIN_UI_EVT_EXPORT_PROFILES      23
#define OC_WIN_UI_EVT_IMPORT_PROFILES      24
#define OC_WIN_UI_EVT_PRIMARY_ACTION       25
#define OC_WIN_UI_EVT_SAVE_LOGS            26
#define OC_WIN_UI_EVT_DIAGNOSTICS          27
#define OC_WIN_UI_EVT_RELOAD_PROFILES      28
#define OC_WIN_UI_EVT_SAVE_AS_COPY         29
#define OC_WIN_UI_EVT_TOGGLE_REMEMBER      30
#define OC_WIN_UI_EVT_TRAY_CONNECT         31
#define OC_WIN_UI_EVT_TRAY_SELECT_PROFILE  32
#define OC_WIN_UI_EVT_FORM_EDITED          33
#define OC_WIN_UI_EVT_BANNER_ACTION_1       34
#define OC_WIN_UI_EVT_BANNER_ACTION_2       35
#define OC_WIN_UI_EVT_TOGGLE_EXTRA_DNS      36
#define OC_WIN_UI_EVT_TOGGLE_BACKUP_CONSENT 37
#define OC_WIN_UI_EVT_CERT_SOURCE_CHANGED   38
#define OC_WIN_UI_EVT_TOGGLE_CERT_LM        39
#define OC_WIN_UI_EVT_TOGGLE_MIN_ON_CONNECT 40
#define OC_WIN_UI_EVT_SHOW_ROUTES           41
#define OC_WIN_UI_EVT_CHECK_UPDATES         42

/* Connection state constants for hero card & tray icon */
#define OC_WIN_STATE_DISCONNECTED   0
#define OC_WIN_STATE_CONNECTING     1
#define OC_WIN_STATE_CONNECTED      2
#define OC_WIN_STATE_RECONNECTING   3
#define OC_WIN_STATE_NO_NETWORK     4
#define OC_WIN_STATE_DISCONNECTING  5
#define OC_WIN_STATE_ERROR          6
#define OC_WIN_STATE_UNCERTAIN      7

/* Collapsible section IDs */
#define OC_WIN_SEC_CERTIFICATE  1
#define OC_WIN_SEC_NETWORK      2
#define OC_WIN_SEC_LOGS         3

/* Banner severity constants */
#define OC_WIN_BANNER_INFO     0
#define OC_WIN_BANNER_SUCCESS  1
#define OC_WIN_BANNER_WARNING  2
#define OC_WIN_BANNER_ERROR    3

/* Confirmation dialog styles */
#define OC_WIN_CONFIRM_YES_NO         0
#define OC_WIN_CONFIRM_YES_NO_CANCEL  1

/* Dialog return codes matching Win32 MessageBoxW */
#define OC_WIN_DIALOG_YES     6
#define OC_WIN_DIALOG_NO      7
#define OC_WIN_DIALOG_CANCEL  2

/* Credential prompt dialog modes */
#define OC_WIN_CRED_MODE_PASSWORD         0
#define OC_WIN_CRED_MODE_OTP              1
#define OC_WIN_CRED_MODE_PASSWORD_CHANGE  2

typedef struct oc_win_ui_credential_prompt_params {
    int mode;
    int is_error;
    int allow_save_password;
    int default_save_password;
    const char *title_utf8;
    const char *info_utf8;
    const char *message_utf8;
    const char *lbl_password_utf8;
    const char *lbl_new_password_utf8;
    const char *lbl_confirm_password_utf8;
    const char *lbl_otp_utf8;
    const char *lbl_save_utf8;
    const char *lbl_submit_utf8;
    const char *lbl_cancel_utf8;
    const char *lbl_mismatch_utf8;
    const char *lbl_empty_new_utf8;
    const char *tip_show_utf8;
    const char *tip_hide_utf8;
} oc_win_ui_credential_prompt_params;

typedef struct oc_win_ui_credential_prompt_result {
    int submitted;
    int save_password;
    char password_utf8[512];
    char new_password_utf8[512];
    char confirm_password_utf8[512];
    char otp_utf8[128];
} oc_win_ui_credential_prompt_result;

typedef struct oc_win_ui_labels {
    const char *window_title;
    const char *connect_btn;
    const char *disconnect_btn;
    const char *cancel_btn;
    const char *save_btn;
    const char *create_btn;
    const char *more_btn;
    const char *export_btn;
    const char *import_btn;
    const char *delete_btn;
    const char *check_conflicts_btn;
    const char *diagnostics_btn;
    const char *copy_btn;
    const char *save_log_btn;
    const char *clear_btn;

    const char *profile_label;
    const char *lbl_name;
    const char *lbl_server;
    const char *lbl_port;
    const char *lbl_username;
    const char *lbl_authgroup;
    const char *lbl_password;
    const char *lbl_otp;
    const char *lbl_cert_path;
    const char *lbl_cert_password;
    const char *lbl_cert_source;
    const char *lbl_cert_system_hint;
    const char *lbl_backup;
    const char *lbl_mtu;
    const char *lbl_includes;
    const char *lbl_excludes;
    const char *lbl_domains;
    const char *lbl_protocol;
    const char *lbl_routing_mode;
    const char *lbl_coex_note;

    const char *ph_name;
    const char *ph_server;
    const char *ph_port;
    const char *ph_username;
    const char *ph_authgroup;
    const char *ph_password;
    const char *ph_otp;
    const char *ph_cert_path;
    const char *ph_cert_password;
    const char *ph_backup;
    const char *ph_mtu;
    const char *ph_includes;
    const char *ph_excludes;
    const char *ph_domains;

    const char *sec_certificate;
    const char *sec_network;
    const char *sec_logs;

    const char *chk_remember;
    const char *chk_allow_extra_dns;
    const char *chk_backup_consent;
    const char *chk_cert_local_machine;
    const char *chk_minimize_to_tray;
    const char *chk_min_on_connect;
    const char *chk_autoconnect;
    const char *chk_autostart;
    const char *view_routes_btn;
    const char *routes_close_btn;

    const char *lang_label;
    const char *lang_system;
    const char *lang_ru;
    const char *lang_en;
    const char *lang_zh;
    const char *lang_tr;
    const char *lang_de;

    const char *tray_show;
    const char *tray_connect;
    const char *tray_disconnect;
    const char *tray_quit;
    const char *tray_profiles;

    const char *tip_show_password;
    const char *tip_hide_password;
    const char *tip_pick_cert;
    const char *tip_more;
} oc_win_ui_labels;

oc_win_ui_app *oc_win_ui_create(oc_win_ui_event_fn cb, void *ctx);
void oc_win_ui_destroy(oc_win_ui_app *app);
void oc_win_ui_set_main_loop_bridge(oc_win_ui_app *app, void *wait_handle, oc_win_ui_drain_fn drain_fn);
void oc_win_ui_set_start_in_tray(oc_win_ui_app *app, int start_in_tray);
int oc_win_ui_activate_existing_instance(void);
int oc_win_ui_run(oc_win_ui_app *app);
void oc_win_ui_post_drain(oc_win_ui_app *app);

void oc_win_ui_apply_labels(oc_win_ui_app *app, const oc_win_ui_labels *labels);
void oc_win_ui_set_update_label(oc_win_ui_app *app, const char *label);
int oc_win_ui_launch_installer(const char *path_utf8);
void oc_win_ui_set_about(oc_win_ui_app *app, const char *title, const char *body, const char *close_label);
void oc_win_ui_set_state(
    oc_win_ui_app *app,
    int state_enum,
    const char *title_utf8,
    const char *subtitle_utf8,
    const char *primary_btn_utf8,
    int primary_enabled
);
void oc_win_ui_set_status(oc_win_ui_app *app, const char *title_utf8, const char *subtitle_utf8, int is_connected, int is_busy);
void oc_win_ui_set_banner(oc_win_ui_app *app, const char *text_utf8, int is_error);
void oc_win_ui_set_banner_ex(
    oc_win_ui_app *app,
    const char *text_utf8,
    int severity,
    const char *action1_utf8,
    const char *action2_utf8
);
void oc_win_ui_set_network_result(oc_win_ui_app *app, const char *text_utf8, int is_error);
void oc_win_ui_set_logs(oc_win_ui_app *app, const char *text_utf8);
void oc_win_ui_set_password_placeholder(oc_win_ui_app *app, const char *placeholder_utf8);

void oc_win_ui_set_checkbox(oc_win_ui_app *app, const char *id, int checked);
int oc_win_ui_get_checkbox(oc_win_ui_app *app, const char *id);
void oc_win_ui_set_language_selection(oc_win_ui_app *app, int lang_index);
void oc_win_ui_expand_section_and_focus(oc_win_ui_app *app, int section_id, const char *field_id);
int oc_win_ui_confirm_dialog(oc_win_ui_app *app, const char *title_utf8, const char *body_utf8, int style);
int oc_win_ui_copy_text_to_clipboard(oc_win_ui_app *app, const char *text_utf8);

void oc_win_ui_show_window(oc_win_ui_app *app);
void oc_win_ui_hide_window(oc_win_ui_app *app);
void oc_win_ui_close_now(oc_win_ui_app *app);
int oc_win_ui_pick_file_utf8(oc_win_ui_app *app, const char *filter_utf8, char *out_path, int out_len);
int oc_win_ui_save_file_utf8(oc_win_ui_app *app, const char *default_name_utf8, char *out_path, int out_len);
int oc_win_ui_save_text_file_utf8(oc_win_ui_app *app, const char *default_name_utf8, const char *filter_utf8, char *out_path, int out_len);
int oc_win_ui_get_field_utf8(oc_win_ui_app *app, const char *field_id, char *out_buf, int out_len);
void oc_win_ui_set_field_utf8(oc_win_ui_app *app, const char *field_id, const char *value_utf8);
void oc_win_ui_clear_secrets(oc_win_ui_app *app);
void oc_win_ui_set_profiles(oc_win_ui_app *app, const char **names_utf8, int count, int selected_index);
void oc_win_ui_set_protocols(oc_win_ui_app *app, const char **labels_utf8, int count, int selected_index);
void oc_win_ui_set_routing_modes(oc_win_ui_app *app, const char **labels_utf8, int count, int selected_index);
void oc_win_ui_set_cert_sources(oc_win_ui_app *app, const char **labels_utf8, int count, int selected_index);
void oc_win_ui_show_text_dialog(oc_win_ui_app *app, const char *title_utf8, const char *body_utf8, const char *copy_label_utf8, const char *close_label_utf8);
int oc_win_ui_pick_option_dialog(oc_win_ui_app *app, const char *title_utf8, const char *prompt_utf8, const char **options_utf8, int count, const char *ok_label_utf8, const char *cancel_label_utf8);
int oc_win_ui_prompt_credentials(oc_win_ui_app *app, const oc_win_ui_credential_prompt_params *params, oc_win_ui_credential_prompt_result *out_result);
void oc_win_ui_close_credential_prompt(oc_win_ui_app *app);
int oc_win_ui_test_menu_update_before_about(int is_tray_menu);

#ifdef __cplusplus
}
#endif

#endif /* OC_WINDOWS_UI_H */
