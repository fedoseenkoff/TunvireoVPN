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

#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <dwmapi.h>
#include <uxtheme.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "oc_windows_ui.h"

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif
#ifndef DWMWA_WINDOW_CORNER_PREFERENCE
#define DWMWA_WINDOW_CORNER_PREFERENCE 33
#endif
#ifndef DWMWCP_ROUND
#define DWMWCP_ROUND 2
#endif
#ifndef WM_DPICHANGED
#define WM_DPICHANGED 0x02E0
#endif

/* Resource IDs matching TunvireoVPN.rc */
#define IDI_APP_ICON          101
#define IDI_TRAY_DISCONNECTED 102
#define IDI_TRAY_CONNECTING   103
#define IDI_TRAY_CONNECTED    104
#define IDI_TRAY_WARNING      105
#define IDI_TRAY_ERROR        106

#define WM_OC_TRAY  (WM_APP + 10)
#define WM_OC_DRAIN (WM_APP + 11)

/* Tray menu IDs */
#define ID_TRAY_SHOW         2001
#define ID_TRAY_PRIMARY      2002
#define ID_TRAY_QUIT         2003
#define ID_TRAY_STATUS       2004
#define ID_TRAY_ROUTES       2005
#define ID_TRAY_PROFILE_BASE 2100

/* Overflow popup menu IDs */
#define ID_MENU_IMPORT         3001
#define ID_MENU_EXPORT         3002
#define ID_MENU_DELETE         3003
#define ID_MENU_MIN_TRAY       3004
#define ID_MENU_AUTOSTART      3005
#define ID_MENU_MIN_ON_CONNECT 3006
#define ID_MENU_AUTOCONNECT    3007
#define ID_MENU_LANG_SYS       3010
#define ID_MENU_LANG_RU        3011
#define ID_MENU_LANG_EN        3012
#define ID_MENU_ABOUT          3013
#define ID_MENU_UPDATE         3019
#define ID_MENU_LANG_ZH        3014
#define ID_MENU_LANG_TR        3015
#define ID_MENU_LANG_DE        3016

/* Control IDs */
#define IDC_BTN_PRIMARY     1001
#define IDC_BTN_CREATE      1002
#define IDC_BTN_SAVE        1003
#define IDC_BTN_MORE        1004
#define IDC_BTN_BANNER_1    1005
#define IDC_BTN_BANNER_2    1006
#define IDC_BTN_PICKCERT    1007
#define IDC_BTN_EYE_PASS    1008
#define IDC_BTN_EYE_CERT    1009
#define IDC_BTN_SEC_CERT    1010
#define IDC_BTN_SEC_NET     1011
#define IDC_BTN_SEC_LOG     1012
#define IDC_BTN_CONFLICT    1013
#define IDC_BTN_DIAG        1014
#define IDC_BTN_LOG_COPY    1015
#define IDC_BTN_LOG_SAVE    1016
#define IDC_BTN_LOG_CLEAR   1017
#define IDC_CHK_REMEMBER        1018
#define IDC_CHK_BACKUP_CONSENT  1019

#define IDC_CMB_PROFILE         1020
#define IDC_CHK_ALLOW_EXTRA_DNS 1021
#define IDC_CMB_PROTOCOL        1022
#define IDC_CMB_ROUTING_MODE    1023
#define IDC_CMB_CERT_SOURCE     1024
#define IDC_CHK_CERT_LM         1025
#define IDC_CHK_MIN_ON_CONNECT  1026
#define IDC_BTN_ROUTES          1027

#define IDC_LBL_PROFILE     1030
#define IDC_LBL_NAME        1031
#define IDC_LBL_SERVER      1032
#define IDC_LBL_PORT        1033
#define IDC_LBL_USER        1034
#define IDC_LBL_GROUP       1035
#define IDC_LBL_PASS        1036
#define IDC_LBL_OTP         1037
#define IDC_LBL_CERT        1038
#define IDC_LBL_CERTPASS    1039
#define IDC_LBL_BACKUP      1040
#define IDC_LBL_MTU         1041
#define IDC_LBL_INC         1042
#define IDC_LBL_EXC         1043
#define IDC_LBL_DOM         1044
#define IDC_LBL_NET_RESULT  1045
#define IDC_LBL_PROTOCOL    1046
#define IDC_LBL_ROUTING_MODE 1047
#define IDC_LBL_COEX_NOTE   1048
#define IDC_LBL_CERT_SOURCE 1049
#define IDC_LBL_CERT_HINT   1065

#define IDC_EDT_NAME        1050
#define IDC_EDT_SERVER      1051
#define IDC_EDT_PORT        1052
#define IDC_EDT_USER        1053
#define IDC_EDT_GROUP       1054
#define IDC_EDT_PASS        1055
#define IDC_EDT_OTP         1056
#define IDC_EDT_CERT        1057
#define IDC_EDT_CERTPASS    1058
#define IDC_EDT_BACKUP      1059
#define IDC_EDT_MTU         1060
#define IDC_EDT_INC         1061
#define IDC_EDT_EXC         1062
#define IDC_EDT_DOM         1063
#define IDC_EDT_LOGS        1064

#define MAX_TRAY_PROFILES 32

typedef struct ui_theme {
    int dark;
    COLORREF bg_top;
    COLORREF bg_bottom;
    COLORREF card_bg;
    COLORREF card_border;
    COLORREF input_bg;
    COLORREF input_border;
    COLORREF text;
    COLORREF text_muted;
    COLORREF accent;
    COLORREF accent_hover;
    COLORREF accent_text;
    COLORREF btn_bg;
    COLORREF btn_hover;
    COLORREF btn_border;
    COLORREF ok_bg;
    COLORREF ok_fg;
    COLORREF warn_bg;
    COLORREF warn_fg;
    COLORREF err_bg;
    COLORREF err_fg;
    COLORREF info_bg;
    COLORREF info_fg;
} ui_theme;

#define MAX_INPUT_FRAMES 14

typedef struct ui_input_frame {
    RECT rc;
    HWND edt;
    int visible;
} ui_input_frame;

typedef struct ui_card_rect {
    RECT rc;
    int visible;
    int kind; /* 0 = normal card, 1 = banner */
    int banner_severity;
} ui_card_rect;

struct oc_win_ui_app {
    HWND hwnd;
    HWND tooltip;
    HINSTANCE hinst;
    UINT dpi;
    UINT taskbar_created_msg;
    UINT activate_msg;
    int start_in_tray;
    NOTIFYICONDATAW nid;
    int tray_added;
    int allow_real_close;
    int updating_fields;
    int initialized;

    ui_theme theme;
    HFONT font_ui;
    HFONT font_ui_bold;
    HFONT font_label;
    HFONT font_title;
    HFONT font_section;
    HFONT font_mono;
    HFONT font_icon;
    HFONT font_icon_lg;
    HBRUSH br_card;
    HBRUSH br_input;
    HBRUSH br_bg;
    HICON hicon_app_big;
    HICON hicon_app_small;
    HICON tray_icons[5]; /* 0=disc, 1=conn, 2=ok, 3=warn, 4=err */

    int scroll_y;
    int content_height;
    RECT rc_sb_track;
    RECT rc_sb_thumb;
    int sb_visible;
    int sb_dragging;
    int sb_drag_offset_y;
    int sb_hovered;
    int sb_tracking_leave;

    /* State */
    int conn_state;
    int primary_enabled;
    int banner_severity;
    int sec_cert_open;
    int sec_net_open;
    int sec_log_open;
    int show_pass;
    int show_cert_pass;
    int chk_remember_val;
    int chk_allow_extra_dns_val;
    int chk_backup_consent_val;
    int chk_cert_lm_val;
    int chk_min_tray_val;
    int chk_min_on_connect_val;
    int chk_autoconnect_val;
    int chk_autostart_val;
    int cert_source_index; /* 0=none, 1=file, 2=systemStoreAuto */
    int lang_index; /* 0=sys, 1=ru, 2=en */
    int net_result_is_error;
    int hover_ctrl_id;

    wchar_t status_title[256];
    wchar_t status_subtitle[512];
    wchar_t primary_btn_text[128];
    wchar_t banner_text[1024];
    wchar_t banner_act1_text[128];
    wchar_t banner_act2_text[128];
    wchar_t coex_note_text[512];
    wchar_t cert_hint_text[512];
    wchar_t net_result_text[512];
    wchar_t last_log_text[65536];

    /* Cached localized strings */
    wchar_t lbl_create[64], lbl_save[64], lbl_more[128];
    wchar_t lbl_export[64], lbl_import[64], lbl_delete[128];
    wchar_t lbl_min_tray[128], lbl_min_on_connect[128], lbl_autoconnect[128], lbl_autostart[128];
    wchar_t lbl_lang[64], lbl_lang_sys[64], lbl_lang_ru[64], lbl_lang_en[64], lbl_lang_zh[64], lbl_lang_tr[64], lbl_lang_de[64];
    wchar_t lbl_sec_cert[128], lbl_sec_net[128], lbl_sec_log[128];
    wchar_t lbl_connect[64], lbl_disconnect[64], lbl_cancel[64];
    wchar_t lbl_conflict[128], lbl_diag[128], lbl_routes[128], lbl_routes_close[64];
    wchar_t lbl_copy[64], lbl_save_log[64], lbl_clear[64];
    wchar_t lbl_tray_show[128], lbl_tray_connect[128], lbl_tray_disc[128], lbl_tray_quit[128], lbl_tray_profiles[64];
    wchar_t tip_show_pw[128], tip_hide_pw[128], tip_pick_cert[128], tip_more[128];
    HWND about_hwnd;
    wchar_t about_title[128], about_close[64], update_label[128];
    wchar_t *about_body;
    HWND text_dlg_hwnd;
    wchar_t text_dlg_title[128], text_dlg_copy[64], text_dlg_close[64];
    wchar_t *text_dlg_body;
    HWND cred_dlg_hwnd;

    /* Cached profiles for tray menu */
    wchar_t *profile_names[MAX_TRAY_PROFILES];
    int profile_count;
    int selected_profile_idx;

    /* Painted card rectangles (in document coordinates) */
    ui_card_rect card_hero;
    ui_card_rect card_banner;
    ui_card_rect card_main;
    ui_card_rect card_sec_cert;
    ui_card_rect card_sec_net;
    ui_card_rect card_sec_log;
    RECT rc_hero_badge;
    RECT rc_hero_title;
    RECT rc_hero_sub;
    RECT rc_banner_text;
    ui_input_frame input_frames[MAX_INPUT_FRAMES];
    int input_frame_count;

    /* Controls */
    HWND btn_primary;
    HWND lbl_profile;
    HWND cmb_profile;
    HWND btn_create;
    HWND btn_save;
    HWND btn_more;
    HWND btn_banner_1;
    HWND btn_banner_2;

    HWND lbl_name, edt_name;
    HWND lbl_server, edt_server;
    HWND lbl_port, edt_port;
    HWND lbl_user, edt_user;
    HWND lbl_group, edt_group;
    HWND lbl_pass, edt_pass, btn_eye_pass;
    HWND lbl_otp, edt_otp;
    HWND chk_remember;
    HWND chk_min_on_connect;

    HWND btn_sec_cert;
    HWND lbl_cert_source, cmb_cert_source;
    HWND lbl_cert, edt_cert, btn_pick_cert;
    HWND lbl_certpass, edt_certpass, btn_eye_cert;
    HWND lbl_cert_hint, chk_cert_lm;

    HWND btn_sec_net;
    HWND lbl_protocol, cmb_protocol;
    HWND lbl_routing_mode, cmb_routing_mode;
    HWND lbl_backup, edt_backup;
    HWND lbl_mtu, edt_mtu;
    HWND chk_backup_consent;
    HWND lbl_coex_note;
    HWND lbl_inc, edt_inc;
    HWND lbl_exc, edt_exc;
    HWND lbl_dom, edt_dom;
    HWND chk_allow_extra_dns;
    HWND btn_conflict, btn_diag, btn_routes;
    HWND lbl_net_result;

    HWND btn_sec_log;
    HWND btn_log_copy, btn_log_save, btn_log_clear;
    HWND edt_logs;

    oc_win_ui_event_fn cb;
    void *ctx;
    HANDLE dispatch_handle;
    oc_win_ui_drain_fn drain_fn;
};

/* ---------- Utility helpers ---------- */

static int dp(const oc_win_ui_app *app, int logical) {
    UINT dpi = (app && app->dpi >= 72) ? app->dpi : 96;
    return MulDiv(logical, (int)dpi, 96);
}

static wchar_t *ui_u8_to_w(const char *s) {
    if (!s) return NULL;
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    if (n <= 0) return NULL;
    wchar_t *w = (wchar_t *)calloc((size_t)n, sizeof(wchar_t));
    if (!w) return NULL;
    MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}

static void copy_u8_w(wchar_t *dst, size_t dst_count, const char *src) {
    if (!dst || dst_count == 0) return;
    dst[0] = L'\0';
    if (!src || src[0] == '\0') return;
    MultiByteToWideChar(CP_UTF8, 0, src, -1, dst, (int)dst_count);
    dst[dst_count - 1] = L'\0';
}

static void set_wnd_u8(HWND hwnd, const char *s) {
    if (!hwnd) return;
    wchar_t *w = ui_u8_to_w(s ? s : "");
    if (w) { SetWindowTextW(hwnd, w); free(w); }
}

static void set_cue_u8(HWND hwnd, const char *s) {
    if (!hwnd) return;
    wchar_t *w = ui_u8_to_w(s ? s : "");
    if (w) {
        SendMessageW(hwnd, EM_SETCUEBANNER, (WPARAM)TRUE, (LPARAM)w);
        free(w);
    }
}

static void set_tooltip_text(oc_win_ui_app *app, HWND target, const wchar_t *text) {
    if (!app || !app->tooltip || !target) return;
    TOOLINFOW ti;
    ZeroMemory(&ti, sizeof(ti));
    ti.cbSize = sizeof(ti);
    ti.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    ti.hwnd = app->hwnd;
    ti.uId = (UINT_PTR)target;
    ti.lpszText = (LPWSTR)(text ? text : L"");
    if (!SendMessageW(app->tooltip, TTM_GETTOOLINFOW, 0, (LPARAM)&ti)) {
        SendMessageW(app->tooltip, TTM_ADDTOOLW, 0, (LPARAM)&ti);
    } else {
        SendMessageW(app->tooltip, TTM_UPDATETIPTEXTW, 0, (LPARAM)&ti);
    }
}

static int read_reg_dword(HKEY root, const wchar_t *subkey, const wchar_t *value, DWORD *out) {
    DWORD type = 0, data = 0, cb = sizeof(data);
    LONG rc = RegGetValueW(root, subkey, value, RRF_RT_REG_DWORD, &type, &data, &cb);
    if (rc == ERROR_SUCCESS && out) { *out = data; return 1; }
    return 0;
}

static COLORREF blend_color(COLORREF a, COLORREF b, int t_pct) {
    int r = (GetRValue(a) * (100 - t_pct) + GetRValue(b) * t_pct) / 100;
    int g = (GetGValue(a) * (100 - t_pct) + GetGValue(b) * t_pct) / 100;
    int bl = (GetBValue(a) * (100 - t_pct) + GetBValue(b) * t_pct) / 100;
    return RGB(r, g, bl);
}

static void detect_theme(oc_win_ui_app *app) {
    DWORD light = 1;
    (void)read_reg_dword(HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        L"AppsUseLightTheme", &light);
    int dark = (light == 0) ? 1 : 0;

    DWORD abgr = 0;
    COLORREF accent = dark ? RGB(96, 205, 255) : RGB(0, 103, 184);
    if (read_reg_dword(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\DWM", L"AccentColor", &abgr)) {
        COLORREF sys_acc = RGB(abgr & 0xFF, (abgr >> 8) & 0xFF, (abgr >> 16) & 0xFF);
        /* Keep readable contrast for primary button */
        accent = dark ? blend_color(sys_acc, RGB(180, 225, 255), 30) : sys_acc;
    }

    ui_theme *t = &app->theme;
    t->dark = dark;
    t->accent = accent;
    t->accent_hover = dark ? blend_color(accent, RGB(255, 255, 255), 14) : blend_color(accent, RGB(0, 0, 0), 12);

    if (dark) {
        t->bg_top = RGB(30, 34, 40);
        t->bg_bottom = RGB(30, 34, 40);
        t->card_bg = RGB(41, 45, 52);
        t->card_border = RGB(68, 73, 81);
        t->input_bg = RGB(46, 51, 59);
        t->input_border = RGB(106, 114, 126);
        t->text = RGB(243, 245, 248);
        t->text_muted = RGB(193, 202, 214);
        t->accent_text = RGB(14, 34, 54);
        t->btn_bg = RGB(52, 57, 66);
        t->btn_hover = RGB(66, 72, 82);
        t->btn_border = RGB(84, 90, 102);
        t->ok_bg = RGB(22, 68, 50);
        t->ok_fg = RGB(121, 229, 179);
        t->warn_bg = RGB(66, 44, 16);
        t->warn_fg = RGB(255, 190, 102);
        t->err_bg = RGB(74, 28, 28);
        t->err_fg = RGB(255, 148, 142);
        t->info_bg = RGB(22, 60, 93);
        t->info_fg = RGB(133, 202, 255);
    } else {
        t->bg_top = RGB(243, 246, 250);
        t->bg_bottom = RGB(243, 246, 250);
        t->card_bg = RGB(255, 255, 255);
        t->card_border = RGB(218, 225, 234);
        t->input_bg = RGB(255, 255, 255);
        t->input_border = RGB(166, 175, 187);
        t->text = RGB(25, 35, 49);
        t->text_muted = RGB(83, 98, 118);
        t->accent_text = RGB(255, 255, 255);
        t->btn_bg = RGB(255, 255, 255);
        t->btn_hover = RGB(241, 246, 252);
        t->btn_border = RGB(205, 213, 224);
        t->ok_bg = RGB(221, 246, 232);
        t->ok_fg = RGB(16, 117, 72);
        t->warn_bg = RGB(255, 243, 224);
        t->warn_fg = RGB(180, 88, 0);
        t->err_bg = RGB(253, 236, 234);
        t->err_fg = RGB(186, 36, 28);
        t->info_bg = RGB(229, 241, 255);
        t->info_fg = RGB(0, 103, 184);
    }
}

static void destroy_theme_resources(oc_win_ui_app *app) {
    if (app->br_card) { DeleteObject(app->br_card); app->br_card = NULL; }
    if (app->br_input) { DeleteObject(app->br_input); app->br_input = NULL; }
    if (app->br_bg) { DeleteObject(app->br_bg); app->br_bg = NULL; }
}

static void destroy_fonts(oc_win_ui_app *app) {
    HFONT *fonts[] = {
        &app->font_ui, &app->font_ui_bold, &app->font_label, &app->font_title,
        &app->font_section, &app->font_mono, &app->font_icon, &app->font_icon_lg
    };
    for (size_t i = 0; i < sizeof(fonts) / sizeof(fonts[0]); i++) {
        if (*fonts[i]) { DeleteObject(*fonts[i]); *fonts[i] = NULL; }
    }
}

static int font_exists(const wchar_t *name) {
    HDC hdc = GetDC(NULL);
    if (!hdc) return 0;
    int found = 0;
    LOGFONTW lf;
    ZeroMemory(&lf, sizeof(lf));
    lf.lfCharSet = DEFAULT_CHARSET;
    wcsncpy_s(lf.lfFaceName, _countof(lf.lfFaceName), name, _TRUNCATE);
    /* Quick check by trying CreateFontW and comparing face name via GetTextFaceW */
    HFONT hf = CreateFontW(-12, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, name);
    if (hf) {
        HGDIOBJ old = SelectObject(hdc, hf);
        wchar_t actual[LF_FACESIZE] = {0};
        if (GetTextFaceW(hdc, _countof(actual), actual) > 0 && _wcsicmp(actual, name) == 0) {
            found = 1;
        }
        SelectObject(hdc, old);
        DeleteObject(hf);
    }
    ReleaseDC(NULL, hdc);
    return found;
}

static HFONT make_font(const oc_win_ui_app *app, int pt_px, int weight, const wchar_t *face) {
    return CreateFontW(
        -dp(app, pt_px), 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, face
    );
}

static void apply_font_to_children(oc_win_ui_app *app) {
    HWND edits_and_btns[] = {
        app->btn_primary, app->cmb_profile, app->btn_create, app->btn_save, app->btn_more,
        app->btn_banner_1, app->btn_banner_2,
        app->edt_name, app->edt_server, app->edt_port, app->edt_user, app->edt_group,
        app->edt_pass, app->edt_otp, app->chk_remember,
        app->edt_cert, app->btn_pick_cert, app->edt_certpass,
        app->cmb_protocol, app->cmb_routing_mode,
        app->edt_backup, app->edt_mtu, app->chk_backup_consent,
        app->edt_inc, app->edt_exc, app->edt_dom, app->chk_allow_extra_dns,
        app->btn_conflict, app->btn_diag,
        app->btn_log_copy, app->btn_log_save, app->btn_log_clear
    };
    for (size_t i = 0; i < sizeof(edits_and_btns) / sizeof(edits_and_btns[0]); i++) {
        if (edits_and_btns[i]) {
            SendMessageW(edits_and_btns[i], WM_SETFONT, (WPARAM)app->font_ui, TRUE);
        }
    }
    HWND labels[] = {
        app->lbl_profile, app->lbl_name, app->lbl_server, app->lbl_port,
        app->lbl_user, app->lbl_group, app->lbl_pass, app->lbl_otp,
        app->lbl_cert_source, app->lbl_cert, app->lbl_certpass, app->lbl_cert_hint,
        app->lbl_protocol, app->lbl_routing_mode,
        app->lbl_backup, app->lbl_mtu, app->lbl_coex_note,
        app->lbl_inc, app->lbl_exc, app->lbl_dom,
        app->lbl_net_result
    };
    for (size_t i = 0; i < sizeof(labels) / sizeof(labels[0]); i++) {
        if (labels[i]) {
            SendMessageW(labels[i], WM_SETFONT, (WPARAM)app->font_label, TRUE);
        }
    }
    HWND sections[] = { app->btn_sec_cert, app->btn_sec_net, app->btn_sec_log };
    for (size_t i = 0; i < sizeof(sections) / sizeof(sections[0]); i++) {
        if (sections[i]) SendMessageW(sections[i], WM_SETFONT, (WPARAM)app->font_section, TRUE);
    }
    if (app->edt_logs) SendMessageW(app->edt_logs, WM_SETFONT, (WPARAM)app->font_mono, TRUE);
    if (app->btn_eye_pass) SendMessageW(app->btn_eye_pass, WM_SETFONT, (WPARAM)app->font_icon, TRUE);
    if (app->btn_eye_cert) SendMessageW(app->btn_eye_cert, WM_SETFONT, (WPARAM)app->font_icon, TRUE);
}

static void create_fonts(oc_win_ui_app *app) {
    destroy_fonts(app);
    const wchar_t *ui_face = font_exists(L"Segoe UI Variable Text") ? L"Segoe UI Variable Text" : L"Segoe UI";
    const wchar_t *disp_face = font_exists(L"Segoe UI Variable Display") ? L"Segoe UI Variable Display" : ui_face;
    const wchar_t *icon_face = font_exists(L"Segoe Fluent Icons") ? L"Segoe Fluent Icons" : L"Segoe MDL2 Assets";

    app->font_ui      = make_font(app, 14, FW_NORMAL, ui_face);
    app->font_ui_bold = make_font(app, 14, FW_SEMIBOLD, ui_face);
    app->font_label   = make_font(app, 13, FW_NORMAL, ui_face);
    app->font_title   = make_font(app, 21, FW_SEMIBOLD, disp_face);
    app->font_section = make_font(app, 14, FW_SEMIBOLD, ui_face);
    app->font_mono    = make_font(app, 12, FW_NORMAL, L"Consolas");
    app->font_icon    = make_font(app, 15, FW_NORMAL, icon_face);
    app->font_icon_lg = make_font(app, 26, FW_NORMAL, icon_face);
    apply_font_to_children(app);
}

static void apply_dwm_and_theme(oc_win_ui_app *app) {
    detect_theme(app);
    destroy_theme_resources(app);
    app->br_card = CreateSolidBrush(app->theme.card_bg);
    app->br_input = CreateSolidBrush(app->theme.input_bg);
    app->br_bg = CreateSolidBrush(app->theme.bg_bottom);

    if (app->hwnd) {
        BOOL dark = app->theme.dark ? TRUE : FALSE;
        (void)DwmSetWindowAttribute(app->hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
        DWORD corner = DWMWCP_ROUND;
        (void)DwmSetWindowAttribute(app->hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &corner, sizeof(corner));
        const wchar_t *wt = app->theme.dark ? L"DarkMode_Explorer" : L"Explorer";
        const wchar_t *cwt = app->theme.dark ? L"DarkMode_CFD" : L"Explorer";
        if (app->edt_logs) SetWindowTheme(app->edt_logs, wt, NULL);
        if (app->cmb_profile) SetWindowTheme(app->cmb_profile, cwt, NULL);
        if (app->cmb_cert_source) SetWindowTheme(app->cmb_cert_source, cwt, NULL);
        if (app->cmb_protocol) SetWindowTheme(app->cmb_protocol, cwt, NULL);
        if (app->cmb_routing_mode) SetWindowTheme(app->cmb_routing_mode, cwt, NULL);
        HWND edits[] = {
            app->edt_name, app->edt_server, app->edt_port, app->edt_user, app->edt_group,
            app->edt_pass, app->edt_otp, app->edt_cert, app->edt_certpass,
            app->edt_backup, app->edt_mtu, app->edt_inc, app->edt_exc, app->edt_dom
        };
        for (size_t i = 0; i < sizeof(edits) / sizeof(edits[0]); i++) {
            if (edits[i]) SetWindowTheme(edits[i], wt, NULL);
        }
        InvalidateRect(app->hwnd, NULL, TRUE);
    }
}

/* ---------- Icons & Tray ---------- */

static HICON load_res_icon(HINSTANCE hinst, int id, int size) {
    HICON h = (HICON)LoadImageW(hinst, MAKEINTRESOURCEW(id), IMAGE_ICON, size, size, LR_DEFAULTCOLOR);
    if (!h) h = LoadIconW(hinst, MAKEINTRESOURCEW(id));
    if (!h) h = LoadIconW(NULL, IDI_SHIELD);
    return h;
}

static int tray_icon_index_for_state(int state) {
    switch (state) {
        case OC_WIN_STATE_CONNECTING:
        case OC_WIN_STATE_DISCONNECTING:
            return 1;
        case OC_WIN_STATE_CONNECTED:
            return 2;
        case OC_WIN_STATE_RECONNECTING:
        case OC_WIN_STATE_NO_NETWORK:
        case OC_WIN_STATE_UNCERTAIN:
            return 3;
        case OC_WIN_STATE_ERROR:
            return 4;
        default:
            return 0;
    }
}

static void update_tray_visual(oc_win_ui_app *app) {
    if (!app || !app->tray_added) return;
    int idx = tray_icon_index_for_state(app->conn_state);
    app->nid.hIcon = app->tray_icons[idx] ? app->tray_icons[idx] : app->hicon_app_small;
    app->nid.uFlags = NIF_ICON | NIF_TIP;
    if (app->status_subtitle[0]) {
        _snwprintf_s(app->nid.szTip, _countof(app->nid.szTip), _TRUNCATE,
            L"Tunvireo VPN \x2014 %s (%s)", app->status_title, app->status_subtitle);
    } else {
        _snwprintf_s(app->nid.szTip, _countof(app->nid.szTip), _TRUNCATE,
            L"Tunvireo VPN \x2014 %s", app->status_title[0] ? app->status_title : L"Ready");
    }
    Shell_NotifyIconW(NIM_MODIFY, &app->nid);
}

static void ui_add_tray(oc_win_ui_app *app) {
    ZeroMemory(&app->nid, sizeof(app->nid));
    app->nid.cbSize = sizeof(app->nid);
    app->nid.hWnd = app->hwnd;
    app->nid.uID = 1;
    app->nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    app->nid.uCallbackMessage = WM_OC_TRAY;
    int idx = tray_icon_index_for_state(app->conn_state);
    app->nid.hIcon = app->tray_icons[idx] ? app->tray_icons[idx] : app->hicon_app_small;
    wcsncpy_s(app->nid.szTip, _countof(app->nid.szTip), L"Tunvireo VPN", _TRUNCATE);
    app->tray_added = Shell_NotifyIconW(NIM_ADD, &app->nid) ? 1 : 0;
    update_tray_visual(app);
}

static void ui_remove_tray(oc_win_ui_app *app) {
    if (app->tray_added) {
        Shell_NotifyIconW(NIM_DELETE, &app->nid);
        app->tray_added = 0;
    }
}

static void ui_about_update_font(HWND hwnd) {
    HFONT font = CreateFontW(-MulDiv(10, GetDpiForWindow(hwnd), 72), 0, 0, 0, FW_NORMAL,
        FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    if (!font) return;
    HFONT previous = (HFONT)GetPropW(hwnd, L"OpenConnectAboutFont");
    if (!SetPropW(hwnd, L"OpenConnectAboutFont", font)) {
        DeleteObject(font);
        return;
    }
    SendMessageW(GetDlgItem(hwnd, 1), WM_SETFONT, (WPARAM)font, TRUE);
    SendMessageW(GetDlgItem(hwnd, IDCANCEL), WM_SETFONT, (WPARAM)font, TRUE);
    if (previous) DeleteObject(previous);
}

static LRESULT CALLBACK about_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    oc_win_ui_app *app = (oc_win_ui_app *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    if (msg == WM_NCCREATE) {
        CREATESTRUCTW *cs = (CREATESTRUCTW *)lp;
        app = (oc_win_ui_app *)cs->lpCreateParams;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)app);
    }
    if (msg == WM_SIZE) {
        int dpi = (int)GetDpiForWindow(hwnd);
        int pad = MulDiv(16, dpi, 96), button_w = MulDiv(100, dpi, 96), button_h = MulDiv(32, dpi, 96);
        int width = LOWORD(lp), height = HIWORD(lp);
        MoveWindow(GetDlgItem(hwnd, 1), pad, pad, max(1, width - pad * 2),
                   max(1, height - pad * 3 - button_h), TRUE);
        MoveWindow(GetDlgItem(hwnd, IDCANCEL), max(pad, width - pad - button_w),
                   max(pad, height - pad - button_h), button_w, button_h, TRUE);
        return 0;
    }
    if (msg == WM_GETMINMAXINFO) {
        MINMAXINFO *info = (MINMAXINFO *)lp;
        info->ptMinTrackSize.x = MulDiv(360, GetDpiForWindow(hwnd), 96);
        info->ptMinTrackSize.y = MulDiv(280, GetDpiForWindow(hwnd), 96);
        return 0;
    }
    if (msg == WM_DPICHANGED) {
        RECT *rect = (RECT *)lp;
        SetWindowPos(hwnd, NULL, rect->left, rect->top, rect->right - rect->left,
            rect->bottom - rect->top, SWP_NOZORDER | SWP_NOACTIVATE);
        ui_about_update_font(hwnd);
        return 0;
    }
    if (msg == WM_COMMAND && LOWORD(wp) == IDCANCEL) {
        DestroyWindow(hwnd);
        return 0;
    }
    if (msg == WM_NCDESTROY) {
        if (app && app->about_hwnd == hwnd) app->about_hwnd = NULL;
        HFONT font = (HFONT)RemovePropW(hwnd, L"OpenConnectAboutFont");
        if (font) DeleteObject(font);
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void ui_show_about(oc_win_ui_app *app) {
    if (app->about_hwnd && IsWindow(app->about_hwnd)) {
        ShowWindow(app->about_hwnd, SW_RESTORE);
        SetForegroundWindow(app->about_hwnd);
        return;
    }
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = about_wndproc;
    wc.hInstance = app->hinst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"TunvireoVPNAboutWindow";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(WS_EX_DLGMODALFRAME, wc.lpszClassName,
        app->about_title[0] ? app->about_title : L"About Tunvireo VPN",
        WS_OVERLAPPEDWINDOW & ~WS_MAXIMIZEBOX, CW_USEDEFAULT, CW_USEDEFAULT,
        dp(app, 620), dp(app, 520), app->hwnd, NULL, app->hinst, app);
    if (!hwnd) return;
    app->about_hwnd = hwnd;
    HWND body = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", app->about_body ? app->about_body : L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
        0, 0, 1, 1, hwnd, (HMENU)(INT_PTR)1, app->hinst, NULL);
    HWND close = CreateWindowExW(0, L"BUTTON", app->about_close[0] ? app->about_close : L"Close",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 0, 0, 1, 1,
        hwnd, (HMENU)(INT_PTR)IDCANCEL, app->hinst, NULL);
    ui_about_update_font(hwnd);
    SendMessageW(body, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(dp(app, 8), dp(app, 8)));
    RECT rect;
    GetClientRect(hwnd, &rect);
    SendMessageW(hwnd, WM_SIZE, SIZE_RESTORED, MAKELPARAM(rect.right, rect.bottom));
    ShowWindow(hwnd, SW_SHOW);
    SetFocus(close);
}

static HMENU ui_build_tray_menu(oc_win_ui_app *app) {
    HMENU menu = CreatePopupMenu();
    if (!menu) return NULL;

    wchar_t status_line[320];
    _snwprintf_s(status_line, _countof(status_line), _TRUNCATE, L"%s",
        app->status_title[0] ? app->status_title : L"Tunvireo VPN");
    AppendMenuW(menu, MF_STRING | MF_DISABLED | MF_GRAYED, ID_TRAY_STATUS, status_line);
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);

    if (app->profile_count > 0) {
        HMENU sub = CreatePopupMenu();
        if (sub) {
            int max_p = app->profile_count > MAX_TRAY_PROFILES ? MAX_TRAY_PROFILES : app->profile_count;
            for (int i = 0; i < max_p; i++) {
                UINT flags = MF_STRING | (i == app->selected_profile_idx ? MF_CHECKED : 0);
                AppendMenuW(sub, flags, ID_TRAY_PROFILE_BASE + i,
                    app->profile_names[i] ? app->profile_names[i] : L"Profile");
            }
            AppendMenuW(menu, MF_POPUP, (UINT_PTR)sub,
                app->lbl_tray_profiles[0] ? app->lbl_tray_profiles : L"Profile");
        }
    }

    const wchar_t *primary_txt = app->primary_btn_text[0]
        ? app->primary_btn_text
        : (app->lbl_tray_connect[0] ? app->lbl_tray_connect : L"Connect");
    AppendMenuW(menu, MF_STRING | (app->primary_enabled ? 0 : MF_GRAYED), ID_TRAY_PRIMARY, primary_txt);
    AppendMenuW(menu, MF_STRING, ID_TRAY_ROUTES, app->lbl_routes[0] ? app->lbl_routes : L"VPN routes");
    AppendMenuW(menu, MF_STRING, ID_TRAY_SHOW, app->lbl_tray_show[0] ? app->lbl_tray_show : L"Show");
    AppendMenuW(menu, MF_STRING, ID_MENU_UPDATE, app->update_label[0] ? app->update_label : L"Check for updates");
    AppendMenuW(menu, MF_STRING, ID_MENU_ABOUT, app->about_title[0] ? app->about_title : L"About Tunvireo VPN");
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING, ID_TRAY_QUIT, app->lbl_tray_quit[0] ? app->lbl_tray_quit : L"Quit");
    return menu;
}

static void ui_show_tray_menu(oc_win_ui_app *app) {
    HMENU menu = ui_build_tray_menu(app);
    if (!menu) return;

    POINT pt;
    GetCursorPos(&pt);
    SetForegroundWindow(app->hwnd);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, app->hwnd, NULL);
    DestroyMenu(menu);
}

static HMENU ui_build_more_menu(oc_win_ui_app *app) {
    HMENU menu = CreatePopupMenu();
    if (!menu) return NULL;

    AppendMenuW(menu, MF_STRING, ID_MENU_IMPORT, app->lbl_import[0] ? app->lbl_import : L"Import");
    AppendMenuW(menu, MF_STRING, ID_MENU_EXPORT, app->lbl_export[0] ? app->lbl_export : L"Export");
    AppendMenuW(menu, MF_STRING, ID_MENU_DELETE, app->lbl_delete[0] ? app->lbl_delete : L"Delete profile");
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING | (app->chk_min_tray_val ? MF_CHECKED : 0),
        ID_MENU_MIN_TRAY, app->lbl_min_tray[0] ? app->lbl_min_tray : L"Minimize to tray");
    AppendMenuW(menu, MF_STRING | (app->chk_min_on_connect_val ? MF_CHECKED : 0),
        ID_MENU_MIN_ON_CONNECT, app->lbl_min_on_connect[0] ? app->lbl_min_on_connect : L"Minimize to tray on connect");
    AppendMenuW(menu, MF_STRING | (app->chk_autoconnect_val ? MF_CHECKED : 0),
        ID_MENU_AUTOCONNECT, app->lbl_autoconnect[0] ? app->lbl_autoconnect : L"Auto-connect on launch");
    AppendMenuW(menu, MF_STRING | (app->chk_autostart_val ? MF_CHECKED : 0),
        ID_MENU_AUTOSTART, app->lbl_autostart[0] ? app->lbl_autostart : L"Start at sign-in");
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);

    HMENU lang_sub = CreatePopupMenu();
    if (lang_sub) {
        AppendMenuW(lang_sub, MF_STRING | (app->lang_index == 0 ? MF_CHECKED : 0), ID_MENU_LANG_SYS,
            app->lbl_lang_sys[0] ? app->lbl_lang_sys : L"System");
        AppendMenuW(lang_sub, MF_STRING | (app->lang_index == 1 ? MF_CHECKED : 0), ID_MENU_LANG_RU,
            app->lbl_lang_ru[0] ? app->lbl_lang_ru : L"Русский");
        AppendMenuW(lang_sub, MF_STRING | (app->lang_index == 2 ? MF_CHECKED : 0), ID_MENU_LANG_EN,
            app->lbl_lang_en[0] ? app->lbl_lang_en : L"English");
        AppendMenuW(lang_sub, MF_STRING | (app->lang_index == 3 ? MF_CHECKED : 0), ID_MENU_LANG_ZH,
            app->lbl_lang_zh[0] ? app->lbl_lang_zh : L"\x7B80\x4F53\x4E2D\x6587");
        AppendMenuW(lang_sub, MF_STRING | (app->lang_index == 4 ? MF_CHECKED : 0), ID_MENU_LANG_TR,
            app->lbl_lang_tr[0] ? app->lbl_lang_tr : L"T\x00FCrk\x00E7e");
        AppendMenuW(lang_sub, MF_STRING | (app->lang_index == 5 ? MF_CHECKED : 0), ID_MENU_LANG_DE,
            app->lbl_lang_de[0] ? app->lbl_lang_de : L"Deutsch");
        AppendMenuW(menu, MF_POPUP, (UINT_PTR)lang_sub, app->lbl_lang[0] ? app->lbl_lang : L"Language");
    }

    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING, ID_MENU_UPDATE, app->update_label[0] ? app->update_label : L"Check for updates");
    AppendMenuW(menu, MF_STRING, ID_MENU_ABOUT, app->about_title[0] ? app->about_title : L"About Tunvireo VPN");
    return menu;
}

static void ui_show_more_menu(oc_win_ui_app *app) {
    HMENU menu = ui_build_more_menu(app);
    if (!menu) return;
    RECT rc;
    GetWindowRect(app->btn_more, &rc);
    TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_TOPALIGN, rc.left, rc.bottom + 2, 0, app->hwnd, NULL);
    DestroyMenu(menu);
}

int oc_win_ui_test_menu_update_before_about(int is_tray_menu) {
    oc_win_ui_app *dummy = (oc_win_ui_app *)calloc(1, sizeof(oc_win_ui_app));
    if (!dummy) return 0;
    HMENU menu = is_tray_menu ? ui_build_tray_menu(dummy) : ui_build_more_menu(dummy);
    free(dummy);
    if (!menu) return 0;
    int count = GetMenuItemCount(menu);
    int update_pos = -1;
    int about_pos = -1;
    for (int i = 0; i < count; i++) {
        UINT id = GetMenuItemID(menu, i);
        if (id == ID_MENU_UPDATE) update_pos = i;
        else if (id == ID_MENU_ABOUT) about_pos = i;
    }
    DestroyMenu(menu);
    return (update_pos >= 0 && about_pos >= 0 && update_pos + 1 == about_pos) ? 1 : 0;
}

/* ---------- Custom Painting ---------- */

static void draw_round_rect(HDC hdc, const RECT *rc, int radius, COLORREF fill, COLORREF border, int border_px) {
    HBRUSH br = CreateSolidBrush(fill);
    HPEN pen = border_px > 0 ? CreatePen(PS_SOLID, border_px, border) : (HPEN)GetStockObject(NULL_PEN);
    HGDIOBJ old_b = SelectObject(hdc, br);
    HGDIOBJ old_p = SelectObject(hdc, pen);
    RoundRect(hdc, rc->left, rc->top, rc->right, rc->bottom, radius, radius);
    SelectObject(hdc, old_p);
    SelectObject(hdc, old_b);
    if (border_px > 0) DeleteObject(pen);
    DeleteObject(br);
}

static void state_colors(const oc_win_ui_app *app, int state, COLORREF *out_bg, COLORREF *out_fg, const wchar_t **out_glyph) {
    const ui_theme *t = &app->theme;
    switch (state) {
        case OC_WIN_STATE_CONNECTED:
            *out_bg = t->ok_bg; *out_fg = t->ok_fg; *out_glyph = L"\xEA18"; /* ShieldSolid / Check */
            break;
        case OC_WIN_STATE_CONNECTING:
        case OC_WIN_STATE_DISCONNECTING:
            *out_bg = t->info_bg; *out_fg = t->info_fg; *out_glyph = L"\xE895"; /* Sync */
            break;
        case OC_WIN_STATE_RECONNECTING:
        case OC_WIN_STATE_NO_NETWORK:
        case OC_WIN_STATE_UNCERTAIN:
            *out_bg = t->warn_bg; *out_fg = t->warn_fg; *out_glyph = L"\xE7BA"; /* Warning */
            break;
        case OC_WIN_STATE_ERROR:
            *out_bg = t->err_bg; *out_fg = t->err_fg; *out_glyph = L"\xEA39"; /* ErrorBadge */
            break;
        default:
            *out_bg = t->dark ? RGB(54, 60, 70) : RGB(236, 240, 246);
            *out_fg = t->text_muted;
            *out_glyph = L"\xEA18"; /* Shield */
            break;
    }
}

static void paint_background(oc_win_ui_app *app, HDC hdc, const RECT *client) {
    int h = client->bottom - client->top;
    if (h <= 0) return;
    /* Subtle vertical gradient matching Windows 11 Mica tint */
    TRIVERTEX v[2];
    v[0].x = client->left; v[0].y = client->top;
    v[0].Red = (COLOR16)(GetRValue(app->theme.bg_top) << 8);
    v[0].Green = (COLOR16)(GetGValue(app->theme.bg_top) << 8);
    v[0].Blue = (COLOR16)(GetBValue(app->theme.bg_top) << 8);
    v[0].Alpha = 0;
    v[1].x = client->right; v[1].y = client->bottom;
    v[1].Red = (COLOR16)(GetRValue(app->theme.bg_bottom) << 8);
    v[1].Green = (COLOR16)(GetGValue(app->theme.bg_bottom) << 8);
    v[1].Blue = (COLOR16)(GetBValue(app->theme.bg_bottom) << 8);
    v[1].Alpha = 0;
    GRADIENT_RECT gr = { 0, 1 };
    GradientFill(hdc, v, 2, &gr, 1, GRADIENT_FILL_RECT_V);
}

static void paint_card_scrolled(oc_win_ui_app *app, HDC hdc, const ui_card_rect *c) {
    if (!c->visible) return;
    RECT rc = c->rc;
    OffsetRect(&rc, 0, -app->scroll_y);
    COLORREF fill = app->theme.card_bg;
    COLORREF border = app->theme.card_border;
    if (c->kind == 1) {
        switch (c->banner_severity) {
            case OC_WIN_BANNER_SUCCESS: fill = app->theme.ok_bg; border = app->theme.ok_fg; break;
            case OC_WIN_BANNER_WARNING: fill = app->theme.warn_bg; border = app->theme.warn_fg; break;
            case OC_WIN_BANNER_ERROR:   fill = app->theme.err_bg; border = app->theme.err_fg; break;
            default:                    fill = app->theme.info_bg; border = app->theme.info_fg; break;
        }
    }
    draw_round_rect(hdc, &rc, dp(app, 12), fill, border, 1);
}

static void paint_window_contents(oc_win_ui_app *app, HDC hdc, const RECT *client) {
    paint_background(app, hdc, client);
    SetBkMode(hdc, TRANSPARENT);

    paint_card_scrolled(app, hdc, &app->card_hero);
    paint_card_scrolled(app, hdc, &app->card_banner);
    paint_card_scrolled(app, hdc, &app->card_main);
    paint_card_scrolled(app, hdc, &app->card_sec_cert);
    paint_card_scrolled(app, hdc, &app->card_sec_net);
    paint_card_scrolled(app, hdc, &app->card_sec_log);

    /* Rounded Fluent input frames (vertically centering borderless single-line EDITs) */
    HWND focused_hwnd = GetFocus();
    for (int i = 0; i < app->input_frame_count; i++) {
        const ui_input_frame *f = &app->input_frames[i];
        if (!f->visible) continue;
        RECT irc = f->rc;
        OffsetRect(&irc, 0, -app->scroll_y);
        int is_focused = (focused_hwnd != NULL && focused_hwnd == f->edt) ? 1 : 0;
        COLORREF border = is_focused ? app->theme.accent : app->theme.input_border;
        draw_round_rect(hdc, &irc, dp(app, 6), app->theme.input_bg, border, 1);
        if (is_focused) {
            int acc_h = dp(app, 2);
            if (acc_h < 2) acc_h = 2;
            RECT bar = { irc.left + dp(app, 4), irc.bottom - acc_h, irc.right - dp(app, 4), irc.bottom };
            HBRUSH abr = CreateSolidBrush(app->theme.accent);
            FillRect(hdc, &bar, abr);
            DeleteObject(abr);
        }
    }

    /* Hero circular status badge + icon */
    if (app->card_hero.visible) {
        COLORREF badge_bg, badge_fg;
        const wchar_t *glyph = L"\xEA18";
        state_colors(app, app->conn_state, &badge_bg, &badge_fg, &glyph);
        RECT brc = app->rc_hero_badge;
        OffsetRect(&brc, 0, -app->scroll_y);
        HBRUSH bbr = CreateSolidBrush(badge_bg);
        HPEN bpen = (HPEN)GetStockObject(NULL_PEN);
        HGDIOBJ ob = SelectObject(hdc, bbr);
        HGDIOBJ op = SelectObject(hdc, bpen);
        Ellipse(hdc, brc.left, brc.top, brc.right, brc.bottom);
        SelectObject(hdc, op);
        SelectObject(hdc, ob);
        DeleteObject(bbr);

        HGDIOBJ of = SelectObject(hdc, app->font_icon_lg);
        SetTextColor(hdc, badge_fg);
        DrawTextW(hdc, glyph, -1, &brc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        SelectObject(hdc, of);

        /* Hero title & subtitle */
        RECT trc = app->rc_hero_title;
        OffsetRect(&trc, 0, -app->scroll_y);
        SelectObject(hdc, app->font_title);
        SetTextColor(hdc, app->theme.text);
        DrawTextW(hdc, app->status_title, -1, &trc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

        RECT src = app->rc_hero_sub;
        OffsetRect(&src, 0, -app->scroll_y);
        SelectObject(hdc, app->font_ui);
        SetTextColor(hdc, app->theme.text_muted);
        DrawTextW(hdc, app->status_subtitle, -1, &src, DT_LEFT | DT_TOP | DT_WORDBREAK | DT_NOPREFIX);
    }

    /* Multi-line banner text */
    if (app->card_banner.visible && app->banner_text[0]) {
        RECT tx = app->rc_banner_text;
        OffsetRect(&tx, 0, -app->scroll_y);
        COLORREF fg = app->theme.info_fg;
        if (app->banner_severity == OC_WIN_BANNER_SUCCESS) fg = app->theme.ok_fg;
        else if (app->banner_severity == OC_WIN_BANNER_WARNING) fg = app->theme.warn_fg;
        else if (app->banner_severity == OC_WIN_BANNER_ERROR) fg = app->theme.err_fg;
        SelectObject(hdc, app->font_ui);
        SetTextColor(hdc, fg);
        DrawTextW(hdc, app->banner_text, -1, &tx, DT_LEFT | DT_TOP | DT_WORDBREAK | DT_NOPREFIX);
    }

    /* Custom themed Fluent vertical scrollbar (client coords, never white in dark mode) */
    if (app->sb_visible) {
        int sb_r = dp(app, 8);
        COLORREF track_col = app->theme.dark ? RGB(36, 40, 48) : RGB(231, 236, 243);
        COLORREF thumb_col;
        if (app->theme.dark) {
            thumb_col = app->sb_dragging ? RGB(154, 164, 178) :
                        app->sb_hovered  ? RGB(130, 140, 154) :
                                           RGB(96, 105, 118);
        } else {
            thumb_col = app->sb_dragging ? RGB(110, 120, 134) :
                        app->sb_hovered  ? RGB(136, 146, 160) :
                                           RGB(172, 181, 194);
        }
        draw_round_rect(hdc, &app->rc_sb_track, sb_r, track_col, track_col, 0);
        draw_round_rect(hdc, &app->rc_sb_thumb, sb_r, thumb_col, thumb_col, 0);
    }
}

static void draw_owner_button(oc_win_ui_app *app, const DRAWITEMSTRUCT *dis) {
    int id = (int)dis->CtlID;
    HDC hdc = dis->hDC;
    RECT rc = dis->rcItem;
    int pressed = (dis->itemState & ODS_SELECTED) ? 1 : 0;
    int disabled = (dis->itemState & ODS_DISABLED) ? 1 : 0;
    int focused = (dis->itemState & ODS_FOCUS) ? 1 : 0;
    int hovered = (app->hover_ctrl_id == id) ? 1 : 0;
    const ui_theme *t = &app->theme;

    SetBkMode(hdc, TRANSPARENT);
    /* Fill parent card color behind rounded button corners */
    HBRUSH under = CreateSolidBrush(t->card_bg);
    if (id == IDC_BTN_CREATE || id == IDC_BTN_SAVE || id == IDC_BTN_MORE) {
        DeleteObject(under);
        under = CreateSolidBrush(t->bg_top);
    } else if (id == IDC_BTN_BANNER_1 || id == IDC_BTN_BANNER_2) {
        DeleteObject(under);
        COLORREF bf = t->info_bg;
        if (app->banner_severity == OC_WIN_BANNER_SUCCESS) bf = t->ok_bg;
        else if (app->banner_severity == OC_WIN_BANNER_WARNING) bf = t->warn_bg;
        else if (app->banner_severity == OC_WIN_BANNER_ERROR) bf = t->err_bg;
        under = CreateSolidBrush(bf);
    }
    FillRect(hdc, &rc, under);
    DeleteObject(under);

    /* Owner-drawn Fluent checkboxes (proper text contrast & wrapping in Dark & Light mode) */
    if (id == IDC_CHK_REMEMBER || id == IDC_CHK_MIN_ON_CONNECT || id == IDC_CHK_CERT_LM ||
        id == IDC_CHK_BACKUP_CONSENT || id == IDC_CHK_ALLOW_EXTRA_DNS) {
        int checked = (id == IDC_CHK_REMEMBER) ? app->chk_remember_val :
                      (id == IDC_CHK_MIN_ON_CONNECT) ? app->chk_min_on_connect_val :
                      (id == IDC_CHK_CERT_LM) ? app->chk_cert_lm_val :
                      (id == IDC_CHK_BACKUP_CONSENT) ? app->chk_backup_consent_val :
                                                       app->chk_allow_extra_dns_val;
        checked = checked ? 1 : 0;
        wchar_t label[512] = {0};
        GetWindowTextW(dis->hwndItem, label, _countof(label));
        int box_sz = dp(app, 18);
        int text_left = rc.left + 1 + box_sz + dp(app, 10);
        int text_w = rc.right - text_left;
        if (text_w < 10) text_w = 10;

        SelectObject(hdc, app->font_ui);
        RECT calc = { 0, 0, text_w, 0 };
        DrawTextW(hdc, label, -1, &calc, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
        int text_h = calc.bottom - calc.top;
        int is_multiline = (text_h > dp(app, 24)) ? 1 : 0;

        int bx = rc.left + 1;
        int by = is_multiline ? (rc.top + dp(app, 2)) : (rc.top + ((rc.bottom - rc.top) - box_sz) / 2);
        RECT box = { bx, by, bx + box_sz, by + box_sz };
        COLORREF bfill = checked ? t->accent : t->input_bg;
        COLORREF bborder = checked ? t->accent : t->input_border;
        draw_round_rect(hdc, &box, dp(app, 5), bfill, bborder, 1);
        if (checked) {
            SelectObject(hdc, app->font_icon);
            SetTextColor(hdc, t->accent_text);
            DrawTextW(hdc, L"\xE73E", -1, &box, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }
        RECT trc = { text_left, rc.top, rc.right, rc.bottom };
        SelectObject(hdc, app->font_ui);
        SetTextColor(hdc, t->text);
        UINT dt_flags = DT_LEFT | DT_NOPREFIX | (is_multiline ? (DT_TOP | DT_WORDBREAK) : (DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS));
        DrawTextW(hdc, label, -1, &trc, dt_flags);
        if (focused) {
            RECT frc = rc; InflateRect(&frc, -1, -1);
            DrawFocusRect(hdc, &frc);
        }
        return;
    }

    /* Section accordion headers */
    if (id == IDC_BTN_SEC_CERT || id == IDC_BTN_SEC_NET || id == IDC_BTN_SEC_LOG) {
        int is_open = (id == IDC_BTN_SEC_CERT) ? app->sec_cert_open :
                      (id == IDC_BTN_SEC_NET) ? app->sec_net_open : app->sec_log_open;
        const wchar_t *icon_glyph = (id == IDC_BTN_SEC_CERT) ? L"\xE8D7" :   /* Certificate */
                                    (id == IDC_BTN_SEC_NET)  ? L"\xE968" :   /* Network */
                                                               L"\xE8A5";    /* Document */
        const wchar_t *title = (id == IDC_BTN_SEC_CERT) ? app->lbl_sec_cert :
                               (id == IDC_BTN_SEC_NET)  ? app->lbl_sec_net : app->lbl_sec_log;
        COLORREF bg = (hovered || pressed) ? t->btn_hover : t->card_bg;
        RECT fill_rc = rc;
        InflateRect(&fill_rc, -1, -1);
        draw_round_rect(hdc, &fill_rc, dp(app, 10), bg, bg, 0);

        RECT irc = rc; irc.left += dp(app, 14); irc.right = irc.left + dp(app, 22);
        SelectObject(hdc, app->font_icon);
        SetTextColor(hdc, t->accent);
        DrawTextW(hdc, icon_glyph, -1, &irc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        RECT trc = rc; trc.left = irc.right + dp(app, 10); trc.right -= dp(app, 36);
        SelectObject(hdc, app->font_section);
        SetTextColor(hdc, t->text);
        DrawTextW(hdc, title, -1, &trc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);

        RECT crc = rc; crc.left = rc.right - dp(app, 34); crc.right -= dp(app, 12);
        SelectObject(hdc, app->font_icon);
        SetTextColor(hdc, t->text_muted);
        DrawTextW(hdc, is_open ? L"\xE70E" : L"\xE70D", -1, &crc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        if (focused) {
            RECT frc = rc; InflateRect(&frc, -3, -3);
            DrawFocusRect(hdc, &frc);
        }
        return;
    }

    int is_primary = (id == IDC_BTN_PRIMARY);
    COLORREF bg = is_primary ? t->accent : t->btn_bg;
    COLORREF fg = is_primary ? t->accent_text : t->text;
    COLORREF border = is_primary ? t->accent : t->btn_border;
    if (disabled) {
        bg = t->dark ? RGB(58, 62, 68) : RGB(224, 228, 234);
        fg = t->text_muted;
        border = bg;
    } else if (pressed) {
        bg = is_primary ? t->accent_hover : blend_color(t->btn_hover, t->text, 8);
    } else if (hovered) {
        bg = is_primary ? t->accent_hover : t->btn_hover;
    }

    RECT brc = rc;
    InflateRect(&brc, -1, -1);
    draw_round_rect(hdc, &brc, dp(app, 8), bg, border, is_primary ? 0 : 1);

    const wchar_t *glyph = NULL;
    wchar_t text[128] = {0};
    GetWindowTextW(dis->hwndItem, text, _countof(text));

    switch (id) {
        case IDC_BTN_PRIMARY:
            glyph = (app->conn_state == OC_WIN_STATE_CONNECTING || app->conn_state == OC_WIN_STATE_RECONNECTING)
                ? L"\xE711" : L"\xE7E8"; /* Cancel / PowerButton */
            break;
        case IDC_BTN_CREATE:   glyph = L"\xE710"; break; /* Add */
        case IDC_BTN_SAVE:     glyph = L"\xE74E"; break; /* Save */
        case IDC_BTN_MORE:     glyph = L"\xE712"; text[0] = L'\0'; break; /* More */
        case IDC_BTN_PICKCERT: glyph = L"\xE838"; text[0] = L'\0'; break; /* FolderOpen */
        case IDC_BTN_EYE_PASS:
            glyph = app->show_pass ? L"\xED1A" : L"\xE7B3"; text[0] = L'\0'; break;
        case IDC_BTN_EYE_CERT:
            glyph = app->show_cert_pass ? L"\xED1A" : L"\xE7B3"; text[0] = L'\0'; break;
        case IDC_BTN_CONFLICT: glyph = L"\xE721"; break; /* Search */
        case IDC_BTN_DIAG:     glyph = L"\xE9D9"; break; /* Diagnostic */
        case IDC_BTN_ROUTES:   glyph = L"\xE707"; break; /* MapPin / Routes */
        case IDC_BTN_LOG_COPY: glyph = L"\xE8C8"; break; /* Copy */
        case IDC_BTN_LOG_SAVE: glyph = L"\xE74E"; break; /* Save */
        case IDC_BTN_LOG_CLEAR:glyph = L"\xE74D"; break; /* Delete */
        default: break;
    }

    if (glyph && text[0] == L'\0') {
        SelectObject(hdc, app->font_icon);
        SetTextColor(hdc, fg);
        DrawTextW(hdc, glyph, -1, &brc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    } else if (glyph) {
        SelectObject(hdc, app->font_icon);
        SIZE ig = {0};
        GetTextExtentPoint32W(hdc, glyph, (int)wcslen(glyph), &ig);
        SelectObject(hdc, is_primary ? app->font_ui_bold : app->font_ui);
        SIZE tg = {0};
        GetTextExtentPoint32W(hdc, text, (int)wcslen(text), &tg);
        int gap = dp(app, 7);
        int total_w = ig.cx + gap + tg.cx;
        int start_x = brc.left + ((brc.right - brc.left) - total_w) / 2;
        if (start_x < brc.left + dp(app, 8)) start_x = brc.left + dp(app, 8);

        RECT irc = { start_x, brc.top, start_x + ig.cx, brc.bottom };
        SelectObject(hdc, app->font_icon);
        SetTextColor(hdc, fg);
        DrawTextW(hdc, glyph, -1, &irc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        RECT trc = { irc.right + gap, brc.top, brc.right - dp(app, 6), brc.bottom };
        SelectObject(hdc, is_primary ? app->font_ui_bold : app->font_ui);
        SetTextColor(hdc, fg);
        DrawTextW(hdc, text, -1, &trc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
    } else {
        SelectObject(hdc, is_primary ? app->font_ui_bold : app->font_ui);
        SetTextColor(hdc, fg);
        DrawTextW(hdc, text, -1, &brc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
    }

    if (focused) {
        RECT frc = brc;
        InflateRect(&frc, -3, -3);
        DrawFocusRect(hdc, &frc);
    }
}

/* ---------- Layout ---------- */

static int measure_wrapped_text_height(HDC hdc, HFONT font, const wchar_t *text, int width_px, int min_h) {
    if (!text || !text[0] || width_px <= 10) return min_h;
    HGDIOBJ old = SelectObject(hdc, font);
    RECT rc = { 0, 0, width_px, 0 };
    DrawTextW(hdc, text, -1, &rc, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    SelectObject(hdc, old);
    int h = rc.bottom - rc.top;
    return h > min_h ? h : min_h;
}

static void place_ctrl(HDWP *hdwp, HWND h, int x, int y, int w, int hgt, int scroll_y, int visible) {
    if (!h) return;
    if (visible) {
        ShowWindow(h, SW_SHOWNA);
        *hdwp = DeferWindowPos(*hdwp, h, NULL, x, y - scroll_y, w, hgt, SWP_NOZORDER | SWP_NOACTIVATE);
    } else {
        ShowWindow(h, SW_HIDE);
    }
}

static void place_input_field(
    oc_win_ui_app *app,
    HDWP *hdwp,
    int frame_idx,
    HWND edt,
    int x,
    int y,
    int w,
    int hgt,
    int text_h,
    int scroll_y,
    int visible
) {
    if (frame_idx >= 0 && frame_idx < MAX_INPUT_FRAMES) {
        SetRect(&app->input_frames[frame_idx].rc, x, y, x + w, y + hgt);
        app->input_frames[frame_idx].edt = edt;
        app->input_frames[frame_idx].visible = visible;
    }
    int pad_x = dp(app, 9);
    int inner_h = text_h + dp(app, 2);
    if (inner_h > hgt - 2) inner_h = hgt - 2;
    int inner_y = y + (hgt - inner_h) / 2;
    int inner_w = w - pad_x * 2;
    if (inner_w < 10) inner_w = 10;
    place_ctrl(hdwp, edt, x + pad_x, inner_y, inner_w, inner_h, scroll_y, visible);
}

static void relayout(oc_win_ui_app *app) {
    if (!app || !app->hwnd || !app->initialized) return;
    RECT client;
    GetClientRect(app->hwnd, &client);
    int cw = client.right - client.left;
    int ch = client.bottom - client.top;
    if (cw <= 0 || ch <= 0) return;

    int two_col = (cw >= dp(app, 570)) ? 1 : 0;
    int pad_x = dp(app, two_col ? 22 : 12);
    int gap_card = dp(app, 14);
    int card_pad = dp(app, two_col ? 18 : 12);
    int col_gap = dp(app, 18);
    int row_gap = dp(app, 14);
    int lbl_h = dp(app, 20);
    int lbl_gap = dp(app, 4);
    int inp_h = dp(app, 32);
    int btn_h = dp(app, 34);
    int sb_gutter = dp(app, 10);

    int inner_w = cw - pad_x * 2 - sb_gutter;
    if (inner_w < dp(app, 280)) inner_w = dp(app, 280);
    int content_x = pad_x + card_pad;
    int content_w = inner_w - card_pad * 2;
    int col_w = two_col ? (content_w - col_gap) / 2 : content_w;
    int col2_x = two_col ? (content_x + col_w + col_gap) : content_x;

    HDC hdc = GetDC(app->hwnd);
    TEXTMETRICW tm;
    ZeroMemory(&tm, sizeof(tm));
    HGDIOBJ old_tm_font = SelectObject(hdc, app->font_ui);
    GetTextMetricsW(hdc, &tm);
    SelectObject(hdc, old_tm_font);
    int text_h = tm.tmHeight > 0 ? tm.tmHeight : dp(app, 18);
    app->input_frame_count = MAX_INPUT_FRAMES;
    int y = dp(app, 16);

    /* 1. Hero Card */
    int hero_btn_w = dp(app, 168);
    int badge_sz = dp(app, 54);
    int hero_text_w = two_col
        ? (content_w - badge_sz - dp(app, 16) - hero_btn_w - dp(app, 16))
        : (content_w - badge_sz - dp(app, 14));
    if (hero_text_w < dp(app, 120)) hero_text_w = dp(app, 120);
    int sub_h = measure_wrapped_text_height(hdc, app->font_ui, app->status_subtitle, hero_text_w, dp(app, 20));
    int hero_top_h = dp(app, 30) + sub_h;
    if (hero_top_h < badge_sz) hero_top_h = badge_sz;
    int hero_h = card_pad * 2 + hero_top_h + (two_col ? 0 : (dp(app, 12) + dp(app, 40)));

    SetRect(&app->card_hero.rc, pad_x, y, pad_x + inner_w, y + hero_h);
    app->card_hero.visible = 1;
    app->card_hero.kind = 0;

    int hero_cy = y + card_pad + (hero_top_h - badge_sz) / 2;
    SetRect(&app->rc_hero_badge, content_x, hero_cy, content_x + badge_sz, hero_cy + badge_sz);
    int tx = content_x + badge_sz + dp(app, 15);
    int ty = y + card_pad + (hero_top_h - (dp(app, 28) + sub_h)) / 2;
    SetRect(&app->rc_hero_title, tx, ty, tx + hero_text_w, ty + dp(app, 28));
    SetRect(&app->rc_hero_sub, tx, ty + dp(app, 28), tx + hero_text_w, ty + dp(app, 28) + sub_h);
    y += hero_h + gap_card;

    int hero_btn_x = two_col ? (content_x + content_w - hero_btn_w) : content_x;
    int hero_btn_y = two_col ? (app->card_hero.rc.top + (hero_h - dp(app, 40)) / 2) : (app->card_hero.rc.bottom - card_pad - dp(app, 40));
    int hero_btn_actual_w = two_col ? hero_btn_w : content_w;

    /* 2. Profile Toolbar */
    int tb_y = y;
    int more_w = dp(app, 38);
    int create_w = dp(app, 108);
    int save_w = dp(app, 118);
    int tb_gap = dp(app, 8);
    int cmb_w = two_col ? (inner_w - create_w - save_w - more_w - tb_gap * 3) : inner_w;
    if (cmb_w < dp(app, 140)) cmb_w = dp(app, 140);
    int tb_btns_y = two_col ? (tb_y + lbl_h + lbl_gap) : (tb_y + lbl_h + lbl_gap + inp_h + tb_gap);
    int tb_h = two_col ? (lbl_h + lbl_gap + btn_h) : (lbl_h + lbl_gap + inp_h + tb_gap + btn_h);
    y += tb_h + gap_card;

    /* 3. Dynamic Banner (hidden when empty) */
    int banner_has_text = (app->banner_text[0] != L'\0') ? 1 : 0;
    int banner_has_acts = (app->banner_act1_text[0] != L'\0' || app->banner_act2_text[0] != L'\0') ? 1 : 0;
    int b_pad = dp(app, 14);
    int b_act1_w = dp(app, 168);
    int b_act2_w = dp(app, 180);
    int b_btn_y = 0;
    if (banner_has_text) {
        int b_txt_w = inner_w - b_pad * 2;
        int b_txt_h = measure_wrapped_text_height(hdc, app->font_ui, app->banner_text, b_txt_w, dp(app, 22));
        int b_h = b_pad * 2 + b_txt_h + (banner_has_acts ? (dp(app, 10) + dp(app, 32)) : 0);
        SetRect(&app->card_banner.rc, pad_x, y, pad_x + inner_w, y + b_h);
        app->card_banner.visible = 1;
        app->card_banner.kind = 1;
        app->card_banner.banner_severity = app->banner_severity;
        SetRect(&app->rc_banner_text, pad_x + b_pad, y + b_pad, pad_x + inner_w - b_pad, y + b_pad + b_txt_h);
        b_btn_y = y + b_pad + b_txt_h + dp(app, 10);
        y += b_h + gap_card;
    } else {
        app->card_banner.visible = 0;
        SetRectEmpty(&app->card_banner.rc);
    }

    /* 4. Main Form Card (6 fields + Remember checkbox) */
    int main_top = y;
    int fy = main_top + card_pad;
    int name_x = content_x, name_y = fy, name_w = col_w;
    int srv_y = two_col ? fy : (fy + lbl_h + lbl_gap + inp_h + row_gap);
    int port_w = dp(app, 86);
    int srv_w = col_w - port_w - dp(app, 10);
    int srv_x = col2_x;
    int port_x = srv_x + srv_w + dp(app, 10);
    fy = srv_y + lbl_h + lbl_gap + inp_h + row_gap;

    int usr_x = content_x, usr_y = fy, usr_w = col_w;
    int grp_y = two_col ? fy : (fy + lbl_h + lbl_gap + inp_h + row_gap);
    int grp_x = col2_x, grp_w = col_w;
    fy = grp_y + lbl_h + lbl_gap + inp_h + row_gap;

    int eye_w = dp(app, 34);
    int pw_x = content_x, pw_y = fy, pw_w = col_w - eye_w - dp(app, 4);
    int otp_y = two_col ? fy : (fy + lbl_h + lbl_gap + inp_h + row_gap);
    int otp_x = col2_x, otp_w = col_w;
    fy = otp_y + lbl_h + lbl_gap + inp_h + dp(app, 12);

    int rem_y = fy;
    int rem_h = dp(app, 24);
    int moc_y = rem_y + rem_h + dp(app, 6);
    int moc_h = dp(app, 24);
    fy = moc_y + moc_h + card_pad;
    SetRect(&app->card_main.rc, pad_x, main_top, pad_x + inner_w, fy);
    app->card_main.visible = 1;
    app->card_main.kind = 0;
    y = fy + gap_card;

    /* 5. Collapsible Section: Certificate */
    int cert_is_file = (app->cert_source_index == 1) ? 1 : 0;
    int cert_is_sys  = (app->cert_source_index == 2) ? 1 : 0;
    int sec_hdr_h = dp(app, 46);
    int cert_top = y;
    int cert_h = sec_hdr_h;
    int cert_src_y = cert_top + sec_hdr_h + dp(app, 6);
    int cert_path_y = cert_src_y + lbl_h + lbl_gap + inp_h + row_gap;
    int cert_pick_w = dp(app, 38);
    int cert_edt_w = col_w - cert_pick_w - dp(app, 6);
    int cert_pw_y = two_col ? cert_path_y : (cert_path_y + lbl_h + lbl_gap + inp_h + row_gap);
    int cert_pw_w = col_w - eye_w - dp(app, 4);
    int cert_hint_y = cert_path_y;
    int cert_hint_h = app->cert_hint_text[0]
        ? measure_wrapped_text_height(hdc, app->font_label, app->cert_hint_text, content_w, dp(app, 20))
        : dp(app, 20);
    int cert_lm_y = cert_hint_y + cert_hint_h + dp(app, 10);
    int cert_lm_h = dp(app, 24);
    if (app->sec_cert_open) {
        if (cert_is_file) {
            cert_h = (cert_pw_y - cert_top) + lbl_h + lbl_gap + inp_h + card_pad;
        } else if (cert_is_sys) {
            cert_h = (cert_lm_y - cert_top) + cert_lm_h + card_pad;
        } else {
            cert_h = (cert_src_y - cert_top) + lbl_h + lbl_gap + inp_h + card_pad;
        }
    }
    SetRect(&app->card_sec_cert.rc, pad_x, cert_top, pad_x + inner_w, cert_top + cert_h);
    app->card_sec_cert.visible = 1;
    app->card_sec_cert.kind = 0;
    y += cert_h + gap_card;

    /* 6. Collapsible Section: Network & Routes */
    int net_top = y;
    int net_h = sec_hdr_h;
    int chk_text_w = content_w - dp(app, 29);
    if (chk_text_w < dp(app, 80)) chk_text_w = dp(app, 80);

    wchar_t bc_txt[512] = {0};
    wchar_t dns_txt[512] = {0};
    if (app->chk_backup_consent) GetWindowTextW(app->chk_backup_consent, bc_txt, _countof(bc_txt));
    if (app->chk_allow_extra_dns) GetWindowTextW(app->chk_allow_extra_dns, dns_txt, _countof(dns_txt));

    int n_y0 = net_top + sec_hdr_h + dp(app, 6);
    int n_mode_y = two_col ? n_y0 : (n_y0 + lbl_h + lbl_gap + inp_h + row_gap);
    int n_y1 = n_mode_y + lbl_h + lbl_gap + inp_h + row_gap;
    int n_mtu_y = two_col ? n_y1 : (n_y1 + lbl_h + lbl_gap + inp_h + row_gap);
    int n_bc_y = n_mtu_y + lbl_h + lbl_gap + inp_h + dp(app, 12);
    int n_bc_h = measure_wrapped_text_height(hdc, app->font_ui, bc_txt, chk_text_w, dp(app, 24));
    int n_note_y = n_bc_y + n_bc_h + dp(app, 10);
    int n_note_h = app->coex_note_text[0]
        ? measure_wrapped_text_height(hdc, app->font_label, app->coex_note_text, content_w, dp(app, 20))
        : 0;
    int n_y2 = n_note_h > 0 ? (n_note_y + n_note_h + dp(app, 12)) : (n_bc_y + n_bc_h + row_gap);
    int n_exc_y = two_col ? n_y2 : (n_y2 + lbl_h + lbl_gap + inp_h + row_gap);
    int n_y3 = n_exc_y + lbl_h + lbl_gap + inp_h + row_gap;
    int n_dns_y = n_y3 + lbl_h + lbl_gap + inp_h + dp(app, 12);
    int n_dns_h = measure_wrapped_text_height(hdc, app->font_ui, dns_txt, chk_text_w, dp(app, 24));
    int n_btn_y = n_dns_y + n_dns_h + row_gap;
    int n_btn_rows = (content_w >= dp(app, 540)) ? 1 : 2;
    int n_btn_total_h = n_btn_rows == 1 ? btn_h : (btn_h * 2 + dp(app, 8));
    int n_res_y = n_btn_y + n_btn_total_h + dp(app, 8);
    int n_res_h = 0;
    if (app->sec_net_open) {
        if (app->net_result_text[0]) {
            n_res_h = measure_wrapped_text_height(hdc, app->font_label, app->net_result_text, content_w, dp(app, 20));
            net_h = (n_res_y - net_top) + n_res_h + card_pad;
        } else {
            net_h = (n_btn_y - net_top) + n_btn_total_h + card_pad;
        }
    }
    SetRect(&app->card_sec_net.rc, pad_x, net_top, pad_x + inner_w, net_top + net_h);
    app->card_sec_net.visible = 1;
    app->card_sec_net.kind = 0;
    y += net_h + gap_card;

    /* 7. Collapsible Section: Logs */
    int log_top = y;
    int log_h = sec_hdr_h;
    int l_tb_y = log_top + sec_hdr_h + dp(app, 6);
    int l_edt_y = l_tb_y + dp(app, 32) + dp(app, 8);
    int l_edt_h = dp(app, 180);
    if (app->sec_log_open) {
        log_h = (l_edt_y - log_top) + l_edt_h + card_pad;
    }
    SetRect(&app->card_sec_log.rc, pad_x, log_top, pad_x + inner_w, log_top + log_h);
    app->card_sec_log.visible = 1;
    app->card_sec_log.kind = 0;
    y += log_h + dp(app, 20);

    ReleaseDC(app->hwnd, hdc);

    app->content_height = y;
    int max_scroll = app->content_height - ch;
    if (max_scroll < 0) max_scroll = 0;
    if (app->scroll_y > max_scroll) app->scroll_y = max_scroll;
    if (app->scroll_y < 0) app->scroll_y = 0;

    if (max_scroll > 0) {
        app->sb_visible = 1;
        int tr_left = cw - dp(app, 12);
        int tr_right = cw - dp(app, 4);
        int tr_top = dp(app, 6);
        int tr_bottom = ch - dp(app, 6);
        if (tr_bottom < tr_top + dp(app, 40)) tr_bottom = tr_top + dp(app, 40);
        int track_h = tr_bottom - tr_top;
        int thumb_h = MulDiv(ch, track_h, app->content_height);
        int min_thumb = dp(app, 36);
        if (thumb_h < min_thumb) thumb_h = min_thumb;
        if (thumb_h > track_h) thumb_h = track_h;
        int avail = track_h - thumb_h;
        int thumb_y = tr_top + (avail > 0 ? MulDiv(app->scroll_y, avail, max_scroll) : 0);
        SetRect(&app->rc_sb_track, tr_left, tr_top, tr_right, tr_bottom);
        SetRect(&app->rc_sb_thumb, tr_left, thumb_y, tr_right, thumb_y + thumb_h);
    } else {
        app->sb_visible = 0;
        app->sb_dragging = 0;
        app->sb_hovered = 0;
        SetRectEmpty(&app->rc_sb_track);
        SetRectEmpty(&app->rc_sb_thumb);
    }

    int sy = app->scroll_y;
    HDWP hdwp = BeginDeferWindowPos(80);
    if (!hdwp) return;

    place_ctrl(&hdwp, app->btn_primary, hero_btn_x, hero_btn_y, hero_btn_actual_w, dp(app, 40), sy, 1);

    /* Toolbar */
    place_ctrl(&hdwp, app->lbl_profile, pad_x, tb_y, cmb_w, lbl_h, sy, 1);
    place_ctrl(&hdwp, app->cmb_profile, pad_x, tb_y + lbl_h + lbl_gap, cmb_w, dp(app, 240), sy, 1);
    if (two_col) {
        int bx = pad_x + cmb_w + tb_gap;
        place_ctrl(&hdwp, app->btn_create, bx, tb_btns_y, create_w, btn_h, sy, 1);
        bx += create_w + tb_gap;
        place_ctrl(&hdwp, app->btn_save, bx, tb_btns_y, save_w, btn_h, sy, 1);
        bx += save_w + tb_gap;
        place_ctrl(&hdwp, app->btn_more, bx, tb_btns_y, more_w, btn_h, sy, 1);
    } else {
        int bx = pad_x;
        int w_half = (inner_w - more_w - tb_gap * 2) / 2;
        place_ctrl(&hdwp, app->btn_create, bx, tb_btns_y, w_half, btn_h, sy, 1);
        bx += w_half + tb_gap;
        place_ctrl(&hdwp, app->btn_save, bx, tb_btns_y, w_half, btn_h, sy, 1);
        bx += w_half + tb_gap;
        place_ctrl(&hdwp, app->btn_more, bx, tb_btns_y, more_w, btn_h, sy, 1);
    }

    /* Banner actions */
    place_ctrl(&hdwp, app->btn_banner_1, pad_x + b_pad, b_btn_y, b_act1_w, dp(app, 32), sy,
        banner_has_text && app->banner_act1_text[0] != L'\0');
    place_ctrl(&hdwp, app->btn_banner_2, pad_x + b_pad + b_act1_w + dp(app, 8), b_btn_y, b_act2_w, dp(app, 32), sy,
        banner_has_text && app->banner_act2_text[0] != L'\0');

    /* Main form */
    place_ctrl(&hdwp, app->lbl_name, name_x, name_y, name_w, lbl_h, sy, 1);
    place_input_field(app, &hdwp, 0, app->edt_name, name_x, name_y + lbl_h + lbl_gap, name_w, inp_h, text_h, sy, 1);
    place_ctrl(&hdwp, app->lbl_server, srv_x, srv_y, srv_w, lbl_h, sy, 1);
    place_input_field(app, &hdwp, 1, app->edt_server, srv_x, srv_y + lbl_h + lbl_gap, srv_w, inp_h, text_h, sy, 1);
    place_ctrl(&hdwp, app->lbl_port, port_x, srv_y, port_w, lbl_h, sy, 1);
    place_input_field(app, &hdwp, 2, app->edt_port, port_x, srv_y + lbl_h + lbl_gap, port_w, inp_h, text_h, sy, 1);

    place_ctrl(&hdwp, app->lbl_user, usr_x, usr_y, usr_w, lbl_h, sy, 1);
    place_input_field(app, &hdwp, 3, app->edt_user, usr_x, usr_y + lbl_h + lbl_gap, usr_w, inp_h, text_h, sy, 1);
    place_ctrl(&hdwp, app->lbl_group, grp_x, grp_y, grp_w, lbl_h, sy, 1);
    place_input_field(app, &hdwp, 4, app->edt_group, grp_x, grp_y + lbl_h + lbl_gap, grp_w, inp_h, text_h, sy, 1);

    place_ctrl(&hdwp, app->lbl_pass, pw_x, pw_y, col_w, lbl_h, sy, 1);
    place_input_field(app, &hdwp, 5, app->edt_pass, pw_x, pw_y + lbl_h + lbl_gap, pw_w, inp_h, text_h, sy, 1);
    place_ctrl(&hdwp, app->btn_eye_pass, pw_x + pw_w + dp(app, 4), pw_y + lbl_h + lbl_gap, eye_w, inp_h, sy, 1);
    place_ctrl(&hdwp, app->lbl_otp, otp_x, otp_y, otp_w, lbl_h, sy, 1);
    place_input_field(app, &hdwp, 6, app->edt_otp, otp_x, otp_y + lbl_h + lbl_gap, otp_w, inp_h, text_h, sy, 1);
    place_ctrl(&hdwp, app->chk_remember, content_x, rem_y, content_w, rem_h, sy, 1);
    place_ctrl(&hdwp, app->chk_min_on_connect, content_x, moc_y, content_w, moc_h, sy, 1);

    /* Certificate section */
    int show_cert_file = app->sec_cert_open && cert_is_file;
    int show_cert_sys  = app->sec_cert_open && cert_is_sys;
    place_ctrl(&hdwp, app->btn_sec_cert, pad_x + 2, cert_top + 2, inner_w - 4, sec_hdr_h - 4, sy, 1);
    place_ctrl(&hdwp, app->lbl_cert_source, content_x, cert_src_y, content_w, lbl_h, sy, app->sec_cert_open);
    place_ctrl(&hdwp, app->cmb_cert_source, content_x, cert_src_y + lbl_h + lbl_gap, col_w, dp(app, 200), sy, app->sec_cert_open);
    place_ctrl(&hdwp, app->lbl_cert, content_x, cert_path_y, col_w, lbl_h, sy, show_cert_file);
    place_input_field(app, &hdwp, 7, app->edt_cert, content_x, cert_path_y + lbl_h + lbl_gap, cert_edt_w, inp_h, text_h, sy, show_cert_file);
    place_ctrl(&hdwp, app->btn_pick_cert, content_x + cert_edt_w + dp(app, 6), cert_path_y + lbl_h + lbl_gap, cert_pick_w, inp_h, sy, show_cert_file);
    place_ctrl(&hdwp, app->lbl_certpass, col2_x, cert_pw_y, col_w, lbl_h, sy, show_cert_file);
    place_input_field(app, &hdwp, 8, app->edt_certpass, col2_x, cert_pw_y + lbl_h + lbl_gap, cert_pw_w, inp_h, text_h, sy, show_cert_file);
    place_ctrl(&hdwp, app->btn_eye_cert, col2_x + cert_pw_w + dp(app, 4), cert_pw_y + lbl_h + lbl_gap, eye_w, inp_h, sy, show_cert_file);
    place_ctrl(&hdwp, app->lbl_cert_hint, content_x, cert_hint_y, content_w, cert_hint_h, sy, show_cert_sys);
    place_ctrl(&hdwp, app->chk_cert_lm, content_x, cert_lm_y, content_w, cert_lm_h, sy, show_cert_sys);

    /* Network section */
    place_ctrl(&hdwp, app->btn_sec_net, pad_x + 2, net_top + 2, inner_w - 4, sec_hdr_h - 4, sy, 1);
    place_ctrl(&hdwp, app->lbl_protocol, content_x, n_y0, col_w, lbl_h, sy, app->sec_net_open);
    place_ctrl(&hdwp, app->cmb_protocol, content_x, n_y0 + lbl_h + lbl_gap, col_w, dp(app, 220), sy, app->sec_net_open);
    place_ctrl(&hdwp, app->lbl_routing_mode, col2_x, n_mode_y, col_w, lbl_h, sy, app->sec_net_open);
    place_ctrl(&hdwp, app->cmb_routing_mode, col2_x, n_mode_y + lbl_h + lbl_gap, col_w, dp(app, 200), sy, app->sec_net_open);

    place_ctrl(&hdwp, app->lbl_backup, content_x, n_y1, col_w, lbl_h, sy, app->sec_net_open);
    place_input_field(app, &hdwp, 9, app->edt_backup, content_x, n_y1 + lbl_h + lbl_gap, col_w, inp_h, text_h, sy, app->sec_net_open);
    place_ctrl(&hdwp, app->lbl_mtu, col2_x, n_mtu_y, col_w, lbl_h, sy, app->sec_net_open);
    place_input_field(app, &hdwp, 10, app->edt_mtu, col2_x, n_mtu_y + lbl_h + lbl_gap, col_w, inp_h, text_h, sy, app->sec_net_open);

    place_ctrl(&hdwp, app->chk_backup_consent, content_x, n_bc_y, content_w, n_bc_h, sy, app->sec_net_open);
    place_ctrl(&hdwp, app->lbl_coex_note, content_x, n_note_y, content_w, n_note_h > 0 ? n_note_h : 1, sy,
        app->sec_net_open && n_note_h > 0);

    place_ctrl(&hdwp, app->lbl_inc, content_x, n_y2, col_w, lbl_h, sy, app->sec_net_open);
    place_input_field(app, &hdwp, 11, app->edt_inc, content_x, n_y2 + lbl_h + lbl_gap, col_w, inp_h, text_h, sy, app->sec_net_open);
    place_ctrl(&hdwp, app->lbl_exc, col2_x, n_exc_y, col_w, lbl_h, sy, app->sec_net_open);
    place_input_field(app, &hdwp, 12, app->edt_exc, col2_x, n_exc_y + lbl_h + lbl_gap, col_w, inp_h, text_h, sy, app->sec_net_open);

    place_ctrl(&hdwp, app->lbl_dom, content_x, n_y3, content_w, lbl_h, sy, app->sec_net_open);
    place_input_field(app, &hdwp, 13, app->edt_dom, content_x, n_y3 + lbl_h + lbl_gap, content_w, inp_h, text_h, sy, app->sec_net_open);

    place_ctrl(&hdwp, app->chk_allow_extra_dns, content_x, n_dns_y, content_w, n_dns_h, sy, app->sec_net_open);

    int nw1 = dp(app, 180), nw2 = dp(app, 180), nw3 = dp(app, 160);
    if (n_btn_rows == 1) {
        place_ctrl(&hdwp, app->btn_conflict, content_x, n_btn_y, nw1, btn_h, sy, app->sec_net_open);
        place_ctrl(&hdwp, app->btn_diag, content_x + nw1 + dp(app, 8), n_btn_y, nw2, btn_h, sy, app->sec_net_open);
        place_ctrl(&hdwp, app->btn_routes, content_x + nw1 + nw2 + dp(app, 16), n_btn_y, nw3, btn_h, sy, app->sec_net_open);
    } else {
        int half_w = (content_w - dp(app, 8)) / 2;
        place_ctrl(&hdwp, app->btn_conflict, content_x, n_btn_y, half_w, btn_h, sy, app->sec_net_open);
        place_ctrl(&hdwp, app->btn_diag, content_x + half_w + dp(app, 8), n_btn_y, half_w, btn_h, sy, app->sec_net_open);
        place_ctrl(&hdwp, app->btn_routes, content_x, n_btn_y + btn_h + dp(app, 8), content_w, btn_h, sy, app->sec_net_open);
    }
    place_ctrl(&hdwp, app->lbl_net_result, content_x, n_res_y, content_w, n_res_h > 0 ? n_res_h : 1, sy,
        app->sec_net_open && app->net_result_text[0] != L'\0');

    /* Logs section */
    place_ctrl(&hdwp, app->btn_sec_log, pad_x + 2, log_top + 2, inner_w - 4, sec_hdr_h - 4, sy, 1);
    int lw = dp(app, 128);
    place_ctrl(&hdwp, app->btn_log_copy, content_x, l_tb_y, lw, dp(app, 32), sy, app->sec_log_open);
    place_ctrl(&hdwp, app->btn_log_save, content_x + lw + dp(app, 8), l_tb_y, dp(app, 166), dp(app, 32), sy, app->sec_log_open);
    place_ctrl(&hdwp, app->btn_log_clear, content_x + lw + dp(app, 182), l_tb_y, lw, dp(app, 32), sy, app->sec_log_open);
    place_ctrl(&hdwp, app->edt_logs, content_x, l_edt_y, content_w, l_edt_h, sy, app->sec_log_open);

    EndDeferWindowPos(hdwp);
    InvalidateRect(app->hwnd, NULL, FALSE);
}

/* ---------- Window Procedure ---------- */

static LRESULT CALLBACK oc_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    oc_win_ui_app *app = (oc_win_ui_app *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);

    if (msg == WM_NCCREATE) {
        CREATESTRUCTW *cs = (CREATESTRUCTW *)lp;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)cs->lpCreateParams);
        return TRUE;
    }

    if (app && app->taskbar_created_msg != 0 && msg == app->taskbar_created_msg) {
        ui_add_tray(app);
        return 0;
    }
    if (app && app->activate_msg != 0 && msg == app->activate_msg) {
        oc_win_ui_show_window(app);
        return 0;
    }

    switch (msg) {
        case WM_GETMINMAXINFO: {
            MINMAXINFO *mmi = (MINMAXINFO *)lp;
            if (app) {
                mmi->ptMinTrackSize.x = dp(app, 480);
                mmi->ptMinTrackSize.y = dp(app, 460);
            }
            return 0;
        }

        case WM_SIZE:
            if (app && wp != SIZE_MINIMIZED) relayout(app);
            return 0;

        case WM_DPICHANGED:
            if (app) {
                app->dpi = HIWORD(wp);
                create_fonts(app);
                RECT *sug = (RECT *)lp;
                SetWindowPos(hwnd, NULL, sug->left, sug->top,
                    sug->right - sug->left, sug->bottom - sug->top,
                    SWP_NOZORDER | SWP_NOACTIVATE);
                relayout(app);
            }
            return 0;

        case WM_SETTINGCHANGE:
            if (app) apply_dwm_and_theme(app);
            return 0;

        case WM_VSCROLL:
            if (app) {
                RECT rc;
                GetClientRect(hwnd, &rc);
                int page = rc.bottom - rc.top;
                int max_s = app->content_height - page;
                if (max_s < 0) max_s = 0;
                int pos = app->scroll_y;
                switch (LOWORD(wp)) {
                    case SB_LINEUP: pos -= dp(app, 36); break;
                    case SB_LINEDOWN: pos += dp(app, 36); break;
                    case SB_PAGEUP: pos -= page - dp(app, 40); break;
                    case SB_PAGEDOWN: pos += page - dp(app, 40); break;
                    case SB_THUMBTRACK:
                    case SB_THUMBPOSITION: {
                        SCROLLINFO si;
                        ZeroMemory(&si, sizeof(si));
                        si.cbSize = sizeof(si);
                        si.fMask = SIF_TRACKPOS;
                        GetScrollInfo(hwnd, SB_VERT, &si);
                        pos = si.nTrackPos;
                        break;
                    }
                    default: break;
                }
                if (pos < 0) pos = 0;
                if (pos > max_s) pos = max_s;
                if (pos != app->scroll_y) {
                    app->scroll_y = pos;
                    relayout(app);
                }
            }
            return 0;

        case WM_MOUSEWHEEL:
            if (app) {
                int delta = GET_WHEEL_DELTA_WPARAM(wp);
                RECT rc;
                GetClientRect(hwnd, &rc);
                int max_s = app->content_height - (rc.bottom - rc.top);
                if (max_s < 0) max_s = 0;
                int pos = app->scroll_y - (delta / WHEEL_DELTA) * dp(app, 48);
                if (pos < 0) pos = 0;
                if (pos > max_s) pos = max_s;
                if (pos != app->scroll_y) {
                    app->scroll_y = pos;
                    relayout(app);
                }
            }
            return 0;

        case WM_ERASEBKGND:
            return 1;

        case WM_PAINT:
            if (app) {
                PAINTSTRUCT ps;
                HDC hdc = BeginPaint(hwnd, &ps);
                RECT client;
                GetClientRect(hwnd, &client);
                int cw = client.right - client.left;
                int ch = client.bottom - client.top;
                if (cw > 0 && ch > 0) {
                    HDC mem = CreateCompatibleDC(hdc);
                    HBITMAP bmp = CreateCompatibleBitmap(hdc, cw, ch);
                    HGDIOBJ old = SelectObject(mem, bmp);
                    paint_window_contents(app, mem, &client);
                    BitBlt(hdc, 0, 0, cw, ch, mem, 0, 0, SRCCOPY);
                    SelectObject(mem, old);
                    DeleteObject(bmp);
                    DeleteDC(mem);
                }
                EndPaint(hwnd, &ps);
            }
            return 0;

        case WM_DRAWITEM:
            if (app && lp) {
                const DRAWITEMSTRUCT *dis = (const DRAWITEMSTRUCT *)lp;
                if (dis->CtlType == ODT_BUTTON) {
                    draw_owner_button(app, dis);
                    return TRUE;
                }
            }
            break;

        case WM_CTLCOLORSTATIC:
            if (app) {
                HDC hdc = (HDC)wp;
                HWND ctl = (HWND)lp;
                SetBkMode(hdc, TRANSPARENT);
                if (ctl == app->lbl_net_result) {
                    SetTextColor(hdc, app->net_result_is_error ? app->theme.err_fg : app->theme.ok_fg);
                    return (LRESULT)app->br_card;
                }
                if (ctl == app->lbl_profile) {
                    SetTextColor(hdc, app->theme.text_muted);
                    return (LRESULT)app->br_bg;
                }
                if (ctl == app->chk_remember || ctl == app->chk_min_on_connect || ctl == app->chk_cert_lm ||
                    ctl == app->chk_backup_consent || ctl == app->chk_allow_extra_dns) {
                    SetTextColor(hdc, app->theme.text);
                    return (LRESULT)app->br_card;
                }
                SetTextColor(hdc, app->theme.text_muted);
                return (LRESULT)app->br_card;
            }
            break;

        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX:
            if (app) {
                HDC hdc = (HDC)wp;
                SetTextColor(hdc, app->theme.text);
                SetBkColor(hdc, app->theme.input_bg);
                return (LRESULT)app->br_input;
            }
            break;

        case WM_OC_DRAIN:
            if (app) {
                if (app->drain_fn) app->drain_fn();
                if (app->cb) app->cb(app->ctx, OC_WIN_UI_EVT_MAIN_THREAD_DRAIN, 0, NULL);
            }
            return 0;

        case WM_OC_TRAY:
            if (lp == WM_LBUTTONDBLCLK && app) {
                oc_win_ui_show_window(app);
            } else if (lp == WM_RBUTTONUP && app) {
                ui_show_tray_menu(app);
            }
            return 0;

        case WM_LBUTTONDOWN:
            if (app) {
                POINT pt = { GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
                if (app->sb_visible) {
                    RECT hit = app->rc_sb_track;
                    InflateRect(&hit, dp(app, 4), 0);
                    if (PtInRect(&hit, pt)) {
                        RECT thumb_hit = app->rc_sb_thumb;
                        InflateRect(&thumb_hit, dp(app, 4), 0);
                        if (PtInRect(&thumb_hit, pt)) {
                            app->sb_dragging = 1;
                            app->sb_drag_offset_y = pt.y - app->rc_sb_thumb.top;
                            SetCapture(hwnd);
                            InvalidateRect(hwnd, &hit, FALSE);
                        } else {
                            RECT rc;
                            GetClientRect(hwnd, &rc);
                            int ch = rc.bottom - rc.top;
                            int max_s = app->content_height - ch;
                            if (max_s < 0) max_s = 0;
                            int step = ch - dp(app, 40);
                            if (step < dp(app, 40)) step = dp(app, 40);
                            int pos = (pt.y < app->rc_sb_thumb.top) ? (app->scroll_y - step) : (app->scroll_y + step);
                            if (pos < 0) pos = 0;
                            if (pos > max_s) pos = max_s;
                            if (pos != app->scroll_y) {
                                app->scroll_y = pos;
                                relayout(app);
                            }
                        }
                        return 0;
                    }
                }
                for (int i = 0; i < app->input_frame_count; i++) {
                    const ui_input_frame *f = &app->input_frames[i];
                    if (!f->visible || !f->edt) continue;
                    RECT irc = f->rc;
                    OffsetRect(&irc, 0, -app->scroll_y);
                    if (PtInRect(&irc, pt)) {
                        SetFocus(f->edt);
                        return 0;
                    }
                }
            }
            break;

        case WM_MOUSEMOVE:
            if (app && app->sb_visible) {
                POINT pt = { GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
                if (app->sb_dragging) {
                    RECT rc;
                    GetClientRect(hwnd, &rc);
                    int ch = rc.bottom - rc.top;
                    int max_s = app->content_height - ch;
                    if (max_s < 0) max_s = 0;
                    int track_h = app->rc_sb_track.bottom - app->rc_sb_track.top;
                    int thumb_h = app->rc_sb_thumb.bottom - app->rc_sb_thumb.top;
                    int avail = track_h - thumb_h;
                    if (avail > 0 && max_s > 0) {
                        int new_thumb_y = pt.y - app->sb_drag_offset_y;
                        int rel = new_thumb_y - app->rc_sb_track.top;
                        if (rel < 0) rel = 0;
                        if (rel > avail) rel = avail;
                        int pos = MulDiv(rel, max_s, avail);
                        if (pos < 0) pos = 0;
                        if (pos > max_s) pos = max_s;
                        if (pos != app->scroll_y) {
                            app->scroll_y = pos;
                            relayout(app);
                        }
                    }
                    return 0;
                } else {
                    RECT hit = app->rc_sb_track;
                    InflateRect(&hit, dp(app, 4), 0);
                    int now_hover = PtInRect(&hit, pt) ? 1 : 0;
                    if (now_hover != app->sb_hovered) {
                        app->sb_hovered = now_hover;
                        InvalidateRect(hwnd, &hit, FALSE);
                    }
                    if (now_hover && !app->sb_tracking_leave) {
                        TRACKMOUSEEVENT tme;
                        ZeroMemory(&tme, sizeof(tme));
                        tme.cbSize = sizeof(tme);
                        tme.dwFlags = TME_LEAVE;
                        tme.hwndTrack = hwnd;
                        if (TrackMouseEvent(&tme)) app->sb_tracking_leave = 1;
                    }
                }
            }
            break;

        case WM_LBUTTONUP:
            if (app && app->sb_dragging) {
                app->sb_dragging = 0;
                ReleaseCapture();
                RECT hit = app->rc_sb_track;
                InflateRect(&hit, dp(app, 4), 0);
                InvalidateRect(hwnd, &hit, FALSE);
                return 0;
            }
            break;

        case WM_CAPTURECHANGED:
            if (app && app->sb_dragging) {
                app->sb_dragging = 0;
                RECT hit = app->rc_sb_track;
                InflateRect(&hit, dp(app, 4), 0);
                InvalidateRect(hwnd, &hit, FALSE);
            }
            break;

        case WM_MOUSELEAVE:
            if (app) {
                app->sb_tracking_leave = 0;
                if (app->sb_hovered) {
                    app->sb_hovered = 0;
                    RECT hit = app->rc_sb_track;
                    InflateRect(&hit, dp(app, 4), 0);
                    InvalidateRect(hwnd, &hit, FALSE);
                }
            }
            return 0;

        case WM_KEYDOWN:
            if (app && app->sb_visible && (wp == VK_PRIOR || wp == VK_NEXT)) {
                RECT rc;
                GetClientRect(hwnd, &rc);
                int ch = rc.bottom - rc.top;
                int max_s = app->content_height - ch;
                if (max_s < 0) max_s = 0;
                int step = ch - dp(app, 40);
                if (step < dp(app, 40)) step = dp(app, 40);
                int pos = (wp == VK_PRIOR) ? (app->scroll_y - step) : (app->scroll_y + step);
                if (pos < 0) pos = 0;
                if (pos > max_s) pos = max_s;
                if (pos != app->scroll_y) {
                    app->scroll_y = pos;
                    relayout(app);
                }
                return 0;
            }
            break;

        case WM_COMMAND:
            if (!app || !app->cb) break;
            if (HIWORD(wp) == EN_SETFOCUS || HIWORD(wp) == EN_KILLFOCUS) {
                InvalidateRect(hwnd, NULL, FALSE);
                return 0;
            }
            if (HIWORD(wp) == EN_CHANGE && !app->updating_fields) {
                app->cb(app->ctx, OC_WIN_UI_EVT_FORM_EDITED, 0, NULL);
                return 0;
            }
            int cmd = LOWORD(wp);
            if (cmd >= ID_TRAY_PROFILE_BASE && cmd < ID_TRAY_PROFILE_BASE + MAX_TRAY_PROFILES) {
                app->cb(app->ctx, OC_WIN_UI_EVT_TRAY_SELECT_PROFILE, cmd - ID_TRAY_PROFILE_BASE, NULL);
                return 0;
            }
            switch (cmd) {
                case ID_TRAY_SHOW: oc_win_ui_show_window(app); return 0;
                case ID_TRAY_PRIMARY: app->cb(app->ctx, OC_WIN_UI_EVT_PRIMARY_ACTION, 0, NULL); return 0;
                case ID_TRAY_ROUTES: app->cb(app->ctx, OC_WIN_UI_EVT_SHOW_ROUTES, 0, NULL); return 0;
                case ID_TRAY_QUIT: app->cb(app->ctx, OC_WIN_UI_EVT_QUIT_REQUEST, 0, NULL); return 0;
                case ID_MENU_ABOUT: ui_show_about(app); return 0;
                case ID_MENU_UPDATE: app->cb(app->ctx, OC_WIN_UI_EVT_CHECK_UPDATES, 0, NULL); return 0;
                case ID_MENU_IMPORT: app->cb(app->ctx, OC_WIN_UI_EVT_IMPORT_PROFILES, 0, NULL); return 0;
                case ID_MENU_EXPORT: app->cb(app->ctx, OC_WIN_UI_EVT_EXPORT_PROFILES, 0, NULL); return 0;
                case ID_MENU_DELETE: app->cb(app->ctx, OC_WIN_UI_EVT_DELETE_PROFILE, 0, NULL); return 0;
                case ID_MENU_MIN_TRAY:
                    app->chk_min_tray_val = !app->chk_min_tray_val;
                    app->cb(app->ctx, OC_WIN_UI_EVT_TOGGLE_DISC_CLOSE, app->chk_min_tray_val ? 0 : 1, NULL);
                    return 0;
                case ID_MENU_MIN_ON_CONNECT:
                    app->chk_min_on_connect_val = !app->chk_min_on_connect_val;
                    InvalidateRect(app->chk_min_on_connect, NULL, TRUE);
                    app->cb(app->ctx, OC_WIN_UI_EVT_TOGGLE_MIN_ON_CONNECT, app->chk_min_on_connect_val, NULL);
                    return 0;
                case ID_MENU_AUTOCONNECT:
                    app->chk_autoconnect_val = !app->chk_autoconnect_val;
                    app->cb(app->ctx, OC_WIN_UI_EVT_TOGGLE_AUTOCONN, app->chk_autoconnect_val, NULL);
                    return 0;
                case ID_MENU_AUTOSTART:
                    app->chk_autostart_val = !app->chk_autostart_val;
                    app->cb(app->ctx, OC_WIN_UI_EVT_TOGGLE_AUTOSTART, app->chk_autostart_val, NULL);
                    return 0;
                case ID_MENU_LANG_SYS: app->cb(app->ctx, OC_WIN_UI_EVT_LANG_CHANGED, 0, NULL); return 0;
                case ID_MENU_LANG_RU:  app->cb(app->ctx, OC_WIN_UI_EVT_LANG_CHANGED, 1, NULL); return 0;
                case ID_MENU_LANG_EN:  app->cb(app->ctx, OC_WIN_UI_EVT_LANG_CHANGED, 2, NULL); return 0;
                case ID_MENU_LANG_ZH:  app->cb(app->ctx, OC_WIN_UI_EVT_LANG_CHANGED, 3, NULL); return 0;
                case ID_MENU_LANG_TR:  app->cb(app->ctx, OC_WIN_UI_EVT_LANG_CHANGED, 4, NULL); return 0;
                case ID_MENU_LANG_DE:  app->cb(app->ctx, OC_WIN_UI_EVT_LANG_CHANGED, 5, NULL); return 0;

                case IDC_BTN_PRIMARY:  app->cb(app->ctx, OC_WIN_UI_EVT_PRIMARY_ACTION, 0, NULL); return 0;
                case IDC_BTN_CREATE:   app->cb(app->ctx, OC_WIN_UI_EVT_ADD_PROFILE, 0, NULL); return 0;
                case IDC_BTN_SAVE:     app->cb(app->ctx, OC_WIN_UI_EVT_SAVE, 0, NULL); return 0;
                case IDC_BTN_MORE:     ui_show_more_menu(app); return 0;
                case IDC_BTN_BANNER_1: app->cb(app->ctx, OC_WIN_UI_EVT_BANNER_ACTION_1, 0, NULL); return 0;
                case IDC_BTN_BANNER_2: app->cb(app->ctx, OC_WIN_UI_EVT_BANNER_ACTION_2, 0, NULL); return 0;
                case IDC_BTN_PICKCERT: app->cb(app->ctx, OC_WIN_UI_EVT_PICK_CERT, 0, NULL); return 0;
                case IDC_BTN_CONFLICT: app->cb(app->ctx, OC_WIN_UI_EVT_CHECK_CONFLICTS, 0, NULL); return 0;
                case IDC_BTN_DIAG:     app->cb(app->ctx, OC_WIN_UI_EVT_DIAGNOSTICS, 0, NULL); return 0;
                case IDC_BTN_ROUTES:   app->cb(app->ctx, OC_WIN_UI_EVT_SHOW_ROUTES, 0, NULL); return 0;
                case IDC_BTN_LOG_COPY: app->cb(app->ctx, OC_WIN_UI_EVT_COPY_LOGS, 0, NULL); return 0;
                case IDC_BTN_LOG_SAVE: app->cb(app->ctx, OC_WIN_UI_EVT_SAVE_LOGS, 0, NULL); return 0;
                case IDC_BTN_LOG_CLEAR:app->cb(app->ctx, OC_WIN_UI_EVT_CLEAR_LOGS, 0, NULL); return 0;

                case IDC_BTN_EYE_PASS:
                    app->show_pass = !app->show_pass;
                    SendMessageW(app->edt_pass, EM_SETPASSWORDCHAR, app->show_pass ? 0 : (WPARAM)L'\x25CF', 0);
                    InvalidateRect(app->edt_pass, NULL, TRUE);
                    InvalidateRect(app->btn_eye_pass, NULL, TRUE);
                    set_tooltip_text(app, app->btn_eye_pass, app->show_pass ? app->tip_hide_pw : app->tip_show_pw);
                    return 0;
                case IDC_BTN_EYE_CERT:
                    app->show_cert_pass = !app->show_cert_pass;
                    SendMessageW(app->edt_certpass, EM_SETPASSWORDCHAR, app->show_cert_pass ? 0 : (WPARAM)L'\x25CF', 0);
                    InvalidateRect(app->edt_certpass, NULL, TRUE);
                    InvalidateRect(app->btn_eye_cert, NULL, TRUE);
                    set_tooltip_text(app, app->btn_eye_cert, app->show_cert_pass ? app->tip_hide_pw : app->tip_show_pw);
                    return 0;

                case IDC_BTN_SEC_CERT:
                case IDC_BTN_SEC_NET:
                case IDC_BTN_SEC_LOG: {
                    int opened = 0;
                    const ui_card_rect *card = NULL;
                    if (cmd == IDC_BTN_SEC_CERT) {
                        app->sec_cert_open = !app->sec_cert_open;
                        opened = app->sec_cert_open;
                        card = &app->card_sec_cert;
                    } else if (cmd == IDC_BTN_SEC_NET) {
                        app->sec_net_open = !app->sec_net_open;
                        opened = app->sec_net_open;
                        card = &app->card_sec_net;
                    } else {
                        app->sec_log_open = !app->sec_log_open;
                        opened = app->sec_log_open;
                        card = &app->card_sec_log;
                    }
                    relayout(app);
                    if (opened && card) {
                        RECT rc;
                        GetClientRect(hwnd, &rc);
                        int ch = rc.bottom - rc.top;
                        int max_s = app->content_height - ch;
                        if (max_s < 0) max_s = 0;
                        if (card->rc.bottom > app->scroll_y + ch) {
                            int target_y = card->rc.top - dp(app, 14);
                            int need_y = card->rc.bottom - ch + dp(app, 16);
                            int new_y = need_y < target_y ? need_y : target_y;
                            if (new_y > app->scroll_y) {
                                if (new_y > max_s) new_y = max_s;
                                app->scroll_y = new_y;
                                relayout(app);
                            }
                        }
                    }
                    return 0;
                }

                case IDC_CHK_REMEMBER:
                    if (!app->updating_fields) {
                        app->chk_remember_val = app->chk_remember_val ? 0 : 1;
                        InvalidateRect(app->chk_remember, NULL, TRUE);
                        app->cb(app->ctx, OC_WIN_UI_EVT_TOGGLE_REMEMBER, app->chk_remember_val, NULL);
                    }
                    return 0;

                case IDC_CHK_MIN_ON_CONNECT:
                    if (!app->updating_fields) {
                        app->chk_min_on_connect_val = app->chk_min_on_connect_val ? 0 : 1;
                        InvalidateRect(app->chk_min_on_connect, NULL, TRUE);
                        app->cb(app->ctx, OC_WIN_UI_EVT_TOGGLE_MIN_ON_CONNECT, app->chk_min_on_connect_val, NULL);
                    }
                    return 0;

                case IDC_CHK_CERT_LM:
                    if (!app->updating_fields) {
                        app->chk_cert_lm_val = app->chk_cert_lm_val ? 0 : 1;
                        InvalidateRect(app->chk_cert_lm, NULL, TRUE);
                        app->cb(app->ctx, OC_WIN_UI_EVT_TOGGLE_CERT_LM, app->chk_cert_lm_val, NULL);
                    }
                    return 0;

                case IDC_CMB_CERT_SOURCE:
                    if (HIWORD(wp) == CBN_SELCHANGE && !app->updating_fields) {
                        int idx = (int)SendMessageW(app->cmb_cert_source, CB_GETCURSEL, 0, 0);
                        app->cert_source_index = idx;
                        relayout(app);
                        app->cb(app->ctx, OC_WIN_UI_EVT_CERT_SOURCE_CHANGED, idx, NULL);
                    }
                    return 0;

                case IDC_CHK_ALLOW_EXTRA_DNS:
                    if (!app->updating_fields) {
                        app->chk_allow_extra_dns_val = app->chk_allow_extra_dns_val ? 0 : 1;
                        InvalidateRect(app->chk_allow_extra_dns, NULL, TRUE);
                        app->cb(app->ctx, OC_WIN_UI_EVT_TOGGLE_EXTRA_DNS, app->chk_allow_extra_dns_val, NULL);
                    }
                    return 0;

                case IDC_CHK_BACKUP_CONSENT:
                    if (!app->updating_fields) {
                        app->chk_backup_consent_val = app->chk_backup_consent_val ? 0 : 1;
                        InvalidateRect(app->chk_backup_consent, NULL, TRUE);
                        app->cb(app->ctx, OC_WIN_UI_EVT_TOGGLE_BACKUP_CONSENT, app->chk_backup_consent_val, NULL);
                    }
                    return 0;

                case IDC_CMB_PROFILE:
                    if (HIWORD(wp) == CBN_SELCHANGE && !app->updating_fields) {
                        int idx = (int)SendMessageW(app->cmb_profile, CB_GETCURSEL, 0, 0);
                        app->cb(app->ctx, OC_WIN_UI_EVT_PROFILE_SELECTED, idx, NULL);
                    }
                    return 0;

                case IDC_CMB_PROTOCOL:
                    if (HIWORD(wp) == CBN_SELCHANGE && !app->updating_fields) {
                        int idx = (int)SendMessageW(app->cmb_protocol, CB_GETCURSEL, 0, 0);
                        app->cb(app->ctx, OC_WIN_UI_EVT_PROTO_CHANGED, idx, NULL);
                    }
                    return 0;

                case IDC_CMB_ROUTING_MODE:
                    if (HIWORD(wp) == CBN_SELCHANGE && !app->updating_fields) {
                        int idx = (int)SendMessageW(app->cmb_routing_mode, CB_GETCURSEL, 0, 0);
                        app->cb(app->ctx, OC_WIN_UI_EVT_MODE_CHANGED, idx, NULL);
                    }
                    return 0;

                default: break;
            }
            break;

        case WM_CLOSE:
            if (app && !app->allow_real_close && app->cb) {
                app->cb(app->ctx, OC_WIN_UI_EVT_CLOSE_REQUEST, 0, NULL);
                return 0;
            }
            DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY:
            if (app) ui_remove_tray(app);
            PostQuitMessage(0);
            return 0;

        default:
            break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

/* ---------- Control Creation Helpers ---------- */

static HWND make_lbl(oc_win_ui_app *app, const wchar_t *txt, int id) {
    return CreateWindowExW(0, L"STATIC", txt, WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
        0, 0, 10, 10, app->hwnd, (HMENU)(INT_PTR)id, app->hinst, NULL);
}

static HWND make_edt(oc_win_ui_app *app, DWORD extra_style, int id) {
    HWND h = CreateWindowExW(0, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | extra_style,
        0, 0, 10, 10, app->hwnd, (HMENU)(INT_PTR)id, app->hinst, NULL);
    SendMessageW(h, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(0, 0));
    if (extra_style & ES_PASSWORD) {
        SendMessageW(h, EM_SETPASSWORDCHAR, (WPARAM)L'\x25CF', 0);
    }
    return h;
}

static HWND make_obtn(oc_win_ui_app *app, const wchar_t *txt, int id) {
    return CreateWindowExW(0, L"BUTTON", txt,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        0, 0, 10, 10, app->hwnd, (HMENU)(INT_PTR)id, app->hinst, NULL);
}

/* ---------- Public API ---------- */

oc_win_ui_app *oc_win_ui_create(oc_win_ui_event_fn cb, void *ctx) {
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES };
    InitCommonControlsEx(&icc);
    (void)SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    oc_win_ui_app *app = (oc_win_ui_app *)calloc(1, sizeof(oc_win_ui_app));
    if (!app) return NULL;
    app->cb = cb;
    app->ctx = ctx;
    app->hinst = GetModuleHandleW(NULL);
    app->dpi = 96;
    app->primary_enabled = 1;
    app->taskbar_created_msg = RegisterWindowMessageW(L"TaskbarCreated");
    app->activate_msg = RegisterWindowMessageW(L"TunvireoVPN.ActivateExistingWindow.v1");

    app->hicon_app_big = load_res_icon(app->hinst, IDI_APP_ICON, 48);
    app->hicon_app_small = load_res_icon(app->hinst, IDI_APP_ICON, 16);
    app->tray_icons[0] = load_res_icon(app->hinst, IDI_TRAY_DISCONNECTED, 16);
    app->tray_icons[1] = load_res_icon(app->hinst, IDI_TRAY_CONNECTING, 16);
    app->tray_icons[2] = load_res_icon(app->hinst, IDI_TRAY_CONNECTED, 16);
    app->tray_icons[3] = load_res_icon(app->hinst, IDI_TRAY_WARNING, 16);
    app->tray_icons[4] = load_res_icon(app->hinst, IDI_TRAY_ERROR, 16);

    WNDCLASSW wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.lpfnWndProc = oc_wndproc;
    wc.hInstance = app->hinst;
    wc.hIcon = app->hicon_app_big;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = NULL;
    wc.lpszClassName = L"TunvireoVPNMainWindow";
    RegisterClassW(&wc);

    app->hwnd = CreateWindowExW(
        0, wc.lpszClassName, L"Tunvireo VPN",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        CW_USEDEFAULT, CW_USEDEFAULT, 820, 720,
        NULL, NULL, app->hinst, app
    );
    if (!app->hwnd) {
        free(app);
        return NULL;
    }

    UINT win_dpi = GetDpiForWindow(app->hwnd);
    if (win_dpi >= 72) app->dpi = win_dpi;
    SetWindowPos(app->hwnd, NULL, 0, 0, dp(app, 820), dp(app, 720), SWP_NOMOVE | SWP_NOZORDER);
    SendMessageW(app->hwnd, WM_SETICON, ICON_BIG, (LPARAM)app->hicon_app_big);
    SendMessageW(app->hwnd, WM_SETICON, ICON_SMALL, (LPARAM)app->hicon_app_small);

    app->tooltip = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, NULL,
        WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
        app->hwnd, NULL, app->hinst, NULL);

    /* Controls created in exact Narrator / Tab order (label immediately before input) */
    app->btn_primary = make_obtn(app, L"Connect", IDC_BTN_PRIMARY);

    app->lbl_profile = make_lbl(app, L"Profile", IDC_LBL_PROFILE);
    app->cmb_profile = CreateWindowExW(0, L"COMBOBOX", L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
        0, 0, 10, 10, app->hwnd, (HMENU)(INT_PTR)IDC_CMB_PROFILE, app->hinst, NULL);
    app->btn_create = make_obtn(app, L"New", IDC_BTN_CREATE);
    app->btn_save   = make_obtn(app, L"Save", IDC_BTN_SAVE);
    app->btn_more   = make_obtn(app, L"Profile actions", IDC_BTN_MORE);

    app->btn_banner_1 = make_obtn(app, L"", IDC_BTN_BANNER_1);
    app->btn_banner_2 = make_obtn(app, L"", IDC_BTN_BANNER_2);

    app->lbl_name   = make_lbl(app, L"Profile name", IDC_LBL_NAME);
    app->edt_name   = make_edt(app, 0, IDC_EDT_NAME);
    app->lbl_server = make_lbl(app, L"VPN server", IDC_LBL_SERVER);
    app->edt_server = make_edt(app, 0, IDC_EDT_SERVER);
    app->lbl_port   = make_lbl(app, L"Port", IDC_LBL_PORT);
    app->edt_port   = make_edt(app, ES_NUMBER, IDC_EDT_PORT);

    app->lbl_user   = make_lbl(app, L"Username", IDC_LBL_USER);
    app->edt_user   = make_edt(app, 0, IDC_EDT_USER);
    app->lbl_group  = make_lbl(app, L"Auth group", IDC_LBL_GROUP);
    app->edt_group  = make_edt(app, 0, IDC_EDT_GROUP);

    app->lbl_pass     = make_lbl(app, L"Password", IDC_LBL_PASS);
    app->edt_pass     = make_edt(app, ES_PASSWORD, IDC_EDT_PASS);
    app->btn_eye_pass = make_obtn(app, L"Show password", IDC_BTN_EYE_PASS);
    app->lbl_otp      = make_lbl(app, L"One-time code (OTP)", IDC_LBL_OTP);
    app->edt_otp      = make_edt(app, ES_PASSWORD, IDC_EDT_OTP);

    app->chk_remember = CreateWindowExW(0, L"BUTTON", L"Remember passwords",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        0, 0, 10, 10, app->hwnd, (HMENU)(INT_PTR)IDC_CHK_REMEMBER, app->hinst, NULL);
    app->chk_min_on_connect = CreateWindowExW(0, L"BUTTON", L"Minimize to tray on connect",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        0, 0, 10, 10, app->hwnd, (HMENU)(INT_PTR)IDC_CHK_MIN_ON_CONNECT, app->hinst, NULL);

    /* Section: Certificate */
    app->btn_sec_cert    = make_obtn(app, L"Certificate", IDC_BTN_SEC_CERT);
    app->lbl_cert_source = make_lbl(app, L"Client certificate source", IDC_LBL_CERT_SOURCE);
    app->cmb_cert_source = CreateWindowExW(0, L"COMBOBOX", L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
        0, 0, 10, 10, app->hwnd, (HMENU)(INT_PTR)IDC_CMB_CERT_SOURCE, app->hinst, NULL);
    app->lbl_cert        = make_lbl(app, L"Certificate file", IDC_LBL_CERT);
    app->edt_cert        = make_edt(app, 0, IDC_EDT_CERT);
    app->btn_pick_cert   = make_obtn(app, L"Choose certificate", IDC_BTN_PICKCERT);
    app->lbl_certpass    = make_lbl(app, L"Certificate password", IDC_LBL_CERTPASS);
    app->edt_certpass    = make_edt(app, ES_PASSWORD, IDC_EDT_CERTPASS);
    app->btn_eye_cert    = make_obtn(app, L"Show password", IDC_BTN_EYE_CERT);
    app->lbl_cert_hint   = make_lbl(app, L"", IDC_LBL_CERT_HINT);
    app->chk_cert_lm     = CreateWindowExW(0, L"BUTTON", L"Also search Local Machine store",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        0, 0, 10, 10, app->hwnd, (HMENU)(INT_PTR)IDC_CHK_CERT_LM, app->hinst, NULL);

    /* Section: Network & Routes */
    app->btn_sec_net      = make_obtn(app, L"Network & routes", IDC_BTN_SEC_NET);
    app->lbl_protocol     = make_lbl(app, L"Protocol", IDC_LBL_PROTOCOL);
    app->cmb_protocol     = CreateWindowExW(0, L"COMBOBOX", L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
        0, 0, 10, 10, app->hwnd, (HMENU)(INT_PTR)IDC_CMB_PROTOCOL, app->hinst, NULL);
    app->lbl_routing_mode = make_lbl(app, L"Routing mode", IDC_LBL_ROUTING_MODE);
    app->cmb_routing_mode = CreateWindowExW(0, L"COMBOBOX", L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
        0, 0, 10, 10, app->hwnd, (HMENU)(INT_PTR)IDC_CMB_ROUTING_MODE, app->hinst, NULL);
    app->lbl_backup       = make_lbl(app, L"Backup server", IDC_LBL_BACKUP);
    app->edt_backup       = make_edt(app, 0, IDC_EDT_BACKUP);
    app->lbl_mtu          = make_lbl(app, L"MTU, bytes", IDC_LBL_MTU);
    app->edt_mtu          = make_edt(app, ES_NUMBER, IDC_EDT_MTU);
    app->chk_backup_consent = CreateWindowExW(0, L"BUTTON", L"Allow sharing credentials with backup server",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        0, 0, 10, 10, app->hwnd, (HMENU)(INT_PTR)IDC_CHK_BACKUP_CONSENT, app->hinst, NULL);
    app->lbl_coex_note    = make_lbl(app, L"", IDC_LBL_COEX_NOTE);
    app->lbl_inc          = make_lbl(app, L"Allowed subnets (CIDR)", IDC_LBL_INC);
    app->edt_inc          = make_edt(app, 0, IDC_EDT_INC);
    app->lbl_exc          = make_lbl(app, L"Additional exclusions (CIDR)", IDC_LBL_EXC);
    app->edt_exc          = make_edt(app, 0, IDC_EDT_EXC);
    app->lbl_dom          = make_lbl(app, L"Custom DNS domains", IDC_LBL_DOM);
    app->edt_dom          = make_edt(app, 0, IDC_EDT_DOM);
    app->chk_allow_extra_dns = CreateWindowExW(0, L"BUTTON", L"Allow extra /32 or /128 routes for corporate DNS servers",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        0, 0, 10, 10, app->hwnd, (HMENU)(INT_PTR)IDC_CHK_ALLOW_EXTRA_DNS, app->hinst, NULL);
    app->btn_conflict     = make_obtn(app, L"Check conflicts", IDC_BTN_CONFLICT);
    app->btn_diag         = make_obtn(app, L"Service diagnostics", IDC_BTN_DIAG);
    app->btn_routes       = make_obtn(app, L"VPN routes", IDC_BTN_ROUTES);
    app->lbl_net_result   = make_lbl(app, L"", IDC_LBL_NET_RESULT);

    /* Section: Logs */
    app->btn_sec_log   = make_obtn(app, L"Connection log", IDC_BTN_SEC_LOG);
    app->btn_log_copy  = make_obtn(app, L"Copy", IDC_BTN_LOG_COPY);
    app->btn_log_save  = make_obtn(app, L"Save log", IDC_BTN_LOG_SAVE);
    app->btn_log_clear = make_obtn(app, L"Clear", IDC_BTN_LOG_CLEAR);
    app->edt_logs      = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
        0, 0, 10, 10, app->hwnd, (HMENU)(INT_PTR)IDC_EDT_LOGS, app->hinst, NULL);

    apply_dwm_and_theme(app);
    create_fonts(app);
    app->initialized = 1;
    ui_add_tray(app);
    relayout(app);
    return app;
}

void oc_win_ui_destroy(oc_win_ui_app *app) {
    if (!app) return;
    if (app->about_hwnd) DestroyWindow(app->about_hwnd);
    free(app->about_body);
    if (app->text_dlg_hwnd) DestroyWindow(app->text_dlg_hwnd);
    free(app->text_dlg_body);
    ui_remove_tray(app);
    for (int i = 0; i < app->profile_count; i++) {
        free(app->profile_names[i]);
        app->profile_names[i] = NULL;
    }
    if (app->tooltip && IsWindow(app->tooltip)) DestroyWindow(app->tooltip);
    if (app->hwnd && IsWindow(app->hwnd)) DestroyWindow(app->hwnd);
    destroy_fonts(app);
    destroy_theme_resources(app);
    if (app->hicon_app_big) DestroyIcon(app->hicon_app_big);
    if (app->hicon_app_small) DestroyIcon(app->hicon_app_small);
    for (int i = 0; i < 5; i++) {
        if (app->tray_icons[i]) DestroyIcon(app->tray_icons[i]);
    }
    free(app);
}

void oc_win_ui_set_main_loop_bridge(oc_win_ui_app *app, void *wait_handle, oc_win_ui_drain_fn drain_fn) {
    if (!app) return;
    app->dispatch_handle = (HANDLE)wait_handle;
    app->drain_fn = drain_fn;
}

void oc_win_ui_set_start_in_tray(oc_win_ui_app *app, int start_in_tray) {
    if (!app) return;
    app->start_in_tray = start_in_tray ? 1 : 0;
}

int oc_win_ui_activate_existing_instance(void) {
    HWND existing = FindWindowW(L"TunvireoVPNMainWindow", NULL);
    if (!existing) return 0;
    UINT msg = RegisterWindowMessageW(L"TunvireoVPN.ActivateExistingWindow.v1");
    if (msg == 0) return 0;
    return PostMessageW(existing, msg, 0, 0) ? 1 : 0;
}

int oc_win_ui_run(oc_win_ui_app *app) {
    if (!app || !app->hwnd) return 1;
    if (!app->start_in_tray || !app->tray_added) {
        ShowWindow(app->hwnd, SW_SHOW);
        UpdateWindow(app->hwnd);
    }
    if (app->cb) app->cb(app->ctx, OC_WIN_UI_EVT_READY, 0, NULL);
    if (app->drain_fn) app->drain_fn();

    MSG msg;
    int exit_code = 0;
    int running = 1;
    while (running) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) {
                exit_code = (int)msg.wParam;
                running = 0;
                break;
            }
            HWND dialog = app->about_hwnd && (msg.hwnd == app->about_hwnd || IsChild(app->about_hwnd, msg.hwnd))
                ? app->about_hwnd : app->hwnd;
            if (!IsDialogMessageW(dialog, &msg)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        if (!running) break;

        if (app->drain_fn) app->drain_fn();

        HANDLE handles[1];
        DWORD count = 0;
        if (app->dispatch_handle != NULL && app->dispatch_handle != INVALID_HANDLE_VALUE) {
            handles[0] = app->dispatch_handle;
            count = 1;
        }
        DWORD wait_rc = MsgWaitForMultipleObjectsEx(
            count,
            count > 0 ? handles : NULL,
            50, /* ms tick for RunLoop.main timers */
            QS_ALLINPUT,
            MWMO_INPUTAVAILABLE
        );
        if ((count == 1 && wait_rc == WAIT_OBJECT_0) || wait_rc == WAIT_TIMEOUT) {
            if (app->drain_fn) app->drain_fn();
        }
    }
    return exit_code;
}

void oc_win_ui_post_drain(oc_win_ui_app *app) {
    if (app && app->hwnd) PostMessageW(app->hwnd, WM_OC_DRAIN, 0, 0);
}

void oc_win_ui_apply_labels(oc_win_ui_app *app, const oc_win_ui_labels *l) {
    if (!app || !l) return;
    set_wnd_u8(app->hwnd, l->window_title);
    set_wnd_u8(app->btn_create, l->create_btn);
    set_wnd_u8(app->btn_save, l->save_btn);
    set_wnd_u8(app->btn_more, l->more_btn);
    set_wnd_u8(app->btn_conflict, l->check_conflicts_btn);
    set_wnd_u8(app->btn_diag, l->diagnostics_btn);
    set_wnd_u8(app->btn_routes, l->view_routes_btn);
    set_wnd_u8(app->btn_log_copy, l->copy_btn);
    set_wnd_u8(app->btn_log_save, l->save_log_btn);
    set_wnd_u8(app->btn_log_clear, l->clear_btn);
    set_wnd_u8(app->chk_remember, l->chk_remember);
    set_wnd_u8(app->chk_min_on_connect, l->chk_min_on_connect);
    set_wnd_u8(app->chk_cert_lm, l->chk_cert_local_machine);
    set_wnd_u8(app->chk_allow_extra_dns, l->chk_allow_extra_dns);
    set_wnd_u8(app->chk_backup_consent, l->chk_backup_consent);

    set_wnd_u8(app->lbl_profile, l->profile_label);
    set_wnd_u8(app->lbl_name, l->lbl_name);
    set_wnd_u8(app->lbl_server, l->lbl_server);
    set_wnd_u8(app->lbl_port, l->lbl_port);
    set_wnd_u8(app->lbl_user, l->lbl_username);
    set_wnd_u8(app->lbl_group, l->lbl_authgroup);
    set_wnd_u8(app->lbl_pass, l->lbl_password);
    set_wnd_u8(app->lbl_otp, l->lbl_otp);
    set_wnd_u8(app->lbl_cert_source, l->lbl_cert_source);
    set_wnd_u8(app->lbl_cert, l->lbl_cert_path);
    set_wnd_u8(app->lbl_certpass, l->lbl_cert_password);
    copy_u8_w(app->cert_hint_text, _countof(app->cert_hint_text), l->lbl_cert_system_hint);
    set_wnd_u8(app->lbl_cert_hint, l->lbl_cert_system_hint);
    set_wnd_u8(app->lbl_protocol, l->lbl_protocol);
    set_wnd_u8(app->lbl_routing_mode, l->lbl_routing_mode);
    copy_u8_w(app->coex_note_text, _countof(app->coex_note_text), l->lbl_coex_note);
    set_wnd_u8(app->lbl_coex_note, l->lbl_coex_note);
    set_wnd_u8(app->lbl_backup, l->lbl_backup);
    set_wnd_u8(app->lbl_mtu, l->lbl_mtu);
    set_wnd_u8(app->lbl_inc, l->lbl_includes);
    set_wnd_u8(app->lbl_exc, l->lbl_excludes);
    set_wnd_u8(app->lbl_dom, l->lbl_domains);

    set_cue_u8(app->edt_name, l->ph_name);
    set_cue_u8(app->edt_server, l->ph_server);
    set_cue_u8(app->edt_port, l->ph_port);
    set_cue_u8(app->edt_user, l->ph_username);
    set_cue_u8(app->edt_group, l->ph_authgroup);
    set_cue_u8(app->edt_pass, l->ph_password);
    set_cue_u8(app->edt_otp, l->ph_otp);
    set_cue_u8(app->edt_cert, l->ph_cert_path);
    set_cue_u8(app->edt_certpass, l->ph_cert_password);
    set_cue_u8(app->edt_backup, l->ph_backup);
    set_cue_u8(app->edt_mtu, l->ph_mtu);
    set_cue_u8(app->edt_inc, l->ph_includes);
    set_cue_u8(app->edt_exc, l->ph_excludes);
    set_cue_u8(app->edt_dom, l->ph_domains);

    copy_u8_w(app->lbl_connect, _countof(app->lbl_connect), l->connect_btn);
    copy_u8_w(app->lbl_disconnect, _countof(app->lbl_disconnect), l->disconnect_btn);
    copy_u8_w(app->lbl_cancel, _countof(app->lbl_cancel), l->cancel_btn);
    copy_u8_w(app->lbl_create, _countof(app->lbl_create), l->create_btn);
    copy_u8_w(app->lbl_save, _countof(app->lbl_save), l->save_btn);
    copy_u8_w(app->lbl_more, _countof(app->lbl_more), l->more_btn);
    copy_u8_w(app->lbl_export, _countof(app->lbl_export), l->export_btn);
    copy_u8_w(app->lbl_import, _countof(app->lbl_import), l->import_btn);
    copy_u8_w(app->lbl_delete, _countof(app->lbl_delete), l->delete_btn);
    copy_u8_w(app->lbl_min_tray, _countof(app->lbl_min_tray), l->chk_minimize_to_tray);
    copy_u8_w(app->lbl_min_on_connect, _countof(app->lbl_min_on_connect), l->chk_min_on_connect);
    copy_u8_w(app->lbl_autoconnect, _countof(app->lbl_autoconnect), l->chk_autoconnect);
    copy_u8_w(app->lbl_autostart, _countof(app->lbl_autostart), l->chk_autostart);
    copy_u8_w(app->lbl_lang, _countof(app->lbl_lang), l->lang_label);
    copy_u8_w(app->lbl_lang_sys, _countof(app->lbl_lang_sys), l->lang_system);
    copy_u8_w(app->lbl_lang_ru, _countof(app->lbl_lang_ru), l->lang_ru);
    copy_u8_w(app->lbl_lang_en, _countof(app->lbl_lang_en), l->lang_en);
    copy_u8_w(app->lbl_lang_zh, _countof(app->lbl_lang_zh), l->lang_zh);
    copy_u8_w(app->lbl_lang_tr, _countof(app->lbl_lang_tr), l->lang_tr);
    copy_u8_w(app->lbl_lang_de, _countof(app->lbl_lang_de), l->lang_de);
    copy_u8_w(app->lbl_sec_cert, _countof(app->lbl_sec_cert), l->sec_certificate);
    copy_u8_w(app->lbl_sec_net, _countof(app->lbl_sec_net), l->sec_network);
    copy_u8_w(app->lbl_sec_log, _countof(app->lbl_sec_log), l->sec_logs);
    copy_u8_w(app->lbl_conflict, _countof(app->lbl_conflict), l->check_conflicts_btn);
    copy_u8_w(app->lbl_diag, _countof(app->lbl_diag), l->diagnostics_btn);
    copy_u8_w(app->lbl_routes, _countof(app->lbl_routes), l->view_routes_btn);
    copy_u8_w(app->lbl_routes_close, _countof(app->lbl_routes_close), l->routes_close_btn);
    copy_u8_w(app->lbl_copy, _countof(app->lbl_copy), l->copy_btn);
    copy_u8_w(app->lbl_save_log, _countof(app->lbl_save_log), l->save_log_btn);
    copy_u8_w(app->lbl_clear, _countof(app->lbl_clear), l->clear_btn);
    copy_u8_w(app->lbl_tray_show, _countof(app->lbl_tray_show), l->tray_show);
    copy_u8_w(app->lbl_tray_connect, _countof(app->lbl_tray_connect), l->tray_connect);
    copy_u8_w(app->lbl_tray_disc, _countof(app->lbl_tray_disc), l->tray_disconnect);
    copy_u8_w(app->lbl_tray_quit, _countof(app->lbl_tray_quit), l->tray_quit);
    copy_u8_w(app->lbl_tray_profiles, _countof(app->lbl_tray_profiles), l->tray_profiles);
    copy_u8_w(app->tip_show_pw, _countof(app->tip_show_pw), l->tip_show_password);
    copy_u8_w(app->tip_hide_pw, _countof(app->tip_hide_pw), l->tip_hide_password);
    copy_u8_w(app->tip_pick_cert, _countof(app->tip_pick_cert), l->tip_pick_cert);
    copy_u8_w(app->tip_more, _countof(app->tip_more), l->tip_more);

    set_wnd_u8(app->btn_sec_cert, l->sec_certificate);
    set_wnd_u8(app->btn_sec_net, l->sec_network);
    set_wnd_u8(app->btn_sec_log, l->sec_logs);
    set_wnd_u8(app->btn_pick_cert, l->tip_pick_cert);

    set_tooltip_text(app, app->btn_more, app->tip_more);
    set_tooltip_text(app, app->btn_pick_cert, app->tip_pick_cert);
    set_tooltip_text(app, app->btn_eye_pass, app->show_pass ? app->tip_hide_pw : app->tip_show_pw);
    set_tooltip_text(app, app->btn_eye_cert, app->show_cert_pass ? app->tip_hide_pw : app->tip_show_pw);
    relayout(app);
}

void oc_win_ui_set_update_label(oc_win_ui_app *app, const char *label) {
    if (app) copy_u8_w(app->update_label, _countof(app->update_label), label);
}

int oc_win_ui_launch_installer(const char *path_utf8) {
    wchar_t *path = ui_u8_to_w(path_utf8);
    if (!path) return 0;
    HINSTANCE result = ShellExecuteW(NULL, L"open", path, NULL, NULL, SW_SHOWNORMAL);
    free(path);
    return (INT_PTR)result > 32;
}

void oc_win_ui_set_about(oc_win_ui_app *app, const char *title, const char *body, const char *close_label) {
    if (!app) return;
    copy_u8_w(app->about_title, _countof(app->about_title), title);
    copy_u8_w(app->about_close, _countof(app->about_close), close_label);
    wchar_t *text = ui_u8_to_w(body ? body : "");
    if (text) {
        free(app->about_body);
        app->about_body = text;
    }
    if (app->about_hwnd) {
        SetWindowTextW(app->about_hwnd, app->about_title);
        SetWindowTextW(GetDlgItem(app->about_hwnd, 1), app->about_body ? app->about_body : L"");
        SetWindowTextW(GetDlgItem(app->about_hwnd, IDCANCEL), app->about_close);
    }
}

void oc_win_ui_set_state(
    oc_win_ui_app *app,
    int state_enum,
    const char *title_utf8,
    const char *subtitle_utf8,
    const char *primary_btn_utf8,
    int primary_enabled
) {
    if (!app) return;
    app->conn_state = state_enum;
    app->primary_enabled = primary_enabled ? 1 : 0;
    copy_u8_w(app->status_title, _countof(app->status_title), title_utf8);
    copy_u8_w(app->status_subtitle, _countof(app->status_subtitle), subtitle_utf8);
    copy_u8_w(app->primary_btn_text, _countof(app->primary_btn_text), primary_btn_utf8);
    SetWindowTextW(app->btn_primary, app->primary_btn_text);
    EnableWindow(app->btn_primary, app->primary_enabled ? TRUE : FALSE);
    InvalidateRect(app->btn_primary, NULL, TRUE);
    update_tray_visual(app);
    relayout(app);
}

void oc_win_ui_set_status(oc_win_ui_app *app, const char *title_utf8, const char *subtitle_utf8, int is_connected, int is_busy) {
    int st = is_connected ? OC_WIN_STATE_CONNECTED : (is_busy ? OC_WIN_STATE_CONNECTING : OC_WIN_STATE_DISCONNECTED);
    const wchar_t *btn = is_connected ? app->lbl_disconnect : (is_busy ? app->lbl_cancel : app->lbl_connect);
    char btn_u8[128] = {0};
    WideCharToMultiByte(CP_UTF8, 0, btn, -1, btn_u8, sizeof(btn_u8), NULL, NULL);
    oc_win_ui_set_state(app, st, title_utf8, subtitle_utf8, btn_u8, 1);
}

void oc_win_ui_set_banner(oc_win_ui_app *app, const char *text_utf8, int is_error) {
    oc_win_ui_set_banner_ex(app, text_utf8, is_error ? OC_WIN_BANNER_ERROR : OC_WIN_BANNER_INFO, NULL, NULL);
}

void oc_win_ui_set_banner_ex(
    oc_win_ui_app *app,
    const char *text_utf8,
    int severity,
    const char *action1_utf8,
    const char *action2_utf8
) {
    if (!app) return;
    copy_u8_w(app->banner_text, _countof(app->banner_text), text_utf8);
    app->banner_severity = severity;
    copy_u8_w(app->banner_act1_text, _countof(app->banner_act1_text), action1_utf8);
    copy_u8_w(app->banner_act2_text, _countof(app->banner_act2_text), action2_utf8);
    SetWindowTextW(app->btn_banner_1, app->banner_act1_text);
    SetWindowTextW(app->btn_banner_2, app->banner_act2_text);
    relayout(app);
}

void oc_win_ui_set_network_result(oc_win_ui_app *app, const char *text_utf8, int is_error) {
    if (!app) return;
    copy_u8_w(app->net_result_text, _countof(app->net_result_text), text_utf8);
    app->net_result_is_error = is_error ? 1 : 0;
    SetWindowTextW(app->lbl_net_result, app->net_result_text);
    if (app->net_result_text[0] && !app->sec_net_open) {
        app->sec_net_open = 1;
    }
    relayout(app);
}

void oc_win_ui_set_logs(oc_win_ui_app *app, const char *text_utf8) {
    if (!app || !app->edt_logs) return;
    wchar_t *w = ui_u8_to_w(text_utf8 ? text_utf8 : "");
    if (!w) return;
    if (wcscmp(app->last_log_text, w) == 0) {
        free(w);
        return;
    }
    /* Smart auto-scroll: check whether user is already near bottom */
    SCROLLINFO si;
    ZeroMemory(&si, sizeof(si));
    si.cbSize = sizeof(si);
    si.fMask = SIF_ALL;
    int near_bottom = 1;
    if (GetScrollInfo(app->edt_logs, SB_VERT, &si)) {
        if (si.nMax > (int)si.nPage && (si.nPos + (int)si.nPage + 4 < si.nMax)) {
            near_bottom = 0;
        }
    }
    wcsncpy_s(app->last_log_text, _countof(app->last_log_text), w, _TRUNCATE);
    app->updating_fields = 1;
    SetWindowTextW(app->edt_logs, w);
    app->updating_fields = 0;
    if (near_bottom) {
        int len = GetWindowTextLengthW(app->edt_logs);
        SendMessageW(app->edt_logs, EM_SETSEL, (WPARAM)len, (LPARAM)len);
        SendMessageW(app->edt_logs, EM_SCROLLCARET, 0, 0);
    }
    free(w);
}

void oc_win_ui_set_password_placeholder(oc_win_ui_app *app, const char *placeholder_utf8) {
    if (app && app->edt_pass) set_cue_u8(app->edt_pass, placeholder_utf8);
}

void oc_win_ui_set_checkbox(oc_win_ui_app *app, const char *id, int checked) {
    if (!app || !id) return;
    int val = checked ? 1 : 0;
    if (strcmp(id, "remember") == 0) {
        app->chk_remember_val = val;
        if (app->chk_remember) InvalidateRect(app->chk_remember, NULL, TRUE);
    } else if (strcmp(id, "allow_extra_dns") == 0) {
        app->chk_allow_extra_dns_val = val;
        if (app->chk_allow_extra_dns) InvalidateRect(app->chk_allow_extra_dns, NULL, TRUE);
    } else if (strcmp(id, "backup_consent") == 0) {
        app->chk_backup_consent_val = val;
        if (app->chk_backup_consent) InvalidateRect(app->chk_backup_consent, NULL, TRUE);
    } else if (strcmp(id, "minimize_to_tray") == 0) {
        app->chk_min_tray_val = val;
    } else if (strcmp(id, "minimize_on_connect") == 0) {
        app->chk_min_on_connect_val = val;
        if (app->chk_min_on_connect) InvalidateRect(app->chk_min_on_connect, NULL, TRUE);
    } else if (strcmp(id, "cert_local_machine") == 0) {
        app->chk_cert_lm_val = val;
        if (app->chk_cert_lm) InvalidateRect(app->chk_cert_lm, NULL, TRUE);
    } else if (strcmp(id, "autoconnect") == 0) {
        app->chk_autoconnect_val = val;
    } else if (strcmp(id, "autostart") == 0) {
        app->chk_autostart_val = val;
    }
}

int oc_win_ui_get_checkbox(oc_win_ui_app *app, const char *id) {
    if (!app || !id) return 0;
    if (strcmp(id, "remember") == 0) return app->chk_remember_val;
    if (strcmp(id, "allow_extra_dns") == 0) return app->chk_allow_extra_dns_val;
    if (strcmp(id, "backup_consent") == 0) return app->chk_backup_consent_val;
    if (strcmp(id, "minimize_to_tray") == 0) return app->chk_min_tray_val;
    if (strcmp(id, "minimize_on_connect") == 0) return app->chk_min_on_connect_val;
    if (strcmp(id, "cert_local_machine") == 0) return app->chk_cert_lm_val;
    if (strcmp(id, "autoconnect") == 0) return app->chk_autoconnect_val;
    if (strcmp(id, "autostart") == 0) return app->chk_autostart_val;
    return 0;
}

void oc_win_ui_set_language_selection(oc_win_ui_app *app, int lang_index) {
    if (app) app->lang_index = lang_index;
}

static HWND field_hwnd(oc_win_ui_app *app, const char *id) {
    if (!app || !id) return NULL;
    if (strcmp(id, "name") == 0) return app->edt_name;
    if (strcmp(id, "server") == 0) return app->edt_server;
    if (strcmp(id, "backup") == 0) return app->edt_backup;
    if (strcmp(id, "port") == 0) return app->edt_port;
    if (strcmp(id, "username") == 0) return app->edt_user;
    if (strcmp(id, "vpn_password") == 0) return app->edt_pass;
    if (strcmp(id, "otp") == 0) return app->edt_otp;
    if (strcmp(id, "authgroup") == 0) return app->edt_group;
    if (strcmp(id, "cert_path") == 0) return app->edt_cert;
    if (strcmp(id, "cert_password") == 0) return app->edt_certpass;
    if (strcmp(id, "mtu") == 0) return app->edt_mtu;
    if (strcmp(id, "custom_includes") == 0) return app->edt_inc;
    if (strcmp(id, "custom_excludes") == 0) return app->edt_exc;
    if (strcmp(id, "custom_domains") == 0) return app->edt_dom;
    return NULL;
}

void oc_win_ui_expand_section_and_focus(oc_win_ui_app *app, int section_id, const char *field_id) {
    if (!app) return;
    if (section_id == OC_WIN_SEC_CERTIFICATE) app->sec_cert_open = 1;
    else if (section_id == OC_WIN_SEC_NETWORK) app->sec_net_open = 1;
    else if (section_id == OC_WIN_SEC_LOGS) app->sec_log_open = 1;
    relayout(app);
    if (field_id) {
        HWND h = field_hwnd(app, field_id);
        if (h) SetFocus(h);
    }
}

int oc_win_ui_confirm_dialog(oc_win_ui_app *app, const char *title_utf8, const char *body_utf8, int style) {
    wchar_t *wt = ui_u8_to_w(title_utf8 ? title_utf8 : "Tunvireo VPN");
    wchar_t *wb = ui_u8_to_w(body_utf8 ? body_utf8 : "");
    int hidden = (!app || !app->hwnd || !IsWindowVisible(app->hwnd));
    HWND owner = hidden ? NULL : app->hwnd;
    UINT flags = (style == OC_WIN_CONFIRM_YES_NO_CANCEL ? MB_YESNOCANCEL : MB_YESNO) | MB_ICONQUESTION | (hidden ? MB_SETFOREGROUND | MB_TOPMOST : 0);
    int rc = MessageBoxW(owner, wb ? wb : L"", wt ? wt : L"", flags);
    free(wt);
    free(wb);
    return rc;
}

int oc_win_ui_copy_text_to_clipboard(oc_win_ui_app *app, const char *text_utf8) {
    wchar_t *w = ui_u8_to_w(text_utf8 ? text_utf8 : "");
    if (!w) return -1;
    size_t bytes = (wcslen(w) + 1) * sizeof(wchar_t);
    if (!OpenClipboard(app ? app->hwnd : NULL)) { free(w); return -1; }
    EmptyClipboard();
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!hg) { CloseClipboard(); free(w); return -1; }
    void *dst = GlobalLock(hg);
    if (dst) { memcpy(dst, w, bytes); GlobalUnlock(hg); }
    SetClipboardData(CF_UNICODETEXT, hg);
    CloseClipboard();
    free(w);
    return 0;
}

void oc_win_ui_show_window(oc_win_ui_app *app) {
    if (!app || !app->hwnd) return;
    ShowWindow(app->hwnd, SW_SHOW);
    if (IsIconic(app->hwnd)) ShowWindow(app->hwnd, SW_RESTORE);
    SetForegroundWindow(app->hwnd);
}

void oc_win_ui_hide_window(oc_win_ui_app *app) {
    if (app && app->hwnd) ShowWindow(app->hwnd, SW_HIDE);
}

void oc_win_ui_close_now(oc_win_ui_app *app) {
    if (!app || !app->hwnd) return;
    app->allow_real_close = 1;
    PostMessageW(app->hwnd, WM_CLOSE, 0, 0);
}

int oc_win_ui_get_field_utf8(oc_win_ui_app *app, const char *field_id, char *out_buf, int out_len) {
    HWND h = field_hwnd(app, field_id);
    if (!h || !out_buf || out_len <= 0) return -1;
    out_buf[0] = '\0';
    int wlen = GetWindowTextLengthW(h);
    if (wlen <= 0) return 0;
    wchar_t *w = (wchar_t *)calloc((size_t)wlen + 1, sizeof(wchar_t));
    if (!w) return -1;
    GetWindowTextW(h, w, wlen + 1);
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, out_buf, out_len, NULL, NULL);
    free(w);
    return n > 0 ? 0 : -1;
}

void oc_win_ui_set_field_utf8(oc_win_ui_app *app, const char *field_id, const char *value_utf8) {
    HWND h = field_hwnd(app, field_id);
    if (!h) return;
    app->updating_fields = 1;
    set_wnd_u8(h, value_utf8);
    app->updating_fields = 0;
}

void oc_win_ui_clear_secrets(oc_win_ui_app *app) {
    if (!app) return;
    app->updating_fields = 1;
    SetWindowTextW(app->edt_pass, L"");
    SetWindowTextW(app->edt_certpass, L"");
    SetWindowTextW(app->edt_otp, L"");
    app->updating_fields = 0;
}

void oc_win_ui_set_profiles(oc_win_ui_app *app, const char **names_utf8, int count, int selected_index) {
    if (!app || !app->cmb_profile) return;
    for (int i = 0; i < app->profile_count; i++) {
        free(app->profile_names[i]);
        app->profile_names[i] = NULL;
    }
    app->profile_count = 0;
    app->selected_profile_idx = selected_index;

    app->updating_fields = 1;
    SendMessageW(app->cmb_profile, CB_RESETCONTENT, 0, 0);
    for (int i = 0; i < count; i++) {
        wchar_t *w = ui_u8_to_w(names_utf8 && names_utf8[i] ? names_utf8[i] : "");
        if (w) {
            SendMessageW(app->cmb_profile, CB_ADDSTRING, 0, (LPARAM)w);
            if (i < MAX_TRAY_PROFILES) {
                app->profile_names[i] = w;
                app->profile_count = i + 1;
            } else {
                free(w);
            }
        }
    }
    if (selected_index >= 0 && selected_index < count) {
        SendMessageW(app->cmb_profile, CB_SETCURSEL, (WPARAM)selected_index, 0);
    }
    app->updating_fields = 0;
}

static void set_combo_items(oc_win_ui_app *app, HWND cmb, const char **labels_utf8, int count, int selected_index) {
    if (!app || !cmb) return;
    app->updating_fields = 1;
    SendMessageW(cmb, CB_RESETCONTENT, 0, 0);
    for (int i = 0; i < count; i++) {
        wchar_t *w = ui_u8_to_w(labels_utf8 && labels_utf8[i] ? labels_utf8[i] : "");
        if (w) {
            SendMessageW(cmb, CB_ADDSTRING, 0, (LPARAM)w);
            free(w);
        }
    }
    if (selected_index >= 0 && selected_index < count) {
        SendMessageW(cmb, CB_SETCURSEL, (WPARAM)selected_index, 0);
    }
    app->updating_fields = 0;
}

void oc_win_ui_set_protocols(oc_win_ui_app *app, const char **labels_utf8, int count, int selected_index) {
    if (!app) return;
    set_combo_items(app, app->cmb_protocol, labels_utf8, count, selected_index);
}

void oc_win_ui_set_routing_modes(oc_win_ui_app *app, const char **labels_utf8, int count, int selected_index) {
    if (!app) return;
    set_combo_items(app, app->cmb_routing_mode, labels_utf8, count, selected_index);
}

void oc_win_ui_set_cert_sources(oc_win_ui_app *app, const char **labels_utf8, int count, int selected_index) {
    if (!app) return;
    app->cert_source_index = selected_index;
    set_combo_items(app, app->cmb_cert_source, labels_utf8, count, selected_index);
    relayout(app);
}

static LRESULT CALLBACK text_dlg_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    oc_win_ui_app *app = (oc_win_ui_app *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    if (msg == WM_NCCREATE) {
        CREATESTRUCTW *cs = (CREATESTRUCTW *)lp;
        app = (oc_win_ui_app *)cs->lpCreateParams;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)app);
    }
    if (msg == WM_SIZE) {
        int dpi = (int)GetDpiForWindow(hwnd);
        int pad = MulDiv(16, dpi, 96), button_w = MulDiv(110, dpi, 96), button_h = MulDiv(32, dpi, 96);
        int width = LOWORD(lp), height = HIWORD(lp);
        MoveWindow(GetDlgItem(hwnd, 1), pad, pad, max(1, width - pad * 2),
                   max(1, height - pad * 3 - button_h), TRUE);
        MoveWindow(GetDlgItem(hwnd, 2), max(pad, width - pad - button_w * 2 - MulDiv(8, dpi, 96)),
                   max(pad, height - pad - button_h), button_w, button_h, TRUE);
        MoveWindow(GetDlgItem(hwnd, IDCANCEL), max(pad, width - pad - button_w),
                   max(pad, height - pad - button_h), button_w, button_h, TRUE);
        return 0;
    }
    if (msg == WM_GETMINMAXINFO) {
        MINMAXINFO *info = (MINMAXINFO *)lp;
        info->ptMinTrackSize.x = MulDiv(380, GetDpiForWindow(hwnd), 96);
        info->ptMinTrackSize.y = MulDiv(260, GetDpiForWindow(hwnd), 96);
        return 0;
    }
    if (msg == WM_COMMAND) {
        if (LOWORD(wp) == IDCANCEL) {
            DestroyWindow(hwnd);
            return 0;
        }
        if (LOWORD(wp) == 2 && app && app->text_dlg_body) {
            int u8len = WideCharToMultiByte(CP_UTF8, 0, app->text_dlg_body, -1, NULL, 0, NULL, NULL);
            if (u8len > 0) {
                char *u8 = (char *)malloc((size_t)u8len);
                if (u8) {
                    WideCharToMultiByte(CP_UTF8, 0, app->text_dlg_body, -1, u8, u8len, NULL, NULL);
                    (void)oc_win_ui_copy_text_to_clipboard(app, u8);
                    free(u8);
                }
            }
            return 0;
        }
    }
    if (msg == WM_NCDESTROY) {
        if (app && app->text_dlg_hwnd == hwnd) app->text_dlg_hwnd = NULL;
        HFONT font = (HFONT)RemovePropW(hwnd, L"OpenConnectTextDlgFont");
        if (font) DeleteObject(font);
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

void oc_win_ui_show_text_dialog(
    oc_win_ui_app *app,
    const char *title_utf8,
    const char *body_utf8,
    const char *copy_label_utf8,
    const char *close_label_utf8
) {
    if (!app) return;
    copy_u8_w(app->text_dlg_title, _countof(app->text_dlg_title), title_utf8 ? title_utf8 : "Routes");
    copy_u8_w(app->text_dlg_copy, _countof(app->text_dlg_copy), copy_label_utf8 ? copy_label_utf8 : "Copy");
    copy_u8_w(app->text_dlg_close, _countof(app->text_dlg_close), close_label_utf8 ? close_label_utf8 : "Close");
    wchar_t *wbody = ui_u8_to_w(body_utf8 ? body_utf8 : "");
    if (wbody) {
        free(app->text_dlg_body);
        app->text_dlg_body = wbody;
    }
    if (app->text_dlg_hwnd && IsWindow(app->text_dlg_hwnd)) {
        SetWindowTextW(app->text_dlg_hwnd, app->text_dlg_title);
        SetWindowTextW(GetDlgItem(app->text_dlg_hwnd, 1), app->text_dlg_body ? app->text_dlg_body : L"");
        SetWindowTextW(GetDlgItem(app->text_dlg_hwnd, 2), app->text_dlg_copy);
        SetWindowTextW(GetDlgItem(app->text_dlg_hwnd, IDCANCEL), app->text_dlg_close);
        ShowWindow(app->text_dlg_hwnd, SW_RESTORE);
        SetForegroundWindow(app->text_dlg_hwnd);
        return;
    }
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = text_dlg_wndproc;
    wc.hInstance = app->hinst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"TunvireoVPNTextDialog";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(WS_EX_DLGMODALFRAME, wc.lpszClassName, app->text_dlg_title,
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
        dp(app, 620), dp(app, 480), app->hwnd, NULL, app->hinst, app);
    if (!hwnd) return;
    app->text_dlg_hwnd = hwnd;
    BOOL dark = app->theme.dark ? TRUE : FALSE;
    (void)DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
    HWND body = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", app->text_dlg_body ? app->text_dlg_body : L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
        0, 0, 1, 1, hwnd, (HMENU)(INT_PTR)1, app->hinst, NULL);
    HWND copy_btn = CreateWindowExW(0, L"BUTTON", app->text_dlg_copy,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP, 0, 0, 1, 1, hwnd, (HMENU)(INT_PTR)2, app->hinst, NULL);
    HWND close_btn = CreateWindowExW(0, L"BUTTON", app->text_dlg_close,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 0, 0, 1, 1, hwnd, (HMENU)(INT_PTR)IDCANCEL, app->hinst, NULL);
    HFONT font = CreateFontW(-MulDiv(10, GetDpiForWindow(hwnd), 72), 0, 0, 0, FW_NORMAL,
        FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");
    if (font) {
        SetPropW(hwnd, L"OpenConnectTextDlgFont", font);
        SendMessageW(body, WM_SETFONT, (WPARAM)font, TRUE);
    }
    if (app->font_ui) {
        SendMessageW(copy_btn, WM_SETFONT, (WPARAM)app->font_ui, TRUE);
        SendMessageW(close_btn, WM_SETFONT, (WPARAM)app->font_ui, TRUE);
    }
    SendMessageW(body, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(dp(app, 8), dp(app, 8)));
    RECT rect;
    GetClientRect(hwnd, &rect);
    SendMessageW(hwnd, WM_SIZE, SIZE_RESTORED, MAKELPARAM(rect.right, rect.bottom));
    ShowWindow(hwnd, SW_SHOW);
    SetFocus(close_btn);
}

typedef struct pick_opt_state {
    int done;
    int selected;
    HWND list;
} pick_opt_state;

static LRESULT CALLBACK pick_opt_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    pick_opt_state *st = (pick_opt_state *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    if (msg == WM_NCCREATE) {
        CREATESTRUCTW *cs = (CREATESTRUCTW *)lp;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)cs->lpCreateParams);
        return TRUE;
    }
    if (msg == WM_COMMAND && st) {
        if (LOWORD(wp) == IDOK || (LOWORD(wp) == 10 && HIWORD(wp) == LBN_DBLCLK)) {
            st->selected = (int)SendMessageW(st->list, LB_GETCURSEL, 0, 0);
            st->done = 1;
            DestroyWindow(hwnd);
            return 0;
        }
        if (LOWORD(wp) == IDCANCEL) {
            st->selected = -1;
            st->done = 1;
            DestroyWindow(hwnd);
            return 0;
        }
    }
    if (msg == WM_CLOSE && st) {
        st->selected = -1;
        st->done = 1;
        DestroyWindow(hwnd);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int oc_win_ui_pick_option_dialog(
    oc_win_ui_app *app,
    const char *title_utf8,
    const char *prompt_utf8,
    const char **options_utf8,
    int count,
    const char *ok_label_utf8,
    const char *cancel_label_utf8
) {
    if (!app || !options_utf8 || count <= 0) return -1;
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = pick_opt_wndproc;
    wc.hInstance = app->hinst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"TunvireoVPNPickOptionDialog";
    RegisterClassW(&wc);

    pick_opt_state st = { 0, -1, NULL };
    wchar_t *wtitle = ui_u8_to_w(title_utf8 ? title_utf8 : "Select");
    wchar_t *wprompt = ui_u8_to_w(prompt_utf8 ? prompt_utf8 : "");
    wchar_t *wok = ui_u8_to_w(ok_label_utf8 ? ok_label_utf8 : "OK");
    wchar_t *wcancel = ui_u8_to_w(cancel_label_utf8 ? cancel_label_utf8 : "Cancel");
    int main_visible = IsWindowVisible(app->hwnd);
    HWND owner = main_visible ? app->hwnd : NULL;
    int dlg_w = dp(app, 520);
    int dlg_h = dp(app, 320);
    int pos_x = CW_USEDEFAULT, pos_y = CW_USEDEFAULT;
    if (!main_visible) {
        RECT wa = {0};
        if (SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0)) {
            pos_x = wa.left + ((wa.right - wa.left) - dlg_w) / 2;
            pos_y = wa.top + ((wa.bottom - wa.top) - dlg_h) / 2;
        }
    }
    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME | (main_visible ? 0 : WS_EX_TOPMOST), wc.lpszClassName, wtitle ? wtitle : L"",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, pos_x, pos_y,
        dlg_w, dlg_h, owner, NULL, app->hinst, &st);
    free(wtitle);
    if (!dlg) { free(wprompt); free(wok); free(wcancel); return -1; }

    int pad = dp(app, 14);
    HWND lbl = CreateWindowExW(0, L"STATIC", wprompt ? wprompt : L"", WS_CHILD | WS_VISIBLE | SS_LEFT,
        pad, pad, dp(app, 480), dp(app, 36), dlg, NULL, app->hinst, NULL);
    st.list = CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | LBS_NOTIFY,
        pad, pad + dp(app, 42), dp(app, 480), dp(app, 175), dlg, (HMENU)(INT_PTR)10, app->hinst, NULL);
    HWND btn_ok = CreateWindowExW(0, L"BUTTON", wok ? wok : L"OK",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
        dp(app, 290), dp(app, 240), dp(app, 96), dp(app, 32), dlg, (HMENU)(INT_PTR)IDOK, app->hinst, NULL);
    HWND btn_cancel = CreateWindowExW(0, L"BUTTON", wcancel ? wcancel : L"Cancel",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP,
        dp(app, 398), dp(app, 240), dp(app, 96), dp(app, 32), dlg, (HMENU)(INT_PTR)IDCANCEL, app->hinst, NULL);
    free(wprompt); free(wok); free(wcancel);

    if (app->font_ui) {
        SendMessageW(lbl, WM_SETFONT, (WPARAM)app->font_ui, TRUE);
        SendMessageW(st.list, WM_SETFONT, (WPARAM)app->font_ui, TRUE);
        SendMessageW(btn_ok, WM_SETFONT, (WPARAM)app->font_ui, TRUE);
        SendMessageW(btn_cancel, WM_SETFONT, (WPARAM)app->font_ui, TRUE);
    }
    for (int i = 0; i < count; i++) {
        wchar_t *wo = ui_u8_to_w(options_utf8[i] ? options_utf8[i] : "");
        if (wo) {
            SendMessageW(st.list, LB_ADDSTRING, 0, (LPARAM)wo);
            free(wo);
        }
    }
    SendMessageW(st.list, LB_SETCURSEL, 0, 0);

    if (main_visible) EnableWindow(app->hwnd, FALSE);
    ShowWindow(dlg, SW_SHOW);
    SetForegroundWindow(dlg);
    SetFocus(st.list);
    MSG msg;
    while (!st.done && GetMessageW(&msg, NULL, 0, 0) > 0) {
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    if (main_visible) {
        EnableWindow(app->hwnd, TRUE);
        SetForegroundWindow(app->hwnd);
    }
    return st.selected;
}

/* ---------- Credential Prompt Modal Dialog (Password / OTP / Password Change) ---------- */

#define CRED_ID_PW       201
#define CRED_ID_NEWPW    202
#define CRED_ID_CONFIRMPW 203
#define CRED_ID_OTP      204
#define CRED_ID_SAVE     205
#define CRED_ID_EYE      206
#define CRED_ID_ERR      207

typedef struct cred_dlg_state {
    oc_win_ui_app *app;
    int mode;
    int done;
    int submitted;
    int show_pw;
    int is_error;
    int allow_save;
    HWND edt_pw;
    HWND edt_new;
    HWND edt_confirm;
    HWND edt_otp;
    HWND chk_save;
    HWND btn_eye;
    HWND lbl_err;
    HWND btn_ok;
    wchar_t *msg_default;
    wchar_t *lbl_mismatch;
    wchar_t *lbl_empty_new;
    wchar_t *tip_show;
    wchar_t *tip_hide;
    oc_win_ui_credential_prompt_result *out;
} cred_dlg_state;

static void cred_dlg_read_secret_u8(HWND edt, char *dst, size_t dst_len) {
    if (!dst || dst_len == 0) return;
    dst[0] = '\0';
    if (!edt) return;
    wchar_t wbuf[1024] = {0};
    GetWindowTextW(edt, wbuf, _countof(wbuf));
    WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, dst, (int)dst_len, NULL, NULL);
    SecureZeroMemory(wbuf, sizeof(wbuf));
}

static void cred_dlg_wipe_edit(HWND edt) {
    if (!edt) return;
    wchar_t empty[1] = {0};
    SetWindowTextW(edt, empty);
}

static LRESULT CALLBACK cred_dlg_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    cred_dlg_state *st = (cred_dlg_state *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    if (msg == WM_NCCREATE) {
        CREATESTRUCTW *cs = (CREATESTRUCTW *)lp;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)cs->lpCreateParams);
        return TRUE;
    }
    if (!st) return DefWindowProcW(hwnd, msg, wp, lp);

    if (msg == WM_CTLCOLORSTATIC) {
        HDC hdc = (HDC)wp;
        HWND ctrl = (HWND)lp;
        if (ctrl == st->lbl_err && st->is_error) {
            SetTextColor(hdc, st->app->theme.dark ? RGB(255, 118, 117) : RGB(196, 43, 28));
        } else {
            SetTextColor(hdc, st->app->theme.text);
        }
        SetBkColor(hdc, st->app->theme.bg_top);
        return (LRESULT)st->app->br_bg;
    }
    if (msg == WM_CTLCOLOREDIT) {
        HDC hdc = (HDC)wp;
        SetTextColor(hdc, st->app->theme.text);
        SetBkColor(hdc, st->app->theme.input_bg);
        return (LRESULT)st->app->br_input;
    }
    if (msg == WM_CTLCOLORBTN) {
        SetBkColor((HDC)wp, st->app->theme.bg_top);
        return (LRESULT)st->app->br_bg;
    }
    if (msg == WM_COMMAND) {
        int id = LOWORD(wp);
        if (id == CRED_ID_EYE && HIWORD(wp) == BN_CLICKED) {
            st->show_pw = !st->show_pw;
            WPARAM pw_char = st->show_pw ? 0 : 0x25CF;
            if (st->edt_pw) SendMessageW(st->edt_pw, EM_SETPASSWORDCHAR, pw_char, 0);
            if (st->edt_new) SendMessageW(st->edt_new, EM_SETPASSWORDCHAR, pw_char, 0);
            if (st->edt_confirm) SendMessageW(st->edt_confirm, EM_SETPASSWORDCHAR, pw_char, 0);
            if (st->edt_pw) InvalidateRect(st->edt_pw, NULL, TRUE);
            if (st->edt_new) InvalidateRect(st->edt_new, NULL, TRUE);
            if (st->edt_confirm) InvalidateRect(st->edt_confirm, NULL, TRUE);
            if (st->btn_eye) SetWindowTextW(st->btn_eye, st->show_pw ? L"\x25C9" : L"\x25CE");
            return 0;
        }
        if (id == IDOK) {
            if (st->mode == OC_WIN_CRED_MODE_PASSWORD_CHANGE) {
                wchar_t wnew[512] = {0};
                wchar_t wconf[512] = {0};
                if (st->edt_new) GetWindowTextW(st->edt_new, wnew, _countof(wnew));
                if (st->edt_confirm) GetWindowTextW(st->edt_confirm, wconf, _countof(wconf));
                if (wnew[0] == L'\0') {
                    st->is_error = 1;
                    if (st->lbl_err) SetWindowTextW(st->lbl_err, st->lbl_empty_new ? st->lbl_empty_new : L"Enter a new password.");
                    if (st->lbl_err) InvalidateRect(st->lbl_err, NULL, TRUE);
                    SecureZeroMemory(wnew, sizeof(wnew));
                    SecureZeroMemory(wconf, sizeof(wconf));
                    if (st->edt_new) SetFocus(st->edt_new);
                    return 0;
                }
                if (wcscmp(wnew, wconf) != 0) {
                    st->is_error = 1;
                    if (st->lbl_err) SetWindowTextW(st->lbl_err, st->lbl_mismatch ? st->lbl_mismatch : L"Passwords do not match.");
                    if (st->lbl_err) InvalidateRect(st->lbl_err, NULL, TRUE);
                    SecureZeroMemory(wnew, sizeof(wnew));
                    SecureZeroMemory(wconf, sizeof(wconf));
                    if (st->edt_confirm) SetFocus(st->edt_confirm);
                    return 0;
                }
                SecureZeroMemory(wnew, sizeof(wnew));
                SecureZeroMemory(wconf, sizeof(wconf));
            }
            if (st->out) {
                st->out->submitted = 1;
                st->out->save_password = (st->allow_save && st->chk_save && SendMessageW(st->chk_save, BM_GETCHECK, 0, 0) == BST_CHECKED) ? 1 : 0;
                cred_dlg_read_secret_u8(st->edt_pw, st->out->password_utf8, sizeof(st->out->password_utf8));
                cred_dlg_read_secret_u8(st->edt_new, st->out->new_password_utf8, sizeof(st->out->new_password_utf8));
                cred_dlg_read_secret_u8(st->edt_confirm, st->out->confirm_password_utf8, sizeof(st->out->confirm_password_utf8));
                cred_dlg_read_secret_u8(st->edt_otp, st->out->otp_utf8, sizeof(st->out->otp_utf8));
            }
            st->submitted = 1;
            st->done = 1;
            cred_dlg_wipe_edit(st->edt_pw);
            cred_dlg_wipe_edit(st->edt_new);
            cred_dlg_wipe_edit(st->edt_confirm);
            cred_dlg_wipe_edit(st->edt_otp);
            DestroyWindow(hwnd);
            return 0;
        }
        if (id == IDCANCEL) {
            st->submitted = 0;
            st->done = 1;
            cred_dlg_wipe_edit(st->edt_pw);
            cred_dlg_wipe_edit(st->edt_new);
            cred_dlg_wipe_edit(st->edt_confirm);
            cred_dlg_wipe_edit(st->edt_otp);
            DestroyWindow(hwnd);
            return 0;
        }
    }
    if (msg == WM_CLOSE) {
        st->submitted = 0;
        st->done = 1;
        cred_dlg_wipe_edit(st->edt_pw);
        cred_dlg_wipe_edit(st->edt_new);
        cred_dlg_wipe_edit(st->edt_confirm);
        cred_dlg_wipe_edit(st->edt_otp);
        DestroyWindow(hwnd);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

void oc_win_ui_close_credential_prompt(oc_win_ui_app *app) {
    if (!app || !app->cred_dlg_hwnd) return;
    if (IsWindow(app->cred_dlg_hwnd)) {
        PostMessageW(app->cred_dlg_hwnd, WM_CLOSE, 0, 0);
    }
}

int oc_win_ui_prompt_credentials(
    oc_win_ui_app *app,
    const oc_win_ui_credential_prompt_params *params,
    oc_win_ui_credential_prompt_result *out_result
) {
    if (!app || !params || !out_result) return 0;
    SecureZeroMemory(out_result, sizeof(*out_result));
    if (app->cred_dlg_hwnd && IsWindow(app->cred_dlg_hwnd)) {
        return 0;
    }

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = cred_dlg_wndproc;
    wc.hInstance = app->hinst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = app->br_bg ? app->br_bg : (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"TunvireoVPNCredentialPromptDialog";
    RegisterClassW(&wc);

    cred_dlg_state st = {0};
    st.app = app;
    st.mode = params->mode;
    st.is_error = params->is_error;
    st.allow_save = params->allow_save_password;
    st.msg_default = ui_u8_to_w(params->message_utf8 ? params->message_utf8 : "");
    st.lbl_mismatch = ui_u8_to_w(params->lbl_mismatch_utf8 ? params->lbl_mismatch_utf8 : "Passwords do not match.");
    st.lbl_empty_new = ui_u8_to_w(params->lbl_empty_new_utf8 ? params->lbl_empty_new_utf8 : "Enter a new password.");
    st.tip_show = ui_u8_to_w(params->tip_show_utf8 ? params->tip_show_utf8 : "Show");
    st.tip_hide = ui_u8_to_w(params->tip_hide_utf8 ? params->tip_hide_utf8 : "Hide");
    st.out = out_result;

    wchar_t *wtitle = ui_u8_to_w(params->title_utf8 ? params->title_utf8 : "VPN Password");
    wchar_t *winfo = ui_u8_to_w(params->info_utf8 ? params->info_utf8 : "");
    wchar_t *wlbl_pw = ui_u8_to_w(params->lbl_password_utf8 ? params->lbl_password_utf8 : "Password");
    wchar_t *wlbl_new = ui_u8_to_w(params->lbl_new_password_utf8 ? params->lbl_new_password_utf8 : "New password");
    wchar_t *wlbl_conf = ui_u8_to_w(params->lbl_confirm_password_utf8 ? params->lbl_confirm_password_utf8 : "Confirm new password");
    wchar_t *wlbl_otp = ui_u8_to_w(params->lbl_otp_utf8 ? params->lbl_otp_utf8 : "OTP");
    wchar_t *wlbl_save = ui_u8_to_w(params->lbl_save_utf8 ? params->lbl_save_utf8 : "Save password");
    wchar_t *wlbl_ok = ui_u8_to_w(params->lbl_submit_utf8 ? params->lbl_submit_utf8 : "Connect");
    wchar_t *wlbl_cancel = ui_u8_to_w(params->lbl_cancel_utf8 ? params->lbl_cancel_utf8 : "Cancel");

    int main_visible = (app->hwnd && IsWindowVisible(app->hwnd));
    HWND owner = main_visible ? app->hwnd : NULL;
    int dlg_w = dp(app, 440);
    int dlg_h = dp(app, (params->mode == OC_WIN_CRED_MODE_PASSWORD_CHANGE) ? 390 : (params->allow_save_password ? 305 : 275));
    int pos_x = CW_USEDEFAULT, pos_y = CW_USEDEFAULT;
    RECT wa = {0};
    if (SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0)) {
        pos_x = wa.left + ((wa.right - wa.left) - dlg_w) / 2;
        pos_y = wa.top + ((wa.bottom - wa.top) - dlg_h) / 2;
    }

    DWORD ex_style = WS_EX_DLGMODALFRAME | (main_visible ? 0 : WS_EX_TOPMOST);
    HWND dlg = CreateWindowExW(ex_style, wc.lpszClassName, wtitle ? wtitle : L"",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, pos_x, pos_y,
        dlg_w, dlg_h, owner, NULL, app->hinst, &st);
    free(wtitle);
    if (!dlg) {
        free(winfo); free(wlbl_pw); free(wlbl_new); free(wlbl_conf); free(wlbl_otp);
        free(wlbl_save); free(wlbl_ok); free(wlbl_cancel);
        free(st.msg_default); free(st.lbl_mismatch); free(st.lbl_empty_new);
        free(st.tip_show); free(st.tip_hide);
        return 0;
    }

    BOOL dark = app->theme.dark ? TRUE : FALSE;
    (void)DwmSetWindowAttribute(dlg, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
    app->cred_dlg_hwnd = dlg;

    int pad = dp(app, 18);
    int cw = dlg_w - pad * 2 - dp(app, 14);
    int y = dp(app, 14);
    int eye_w = dp(app, 36);
    int inp_h = dp(app, 30);

    HWND lbl_info = CreateWindowExW(0, L"STATIC", winfo ? winfo : L"", WS_CHILD | WS_VISIBLE | SS_LEFT,
        pad, y, cw, dp(app, 36), dlg, NULL, app->hinst, NULL);
    y += dp(app, 42);

    st.lbl_err = CreateWindowExW(0, L"STATIC", st.msg_default ? st.msg_default : L"", WS_CHILD | WS_VISIBLE | SS_LEFT,
        pad, y, cw, dp(app, 36), dlg, (HMENU)(INT_PTR)CRED_ID_ERR, app->hinst, NULL);
    y += dp(app, 42);

    HWND first_focus = NULL;
    if (params->mode == OC_WIN_CRED_MODE_OTP) {
        HWND lbl = CreateWindowExW(0, L"STATIC", wlbl_otp ? wlbl_otp : L"OTP", WS_CHILD | WS_VISIBLE | SS_LEFT,
            pad, y, cw, dp(app, 20), dlg, NULL, app->hinst, NULL);
        if (app->font_label) SendMessageW(lbl, WM_SETFONT, (WPARAM)app->font_label, TRUE);
        y += dp(app, 22);
        st.edt_otp = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
            pad, y, cw, inp_h, dlg, (HMENU)(INT_PTR)CRED_ID_OTP, app->hinst, NULL);
        first_focus = st.edt_otp;
        y += inp_h + dp(app, 12);
    } else if (params->mode == OC_WIN_CRED_MODE_PASSWORD_CHANGE) {
        HWND l1 = CreateWindowExW(0, L"STATIC", wlbl_pw ? wlbl_pw : L"Current password", WS_CHILD | WS_VISIBLE | SS_LEFT,
            pad, y, cw, dp(app, 20), dlg, NULL, app->hinst, NULL);
        if (app->font_label) SendMessageW(l1, WM_SETFONT, (WPARAM)app->font_label, TRUE);
        y += dp(app, 22);
        st.edt_pw = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD,
            pad, y, cw - eye_w - dp(app, 6), inp_h, dlg, (HMENU)(INT_PTR)CRED_ID_PW, app->hinst, NULL);
        SendMessageW(st.edt_pw, EM_SETPASSWORDCHAR, 0x25CF, 0);
        st.btn_eye = CreateWindowExW(0, L"BUTTON", L"\x25CE", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            pad + cw - eye_w, y, eye_w, inp_h, dlg, (HMENU)(INT_PTR)CRED_ID_EYE, app->hinst, NULL);
        y += inp_h + dp(app, 10);

        HWND l2 = CreateWindowExW(0, L"STATIC", wlbl_new ? wlbl_new : L"New password", WS_CHILD | WS_VISIBLE | SS_LEFT,
            pad, y, cw, dp(app, 20), dlg, NULL, app->hinst, NULL);
        if (app->font_label) SendMessageW(l2, WM_SETFONT, (WPARAM)app->font_label, TRUE);
        y += dp(app, 22);
        st.edt_new = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD,
            pad, y, cw, inp_h, dlg, (HMENU)(INT_PTR)CRED_ID_NEWPW, app->hinst, NULL);
        SendMessageW(st.edt_new, EM_SETPASSWORDCHAR, 0x25CF, 0);
        y += inp_h + dp(app, 10);

        HWND l3 = CreateWindowExW(0, L"STATIC", wlbl_conf ? wlbl_conf : L"Confirm new password", WS_CHILD | WS_VISIBLE | SS_LEFT,
            pad, y, cw, dp(app, 20), dlg, NULL, app->hinst, NULL);
        if (app->font_label) SendMessageW(l3, WM_SETFONT, (WPARAM)app->font_label, TRUE);
        y += dp(app, 22);
        st.edt_confirm = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD,
            pad, y, cw, inp_h, dlg, (HMENU)(INT_PTR)CRED_ID_CONFIRMPW, app->hinst, NULL);
        SendMessageW(st.edt_confirm, EM_SETPASSWORDCHAR, 0x25CF, 0);
        first_focus = st.edt_pw;
        y += inp_h + dp(app, 10);
    } else {
        HWND l1 = CreateWindowExW(0, L"STATIC", wlbl_pw ? wlbl_pw : L"Password", WS_CHILD | WS_VISIBLE | SS_LEFT,
            pad, y, cw, dp(app, 20), dlg, NULL, app->hinst, NULL);
        if (app->font_label) SendMessageW(l1, WM_SETFONT, (WPARAM)app->font_label, TRUE);
        y += dp(app, 22);
        st.edt_pw = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD,
            pad, y, cw - eye_w - dp(app, 6), inp_h, dlg, (HMENU)(INT_PTR)CRED_ID_PW, app->hinst, NULL);
        SendMessageW(st.edt_pw, EM_SETPASSWORDCHAR, 0x25CF, 0);
        st.btn_eye = CreateWindowExW(0, L"BUTTON", L"\x25CE", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            pad + cw - eye_w, y, eye_w, inp_h, dlg, (HMENU)(INT_PTR)CRED_ID_EYE, app->hinst, NULL);
        first_focus = st.edt_pw;
        y += inp_h + dp(app, 10);
    }

    if (params->allow_save_password) {
        st.chk_save = CreateWindowExW(0, L"BUTTON", wlbl_save ? wlbl_save : L"Save password",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
            pad, y, cw, dp(app, 24), dlg, (HMENU)(INT_PTR)CRED_ID_SAVE, app->hinst, NULL);
        if (params->default_save_password) {
            SendMessageW(st.chk_save, BM_SETCHECK, BST_CHECKED, 0);
        }
        y += dp(app, 32);
    } else {
        y += dp(app, 8);
    }

    int btn_w = dp(app, 130);
    int btn_h = dp(app, 32);
    st.btn_ok = CreateWindowExW(0, L"BUTTON", wlbl_ok ? wlbl_ok : L"Connect",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
        pad + cw - btn_w * 2 - dp(app, 10), y, btn_w, btn_h, dlg, (HMENU)(INT_PTR)IDOK, app->hinst, NULL);
    HWND btn_cancel = CreateWindowExW(0, L"BUTTON", wlbl_cancel ? wlbl_cancel : L"Cancel",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP,
        pad + cw - btn_w, y, btn_w, btn_h, dlg, (HMENU)(INT_PTR)IDCANCEL, app->hinst, NULL);

    if (app->font_ui) {
        SendMessageW(lbl_info, WM_SETFONT, (WPARAM)app->font_ui, TRUE);
        SendMessageW(st.lbl_err, WM_SETFONT, (WPARAM)app->font_label, TRUE);
        if (st.edt_pw) SendMessageW(st.edt_pw, WM_SETFONT, (WPARAM)app->font_ui, TRUE);
        if (st.edt_new) SendMessageW(st.edt_new, WM_SETFONT, (WPARAM)app->font_ui, TRUE);
        if (st.edt_confirm) SendMessageW(st.edt_confirm, WM_SETFONT, (WPARAM)app->font_ui, TRUE);
        if (st.edt_otp) SendMessageW(st.edt_otp, WM_SETFONT, (WPARAM)app->font_ui, TRUE);
        if (st.btn_eye) SendMessageW(st.btn_eye, WM_SETFONT, (WPARAM)app->font_ui, TRUE);
        if (st.chk_save) SendMessageW(st.chk_save, WM_SETFONT, (WPARAM)app->font_ui, TRUE);
        SendMessageW(st.btn_ok, WM_SETFONT, (WPARAM)app->font_ui, TRUE);
        SendMessageW(btn_cancel, WM_SETFONT, (WPARAM)app->font_ui, TRUE);
    }

    free(winfo); free(wlbl_pw); free(wlbl_new); free(wlbl_conf); free(wlbl_otp);
    free(wlbl_save); free(wlbl_ok); free(wlbl_cancel);

    if (main_visible) EnableWindow(app->hwnd, FALSE);
    ShowWindow(dlg, SW_SHOW);
    SetForegroundWindow(dlg);
    if (first_focus) SetFocus(first_focus);

    MSG msg;
    while (!st.done && GetMessageW(&msg, NULL, 0, 0) > 0) {
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    app->cred_dlg_hwnd = NULL;
    if (main_visible && IsWindow(app->hwnd)) {
        EnableWindow(app->hwnd, TRUE);
        SetForegroundWindow(app->hwnd);
    }

    free(st.msg_default); free(st.lbl_mismatch); free(st.lbl_empty_new);
    free(st.tip_show); free(st.tip_hide);
    return st.submitted ? 1 : 0;
}

int oc_win_ui_pick_file_utf8(oc_win_ui_app *app, const char *filter_utf8, char *out_path, int out_len) {
    (void)filter_utf8;
    if (!app || !out_path || out_len <= 0) return -1;
    wchar_t wpath[MAX_PATH] = {0};
    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = app->hwnd;
    ofn.lpstrFilter = L"Certificates (*.p12;*.pfx;*.pem;*.cer;*.crt)\0*.p12;*.pfx;*.pem;*.cer;*.crt\0All Files (*.*)\0*.*\0\0";
    ofn.lpstrFile = wpath;
    ofn.nMaxFile = _countof(wpath);
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetOpenFileNameW(&ofn)) return -1;
    return WideCharToMultiByte(CP_UTF8, 0, wpath, -1, out_path, out_len, NULL, NULL) > 0 ? 0 : -1;
}

int oc_win_ui_save_file_utf8(oc_win_ui_app *app, const char *default_name_utf8, char *out_path, int out_len) {
    return oc_win_ui_save_text_file_utf8(app, default_name_utf8, NULL, out_path, out_len);
}

int oc_win_ui_save_text_file_utf8(oc_win_ui_app *app, const char *default_name_utf8, const char *filter_utf8, char *out_path, int out_len) {
    if (!app || !out_path || out_len <= 0) return -1;
    wchar_t wpath[MAX_PATH] = {0};
    if (default_name_utf8) {
        MultiByteToWideChar(CP_UTF8, 0, default_name_utf8, -1, wpath, _countof(wpath));
    }
    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = app->hwnd;
    if (filter_utf8 && strcmp(filter_utf8, "log") == 0) {
        ofn.lpstrFilter = L"Log Files (*.log;*.txt)\0*.log;*.txt\0All Files (*.*)\0*.*\0\0";
    } else {
        ofn.lpstrFilter = L"JSON (*.json)\0*.json\0All Files (*.*)\0*.*\0\0";
    }
    ofn.lpstrFile = wpath;
    ofn.nMaxFile = _countof(wpath);
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR;
    if (!GetSaveFileNameW(&ofn)) return -1;
    return WideCharToMultiByte(CP_UTF8, 0, wpath, -1, out_path, out_len, NULL, NULL) > 0 ? 0 : -1;
}

#endif /* _WIN32 */
