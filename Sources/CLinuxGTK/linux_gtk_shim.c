#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "linux_gtk_shim.h"
#include "linux_tray.h"

#include <gtk/gtk.h>
#include <glib.h>
#include <glib-unix.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* LNX-02: libdispatch main queue eventfd <-> GLib main context bridge */
static guint g_dispatch_source_id = 0;
static oc_gtk_drain_fn g_dispatch_drain_fn = NULL;
static GMainLoop *g_test_loop = NULL;

static gboolean on_dispatch_eventfd_ready(gint fd, GIOCondition condition, gpointer user_data) {
    (void)condition;
    (void)user_data;
    uint64_t val = 0;
    /* MUST drain eventfd BEFORE calling _dispatch_main_queue_callback_4CF(NULL)
     * so future MainActor wakeups re-arm cleanly with zero busy-looping. */
    ssize_t n = read(fd, &val, sizeof(val));
    (void)n;
    if (g_dispatch_drain_fn != NULL) {
        g_dispatch_drain_fn();
    }
    return G_SOURCE_CONTINUE;
}

int oc_gtk_dispatch_bridge_start(int eventfd, oc_gtk_drain_fn drain_fn) {
    oc_gtk_dispatch_bridge_stop();
    if (eventfd < 0 || drain_fn == NULL) {
        return -1;
    }
    g_dispatch_drain_fn = drain_fn;
    g_dispatch_source_id = g_unix_fd_add(eventfd, G_IO_IN, on_dispatch_eventfd_ready, NULL);
    return g_dispatch_source_id != 0 ? 0 : -1;
}

void oc_gtk_dispatch_bridge_stop(void) {
    if (g_dispatch_source_id != 0) {
        g_source_remove(g_dispatch_source_id);
        g_dispatch_source_id = 0;
    }
    g_dispatch_drain_fn = NULL;
}

static gboolean on_test_loop_timeout(gpointer data) {
    (void)data;
    oc_gtk_test_loop_quit();
    return G_SOURCE_REMOVE;
}

void oc_gtk_test_loop_run_ms(int timeout_ms) {
    if (g_test_loop != NULL) return;
    g_test_loop = g_main_loop_new(NULL, FALSE);
    guint tid = 0;
    if (timeout_ms > 0) {
        tid = g_timeout_add((guint)timeout_ms, on_test_loop_timeout, NULL);
    }
    g_main_loop_run(g_test_loop);
    if (tid != 0) {
        g_source_remove(tid);
    }
    g_main_loop_unref(g_test_loop);
    g_test_loop = NULL;
}

void oc_gtk_test_loop_quit(void) {
    if (g_test_loop != NULL) {
        g_main_loop_quit(g_test_loop);
    }
}

typedef struct oc_gtk_dialog_ctx {
    oc_gtk_app *app;
    GCancellable *cancellable;
    int kind; /* 1=cert, 2=export, 3=import */
} oc_gtk_dialog_ctx;

struct oc_gtk_app {
    GtkApplication *gtk_app;
    GtkWidget *window;
    GtkWidget *status_title;
    GtkWidget *status_subtitle;
    GtkWidget *banner_label;
    GtkWidget *connect_btn;
    GtkWidget *connect_onetime_btn;
    GtkWidget *disconnect_btn;
    GtkWidget *cancel_btn;
    GtkWidget *save_btn;
    GtkWidget *add_btn;
    GtkWidget *delete_btn;
    GtkWidget *export_btn;
    GtkWidget *import_btn;
    GtkWidget *menu_btn;
    GtkWidget *menu_popover;
    GtkWidget *check_btn;
    GtkWidget *routes_btn;
    GtkWidget *routes_window;
    GtkWidget *routes_text;
    GtkWidget *routes_close_btn;
    GtkWidget *cred_window;
    GtkWidget *tray_btn;
    GtkWidget *about_btn;
    GtkWidget *update_btn;
    GtkWidget *about_window;
    GtkWidget *about_text;
    GtkWidget *about_close_btn;
    char *about_title;
    char *about_body;
    char *about_close;
    oc_linux_tray *tray;
    gboolean tray_hidden;
    char *tray_hide_label;
    char *tray_minimize_label;
    GtkWidget *settings_exp;
    GtkWidget *routing_exp;
    GtkWidget *sys_exp;
    GtkWidget *log_exp;
    GtkWidget *profile_dropdown;
    GtkWidget *lbl_name;
    GtkWidget *lbl_server;
    GtkWidget *lbl_backup;
    GtkWidget *lbl_port;
    GtkWidget *lbl_protocol;
    GtkWidget *lbl_username;
    GtkWidget *lbl_vpn_password;
    GtkWidget *lbl_otp;
    GtkWidget *lbl_authgroup;
    GtkWidget *lbl_cert_path;
    GtkWidget *lbl_cert_password;
    GtkWidget *lbl_mtu;
    GtkWidget *lbl_routing_mode;
    GtkWidget *lbl_allowed_cidrs;
    GtkWidget *lbl_extra_excludes;
    GtkWidget *lbl_dns_domains;
    GtkWidget *lbl_language;
    GtkWidget *name_entry;
    GtkWidget *server_entry;
    GtkWidget *backup_entry;
    GtkWidget *backup_consent_check;
    GtkWidget *port_entry;
    GtkWidget *protocol_dropdown;
    GtkWidget *user_entry;
    GtkWidget *vpn_pass_entry;
    GtkWidget *otp_entry;
    GtkWidget *authgroup_entry;
    GtkWidget *cert_entry;
    GtkWidget *cert_choose_btn;
    oc_gtk_dialog_ctx *cert_dialog_ctx;
    oc_gtk_dialog_ctx *export_dialog_ctx;
    oc_gtk_dialog_ctx *import_dialog_ctx;
    GtkWidget *cert_pass_entry;
    GtkWidget *mtu_entry;
    GtkWidget *remember_check;
    GtkWidget *routing_dropdown;
    GtkWidget *custom_includes_entry;
    GtkWidget *custom_excludes_entry;
    GtkWidget *custom_domains_entry;
    GtkWidget *allow_extra_dns_check;
    GtkWidget *conflict_label;
    GtkWidget *autostart_check;
    GtkWidget *autoconnect_check;
    GtkWidget *autoreconnect_check;
    GtkWidget *disconnect_on_close_check;
    GtkWidget *minimize_on_connect_check;
    GtkWidget *language_dropdown;
    GtkWidget *log_view;
    char *window_title;
    oc_gtk_callbacks cbs;
    int suppress_signals;
    int allow_force_close;
    int window_alive;
};

typedef struct {
    oc_gtk_idle_cb cb;
    void *ctx;
} idle_payload_t;

static gboolean idle_trampoline(gpointer data) {
    idle_payload_t *p = (idle_payload_t *)data;
    if (p && p->cb) {
        p->cb(p->ctx);
    }
    g_free(p);
    return G_SOURCE_REMOVE;
}

void oc_gtk_dispatch_idle(oc_gtk_idle_cb cb, void *ctx) {
    idle_payload_t *p = g_new0(idle_payload_t, 1);
    p->cb = cb;
    p->ctx = ctx;
    g_idle_add(idle_trampoline, p);
}

static void on_btn_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    void (**fn)(void *) = (void (**)(void *))user_data;
    if (fn && fn[0] && fn[1]) {
        ((oc_gtk_action_cb)fn[0])(fn[1]);
    }
}

static void wire_button(GtkWidget *btn, oc_gtk_action_cb cb, void *ctx) {
    if (!cb) return;
    void **pair = g_new(void *, 2);
    pair[0] = (void *)cb;
    pair[1] = ctx;
    g_signal_connect_data(btn, "clicked", G_CALLBACK(on_btn_clicked), pair, (GClosureNotify)g_free, 0);
}

static void cancel_dialog_ctx(oc_gtk_dialog_ctx **slot) {
    if (!slot || !*slot) return;
    oc_gtk_dialog_ctx *ctx = *slot;
    *slot = NULL;
    ctx->app = NULL;
    if (ctx->cancellable) {
        g_cancellable_cancel(ctx->cancellable);
    }
}

static void close_all_dialogs(oc_gtk_app *app) {
    if (!app) return;
    cancel_dialog_ctx(&app->cert_dialog_ctx);
    cancel_dialog_ctx(&app->export_dialog_ctx);
    cancel_dialog_ctx(&app->import_dialog_ctx);
}

static oc_gtk_dialog_ctx *create_dialog_ctx(oc_gtk_app *app, int kind) {
    oc_gtk_dialog_ctx *ctx = g_new0(oc_gtk_dialog_ctx, 1);
    ctx->app = app;
    ctx->cancellable = g_cancellable_new();
    ctx->kind = kind;
    return ctx;
}

static oc_gtk_app *finish_dialog_ctx(oc_gtk_dialog_ctx *ctx) {
    if (!ctx) return NULL;
    oc_gtk_app *app = ctx->app;
    if (app) {
        if (ctx->kind == 1 && app->cert_dialog_ctx == ctx) app->cert_dialog_ctx = NULL;
        else if (ctx->kind == 2 && app->export_dialog_ctx == ctx) app->export_dialog_ctx = NULL;
        else if (ctx->kind == 3 && app->import_dialog_ctx == ctx) app->import_dialog_ctx = NULL;
    }
    if (ctx->cancellable) {
        g_object_unref(ctx->cancellable);
        ctx->cancellable = NULL;
    }
    g_free(ctx);
    return app;
}

static void on_export_dialog_ready(GObject *source, GAsyncResult *res, gpointer data) {
    oc_gtk_dialog_ctx *ctx = (oc_gtk_dialog_ctx *)data;
    GError *err = NULL;
    GFile *file = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(source), res, &err);
    if (err) g_error_free(err);
    oc_gtk_app *app = finish_dialog_ctx(ctx);
    if (!file) return;
    char *path = g_file_get_path(file);
    if (path && app && app->cbs.on_export_to_path) {
        app->cbs.on_export_to_path(app->cbs.ctx, path);
    }
    if (path) g_free(path);
    g_object_unref(file);
}

static void on_import_dialog_ready(GObject *source, GAsyncResult *res, gpointer data) {
    oc_gtk_dialog_ctx *ctx = (oc_gtk_dialog_ctx *)data;
    GError *err = NULL;
    GFile *file = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(source), res, &err);
    if (err) g_error_free(err);
    oc_gtk_app *app = finish_dialog_ctx(ctx);
    if (!file) return;
    char *path = g_file_get_path(file);
    if (path && app && app->cbs.on_import_from_path) {
        app->cbs.on_import_from_path(app->cbs.ctx, path);
    }
    if (path) g_free(path);
    g_object_unref(file);
}

static void on_export_clicked(GtkButton *btn, gpointer data) {
    (void)btn;
    oc_gtk_app *app = (oc_gtk_app *)data;
    if (!app || !app->window_alive || !app->window || app->export_dialog_ctx) return;
    GtkFileDialog *dlg = gtk_file_dialog_new();
    gtk_file_dialog_set_initial_name(dlg, "openconnect-profiles.json");
    oc_gtk_dialog_ctx *ctx = create_dialog_ctx(app, 2);
    app->export_dialog_ctx = ctx;
    gtk_file_dialog_save(dlg, GTK_WINDOW(app->window), ctx->cancellable, on_export_dialog_ready, ctx);
    g_object_unref(dlg);
}

static void on_import_clicked(GtkButton *btn, gpointer data) {
    (void)btn;
    oc_gtk_app *app = (oc_gtk_app *)data;
    if (!app || !app->window_alive || !app->window || app->import_dialog_ctx) return;
    GtkFileDialog *dlg = gtk_file_dialog_new();
    oc_gtk_dialog_ctx *ctx = create_dialog_ctx(app, 3);
    app->import_dialog_ctx = ctx;
    gtk_file_dialog_open(dlg, GTK_WINDOW(app->window), ctx->cancellable, on_import_dialog_ready, ctx);
    g_object_unref(dlg);
}

static void on_cert_dialog_ready(GObject *source, GAsyncResult *res, gpointer data) {
    oc_gtk_dialog_ctx *ctx = (oc_gtk_dialog_ctx *)data;
    GError *err = NULL;
    GFile *file = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(source), res, &err);
    if (err) g_error_free(err);
    oc_gtk_app *app = finish_dialog_ctx(ctx);
    if (file) {
        if (app && app->window_alive && app->cert_entry) {
            char *path = g_file_get_path(file);
            if (path) {
                gtk_editable_set_text(GTK_EDITABLE(app->cert_entry), path);
                g_free(path);
            }
        }
        g_object_unref(file);
    }
}

static void on_cert_choose_clicked(GtkButton *button, gpointer data) {
    (void)button;
    oc_gtk_app *app = data;
    if (!app || !app->window_alive || !app->window || app->cert_dialog_ctx) return;
    const char *title = gtk_label_get_text(GTK_LABEL(app->lbl_cert_path));
    const char *accept = gtk_button_get_label(GTK_BUTTON(app->cert_choose_btn));
    GtkFileDialog *dlg = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dlg, title ? title : "");
    gtk_file_dialog_set_accept_label(dlg, accept ? accept : "Open");
    gtk_file_dialog_set_modal(dlg, TRUE);

    GListStore *filters = g_list_store_new(GTK_TYPE_FILE_FILTER);
    GtkFileFilter *certs = gtk_file_filter_new();
    gtk_file_filter_set_name(certs, "PKCS#12 / PEM (*.p12, *.pfx, *.pem)");
    gtk_file_filter_add_suffix(certs, "p12");
    gtk_file_filter_add_suffix(certs, "pfx");
    gtk_file_filter_add_suffix(certs, "pem");
    g_list_store_append(filters, certs);
    g_object_unref(certs);
    GtkFileFilter *all = gtk_file_filter_new();
    gtk_file_filter_set_name(all, "All files (*)");
    gtk_file_filter_add_pattern(all, "*");
    g_list_store_append(filters, all);
    g_object_unref(all);
    gtk_file_dialog_set_filters(dlg, G_LIST_MODEL(filters));
    g_object_unref(filters);

    const char *current = gtk_editable_get_text(GTK_EDITABLE(app->cert_entry));
    if (current && current[0] == '/') {
        GFile *file = g_file_new_for_path(current);
        gtk_file_dialog_set_initial_file(dlg, file);
        g_object_unref(file);
    }
    oc_gtk_dialog_ctx *ctx = create_dialog_ctx(app, 1);
    app->cert_dialog_ctx = ctx;
    gtk_file_dialog_open(dlg, GTK_WINDOW(app->window), ctx->cancellable, on_cert_dialog_ready, ctx);
    g_object_unref(dlg);
}

static GtkWidget *make_password_entry(void) {
    GtkWidget *entry = gtk_password_entry_new();
    GtkEditable *delegate = gtk_editable_get_delegate(GTK_EDITABLE(entry));
    if (GTK_IS_TEXT(delegate)) {
        gtk_text_set_invisible_char(GTK_TEXT(delegate), '*');
        gtk_text_set_visibility(GTK_TEXT(delegate), FALSE);
    }
    gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(entry), TRUE);
    return entry;
}

static void on_context_entry_changed(GtkEditable *editable, gpointer data) {
    (void)editable;
    oc_gtk_app *app = (oc_gtk_app *)data;
    if (!app || !app->window_alive || app->suppress_signals) return;
    if (app->cbs.on_context_edited) {
        app->cbs.on_context_edited(app->cbs.ctx);
    }
}

static void on_profile_changed(GObject *obj, GParamSpec *pspec, gpointer data) {
    (void)pspec;
    oc_gtk_app *app = (oc_gtk_app *)data;
    if (!app || !app->window_alive || app->suppress_signals || !app->cbs.on_profile_selected) return;
    app->cbs.on_profile_selected(app->cbs.ctx, (int)gtk_drop_down_get_selected(GTK_DROP_DOWN(obj)));
}

static void on_routing_changed(GObject *obj, GParamSpec *pspec, gpointer data) {
    (void)pspec;
    oc_gtk_app *app = (oc_gtk_app *)data;
    if (!app || !app->window_alive || app->suppress_signals || !app->cbs.on_routing_mode_changed) return;
    app->cbs.on_routing_mode_changed(app->cbs.ctx, (int)gtk_drop_down_get_selected(GTK_DROP_DOWN(obj)));
}

static void on_protocol_changed(GObject *obj, GParamSpec *pspec, gpointer data) {
    (void)pspec;
    oc_gtk_app *app = (oc_gtk_app *)data;
    if (!app || !app->window_alive || app->suppress_signals || !app->cbs.on_protocol_changed) return;
    app->cbs.on_protocol_changed(app->cbs.ctx, (int)gtk_drop_down_get_selected(GTK_DROP_DOWN(obj)));
}

static void on_language_changed(GObject *obj, GParamSpec *pspec, gpointer data) {
    (void)pspec;
    oc_gtk_app *app = (oc_gtk_app *)data;
    if (!app || !app->window_alive || app->suppress_signals || !app->cbs.on_language_changed) return;
    app->cbs.on_language_changed(app->cbs.ctx, (int)gtk_drop_down_get_selected(GTK_DROP_DOWN(obj)));
}

static void on_check_toggled(GtkCheckButton *chk, gpointer data) {
    oc_gtk_app *app = (oc_gtk_app *)g_object_get_data(G_OBJECT(chk), "oc-app");
    if (!app || !app->window_alive || app->suppress_signals) return;
    oc_gtk_bool_cb cb = (oc_gtk_bool_cb)data;
    if (cb) cb(app->cbs.ctx, gtk_check_button_get_active(chk) ? 1 : 0);
}

static void wire_check(oc_gtk_app *app, GtkWidget *chk, oc_gtk_bool_cb cb) {
    g_object_set_data(G_OBJECT(chk), "oc-app", app);
    if (cb) {
        g_signal_connect(chk, "toggled", G_CALLBACK(on_check_toggled), (gpointer)cb);
    }
}

static GtkWidget *make_row(const char *label_text, GtkWidget *widget, GtkWidget **out_label) {
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *lbl = gtk_label_new(label_text);
    gtk_label_set_xalign(GTK_LABEL(lbl), 0.0f);
    gtk_widget_set_size_request(lbl, 190, -1);
    gtk_widget_set_hexpand(widget, TRUE);
    gtk_box_append(GTK_BOX(box), lbl);
    gtk_box_append(GTK_BOX(box), widget);
    if (out_label) *out_label = lbl;
    return box;
}

static gboolean on_close_request(GtkWindow *win, gpointer data) {
    (void)win;
    oc_gtk_app *app = (oc_gtk_app *)data;
    if (!app || app->allow_force_close) {
        return FALSE;
    }
    if (app->cbs.on_close_request) {
        return app->cbs.on_close_request(app->cbs.ctx) ? TRUE : FALSE;
    }
    return FALSE;
}

void oc_gtk_show_window(oc_gtk_app *app) {
    if (!app || !app->window_alive || !app->window) return;
    gtk_window_present(GTK_WINDOW(app->window));
    if (app->tray_hidden) {
        app->tray_hidden = FALSE;
        g_application_release(G_APPLICATION(app->gtk_app));
    }
}

static void tray_show(void *data) { oc_gtk_show_window(data); }
static void tray_disconnect(void *data) {
    oc_gtk_app *app = data;
    if (app->cbs.on_disconnect) app->cbs.on_disconnect(app->cbs.ctx);
}
static void tray_quit(void *data) {
    oc_gtk_app *app = data;
    if (app->cbs.on_quit_request) app->cbs.on_quit_request(app->cbs.ctx);
}
static void set_icon_btn_tooltip(GtkWidget *btn, const char *text) {
    if (!btn || !text) return;
    gtk_widget_set_tooltip_text(btn, text);
    gtk_accessible_update_property(GTK_ACCESSIBLE(btn), GTK_ACCESSIBLE_PROPERTY_LABEL, text, -1);
}

static GtkWidget *make_menu_item_button(const char *label) {
    GtkWidget *btn = gtk_button_new();
    GtkWidget *lbl = gtk_label_new(label ? label : "");
    gtk_label_set_xalign(GTK_LABEL(lbl), 0.0f);
    gtk_widget_set_hexpand(lbl, TRUE);
    gtk_button_set_child(GTK_BUTTON(btn), lbl);
    gtk_widget_add_css_class(btn, "flat");
    gtk_widget_set_hexpand(btn, TRUE);
    return btn;
}

static void set_menu_item_label(GtkWidget *btn, const char *val) {
    if (!btn || !val) return;
    GtkWidget *child = gtk_button_get_child(GTK_BUTTON(btn));
    if (GTK_IS_LABEL(child)) {
        gtk_label_set_text(GTK_LABEL(child), val);
    } else {
        gtk_button_set_label(GTK_BUTTON(btn), val);
    }
}

static void on_menu_item_popdown(GtkButton *btn, gpointer data) {
    (void)btn;
    oc_gtk_app *app = (oc_gtk_app *)data;
    if (app && app->menu_popover) {
        gtk_popover_popdown(GTK_POPOVER(app->menu_popover));
    }
}

static void tray_availability(void *data, gboolean available) {
    oc_gtk_app *app = data;
    if (!app->window_alive) return;
    const char *label = available
        ? (app->tray_hide_label ? app->tray_hide_label : "Hide to tray")
        : (app->tray_minimize_label ? app->tray_minimize_label : "Minimize");
    set_menu_item_label(app->tray_btn, label);
    // A vanished panel must never strand a window or a running VPN in the background.
    if (!available && app->tray_hidden) oc_gtk_show_window(app);
}
static void on_about_destroy(GtkWidget *widget, gpointer data) {
    (void)widget;
    oc_gtk_app *app = data;
    app->about_window = NULL;
    app->about_text = NULL;
    app->about_close_btn = NULL;
}

static void on_about_clicked(GtkButton *button, gpointer data) {
    (void)button;
    oc_gtk_app *app = data;
    if (app->about_window) {
        gtk_window_present(GTK_WINDOW(app->about_window));
        return;
    }
    GtkWidget *window = gtk_window_new();
    app->about_window = window;
    gtk_window_set_application(GTK_WINDOW(window), app->gtk_app);
    gtk_window_set_transient_for(GTK_WINDOW(window), GTK_WINDOW(app->window));
    gtk_window_set_destroy_with_parent(GTK_WINDOW(window), TRUE);
    gtk_window_set_title(GTK_WINDOW(window), app->about_title ? app->about_title : "About Tunvireo VPN");
    gtk_window_set_default_size(GTK_WINDOW(window), 620, 520);
    g_signal_connect(window, "destroy", G_CALLBACK(on_about_destroy), app);

    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_margin_top(root, 16);
    gtk_widget_set_margin_bottom(root, 16);
    gtk_widget_set_margin_start(root, 16);
    gtk_widget_set_margin_end(root, 16);
    gtk_window_set_child(GTK_WINDOW(window), root);
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_widget_set_vexpand(scroll, TRUE);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_box_append(GTK_BOX(root), scroll);
    app->about_text = gtk_text_view_new();
    GtkTextView *view = GTK_TEXT_VIEW(app->about_text);
    gtk_text_view_set_editable(view, FALSE);
    gtk_text_view_set_cursor_visible(view, FALSE);
    gtk_text_view_set_wrap_mode(view, GTK_WRAP_WORD_CHAR);
    gtk_text_view_set_left_margin(view, 8);
    gtk_text_view_set_right_margin(view, 8);
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(view), app->about_body ? app->about_body : "", -1);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), app->about_text);
    app->about_close_btn = gtk_button_new_with_label(app->about_close ? app->about_close : "Close");
    gtk_widget_set_halign(app->about_close_btn, GTK_ALIGN_END);
    g_signal_connect_swapped(app->about_close_btn, "clicked", G_CALLBACK(gtk_window_destroy), window);
    gtk_box_append(GTK_BOX(root), app->about_close_btn);
    gtk_window_present(GTK_WINDOW(window));
}

static void on_tray_hide_clicked(GtkButton *button, gpointer data) {
    (void)button;
    oc_gtk_hide_window(data);
}

static void on_window_destroy(GtkWidget *win, gpointer data) {
    (void)win;
    oc_gtk_app *app = (oc_gtk_app *)data;
    if (!app) return;
    /* LNX-16: Prevent any late async callback from touching freed GTK widgets or app context. */
    close_all_dialogs(app);
    if (app->tray_hidden) {
        app->tray_hidden = FALSE;
        g_application_release(G_APPLICATION(app->gtk_app));
    }
    app->tray_btn = NULL;
    app->menu_btn = NULL;
    app->menu_popover = NULL;
    app->add_btn = NULL;
    app->delete_btn = NULL;
    app->save_btn = NULL;
    app->export_btn = NULL;
    app->import_btn = NULL;
    app->about_btn = NULL;
    app->update_btn = NULL;
    app->check_btn = NULL;
    app->routes_btn = NULL;
    app->window_alive = 0;
    app->window = NULL;
    app->status_title = NULL;
    app->status_subtitle = NULL;
    app->banner_label = NULL;
    app->connect_btn = NULL;
    app->connect_onetime_btn = NULL;
    app->disconnect_btn = NULL;
    app->cancel_btn = NULL;
    app->profile_dropdown = NULL;
    app->name_entry = NULL;
    app->server_entry = NULL;
    app->backup_entry = NULL;
    app->port_entry = NULL;
    app->user_entry = NULL;
    app->vpn_pass_entry = NULL;
    app->otp_entry = NULL;
    app->cert_pass_entry = NULL;
    app->conflict_label = NULL;
    app->log_view = NULL;
}

static void on_activate(GtkApplication *gtk_app, gpointer data) {
    oc_gtk_app *app = (oc_gtk_app *)data;
    if (app->window != NULL && app->window_alive) {
        oc_gtk_show_window(app);
        return;
    }

    app->allow_force_close = 0;
    app->window = gtk_application_window_new(gtk_app);
    app->window_alive = 1;
    gtk_window_set_title(GTK_WINDOW(app->window), app->window_title ? app->window_title : "Tunvireo VPN");
    gtk_window_set_default_size(GTK_WINDOW(app->window), 640, 760);
    g_signal_connect(app->window, "close-request", G_CALLBACK(on_close_request), app);
    g_signal_connect(app->window, "destroy", G_CALLBACK(on_window_destroy), app);

    /* GNOME-native HeaderBar with a single Actions popover menu (no duplicate minimize icon) */
    GtkWidget *header = gtk_header_bar_new();
    gtk_window_set_titlebar(GTK_WINDOW(app->window), header);

    app->menu_btn = gtk_menu_button_new();
    gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(app->menu_btn), "open-menu-symbolic");
    set_icon_btn_tooltip(app->menu_btn, "Actions");
    app->menu_popover = gtk_popover_new();
    GtkWidget *menu_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_widget_set_margin_top(menu_box, 6);
    gtk_widget_set_margin_bottom(menu_box, 6);
    gtk_widget_set_margin_start(menu_box, 6);
    gtk_widget_set_margin_end(menu_box, 6);

    app->connect_onetime_btn = make_menu_item_button("Connect Once");
    g_signal_connect(app->connect_onetime_btn, "clicked", G_CALLBACK(on_menu_item_popdown), app);
    wire_button(app->connect_onetime_btn, app->cbs.on_connect_onetime, app->cbs.ctx);
    gtk_box_append(GTK_BOX(menu_box), app->connect_onetime_btn);

    app->tray_btn = make_menu_item_button("Minimize");
    g_signal_connect(app->tray_btn, "clicked", G_CALLBACK(on_menu_item_popdown), app);
    g_signal_connect(app->tray_btn, "clicked", G_CALLBACK(on_tray_hide_clicked), app);
    gtk_box_append(GTK_BOX(menu_box), app->tray_btn);

    gtk_box_append(GTK_BOX(menu_box), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));

    app->import_btn = make_menu_item_button("Import");
    g_signal_connect(app->import_btn, "clicked", G_CALLBACK(on_menu_item_popdown), app);
    g_signal_connect(app->import_btn, "clicked", G_CALLBACK(on_import_clicked), app);
    gtk_box_append(GTK_BOX(menu_box), app->import_btn);

    app->export_btn = make_menu_item_button("Export");
    g_signal_connect(app->export_btn, "clicked", G_CALLBACK(on_menu_item_popdown), app);
    g_signal_connect(app->export_btn, "clicked", G_CALLBACK(on_export_clicked), app);
    gtk_box_append(GTK_BOX(menu_box), app->export_btn);

    app->delete_btn = make_menu_item_button("Delete profile");
    g_signal_connect(app->delete_btn, "clicked", G_CALLBACK(on_menu_item_popdown), app);
    wire_button(app->delete_btn, app->cbs.on_delete_profile, app->cbs.ctx);
    gtk_box_append(GTK_BOX(menu_box), app->delete_btn);

    gtk_box_append(GTK_BOX(menu_box), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));

    app->update_btn = make_menu_item_button("Check for updates");
    g_signal_connect(app->update_btn, "clicked", G_CALLBACK(on_menu_item_popdown), app);
    wire_button(app->update_btn, app->cbs.on_check_updates, app->cbs.ctx);
    gtk_box_append(GTK_BOX(menu_box), app->update_btn);

    app->about_btn = make_menu_item_button(app->about_title ? app->about_title : "About Tunvireo VPN");
    g_signal_connect(app->about_btn, "clicked", G_CALLBACK(on_menu_item_popdown), app);
    g_signal_connect(app->about_btn, "clicked", G_CALLBACK(on_about_clicked), app);
    gtk_box_append(GTK_BOX(menu_box), app->about_btn);

    gtk_popover_set_child(GTK_POPOVER(app->menu_popover), menu_box);
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(app->menu_btn), app->menu_popover);

    /* Pack only the menu button: visual order is [Menu] [Minimize] [Maximize] [Close] */
    gtk_header_bar_pack_end(GTK_HEADER_BAR(header), app->menu_btn);

    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_top(root, 14);
    gtk_widget_set_margin_bottom(root, 14);
    gtk_widget_set_margin_start(root, 14);
    gtk_widget_set_margin_end(root, 14);
    gtk_window_set_child(GTK_WINDOW(app->window), root);

    /* Status card with a single contextual primary action button */
    GtkWidget *status_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    GtkWidget *status_labels = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    app->status_title = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(app->status_title), 0.0f);
    gtk_widget_add_css_class(app->status_title, "title-4");
    app->status_subtitle = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(app->status_subtitle), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(app->status_subtitle), PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class(app->status_subtitle, "dim-label");
    gtk_box_append(GTK_BOX(status_labels), app->status_title);
    gtk_box_append(GTK_BOX(status_labels), app->status_subtitle);
    gtk_widget_set_hexpand(status_labels, TRUE);
    gtk_box_append(GTK_BOX(status_box), status_labels);

    app->connect_btn = gtk_button_new_with_label("Connect");
    gtk_widget_add_css_class(app->connect_btn, "suggested-action");
    gtk_widget_set_valign(app->connect_btn, GTK_ALIGN_CENTER);
    app->cancel_btn = gtk_button_new_with_label("Cancel");
    gtk_widget_set_valign(app->cancel_btn, GTK_ALIGN_CENTER);
    gtk_widget_set_visible(app->cancel_btn, FALSE);
    app->disconnect_btn = gtk_button_new_with_label("Disconnect");
    gtk_widget_add_css_class(app->disconnect_btn, "destructive-action");
    gtk_widget_set_valign(app->disconnect_btn, GTK_ALIGN_CENTER);
    gtk_widget_set_visible(app->disconnect_btn, FALSE);
    wire_button(app->connect_btn, app->cbs.on_connect, app->cbs.ctx);
    wire_button(app->cancel_btn, app->cbs.on_cancel, app->cbs.ctx);
    wire_button(app->disconnect_btn, app->cbs.on_disconnect, app->cbs.ctx);
    gtk_box_append(GTK_BOX(status_box), app->connect_btn);
    gtk_box_append(GTK_BOX(status_box), app->cancel_btn);
    gtk_box_append(GTK_BOX(status_box), app->disconnect_btn);
    gtk_box_append(GTK_BOX(root), status_box);

    app->banner_label = gtk_label_new("");
    gtk_label_set_wrap(GTK_LABEL(app->banner_label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(app->banner_label), 0.0f);
    gtk_box_append(GTK_BOX(root), app->banner_label);

    /* Profile selector bar (dropdown + New + Save) */
    GtkWidget *profile_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    const char *empty_list[] = { NULL };
    app->profile_dropdown = gtk_drop_down_new_from_strings(empty_list);
    gtk_widget_set_hexpand(app->profile_dropdown, TRUE);
    g_signal_connect(app->profile_dropdown, "notify::selected", G_CALLBACK(on_profile_changed), app);
    app->add_btn = gtk_button_new_from_icon_name("list-add-symbolic");
    set_icon_btn_tooltip(app->add_btn, "New");
    app->save_btn = gtk_button_new_with_label("Save");
    wire_button(app->add_btn, app->cbs.on_add_profile, app->cbs.ctx);
    wire_button(app->save_btn, app->cbs.on_save, app->cbs.ctx);
    gtk_box_append(GTK_BOX(profile_bar), app->profile_dropdown);
    gtk_box_append(GTK_BOX(profile_bar), app->add_btn);
    gtk_box_append(GTK_BOX(profile_bar), app->save_btn);
    gtk_box_append(GTK_BOX(root), profile_bar);

    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_widget_set_vexpand(scroll, TRUE);
    GtkWidget *sections = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), sections);
    gtk_box_append(GTK_BOX(root), scroll);

    /* Settings Expander */
    app->settings_exp = gtk_expander_new("");
    GtkWidget *settings_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    app->name_entry = gtk_entry_new();
    app->server_entry = gtk_entry_new();
    app->backup_entry = gtk_entry_new();
    app->backup_consent_check = gtk_check_button_new_with_label("");
    wire_check(app, app->backup_consent_check, app->cbs.on_backup_consent_toggled);
    app->port_entry = gtk_entry_new();
    const char *protos[] = { "Cisco AnyConnect", "GlobalProtect", "Pulse", "FortiGate", "F5 BIG-IP", "Juniper NC", NULL };
    app->protocol_dropdown = gtk_drop_down_new_from_strings(protos);
    g_signal_connect(app->protocol_dropdown, "notify::selected", G_CALLBACK(on_protocol_changed), app);
    app->user_entry = gtk_entry_new();
    app->vpn_pass_entry = make_password_entry();
    /* LNX-17: Protected OTP entry with explicit temporary peek toggle. */
    app->otp_entry = make_password_entry();
    app->authgroup_entry = gtk_entry_new();
    app->cert_entry = gtk_entry_new();
    app->cert_pass_entry = make_password_entry();
    app->mtu_entry = gtk_entry_new();
    app->remember_check = gtk_check_button_new_with_label("");
    wire_check(app, app->remember_check, app->cbs.on_remember_passwords_toggled);

    /* LNX-04: Watch credential context fields so edits immediately reset loaded secrets/OTP/backup consent. */
    g_signal_connect(app->server_entry, "changed", G_CALLBACK(on_context_entry_changed), app);
    g_signal_connect(app->backup_entry, "changed", G_CALLBACK(on_context_entry_changed), app);
    g_signal_connect(app->port_entry, "changed", G_CALLBACK(on_context_entry_changed), app);
    g_signal_connect(app->user_entry, "changed", G_CALLBACK(on_context_entry_changed), app);

    gtk_box_append(GTK_BOX(settings_box), make_row("", app->name_entry, &app->lbl_name));
    gtk_box_append(GTK_BOX(settings_box), make_row("", app->server_entry, &app->lbl_server));
    gtk_box_append(GTK_BOX(settings_box), make_row("", app->backup_entry, &app->lbl_backup));
    gtk_box_append(GTK_BOX(settings_box), app->backup_consent_check);
    gtk_box_append(GTK_BOX(settings_box), make_row("", app->port_entry, &app->lbl_port));
    gtk_box_append(GTK_BOX(settings_box), make_row("", app->protocol_dropdown, &app->lbl_protocol));
    gtk_box_append(GTK_BOX(settings_box), make_row("", app->user_entry, &app->lbl_username));
    gtk_box_append(GTK_BOX(settings_box), make_row("", app->vpn_pass_entry, &app->lbl_vpn_password));
    gtk_box_append(GTK_BOX(settings_box), make_row("", app->otp_entry, &app->lbl_otp));
    gtk_box_append(GTK_BOX(settings_box), make_row("", app->authgroup_entry, &app->lbl_authgroup));
    GtkWidget *cert_row = make_row("", app->cert_entry, &app->lbl_cert_path);
    app->cert_choose_btn = gtk_button_new_with_label("Choose...");
    g_signal_connect(app->cert_choose_btn, "clicked", G_CALLBACK(on_cert_choose_clicked), app);
    gtk_box_append(GTK_BOX(cert_row), app->cert_choose_btn);
    gtk_box_append(GTK_BOX(settings_box), cert_row);
    gtk_box_append(GTK_BOX(settings_box), make_row("", app->cert_pass_entry, &app->lbl_cert_password));
    gtk_box_append(GTK_BOX(settings_box), make_row("", app->mtu_entry, &app->lbl_mtu));
    gtk_box_append(GTK_BOX(settings_box), app->remember_check);
    gtk_expander_set_child(GTK_EXPANDER(app->settings_exp), settings_box);
    gtk_expander_set_expanded(GTK_EXPANDER(app->settings_exp), TRUE);
    gtk_box_append(GTK_BOX(sections), app->settings_exp);

    /* Routing & DNS Expander */
    app->routing_exp = gtk_expander_new("");
    GtkWidget *routing_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    const char *modes[] = { "Server default", "Server routes only", "Custom routes", NULL };
    app->routing_dropdown = gtk_drop_down_new_from_strings(modes);
    g_signal_connect(app->routing_dropdown, "notify::selected", G_CALLBACK(on_routing_changed), app);
    app->custom_includes_entry = gtk_entry_new();
    app->custom_excludes_entry = gtk_entry_new();
    app->custom_domains_entry = gtk_entry_new();
    app->allow_extra_dns_check = gtk_check_button_new_with_label("");
    wire_check(app, app->allow_extra_dns_check, app->cbs.on_allow_extra_dns_toggled);
    app->check_btn = gtk_button_new_with_label("");
    wire_button(app->check_btn, app->cbs.on_check_conflicts, app->cbs.ctx);
    app->routes_btn = gtk_button_new_with_label("VPN routes");
    wire_button(app->routes_btn, app->cbs.on_view_routes, app->cbs.ctx);
    GtkWidget *routing_btns = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(routing_btns), app->check_btn);
    gtk_box_append(GTK_BOX(routing_btns), app->routes_btn);
    app->conflict_label = gtk_label_new("");
    gtk_label_set_wrap(GTK_LABEL(app->conflict_label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(app->conflict_label), 0.0f);
    gtk_box_append(GTK_BOX(routing_box), make_row("", app->routing_dropdown, &app->lbl_routing_mode));
    gtk_box_append(GTK_BOX(routing_box), make_row("", app->custom_includes_entry, &app->lbl_allowed_cidrs));
    gtk_box_append(GTK_BOX(routing_box), make_row("", app->custom_excludes_entry, &app->lbl_extra_excludes));
    gtk_box_append(GTK_BOX(routing_box), make_row("", app->custom_domains_entry, &app->lbl_dns_domains));
    gtk_box_append(GTK_BOX(routing_box), app->allow_extra_dns_check);
    gtk_box_append(GTK_BOX(routing_box), routing_btns);
    gtk_box_append(GTK_BOX(routing_box), app->conflict_label);
    gtk_expander_set_child(GTK_EXPANDER(app->routing_exp), routing_box);
    gtk_box_append(GTK_BOX(sections), app->routing_exp);

    /* System & Autostart Expander */
    app->sys_exp = gtk_expander_new("");
    GtkWidget *sys_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    app->autostart_check = gtk_check_button_new_with_label("");
    app->autoconnect_check = gtk_check_button_new_with_label("");
    app->autoreconnect_check = gtk_check_button_new_with_label("");
    app->disconnect_on_close_check = gtk_check_button_new_with_label("");
    app->minimize_on_connect_check = gtk_check_button_new_with_label("Minimize to tray on connect");
    wire_check(app, app->autostart_check, app->cbs.on_autostart_toggled);
    wire_check(app, app->autoconnect_check, app->cbs.on_autoconnect_toggled);
    wire_check(app, app->autoreconnect_check, app->cbs.on_autoreconnect_toggled);
    wire_check(app, app->disconnect_on_close_check, app->cbs.on_disconnect_on_close_toggled);
    wire_check(app, app->minimize_on_connect_check, app->cbs.on_minimize_on_connect_toggled);
    const char *langs[] = { "System", "Русский", "English", "简体中文", "Türkçe", "Deutsch", NULL };
    app->language_dropdown = gtk_drop_down_new_from_strings(langs);
    g_signal_connect(app->language_dropdown, "notify::selected", G_CALLBACK(on_language_changed), app);
    gtk_box_append(GTK_BOX(sys_box), app->autostart_check);
    gtk_box_append(GTK_BOX(sys_box), app->autoconnect_check);
    gtk_box_append(GTK_BOX(sys_box), app->autoreconnect_check);
    gtk_box_append(GTK_BOX(sys_box), app->disconnect_on_close_check);
    gtk_box_append(GTK_BOX(sys_box), app->minimize_on_connect_check);
    gtk_box_append(GTK_BOX(sys_box), make_row("", app->language_dropdown, &app->lbl_language));
    gtk_expander_set_child(GTK_EXPANDER(app->sys_exp), sys_box);
    gtk_box_append(GTK_BOX(sections), app->sys_exp);

    /* Logs Expander */
    app->log_exp = gtk_expander_new("");
    app->log_view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(app->log_view), FALSE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(app->log_view), GTK_WRAP_WORD_CHAR);
    gtk_widget_set_size_request(app->log_view, -1, 140);
    gtk_expander_set_child(GTK_EXPANDER(app->log_exp), app->log_view);
    gtk_box_append(GTK_BOX(sections), app->log_exp);

    if (!app->tray) {
        app->tray = oc_linux_tray_new(g_application_get_dbus_connection(G_APPLICATION(gtk_app)),
            "/usr/share/icons/hicolor/256x256/apps/com.fedoseenkoff.TunvireoVPN.png", app, tray_show, tray_disconnect, tray_quit, tray_availability);
    }
    gtk_window_present(GTK_WINDOW(app->window));
    if (app->cbs.on_ready) {
        app->cbs.on_ready(app->cbs.ctx);
    }
}

oc_gtk_app *oc_gtk_app_create(const char *app_id, const char *window_title, const oc_gtk_callbacks *cbs) {
    oc_gtk_app *app = g_new0(oc_gtk_app, 1);
    app->gtk_app = gtk_application_new(app_id ? app_id : "com.fedoseenkoff.TunvireoVPN", G_APPLICATION_DEFAULT_FLAGS);
    app->window_title = g_strdup(window_title ? window_title : "Tunvireo VPN");
    if (cbs) app->cbs = *cbs;
    g_signal_connect(app->gtk_app, "activate", G_CALLBACK(on_activate), app);
    return app;
}

int oc_gtk_app_run(oc_gtk_app *app, int argc, char **argv) {
    if (!app || !app->gtk_app) return 1;
    return g_application_run(G_APPLICATION(app->gtk_app), argc, argv);
}

void oc_gtk_app_destroy(oc_gtk_app *app) {
    if (!app) return;
    if (app->cred_window) gtk_window_destroy(GTK_WINDOW(app->cred_window));
    if (app->about_window) gtk_window_destroy(GTK_WINDOW(app->about_window));
    if (app->routes_window) gtk_window_destroy(GTK_WINDOW(app->routes_window));
    g_free(app->about_title);
    g_free(app->about_body);
    g_free(app->about_close);
    close_all_dialogs(app);
    oc_linux_tray_free(app->tray);
    g_free(app->tray_hide_label);
    g_free(app->tray_minimize_label);
    oc_gtk_dispatch_bridge_stop();
    if (app->window_title) g_free(app->window_title);
    if (app->gtk_app) g_object_unref(app->gtk_app);
    g_free(app);
}

static void set_lbl(GtkWidget *w, const char *val) {
    if (w && val) gtk_label_set_text(GTK_LABEL(w), val);
}
static void set_btn(GtkWidget *w, const char *val) {
    if (w && val) gtk_button_set_label(GTK_BUTTON(w), val);
}
static void set_chk(GtkWidget *w, const char *val) {
    if (w && val) gtk_check_button_set_label(GTK_CHECK_BUTTON(w), val);
}
static void set_exp(GtkWidget *w, const char *val) {
    if (w && val) gtk_expander_set_label(GTK_EXPANDER(w), val);
}

void oc_gtk_set_update_label(oc_gtk_app *app, const char *label) {
    if (app) set_menu_item_label(app->update_btn, label);
}

typedef struct {
    oc_gtk_bool_cb callback;
    void *ctx;
} update_confirmation;

static void on_update_response(GtkDialog *dialog, int response, gpointer data) {
    update_confirmation *confirmation = data;
    oc_gtk_bool_cb callback = confirmation->callback;
    void *ctx = confirmation->ctx;
    gtk_window_destroy(GTK_WINDOW(dialog));
    callback(ctx, response == GTK_RESPONSE_ACCEPT);
}

void oc_gtk_confirm_update(oc_gtk_app *app, const char *message, const char *install_label,
                           const char *cancel_label, oc_gtk_bool_cb callback, void *ctx) {
    if (!app || !app->window_alive) { callback(ctx, 0); return; }
    GtkWidget *dialog = gtk_message_dialog_new(GTK_WINDOW(app->window), GTK_DIALOG_MODAL,
        GTK_MESSAGE_QUESTION, GTK_BUTTONS_NONE, "%s", message);
    gtk_dialog_add_button(GTK_DIALOG(dialog), cancel_label, GTK_RESPONSE_CANCEL);
    gtk_dialog_add_button(GTK_DIALOG(dialog), install_label, GTK_RESPONSE_ACCEPT);
    update_confirmation *confirmation = g_new0(update_confirmation, 1);
    confirmation->callback = callback;
    confirmation->ctx = ctx;
    g_signal_connect_data(dialog, "response", G_CALLBACK(on_update_response), confirmation,
                          (GClosureNotify)g_free, 0);
    gtk_window_present(GTK_WINDOW(dialog));
}

void oc_gtk_set_about(oc_gtk_app *app, const char *title, const char *body, const char *close_label) {
    if (!app) return;
    g_free(app->about_title);
    g_free(app->about_body);
    g_free(app->about_close);
    app->about_title = g_strdup(title);
    app->about_body = g_strdup(body);
    app->about_close = g_strdup(close_label);
    set_menu_item_label(app->about_btn, app->about_title);
    if (app->about_window) {
        gtk_window_set_title(GTK_WINDOW(app->about_window), app->about_title);
        gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->about_text)), app->about_body, -1);
        set_btn(app->about_close_btn, app->about_close);
    }
}

static void on_routes_destroy(GtkWidget *widget, gpointer data) {
    (void)widget;
    oc_gtk_app *app = data;
    app->routes_window = NULL;
    app->routes_text = NULL;
    app->routes_close_btn = NULL;
}

void oc_gtk_show_routes_window(oc_gtk_app *app, const char *title, const char *body, const char *close_label) {
    if (!app || !app->window_alive) return;
    if (app->routes_window) {
        gtk_window_set_title(GTK_WINDOW(app->routes_window), title ? title : "");
        if (app->routes_text) {
            gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->routes_text)), body ? body : "", -1);
        }
        if (app->routes_close_btn && close_label) {
            gtk_button_set_label(GTK_BUTTON(app->routes_close_btn), close_label);
        }
        gtk_window_present(GTK_WINDOW(app->routes_window));
        return;
    }
    GtkWidget *window = gtk_window_new();
    app->routes_window = window;
    gtk_window_set_application(GTK_WINDOW(window), app->gtk_app);
    gtk_window_set_transient_for(GTK_WINDOW(window), GTK_WINDOW(app->window));
    gtk_window_set_destroy_with_parent(GTK_WINDOW(window), TRUE);
    gtk_window_set_title(GTK_WINDOW(window), title ? title : "VPN routes");
    gtk_window_set_default_size(GTK_WINDOW(window), 560, 420);
    g_signal_connect(window, "destroy", G_CALLBACK(on_routes_destroy), app);

    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_margin_top(vbox, 16);
    gtk_widget_set_margin_bottom(vbox, 16);
    gtk_widget_set_margin_start(vbox, 16);
    gtk_widget_set_margin_end(vbox, 16);
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_widget_set_vexpand(scroll, TRUE);
    app->routes_text = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(app->routes_text), FALSE);
    gtk_text_view_set_cursor_visible(GTK_TEXT_VIEW(app->routes_text), FALSE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(app->routes_text), GTK_WRAP_WORD_CHAR);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(app->routes_text), TRUE);
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->routes_text)), body ? body : "", -1);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), app->routes_text);
    app->routes_close_btn = gtk_button_new_with_label(close_label ? close_label : "Close");
    gtk_widget_set_halign(app->routes_close_btn, GTK_ALIGN_END);
    g_signal_connect_swapped(app->routes_close_btn, "clicked", G_CALLBACK(gtk_window_destroy), window);
    gtk_box_append(GTK_BOX(vbox), scroll);
    gtk_box_append(GTK_BOX(vbox), app->routes_close_btn);
    gtk_window_set_child(GTK_WINDOW(window), vbox);
    gtk_window_present(GTK_WINDOW(window));
}

void oc_gtk_set_minimize_on_connect(oc_gtk_app *app, int enabled) {
    if (!app || !app->window_alive || !app->minimize_on_connect_check) return;
    app->suppress_signals = 1;
    gtk_check_button_set_active(GTK_CHECK_BUTTON(app->minimize_on_connect_check), enabled != 0);
    app->suppress_signals = 0;
}

void oc_gtk_apply_labels(oc_gtk_app *app, const oc_gtk_labels *l) {
    if (!app || !app->window_alive || !l) return;
    if (app->window && l->window_title) gtk_window_set_title(GTK_WINDOW(app->window), l->window_title);
    set_btn(app->connect_btn, l->connect_btn);
    set_menu_item_label(app->connect_onetime_btn, l->connect_onetime_btn);
    set_btn(app->cancel_btn, l->cancel_btn);
    set_btn(app->disconnect_btn, l->disconnect_btn);
    set_btn(app->save_btn, l->save_btn);
    set_icon_btn_tooltip(app->add_btn, l->add_profile_btn);
    set_menu_item_label(app->delete_btn, l->delete_profile_btn);
    set_menu_item_label(app->export_btn, l->export_btn);
    set_menu_item_label(app->import_btn, l->import_btn);
    set_icon_btn_tooltip(app->menu_btn, l->menu_btn_tooltip);
    set_btn(app->check_btn, l->check_conflicts_btn);
    set_btn(app->routes_btn, l->view_routes_btn);
    g_free(app->tray_hide_label);
    g_free(app->tray_minimize_label);
    app->tray_hide_label = g_strdup(l->tray_hide_btn);
    app->tray_minimize_label = g_strdup(l->tray_minimize_btn);
    tray_availability(app, oc_linux_tray_available(app->tray));
    oc_linux_tray_set_labels(app->tray, l->tray_show, l->disconnect_btn, l->tray_quit);
    set_exp(app->settings_exp, l->section_connection);
    set_exp(app->routing_exp, l->section_routing);
    set_exp(app->sys_exp, l->section_system);
    set_exp(app->log_exp, l->section_logs);
    set_lbl(app->lbl_name, l->lbl_name);
    set_lbl(app->lbl_server, l->lbl_server);
    set_lbl(app->lbl_backup, l->lbl_backup);
    set_lbl(app->lbl_port, l->lbl_port);
    set_lbl(app->lbl_protocol, l->lbl_protocol);
    set_lbl(app->lbl_username, l->lbl_username);
    set_lbl(app->lbl_vpn_password, l->lbl_vpn_password);
    set_lbl(app->lbl_otp, l->lbl_otp);
    set_lbl(app->lbl_authgroup, l->lbl_authgroup);
    set_lbl(app->lbl_cert_path, l->lbl_cert_path);
    set_btn(app->cert_choose_btn, l->cert_choose_btn);
    set_lbl(app->lbl_cert_password, l->lbl_cert_password);
    set_lbl(app->lbl_mtu, l->lbl_mtu);
    set_lbl(app->lbl_routing_mode, l->lbl_routing_mode);
    set_lbl(app->lbl_allowed_cidrs, l->lbl_allowed_cidrs);
    set_lbl(app->lbl_extra_excludes, l->lbl_extra_excludes);
    set_lbl(app->lbl_dns_domains, l->lbl_dns_domains);
    set_lbl(app->lbl_language, l->lbl_language);
    set_chk(app->remember_check, l->chk_remember);
    set_chk(app->backup_consent_check, l->chk_backup_consent);
    set_chk(app->allow_extra_dns_check, l->chk_allow_extra_dns);
    set_chk(app->autostart_check, l->chk_autostart);
    set_chk(app->autoconnect_check, l->chk_autoconnect);
    set_chk(app->autoreconnect_check, l->chk_autoreconnect);
    set_chk(app->disconnect_on_close_check, l->chk_disconnect_on_close);
    set_chk(app->minimize_on_connect_check, l->chk_minimize_on_connect);
    if (app->routing_dropdown && l->mode_server_default && l->mode_server_routes && l->mode_custom_routes) {
        app->suppress_signals = 1;
        guint sel = gtk_drop_down_get_selected(GTK_DROP_DOWN(app->routing_dropdown));
        const char *modes[] = { l->mode_server_default, l->mode_server_routes, l->mode_custom_routes, NULL };
        GtkStringList *model = gtk_string_list_new(modes);
        gtk_drop_down_set_model(GTK_DROP_DOWN(app->routing_dropdown), G_LIST_MODEL(model));
        g_object_unref(model);
        gtk_drop_down_set_selected(GTK_DROP_DOWN(app->routing_dropdown), sel);
        app->suppress_signals = 0;
    }
}

void oc_gtk_set_status(oc_gtk_app *app, const char *title, const char *subtitle, int is_connected, int is_busy) {
    if (!app || !app->window_alive || !app->status_title) return;
    gtk_label_set_text(GTK_LABEL(app->status_title), title ? title : "");
    gtk_label_set_text(GTK_LABEL(app->status_subtitle), subtitle ? subtitle : "");
    gboolean show_disconnect = (is_connected != 0 && is_busy == 0);
    gboolean show_cancel = (is_busy != 0);
    gboolean show_connect = (!show_disconnect && !show_cancel);
    gtk_widget_set_visible(app->connect_btn, show_connect);
    gtk_widget_set_sensitive(app->connect_btn, show_connect);
    gtk_widget_set_visible(app->cancel_btn, show_cancel);
    gtk_widget_set_sensitive(app->cancel_btn, show_cancel);
    gtk_widget_set_visible(app->disconnect_btn, show_disconnect);
    gtk_widget_set_sensitive(app->disconnect_btn, show_disconnect);
    if (app->connect_onetime_btn) {
        gtk_widget_set_sensitive(app->connect_onetime_btn, show_connect);
    }
    oc_linux_tray_set_connected(app->tray, is_connected != 0);
}

void oc_gtk_set_banner(oc_gtk_app *app, const char *message, int is_error) {
    (void)is_error;
    if (!app || !app->window_alive || !app->banner_label) return;
    gtk_label_set_text(GTK_LABEL(app->banner_label), message ? message : "");
}

void oc_gtk_set_conflict_report(oc_gtk_app *app, const char *report_text) {
    if (!app || !app->window_alive || !app->conflict_label) return;
    gtk_label_set_text(GTK_LABEL(app->conflict_label), report_text ? report_text : "");
}

void oc_gtk_set_log_text(oc_gtk_app *app, const char *log_text) {
    if (!app || !app->window_alive || !app->log_view) return;
    GtkTextBuffer *buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->log_view));
    gtk_text_buffer_set_text(buf, log_text ? log_text : "", -1);
}

void oc_gtk_set_profiles(oc_gtk_app *app, const char *const *names, int count, int selected_index) {
    if (!app || !app->window_alive || !app->profile_dropdown) return;
    app->suppress_signals = 1;
    const char **arr = g_new0(const char *, (gsize)count + 1);
    for (int i = 0; i < count; i++) arr[i] = names[i] ? names[i] : "";
    GtkStringList *model = gtk_string_list_new(arr);
    g_free(arr);
    gtk_drop_down_set_model(GTK_DROP_DOWN(app->profile_dropdown), G_LIST_MODEL(model));
    g_object_unref(model);
    if (selected_index >= 0 && selected_index < count) {
        gtk_drop_down_set_selected(GTK_DROP_DOWN(app->profile_dropdown), (guint)selected_index);
    }
    app->suppress_signals = 0;
}

static void set_entry(GtkWidget *w, const char *val) {
    if (w) gtk_editable_set_text(GTK_EDITABLE(w), val ? val : "");
}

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
) {
    if (!app || !app->window_alive || !app->name_entry) return;
    app->suppress_signals = 1;
    set_entry(app->name_entry, name);
    set_entry(app->server_entry, server);
    set_entry(app->backup_entry, backup_server);
    set_entry(app->port_entry, port);
    if (protocol_index >= 0) gtk_drop_down_set_selected(GTK_DROP_DOWN(app->protocol_dropdown), (guint)protocol_index);
    set_entry(app->user_entry, username);
    set_entry(app->authgroup_entry, authgroup);
    set_entry(app->cert_entry, cert_path);
    set_entry(app->mtu_entry, mtu);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(app->remember_check), remember_passwords != 0);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(app->backup_consent_check), backup_consent != 0);
    if (routing_mode_index >= 0) gtk_drop_down_set_selected(GTK_DROP_DOWN(app->routing_dropdown), (guint)routing_mode_index);
    set_entry(app->custom_includes_entry, custom_includes);
    set_entry(app->custom_excludes_entry, custom_excludes);
    set_entry(app->custom_domains_entry, custom_domains);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(app->allow_extra_dns_check), allow_extra_dns != 0);
    app->suppress_signals = 0;
}

void oc_gtk_set_system_toggles(
    oc_gtk_app *app,
    int autostart,
    int autoconnect,
    int autoreconnect,
    int disconnect_on_close,
    int language_index
) {
    if (!app || !app->window_alive || !app->autostart_check) return;
    app->suppress_signals = 1;
    gtk_check_button_set_active(GTK_CHECK_BUTTON(app->autostart_check), autostart != 0);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(app->autoconnect_check), autoconnect != 0);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(app->autoreconnect_check), autoreconnect != 0);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(app->disconnect_on_close_check), disconnect_on_close != 0);
    if (language_index >= 0) gtk_drop_down_set_selected(GTK_DROP_DOWN(app->language_dropdown), (guint)language_index);
    app->suppress_signals = 0;
}

void oc_gtk_set_password_placeholders(oc_gtk_app *app, const char *vpn, const char *certificate, const char *otp) {
    if (!app || !app->window_alive) return;
    GtkWidget *fields[] = {app->vpn_pass_entry, app->cert_pass_entry, app->otp_entry};
    const char *labels[] = {vpn, certificate, otp};
    for (size_t i = 0; i < 3; i++) {
        if (!fields[i]) continue;
        GtkEditable *delegate = gtk_editable_get_delegate(GTK_EDITABLE(fields[i]));
        if (GTK_IS_TEXT(delegate)) gtk_text_set_placeholder_text(GTK_TEXT(delegate), labels[i] ? labels[i] : "");
    }
}

void oc_gtk_clear_secret_entries(oc_gtk_app *app) {
    if (!app || !app->window_alive) return;
    GtkWidget *fields[] = {app->vpn_pass_entry, app->cert_pass_entry, app->otp_entry};
    for (size_t i = 0; i < 3; i++) {
        if (!fields[i]) continue;
        GtkEditable *delegate = gtk_editable_get_delegate(GTK_EDITABLE(fields[i]));
        if (GTK_IS_TEXT(delegate)) gtk_text_set_visibility(GTK_TEXT(delegate), FALSE);
        set_entry(fields[i], "");
    }
}

void oc_gtk_close_window_now(oc_gtk_app *app) {
    if (!app || !app->window_alive || !app->window) return;
    app->allow_force_close = 1;
    if (app->tray_hidden) {
        app->tray_hidden = FALSE;
        g_application_release(G_APPLICATION(app->gtk_app));
    }
    gtk_window_close(GTK_WINDOW(app->window));
}

typedef struct oc_gtk_cred_state {
    oc_gtk_app *app;
    int mode;
    int allow_save;
    int finished;
    GtkWidget *window;
    GtkWidget *pw_entry;
    GtkWidget *new_entry;
    GtkWidget *confirm_entry;
    GtkWidget *otp_entry;
    GtkWidget *save_check;
    GtkWidget *msg_label;
    char *lbl_mismatch;
    char *lbl_empty_new;
    oc_gtk_cred_done_cb on_done;
    void *ctx;
} oc_gtk_cred_state;

static void cred_copy_entry(GtkWidget *w, char *dst, size_t dst_len) {
    if (!dst || dst_len == 0) return;
    dst[0] = '\0';
    if (!w) return;
    const char *txt = gtk_editable_get_text(GTK_EDITABLE(w));
    if (txt) {
        g_strlcpy(dst, txt, dst_len);
    }
}

static void cred_wipe_entry(GtkWidget *w) {
    if (!w) return;
    gtk_editable_set_text(GTK_EDITABLE(w), "");
}

static void cred_finish(oc_gtk_cred_state *st, const oc_gtk_credential_prompt_result *res) {
    if (!st || st->finished) return;
    st->finished = 1;
    cred_wipe_entry(st->pw_entry);
    cred_wipe_entry(st->new_entry);
    cred_wipe_entry(st->confirm_entry);
    cred_wipe_entry(st->otp_entry);
    if (st->app && st->app->cred_window == st->window) {
        st->app->cred_window = NULL;
    }
    oc_gtk_cred_done_cb cb = st->on_done;
    void *ctx = st->ctx;
    GtkWidget *win = st->window;
    st->window = NULL;
    if (win) gtk_window_destroy(GTK_WINDOW(win));
    if (cb) cb(ctx, res);
    g_free(st->lbl_mismatch);
    g_free(st->lbl_empty_new);
    g_free(st);
}

static void on_cred_cancel_clicked(GtkWidget *w, gpointer data) {
    (void)w;
    oc_gtk_credential_prompt_result empty;
    memset(&empty, 0, sizeof(empty));
    cred_finish((oc_gtk_cred_state *)data, &empty);
}

static void on_cred_submit_clicked(GtkWidget *w, gpointer data) {
    (void)w;
    oc_gtk_cred_state *st = (oc_gtk_cred_state *)data;
    if (!st || st->finished) return;
    if (st->mode == OC_GTK_CRED_MODE_PASSWORD_CHANGE) {
        const char *nw = st->new_entry ? gtk_editable_get_text(GTK_EDITABLE(st->new_entry)) : "";
        const char *cf = st->confirm_entry ? gtk_editable_get_text(GTK_EDITABLE(st->confirm_entry)) : "";
        if (!nw || nw[0] == '\0') {
            if (st->msg_label) gtk_label_set_text(GTK_LABEL(st->msg_label), st->lbl_empty_new ? st->lbl_empty_new : "Enter a new password.");
            return;
        }
        if (strcmp(nw, cf ? cf : "") != 0) {
            if (st->msg_label) gtk_label_set_text(GTK_LABEL(st->msg_label), st->lbl_mismatch ? st->lbl_mismatch : "Passwords do not match.");
            return;
        }
    }
    oc_gtk_credential_prompt_result res;
    memset(&res, 0, sizeof(res));
    res.submitted = 1;
    res.save_password = (st->allow_save && st->save_check && gtk_check_button_get_active(GTK_CHECK_BUTTON(st->save_check))) ? 1 : 0;
    cred_copy_entry(st->pw_entry, res.password, sizeof(res.password));
    cred_copy_entry(st->new_entry, res.new_password, sizeof(res.new_password));
    cred_copy_entry(st->confirm_entry, res.confirm_password, sizeof(res.confirm_password));
    cred_copy_entry(st->otp_entry, res.otp, sizeof(res.otp));
    cred_finish(st, &res);
    explicit_bzero(&res, sizeof(res));
}

static gboolean on_cred_close_request(GtkWindow *win, gpointer data) {
    (void)win;
    oc_gtk_credential_prompt_result empty;
    memset(&empty, 0, sizeof(empty));
    cred_finish((oc_gtk_cred_state *)data, &empty);
    return TRUE;
}

static gboolean on_cred_key_pressed(GtkEventControllerKey *ctrl, guint keyval, guint keycode, GdkModifierType state, gpointer data) {
    (void)ctrl; (void)keycode; (void)state;
    if (keyval == GDK_KEY_Escape) {
        on_cred_cancel_clicked(NULL, data);
        return TRUE;
    }
    return FALSE;
}

static void on_cred_entry_activate(GtkWidget *entry, gpointer data) {
    (void)entry;
    on_cred_submit_clicked(NULL, data);
}

void oc_gtk_close_credential_prompt(oc_gtk_app *app) {
    if (!app || !app->cred_window) return;
    gtk_window_close(GTK_WINDOW(app->cred_window));
}

void oc_gtk_prompt_credentials(
    oc_gtk_app *app,
    const oc_gtk_credential_prompt_params *params,
    oc_gtk_cred_done_cb on_done,
    void *ctx
) {
    if (!app || !params) {
        if (on_done) {
            oc_gtk_credential_prompt_result empty;
            memset(&empty, 0, sizeof(empty));
            on_done(ctx, &empty);
        }
        return;
    }
    if (app->cred_window) {
        oc_gtk_close_credential_prompt(app);
    }

    oc_gtk_cred_state *st = g_new0(oc_gtk_cred_state, 1);
    st->app = app;
    st->mode = params->mode;
    st->allow_save = params->allow_save_password;
    st->lbl_mismatch = g_strdup(params->lbl_mismatch ? params->lbl_mismatch : "Passwords do not match.");
    st->lbl_empty_new = g_strdup(params->lbl_empty_new ? params->lbl_empty_new : "Enter a new password.");
    st->on_done = on_done;
    st->ctx = ctx;

    GtkWidget *win = gtk_window_new();
    st->window = win;
    app->cred_window = win;
    gtk_window_set_application(GTK_WINDOW(win), app->gtk_app);
    if (app->window && gtk_widget_get_visible(app->window)) {
        gtk_window_set_transient_for(GTK_WINDOW(win), GTK_WINDOW(app->window));
    }
    gtk_window_set_modal(GTK_WINDOW(win), TRUE);
    gtk_window_set_resizable(GTK_WINDOW(win), FALSE);
    gtk_window_set_title(GTK_WINDOW(win), params->title ? params->title : "VPN Password");
    gtk_window_set_default_size(GTK_WINDOW(win), 400, -1);

    GtkEventController *key_ctrl = gtk_event_controller_key_new();
    g_signal_connect(key_ctrl, "key-pressed", G_CALLBACK(on_cred_key_pressed), st);
    gtk_widget_add_controller(win, key_ctrl);
    g_signal_connect(win, "close-request", G_CALLBACK(on_cred_close_request), st);

    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_top(vbox, 16);
    gtk_widget_set_margin_bottom(vbox, 16);
    gtk_widget_set_margin_start(vbox, 16);
    gtk_widget_set_margin_end(vbox, 16);

    GtkWidget *info_lbl = gtk_label_new(params->info ? params->info : "");
    gtk_label_set_wrap(GTK_LABEL(info_lbl), TRUE);
    gtk_label_set_xalign(GTK_LABEL(info_lbl), 0.0f);
    gtk_box_append(GTK_BOX(vbox), info_lbl);

    st->msg_label = gtk_label_new(params->message ? params->message : "");
    gtk_label_set_wrap(GTK_LABEL(st->msg_label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(st->msg_label), 0.0f);
    gtk_box_append(GTK_BOX(vbox), st->msg_label);

    GtkWidget *first_focus = NULL;
    if (params->mode == OC_GTK_CRED_MODE_OTP) {
        GtkWidget *lbl = gtk_label_new(params->lbl_otp ? params->lbl_otp : "OTP");
        gtk_label_set_xalign(GTK_LABEL(lbl), 0.0f);
        st->otp_entry = gtk_entry_new();
        g_signal_connect(st->otp_entry, "activate", G_CALLBACK(on_cred_entry_activate), st);
        gtk_box_append(GTK_BOX(vbox), lbl);
        gtk_box_append(GTK_BOX(vbox), st->otp_entry);
        first_focus = st->otp_entry;
    } else if (params->mode == OC_GTK_CRED_MODE_PASSWORD_CHANGE) {
        GtkWidget *l1 = gtk_label_new(params->lbl_password ? params->lbl_password : "Current password");
        gtk_label_set_xalign(GTK_LABEL(l1), 0.0f);
        st->pw_entry = gtk_password_entry_new();
        gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(st->pw_entry), TRUE);
        g_signal_connect(st->pw_entry, "activate", G_CALLBACK(on_cred_entry_activate), st);

        GtkWidget *l2 = gtk_label_new(params->lbl_new_password ? params->lbl_new_password : "New password");
        gtk_label_set_xalign(GTK_LABEL(l2), 0.0f);
        st->new_entry = gtk_password_entry_new();
        gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(st->new_entry), TRUE);
        g_signal_connect(st->new_entry, "activate", G_CALLBACK(on_cred_entry_activate), st);

        GtkWidget *l3 = gtk_label_new(params->lbl_confirm_password ? params->lbl_confirm_password : "Confirm new password");
        gtk_label_set_xalign(GTK_LABEL(l3), 0.0f);
        st->confirm_entry = gtk_password_entry_new();
        gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(st->confirm_entry), TRUE);
        g_signal_connect(st->confirm_entry, "activate", G_CALLBACK(on_cred_entry_activate), st);

        gtk_box_append(GTK_BOX(vbox), l1);
        gtk_box_append(GTK_BOX(vbox), st->pw_entry);
        gtk_box_append(GTK_BOX(vbox), l2);
        gtk_box_append(GTK_BOX(vbox), st->new_entry);
        gtk_box_append(GTK_BOX(vbox), l3);
        gtk_box_append(GTK_BOX(vbox), st->confirm_entry);
        first_focus = st->pw_entry;
    } else {
        GtkWidget *l1 = gtk_label_new(params->lbl_password ? params->lbl_password : "Password");
        gtk_label_set_xalign(GTK_LABEL(l1), 0.0f);
        st->pw_entry = gtk_password_entry_new();
        gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(st->pw_entry), TRUE);
        g_signal_connect(st->pw_entry, "activate", G_CALLBACK(on_cred_entry_activate), st);
        gtk_box_append(GTK_BOX(vbox), l1);
        gtk_box_append(GTK_BOX(vbox), st->pw_entry);
        first_focus = st->pw_entry;
    }

    if (params->allow_save_password) {
        st->save_check = gtk_check_button_new_with_label(params->lbl_save ? params->lbl_save : "Save password");
        gtk_check_button_set_active(GTK_CHECK_BUTTON(st->save_check), params->default_save_password != 0);
        gtk_box_append(GTK_BOX(vbox), st->save_check);
    }

    GtkWidget *btns = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(btns, GTK_ALIGN_END);
    GtkWidget *cancel_btn = gtk_button_new_with_label(params->lbl_cancel ? params->lbl_cancel : "Cancel");
    GtkWidget *ok_btn = gtk_button_new_with_label(params->lbl_submit ? params->lbl_submit : "Connect");
    gtk_widget_add_css_class(ok_btn, "suggested-action");
    g_signal_connect(cancel_btn, "clicked", G_CALLBACK(on_cred_cancel_clicked), st);
    g_signal_connect(ok_btn, "clicked", G_CALLBACK(on_cred_submit_clicked), st);
    gtk_box_append(GTK_BOX(btns), cancel_btn);
    gtk_box_append(GTK_BOX(btns), ok_btn);
    gtk_box_append(GTK_BOX(vbox), btns);

    gtk_window_set_child(GTK_WINDOW(win), vbox);
    gtk_window_present(GTK_WINDOW(win));
    if (first_focus) gtk_widget_grab_focus(first_focus);
}

void oc_gtk_hide_window(oc_gtk_app *app) {
    if (!app || !app->window_alive || !app->window) return;
    if (!oc_linux_tray_available(app->tray)) {
        gtk_window_minimize(GTK_WINDOW(app->window));
        return;
    }
    if (!app->tray_hidden) {
        g_application_hold(G_APPLICATION(app->gtk_app));
        app->tray_hidden = TRUE;
    }
    gtk_widget_set_visible(app->window, FALSE);
}

char *oc_gtk_get_entry_text(oc_gtk_app *app, const char *field_id) {
    if (!app || !app->window_alive || !field_id) return g_strdup("");
    GtkWidget *w = NULL;
    if (strcmp(field_id, "name") == 0) w = app->name_entry;
    else if (strcmp(field_id, "server") == 0) w = app->server_entry;
    else if (strcmp(field_id, "backup") == 0) w = app->backup_entry;
    else if (strcmp(field_id, "port") == 0) w = app->port_entry;
    else if (strcmp(field_id, "username") == 0) w = app->user_entry;
    else if (strcmp(field_id, "vpn_password") == 0) w = app->vpn_pass_entry;
    else if (strcmp(field_id, "otp") == 0) w = app->otp_entry;
    else if (strcmp(field_id, "authgroup") == 0) w = app->authgroup_entry;
    else if (strcmp(field_id, "cert_path") == 0) w = app->cert_entry;
    else if (strcmp(field_id, "cert_password") == 0) w = app->cert_pass_entry;
    else if (strcmp(field_id, "mtu") == 0) w = app->mtu_entry;
    else if (strcmp(field_id, "custom_includes") == 0) w = app->custom_includes_entry;
    else if (strcmp(field_id, "custom_excludes") == 0) w = app->custom_excludes_entry;
    else if (strcmp(field_id, "custom_domains") == 0) w = app->custom_domains_entry;
    if (!w) return g_strdup("");
    return g_strdup(gtk_editable_get_text(GTK_EDITABLE(w)));
}

void oc_gtk_free_string(char *s) {
    if (s) g_free(s);
}
