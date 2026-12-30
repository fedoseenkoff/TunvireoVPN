#include "linux_tray.h"
#include <string.h>
#include <gdk-pixbuf/gdk-pixbuf.h>
#include <unistd.h>

#define WATCHER "org.kde.StatusNotifierWatcher"
#define WATCHER_PATH "/StatusNotifierWatcher"
#define ITEM "org.kde.StatusNotifierItem"
#define ITEM_PATH "/StatusNotifierItem"
#define MENU "com.canonical.dbusmenu"
#define MENU_PATH "/MenuBar"
#define ICON "com.fedoseenkoff.TunvireoVPN"

struct oc_linux_tray {
    GDBusConnection *bus;
    char *name;
    GVariant *icon_pixmaps;
    guint item_id, menu_id, watch_id, host_signal;
    gboolean available, registered, connected, stopped;
    guint refs, watcher_generation;
    GCancellable *registration_cancel;
    guint revision;
    char *labels[4];
    void *ctx;
    oc_tray_action actions[4];
    oc_tray_availability availability;
};

static const char item_xml[] =
    "<node><interface name='" ITEM "'>"
    "<property name='Category' type='s' access='read'/><property name='Id' type='s' access='read'/>"
    "<property name='Title' type='s' access='read'/><property name='Status' type='s' access='read'/>"
    "<property name='WindowId' type='i' access='read'/><property name='IconName' type='s' access='read'/>"
    "<property name='IconPixmap' type='a(iiay)' access='read'/><property name='OverlayIconName' type='s' access='read'/>"
    "<property name='OverlayIconPixmap' type='a(iiay)' access='read'/><property name='AttentionIconName' type='s' access='read'/>"
    "<property name='AttentionIconPixmap' type='a(iiay)' access='read'/><property name='AttentionMovieName' type='s' access='read'/>"
    "<property name='ToolTip' type='(sa(iiay)ss)' access='read'/><property name='IconThemePath' type='s' access='read'/>"
    "<property name='ItemIsMenu' type='b' access='read'/><property name='Menu' type='o' access='read'/>"
    "<method name='Activate'><arg type='i' direction='in'/><arg type='i' direction='in'/></method>"
    "<method name='SecondaryActivate'><arg type='i' direction='in'/><arg type='i' direction='in'/></method>"
    "<method name='ContextMenu'><arg type='i' direction='in'/><arg type='i' direction='in'/></method>"
    "<method name='Scroll'><arg type='i' direction='in'/><arg type='s' direction='in'/></method>"
    "</interface></node>";

static const char menu_xml[] =
    "<node><interface name='" MENU "'>"
    "<property name='Version' type='u' access='read'/><property name='TextDirection' type='s' access='read'/>"
    "<property name='Status' type='s' access='read'/><property name='IconThemePath' type='as' access='read'/>"
    "<method name='GetLayout'><arg type='i' direction='in'/><arg type='i' direction='in'/><arg type='as' direction='in'/>"
    "<arg type='u' direction='out'/><arg type='(ia{sv}av)' direction='out'/></method>"
    "<method name='GetGroupProperties'><arg type='ai' direction='in'/><arg type='as' direction='in'/><arg type='a(ia{sv})' direction='out'/></method>"
    "<method name='GetProperty'><arg type='i' direction='in'/><arg type='s' direction='in'/><arg type='v' direction='out'/></method>"
    "<method name='Event'><arg type='i' direction='in'/><arg type='s' direction='in'/><arg type='v' direction='in'/><arg type='u' direction='in'/></method>"
    "<method name='EventGroup'><arg type='a(isvu)' direction='in'/><arg type='ai' direction='out'/></method>"
    "<method name='AboutToShow'><arg type='i' direction='in'/><arg type='b' direction='out'/></method>"
    "<method name='AboutToShowGroup'><arg type='ai' direction='in'/><arg type='ai' direction='out'/><arg type='ai' direction='out'/></method>"
    "<signal name='LayoutUpdated'><arg type='u'/><arg type='i'/></signal>"
    "</interface></node>";

static GVariant *empty_array(const char *type) {
    return g_variant_new_array(G_VARIANT_TYPE(type), NULL, 0);
}

/* SNI IconPixmap bytes are ARGB in network byte order. Export actual
 * pixels so desktop hosts need not resolve an application icon by theme name. */
static GVariant *load_icon_pixmaps(const char *path) {
    GVariantBuilder builder;
    g_variant_builder_init(&builder, G_VARIANT_TYPE("a(iiay)"));
    const int sizes[] = {22, 32, 48, 64};
    for (size_t i = 0; path && i < G_N_ELEMENTS(sizes); i++) {
        GdkPixbuf *pixbuf = gdk_pixbuf_new_from_file_at_scale(path, sizes[i], sizes[i], TRUE, NULL);
        if (!pixbuf) continue;
        int width = gdk_pixbuf_get_width(pixbuf);
        int height = gdk_pixbuf_get_height(pixbuf);
        int stride = gdk_pixbuf_get_rowstride(pixbuf);
        int channels = gdk_pixbuf_get_n_channels(pixbuf);
        if (width <= 0 || height <= 0 || width > 64 || height > 64 || (channels != 3 && channels != 4)) {
            g_object_unref(pixbuf);
            continue;
        }
        const guchar *pixels = gdk_pixbuf_read_pixels(pixbuf);
        guchar *argb = g_new(guchar, width * height * 4);
        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                const guchar *source = pixels + y * stride + x * channels;
                guchar *target = argb + (y * width + x) * 4;
                target[0] = channels == 4 ? source[3] : 255;
                target[1] = source[0]; target[2] = source[1]; target[3] = source[2];
            }
        }
        GVariant *bytes = g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, argb, width * height * 4, 1);
        g_variant_builder_add(&builder, "(ii@ay)", width, height, bytes);
        g_free(argb);
        g_object_unref(pixbuf);
    }
    return g_variant_ref_sink(g_variant_builder_end(&builder));
}

static GVariant *item_property(GDBusConnection *c, const char *sender, const char *path,
                              const char *iface, const char *property, GError **error, gpointer data) {
    (void)c; (void)sender; (void)path; (void)iface;
    oc_linux_tray *t = data;
    if (!strcmp(property, "Category")) return g_variant_new_string("Communications");
    if (!strcmp(property, "Id")) return g_variant_new_string(ICON);
    if (!strcmp(property, "Title")) return g_variant_new_string("Tunvireo VPN");
    if (!strcmp(property, "Status")) return g_variant_new_string("Active");
    if (!strcmp(property, "WindowId")) return g_variant_new_int32(0);
    if (!strcmp(property, "IconName")) return g_variant_new_string(g_variant_n_children(t->icon_pixmaps) ? "" : "network-vpn-symbolic");
    if (!strcmp(property, "IconPixmap")) return g_variant_ref(t->icon_pixmaps);
    if (!strcmp(property, "IconThemePath")) return g_variant_new_string("");
    if (!strcmp(property, "Menu")) return g_variant_new_object_path(MENU_PATH);
    if (!strcmp(property, "ItemIsMenu")) return g_variant_new_boolean(TRUE);
    if (!strcmp(property, "ToolTip")) return g_variant_new("(s@a(iiay)ss)", "", g_variant_ref(t->icon_pixmaps), "Tunvireo VPN — Secure Access. Flexible Routing.", "");
    if (g_str_has_suffix(property, "Pixmap")) return empty_array("(iiay)");
    if (g_str_has_suffix(property, "Name")) return g_variant_new_string("");
    g_set_error(error, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_PROPERTY, "Unknown property");
    return NULL;
}

static void item_call(GDBusConnection *c, const char *sender, const char *path,
                      const char *iface, const char *method, GVariant *params,
                      GDBusMethodInvocation *invocation, gpointer data) {
    (void)c; (void)sender; (void)path; (void)iface; (void)params;
    oc_linux_tray *t = data;
    g_dbus_method_invocation_return_value(invocation, NULL);
    if (!strcmp(method, "Activate") || !strcmp(method, "SecondaryActivate")) {
        if (t->actions[1]) t->actions[1](t->ctx);
    }
}

static GVariant *menu_props(oc_linux_tray *t, int id) {
    GVariantBuilder b;
    g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
    if (id == 0) {
        g_variant_builder_add(&b, "{sv}", "children-display", g_variant_new_string("submenu"));
    } else if (id >= 1 && id <= 3) {
        g_variant_builder_add(&b, "{sv}", "label", g_variant_new_string(t->labels[id]));
        g_variant_builder_add(&b, "{sv}", "enabled", g_variant_new_boolean(id != 2 || t->connected));
        g_variant_builder_add(&b, "{sv}", "visible", g_variant_new_boolean(TRUE));
    }
    return g_variant_builder_end(&b);
}

static GVariant *menu_layout(oc_linux_tray *t, int id, int depth) {
    GVariantBuilder children;
    g_variant_builder_init(&children, G_VARIANT_TYPE("av"));
    if (id == 0 && depth != 0) {
        for (int child = 1; child <= 3; child++)
            g_variant_builder_add_value(&children, g_variant_new_variant(menu_layout(t, child, 0)));
    }
    return g_variant_new("(i@a{sv}@av)", id, menu_props(t, id), g_variant_builder_end(&children));
}

static GVariant *menu_property(GDBusConnection *c, const char *sender, const char *path,
                              const char *iface, const char *property, GError **error, gpointer data) {
    (void)c; (void)sender; (void)path; (void)iface; (void)data;
    if (!strcmp(property, "Version")) return g_variant_new_uint32(4);
    if (!strcmp(property, "TextDirection")) return g_variant_new_string("ltr");
    if (!strcmp(property, "Status")) return g_variant_new_string("normal");
    if (!strcmp(property, "IconThemePath")) return empty_array("s");
    g_set_error(error, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_PROPERTY, "Unknown property");
    return NULL;
}

static void menu_event(oc_linux_tray *t, int id, const char *event) {
    if (!strcmp(event, "clicked") && id >= 1 && id <= 3 &&
        (id != 2 || t->connected) && t->actions[id]) t->actions[id](t->ctx);
}

static void menu_call(GDBusConnection *c, const char *sender, const char *path,
                      const char *iface, const char *method, GVariant *params,
                      GDBusMethodInvocation *invocation, gpointer data) {
    (void)c; (void)sender; (void)path; (void)iface;
    oc_linux_tray *t = data;
    if (!strcmp(method, "GetLayout")) {
        gint id, depth; GVariant *properties;
        g_variant_get(params, "(ii@as)", &id, &depth, &properties);
        g_variant_unref(properties);
        if (id < 0 || id > 3) goto invalid;
        g_dbus_method_invocation_return_value(invocation, g_variant_new("(u@(ia{sv}av))", t->revision, menu_layout(t, id, depth)));
    } else if (!strcmp(method, "GetGroupProperties")) {
        GVariant *ids, *names; GVariantIter iter; gint id;
        g_variant_get(params, "(@ai@as)", &ids, &names);
        GVariantBuilder b;
        g_variant_builder_init(&b, G_VARIANT_TYPE("a(ia{sv})"));
        g_variant_iter_init(&iter, ids);
        if (g_variant_n_children(ids) == 0) {
            for (id = 0; id <= 3; id++) g_variant_builder_add(&b, "(i@a{sv})", id, menu_props(t, id));
        }
        while (g_variant_iter_next(&iter, "i", &id)) {
            if (id >= 0 && id <= 3) g_variant_builder_add(&b, "(i@a{sv})", id, menu_props(t, id));
        }
        g_variant_unref(ids); g_variant_unref(names);
        g_dbus_method_invocation_return_value(invocation, g_variant_new("(@a(ia{sv}))", g_variant_builder_end(&b)));
    } else if (!strcmp(method, "GetProperty")) {
        gint id; const char *name;
        g_variant_get(params, "(i&s)", &id, &name);
        GVariant *props = g_variant_ref_sink(menu_props(t, id));
        GVariant *value = g_variant_lookup_value(props, name, NULL);
        g_variant_unref(props);
        if (!value) goto invalid;
        g_dbus_method_invocation_return_value(invocation, g_variant_new("(v)", value));
        g_variant_unref(value);
    } else if (!strcmp(method, "Event")) {
        gint id; const char *event; GVariant *value; guint time;
        g_variant_get(params, "(i&svu)", &id, &event, &value, &time);
        g_variant_unref(value);
        g_dbus_method_invocation_return_value(invocation, NULL);
        menu_event(t, id, event);
    } else if (!strcmp(method, "EventGroup")) {
        GVariant *events; GVariantIter iter; gint id; const char *event; GVariant *value; guint time;
        g_variant_get(params, "(@a(isvu))", &events);
        g_dbus_method_invocation_return_value(invocation, g_variant_new("(@ai)", empty_array("i")));
        g_variant_iter_init(&iter, events);
        while (g_variant_iter_next(&iter, "(i&svu)", &id, &event, &value, &time)) {
            g_variant_unref(value); menu_event(t, id, event);
        }
        g_variant_unref(events);
    } else if (!strcmp(method, "AboutToShow")) {
        g_dbus_method_invocation_return_value(invocation, g_variant_new("(b)", FALSE));
    } else if (!strcmp(method, "AboutToShowGroup")) {
        g_dbus_method_invocation_return_value(invocation, g_variant_new("(@ai@ai)", empty_array("i"), empty_array("i")));
    } else goto invalid;
    return;
invalid:
    g_dbus_method_invocation_return_error(invocation, G_DBUS_ERROR, G_DBUS_ERROR_INVALID_ARGS, "Invalid tray menu request");
}

static const GDBusInterfaceVTable item_vtable = { .method_call = item_call, .get_property = item_property };
static const GDBusInterfaceVTable menu_vtable = { .method_call = menu_call, .get_property = menu_property };

static void set_available(oc_linux_tray *t, gboolean available) {
    if (t->available == available) return;
    t->available = available;
    if (t->availability) t->availability(t->ctx, available);
}

static void refresh_host(oc_linux_tray *t) {
    if (!t->registered) { set_available(t, FALSE); return; }
    GVariant *result = g_dbus_connection_call_sync(t->bus, WATCHER, WATCHER_PATH,
        "org.freedesktop.DBus.Properties", "Get",
        g_variant_new("(ss)", WATCHER, "IsStatusNotifierHostRegistered"),
        G_VARIANT_TYPE("(v)"), G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
    gboolean available = FALSE;
    if (result) {
        GVariant *value;
        g_variant_get(result, "(v)", &value);
        available = g_variant_is_of_type(value, G_VARIANT_TYPE_BOOLEAN) && g_variant_get_boolean(value);
        g_variant_unref(value); g_variant_unref(result);
    }
    set_available(t, available);
}

static void on_host_signal(GDBusConnection *c, const char *sender, const char *path, const char *iface,
                           const char *signal, GVariant *params, gpointer data) {
    (void)c; (void)sender; (void)path; (void)iface; (void)params;
    if (!strcmp(signal, "StatusNotifierHostRegistered") || !strcmp(signal, "StatusNotifierHostUnregistered"))
        refresh_host(data);
}

static void tray_unref(oc_linux_tray *t) {
    if (--t->refs != 0) return;
    g_clear_object(&t->registration_cancel);
    g_variant_unref(t->icon_pixmaps);
    g_object_unref(t->bus); g_free(t->name);
    for (int i = 1; i <= 3; i++) g_free(t->labels[i]);
    g_free(t);
}

typedef struct {
    oc_linux_tray *tray;
    guint generation;
} registration_request;

static void registration_done(GObject *source, GAsyncResult *result, gpointer data) {
    registration_request *request = data;
    oc_linux_tray *t = request->tray;
    GVariant *reply = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), result, NULL);
    if (!t->stopped && t->watcher_generation == request->generation) {
        t->registered = reply != NULL;
        refresh_host(t);
    }
    if (reply) g_variant_unref(reply);
    g_free(request);
    tray_unref(t);
}

static void cancel_registration(oc_linux_tray *t) {
    t->watcher_generation++;
    if (t->registration_cancel) {
        g_cancellable_cancel(t->registration_cancel);
        g_clear_object(&t->registration_cancel);
    }
    t->registered = FALSE;
}

static void watcher_appeared(GDBusConnection *bus, const char *name, const char *owner, gpointer data) {
    (void)name;
    oc_linux_tray *t = data;
    cancel_registration(t);
    t->registration_cancel = g_cancellable_new();
    registration_request *request = g_new0(registration_request, 1);
    request->tray = t;
    request->generation = t->watcher_generation;
    t->refs++;
    // A watcher may inspect the exported item before acknowledging registration.
    // Keep the main context free to answer those requests.
    g_dbus_connection_call(bus, owner, WATCHER_PATH, WATCHER,
        "RegisterStatusNotifierItem", g_variant_new("(s)", t->name),
        NULL, G_DBUS_CALL_FLAGS_NONE, 3000, t->registration_cancel, registration_done, request);
}

static void watcher_vanished(GDBusConnection *bus, const char *name, gpointer data) {
    (void)bus; (void)name;
    oc_linux_tray *t = data;
    cancel_registration(t);
    set_available(t, FALSE);
}

oc_linux_tray *oc_linux_tray_new(GDBusConnection *bus, const char *icon_path, void *ctx, oc_tray_action show,
                                oc_tray_action disconnect, oc_tray_action quit, oc_tray_availability availability) {
    if (!bus) return NULL;
    oc_linux_tray *t = g_new0(oc_linux_tray, 1);
    t->bus = g_object_ref(bus);
    t->refs = 1;
    t->icon_pixmaps = load_icon_pixmaps(icon_path);
    t->ctx = ctx; t->actions[1] = show; t->actions[2] = disconnect; t->actions[3] = quit;
    t->availability = availability;
    t->name = g_strdup_printf("org.kde.StatusNotifierItem-%d-1", (int)getpid());
    t->labels[1] = g_strdup("Show Tunvireo VPN");
    t->labels[2] = g_strdup("Disconnect");
    t->labels[3] = g_strdup("Quit");
    t->revision = 1;
    GVariant *name_result = g_dbus_connection_call_sync(bus, "org.freedesktop.DBus", "/org/freedesktop/DBus",
        "org.freedesktop.DBus", "RequestName", g_variant_new("(su)", t->name, 4u),
        G_VARIANT_TYPE("(u)"), G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
    guint result = 0;
    if (name_result) { g_variant_get(name_result, "(u)", &result); g_variant_unref(name_result); }
    if (result != 1 && result != 4) goto fail;
    GDBusNodeInfo *item_info = g_dbus_node_info_new_for_xml(item_xml, NULL);
    GDBusNodeInfo *menu_info = g_dbus_node_info_new_for_xml(menu_xml, NULL);
    if (item_info) {
        t->item_id = g_dbus_connection_register_object(bus, ITEM_PATH, item_info->interfaces[0], &item_vtable, t, NULL, NULL);
        g_dbus_node_info_unref(item_info);
    }
    if (menu_info) {
        t->menu_id = g_dbus_connection_register_object(bus, MENU_PATH, menu_info->interfaces[0], &menu_vtable, t, NULL, NULL);
        g_dbus_node_info_unref(menu_info);
    }
    if (!t->item_id || !t->menu_id) goto fail;
    t->host_signal = g_dbus_connection_signal_subscribe(bus, WATCHER, WATCHER, NULL, WATCHER_PATH, NULL,
        G_DBUS_SIGNAL_FLAGS_NONE, on_host_signal, t, NULL);
    t->watch_id = g_bus_watch_name_on_connection(bus, WATCHER, G_BUS_NAME_WATCHER_FLAGS_NONE,
        watcher_appeared, watcher_vanished, t, NULL);
    return t;
fail:
    oc_linux_tray_free(t);
    return NULL;
}

void oc_linux_tray_free(oc_linux_tray *t) {
    if (!t) return;
    t->stopped = TRUE;
    cancel_registration(t);
    if (t->watch_id) g_bus_unwatch_name(t->watch_id);
    if (t->host_signal) g_dbus_connection_signal_unsubscribe(t->bus, t->host_signal);
    if (t->item_id) g_dbus_connection_unregister_object(t->bus, t->item_id);
    if (t->menu_id) g_dbus_connection_unregister_object(t->bus, t->menu_id);
    if (t->name) {
        GVariant *result = g_dbus_connection_call_sync(t->bus, "org.freedesktop.DBus", "/org/freedesktop/DBus",
            "org.freedesktop.DBus", "ReleaseName", g_variant_new("(s)", t->name), NULL,
            G_DBUS_CALL_FLAGS_NONE, 500, NULL, NULL);
        if (result) g_variant_unref(result);
    }
    tray_unref(t);
}

gboolean oc_linux_tray_available(oc_linux_tray *t) { return t && t->available; }

static void layout_updated(oc_linux_tray *t) {
    if (!t) return;
    t->revision++;
    g_dbus_connection_emit_signal(t->bus, NULL, MENU_PATH, MENU, "LayoutUpdated",
        g_variant_new("(ui)", t->revision, 0), NULL);
}

void oc_linux_tray_set_labels(oc_linux_tray *t, const char *show, const char *disconnect, const char *quit) {
    if (!t) return;
    const char *values[] = {NULL, show, disconnect, quit};
    for (int i = 1; i <= 3; i++) {
        if (values[i]) { g_free(t->labels[i]); t->labels[i] = g_strdup(values[i]); }
    }
    layout_updated(t);
}

void oc_linux_tray_set_connected(oc_linux_tray *t, gboolean connected) {
    if (!t || t->connected == connected) return;
    t->connected = connected;
    layout_updated(t);
}
