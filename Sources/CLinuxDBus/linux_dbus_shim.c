#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "linux_dbus_shim.h"

#include <gio/gio.h>
#include <glib.h>
#include <glib-unix.h>
#include <polkit/polkit.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/socket.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#endif

static const char *g_introspection_xml =
    "<node>"
    "  <interface name='com.fedoseenkoff.TunvireoVPN.Helper1'>"
    "    <method name='StartSession'>"
    "      <arg type='s' name='request_json' direction='in'/>"
    "      <arg type='s' name='credentials_json' direction='in'/>"
    "      <arg type='b' name='ok' direction='out'/>"
    "      <arg type='s' name='snapshot_json' direction='out'/>"
    "      <arg type='s' name='error_msg' direction='out'/>"
    "    </method>"
    "    <method name='StopSession'>"
    "      <arg type='s' name='session_id' direction='in'/>"
    "      <arg type='b' name='ok' direction='out'/>"
    "      <arg type='s' name='error_msg' direction='out'/>"
    "    </method>"
    "    <method name='QueryStatus'>"
    "      <arg type='s' name='session_id' direction='in'/>"
    "      <arg type='b' name='ok' direction='out'/>"
    "      <arg type='s' name='snapshot_json' direction='out'/>"
    "      <arg type='s' name='error_msg' direction='out'/>"
    "    </method>"
    "    <method name='QueryActiveSession'>"
    "      <arg type='b' name='ok' direction='out'/>"
    "      <arg type='s' name='snapshot_json' direction='out'/>"
    "      <arg type='s' name='error_msg' direction='out'/>"
    "    </method>"
    "    <method name='ClaimActiveSession'>"
    "      <arg type='s' name='session_id' direction='in'/>"
    "      <arg type='b' name='ok' direction='out'/>"
    "      <arg type='s' name='snapshot_json' direction='out'/>"
    "      <arg type='s' name='error_msg' direction='out'/>"
    "    </method>"
    "    <method name='SubmitAuthChallenge'>"
    "      <arg type='s' name='session_id' direction='in'/>"
    "      <arg type='s' name='response_json' direction='in'/>"
    "      <arg type='b' name='ok' direction='out'/>"
    "      <arg type='s' name='error_msg' direction='out'/>"
    "    </method>"
    "    <method name='HealthCheck'>"
    "      <arg type='b' name='ok' direction='out'/>"
    "      <arg type='s' name='message' direction='out'/>"
    "    </method>"
    "  </interface>"
    "</node>";

static GMainLoop *g_server_loop = NULL;
static GDBusConnection *g_server_conn = NULL;
static GMutex g_server_conn_lock;
static guint g_server_name_owner_sub_id = 0;
static oc_dbus_server_handlers g_handlers;
static int g_skip_polkit_for_test = 0;
static char *g_test_client_bus_address = NULL;
static GDBusConnection *g_test_client_conn = NULL;
static guint g_sigterm_id = 0;
static guint g_sigint_id = 0;
static GMutex g_addr_lock;

typedef enum {
    REPLY_KIND_START,
    REPLY_KIND_STOP,
    REPLY_KIND_QUERY,
    REPLY_KIND_HEALTH
} reply_kind_t;

typedef struct {
    GDBusMethodInvocation *invocation;
    reply_kind_t kind;
} dbus_reply_ctx_t;

static void send_reply_cb(void *raw_ctx, int ok, const char *payload_json, const char *error_msg) {
    dbus_reply_ctx_t *r = (dbus_reply_ctx_t *)raw_ctx;
    if (r == NULL || r->invocation == NULL) {
        return;
    }
    const char *p = payload_json ? payload_json : "";
    const char *e = error_msg ? error_msg : "";
    switch (r->kind) {
    case REPLY_KIND_START:
    case REPLY_KIND_QUERY:
        g_dbus_method_invocation_return_value(
            r->invocation,
            g_variant_new("(bss)", ok ? TRUE : FALSE, p, e)
        );
        break;
    case REPLY_KIND_STOP:
        g_dbus_method_invocation_return_value(
            r->invocation,
            g_variant_new("(bs)", ok ? TRUE : FALSE, e)
        );
        break;
    case REPLY_KIND_HEALTH:
        g_dbus_method_invocation_return_value(
            r->invocation,
            g_variant_new("(bs)", ok ? TRUE : FALSE, p)
        );
        break;
    }
    g_free(r);
}

static int resolve_caller_uid(GDBusConnection *conn, const char *sender, uint32_t *out_uid) {
    if (conn == NULL || sender == NULL || out_uid == NULL) {
        return -1;
    }
    GError *err = NULL;
    GVariant *res = g_dbus_connection_call_sync(
        conn,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "GetConnectionUnixUser",
        g_variant_new("(s)", sender),
        G_VARIANT_TYPE("(u)"),
        G_DBUS_CALL_FLAGS_NONE,
        3000,
        NULL,
        &err
    );
    if (res == NULL) {
        if (err) g_error_free(err);
        return -1;
    }
    guint32 uid = 0;
    g_variant_get(res, "(u)", &uid);
    g_variant_unref(res);
    *out_uid = (uint32_t)uid;
    return 0;
}

typedef struct {
    GDBusConnection *connection;
    GDBusMethodInvocation *invocation;
    GVariant *parameters;
    gchar *sender;
    gchar *method_name;
    uint32_t initial_uid;
    PolkitAuthority *authority;
    PolkitSubject *subject;
    GCancellable *cancellable;
    guint timeout_id;
    int completed;
} async_polkit_req_t;

static void async_polkit_req_free(async_polkit_req_t *req) {
    if (!req) return;
    if (req->timeout_id != 0) {
        g_source_remove(req->timeout_id);
        req->timeout_id = 0;
    }
    if (req->cancellable) g_object_unref(req->cancellable);
    if (req->subject) g_object_unref(req->subject);
    if (req->authority) g_object_unref(req->authority);
    if (req->parameters) g_variant_unref(req->parameters);
    if (req->connection) g_object_unref(req->connection);
    if (req->sender) g_free(req->sender);
    if (req->method_name) g_free(req->method_name);
    g_free(req);
}

static void dispatch_authorized_method(async_polkit_req_t *req, uint32_t verified_uid) {
    const gchar *method_name = req->method_name;
    const gchar *sender = req->sender;

    if (g_strcmp0(method_name, "StartSession") == 0) {
        const gchar *req_json = NULL;
        const gchar *creds_json = NULL;
        g_variant_get(req->parameters, "(&s&s)", &req_json, &creds_json);
        dbus_reply_ctx_t *r = g_new0(dbus_reply_ctx_t, 1);
        r->invocation = req->invocation;
        r->kind = REPLY_KIND_START;
        if (g_handlers.on_start) {
            g_handlers.on_start(g_handlers.ctx, verified_uid, sender, req_json, creds_json, send_reply_cb, r);
        } else {
            send_reply_cb(r, 0, "", "No handler");
        }
        return;
    }

    if (g_strcmp0(method_name, "StopSession") == 0) {
        const gchar *sid = NULL;
        g_variant_get(req->parameters, "(&s)", &sid);
        dbus_reply_ctx_t *r = g_new0(dbus_reply_ctx_t, 1);
        r->invocation = req->invocation;
        r->kind = REPLY_KIND_STOP;
        if (g_handlers.on_stop) {
            g_handlers.on_stop(g_handlers.ctx, verified_uid, sender, sid, send_reply_cb, r);
        } else {
            send_reply_cb(r, 0, "", "No handler");
        }
        return;
    }

    if (g_strcmp0(method_name, "QueryStatus") == 0) {
        const gchar *sid = NULL;
        g_variant_get(req->parameters, "(&s)", &sid);
        dbus_reply_ctx_t *r = g_new0(dbus_reply_ctx_t, 1);
        r->invocation = req->invocation;
        r->kind = REPLY_KIND_QUERY;
        if (g_handlers.on_query_status) {
            g_handlers.on_query_status(g_handlers.ctx, verified_uid, sender, sid, send_reply_cb, r);
        } else {
            send_reply_cb(r, 0, "", "No handler");
        }
        return;
    }

    if (g_strcmp0(method_name, "QueryActiveSession") == 0) {
        dbus_reply_ctx_t *r = g_new0(dbus_reply_ctx_t, 1);
        r->invocation = req->invocation;
        r->kind = REPLY_KIND_QUERY;
        if (g_handlers.on_query_active) {
            g_handlers.on_query_active(g_handlers.ctx, verified_uid, sender, send_reply_cb, r);
        } else {
            send_reply_cb(r, 0, "", "No handler");
        }
        return;
    }

    if (g_strcmp0(method_name, "ClaimActiveSession") == 0) {
        const gchar *sid = NULL;
        g_variant_get(req->parameters, "(&s)", &sid);
        dbus_reply_ctx_t *r = g_new0(dbus_reply_ctx_t, 1);
        r->invocation = req->invocation;
        r->kind = REPLY_KIND_QUERY;
        if (g_handlers.on_claim_active) {
            g_handlers.on_claim_active(g_handlers.ctx, verified_uid, sender, sid, send_reply_cb, r);
        } else {
            send_reply_cb(r, 0, "", "No handler");
        }
        return;
    }

    if (g_strcmp0(method_name, "SubmitAuthChallenge") == 0) {
        const gchar *sid = NULL;
        const gchar *resp_json = NULL;
        g_variant_get(req->parameters, "(&s&s)", &sid, &resp_json);
        dbus_reply_ctx_t *r = g_new0(dbus_reply_ctx_t, 1);
        r->invocation = req->invocation;
        r->kind = REPLY_KIND_STOP;
        if (g_handlers.on_submit_auth_challenge) {
            g_handlers.on_submit_auth_challenge(g_handlers.ctx, verified_uid, sender, sid, resp_json, send_reply_cb, r);
        } else {
            send_reply_cb(r, 0, "", "No handler");
        }
        return;
    }

    g_dbus_method_invocation_return_error(
        req->invocation, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_METHOD, "Unknown method"
    );
}

static gboolean on_polkit_timeout(gpointer data) {
    async_polkit_req_t *req = (async_polkit_req_t *)data;
    req->timeout_id = 0;
    if (req->cancellable) {
        g_cancellable_cancel(req->cancellable);
    }
    return G_SOURCE_REMOVE;
}

static void on_polkit_check_ready(GObject *source, GAsyncResult *res, gpointer data) {
    (void)source;
    async_polkit_req_t *req = (async_polkit_req_t *)data;
    if (req->completed) {
        async_polkit_req_free(req);
        return;
    }
    req->completed = 1;
    if (req->timeout_id != 0) {
        g_source_remove(req->timeout_id);
        req->timeout_id = 0;
    }

    GError *err = NULL;
    PolkitAuthorizationResult *auth = polkit_authority_check_authorization_finish(req->authority, res, &err);
    int allowed = 0;
    int timed_out = 0;
    if (auth != NULL) {
        allowed = polkit_authorization_result_get_is_authorized(auth) ? 1 : 0;
        g_object_unref(auth);
    } else if (err && err->domain == G_IO_ERROR && err->code == G_IO_ERROR_CANCELLED) {
        timed_out = 1;
    }
    if (err) g_error_free(err);

    if (!allowed) {
        g_dbus_method_invocation_return_dbus_error(
            req->invocation,
            "com.fedoseenkoff.TunvireoVPN.Error.AccessDenied",
            timed_out ? "polkit authorization timed out" : "polkit denied authorization"
        );
        async_polkit_req_free(req);
        return;
    }

    /* LNX-14: Re-verify caller unique name and UID AFTER async polkit returns. */
    uint32_t post_uid = 0;
    if (resolve_caller_uid(req->connection, req->sender, &post_uid) != 0 || post_uid != req->initial_uid) {
        g_dbus_method_invocation_return_dbus_error(
            req->invocation,
            "com.fedoseenkoff.TunvireoVPN.Error.AuthFailed",
            "Caller identity changed or disconnected during authorization"
        );
        async_polkit_req_free(req);
        return;
    }

    dispatch_authorized_method(req, post_uid);
    async_polkit_req_free(req);
}

static void start_async_polkit(
    GDBusConnection *connection,
    const gchar *sender,
    const gchar *method_name,
    GVariant *parameters,
    GDBusMethodInvocation *invocation,
    uint32_t initial_uid,
    const char *action_id,
    int allow_interaction
) {
    async_polkit_req_t *req = g_new0(async_polkit_req_t, 1);
    req->connection = g_object_ref(connection);
    req->invocation = invocation;
    req->parameters = g_variant_ref(parameters);
    req->sender = g_strdup(sender);
    req->method_name = g_strdup(method_name);
    req->initial_uid = initial_uid;

    if (g_skip_polkit_for_test) {
        dispatch_authorized_method(req, initial_uid);
        async_polkit_req_free(req);
        return;
    }

    GError *err = NULL;
    req->authority = polkit_authority_get_sync(NULL, &err);
    if (!req->authority) {
        if (err) g_error_free(err);
        g_dbus_method_invocation_return_dbus_error(
            invocation,
            "com.fedoseenkoff.TunvireoVPN.Error.AccessDenied",
            "polkit authority unavailable"
        );
        async_polkit_req_free(req);
        return;
    }
    req->subject = polkit_system_bus_name_new(sender);
    req->cancellable = g_cancellable_new();
    int timeout_ms = allow_interaction
        ? OC_DBUS_POLKIT_INTERACTIVE_TIMEOUT_MS
        : OC_DBUS_POLKIT_NON_INTERACTIVE_TIMEOUT_MS;
    req->timeout_id = g_timeout_add((guint)timeout_ms, on_polkit_timeout, req);

    PolkitCheckAuthorizationFlags flags = allow_interaction
        ? POLKIT_CHECK_AUTHORIZATION_FLAGS_ALLOW_USER_INTERACTION
        : POLKIT_CHECK_AUTHORIZATION_FLAGS_NONE;

    /* Non-blocking async polkit check so pending prompts never block StopSession/HealthCheck/QueryStatus. */
    polkit_authority_check_authorization(
        req->authority,
        req->subject,
        action_id,
        NULL,
        flags,
        req->cancellable,
        on_polkit_check_ready,
        req
    );
}

static void handle_method_call(
    GDBusConnection *connection,
    const gchar *sender,
    const gchar *object_path,
    const gchar *interface_name,
    const gchar *method_name,
    GVariant *parameters,
    GDBusMethodInvocation *invocation,
    gpointer user_data
) {
    (void)object_path;
    (void)interface_name;
    (void)user_data;

    uint32_t caller_uid = 0;
    if (resolve_caller_uid(connection, sender, &caller_uid) != 0) {
        g_dbus_method_invocation_return_dbus_error(
            invocation,
            "com.fedoseenkoff.TunvireoVPN.Error.AuthFailed",
            "Unable to verify caller UID via D-Bus"
        );
        return;
    }

    if (g_strcmp0(method_name, "HealthCheck") == 0) {
        dbus_reply_ctx_t *r = g_new0(dbus_reply_ctx_t, 1);
        r->invocation = invocation;
        r->kind = REPLY_KIND_HEALTH;
        if (g_handlers.on_health) {
            g_handlers.on_health(g_handlers.ctx, caller_uid, sender, send_reply_cb, r);
        } else {
            send_reply_cb(r, 0, "Unavailable", "No handler");
        }
        return;
    }

    /* LNX-14: Enforce strict payload size caps BEFORE polkit or Swift decoding. */
    if (g_strcmp0(method_name, "StartSession") == 0) {
        const gchar *req_json = NULL;
        const gchar *creds_json = NULL;
        g_variant_get(parameters, "(&s&s)", &req_json, &creds_json);
        size_t req_len = req_json ? strnlen(req_json, OC_DBUS_MAX_REQUEST_JSON_BYTES + 1) : 0;
        size_t creds_len = creds_json ? strnlen(creds_json, OC_DBUS_MAX_CREDENTIALS_JSON_BYTES + 1) : 0;
        if (req_len > OC_DBUS_MAX_REQUEST_JSON_BYTES || creds_len > OC_DBUS_MAX_CREDENTIALS_JSON_BYTES) {
            g_dbus_method_invocation_return_dbus_error(
                invocation,
                "com.fedoseenkoff.TunvireoVPN.Error.MessageTooLarge",
                "StartSession payload exceeds size limit"
            );
            return;
        }
        start_async_polkit(connection, sender, method_name, parameters, invocation, caller_uid, OC_POLKIT_ACTION_CONNECT, 1);
        return;
    }

    if (g_strcmp0(method_name, "StopSession") == 0) {
        const gchar *sid = NULL;
        g_variant_get(parameters, "(&s)", &sid);
        if (!sid || strnlen(sid, OC_DBUS_MAX_SESSION_ID_BYTES + 1) > OC_DBUS_MAX_SESSION_ID_BYTES) {
            g_dbus_method_invocation_return_dbus_error(
                invocation,
                "com.fedoseenkoff.TunvireoVPN.Error.MessageTooLarge",
                "Invalid session ID length"
            );
            return;
        }
        start_async_polkit(connection, sender, method_name, parameters, invocation, caller_uid, OC_POLKIT_ACTION_DISCONNECT, 0);
        return;
    }

    if (g_strcmp0(method_name, "QueryStatus") == 0) {
        const gchar *sid = NULL;
        g_variant_get(parameters, "(&s)", &sid);
        if (!sid || strnlen(sid, OC_DBUS_MAX_SESSION_ID_BYTES + 1) > OC_DBUS_MAX_SESSION_ID_BYTES) {
            g_dbus_method_invocation_return_dbus_error(
                invocation,
                "com.fedoseenkoff.TunvireoVPN.Error.MessageTooLarge",
                "Invalid session ID length"
            );
            return;
        }
        start_async_polkit(connection, sender, method_name, parameters, invocation, caller_uid, OC_POLKIT_ACTION_STATUS, 0);
        return;
    }

    if (g_strcmp0(method_name, "QueryActiveSession") == 0) {
        start_async_polkit(connection, sender, method_name, parameters, invocation, caller_uid, OC_POLKIT_ACTION_STATUS, 0);
        return;
    }

    if (g_strcmp0(method_name, "ClaimActiveSession") == 0) {
        const gchar *sid = NULL;
        g_variant_get(parameters, "(&s)", &sid);
        if (!sid || strnlen(sid, OC_DBUS_MAX_SESSION_ID_BYTES + 1) > OC_DBUS_MAX_SESSION_ID_BYTES) {
            g_dbus_method_invocation_return_dbus_error(
                invocation,
                "com.fedoseenkoff.TunvireoVPN.Error.MessageTooLarge",
                "Invalid session ID length"
            );
            return;
        }
        start_async_polkit(connection, sender, method_name, parameters, invocation, caller_uid, OC_POLKIT_ACTION_RECOVER, 1);
        return;
    }

    if (g_strcmp0(method_name, "SubmitAuthChallenge") == 0) {
        const gchar *sid = NULL;
        const gchar *resp_json = NULL;
        g_variant_get(parameters, "(&s&s)", &sid, &resp_json);
        if (!sid || !resp_json ||
            strnlen(sid, OC_DBUS_MAX_SESSION_ID_BYTES + 1) > OC_DBUS_MAX_SESSION_ID_BYTES ||
            strnlen(resp_json, OC_DBUS_MAX_REQUEST_JSON_BYTES + 1) > OC_DBUS_MAX_REQUEST_JSON_BYTES) {
            g_dbus_method_invocation_return_dbus_error(
                invocation,
                "com.fedoseenkoff.TunvireoVPN.Error.MessageTooLarge",
                "Invalid auth challenge payload size"
            );
            return;
        }
        start_async_polkit(connection, sender, method_name, parameters, invocation, caller_uid, OC_POLKIT_ACTION_CONNECT, 0);
        return;
    }

    g_dbus_method_invocation_return_error(
        invocation, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_METHOD, "Unknown method"
    );
}

static const GDBusInterfaceVTable g_vtable = {
    handle_method_call,
    NULL,
    NULL,
    { 0 }
};

static gboolean on_unix_shutdown_signal(gpointer data) {
    int sig = GPOINTER_TO_INT(data);
    if (sig == SIGTERM) {
        g_sigterm_id = 0;
    } else if (sig == SIGINT) {
        g_sigint_id = 0;
    }
    if (g_handlers.on_shutdown_signal) {
        g_handlers.on_shutdown_signal(g_handlers.ctx);
    }
    oc_dbus_server_stop();
    return G_SOURCE_REMOVE;
}

static void on_client_name_owner_changed(
    GDBusConnection *conn, const gchar *sender, const gchar *obj, const gchar *iface,
    const gchar *signal_name, GVariant *params, gpointer user_data
) {
    (void)conn; (void)sender; (void)obj; (void)iface; (void)signal_name; (void)user_data;
    const gchar *name = NULL;
    const gchar *old_owner = NULL;
    const gchar *new_owner = NULL;
    g_variant_get(params, "(&s&s&s)", &name, &old_owner, &new_owner);
    if (old_owner && old_owner[0] == ':' && (!new_owner || new_owner[0] == '\0')) {
        if (g_handlers.on_client_vanished) {
            g_handlers.on_client_vanished(g_handlers.ctx, old_owner);
        }
    }
}

static void on_bus_acquired(GDBusConnection *connection, const gchar *name, gpointer user_data) {
    (void)name;
    (void)user_data;
    GError *err = NULL;
    GDBusNodeInfo *info = g_dbus_node_info_new_for_xml(g_introspection_xml, &err);
    if (info == NULL) {
        if (err) {
            fprintf(stderr, "DBus introspection error: %s\n", err->message);
            g_error_free(err);
        }
        oc_dbus_server_stop();
        return;
    }
    guint reg_id = g_dbus_connection_register_object(
        connection,
        OC_DBUS_OBJECT_PATH,
        info->interfaces[0],
        &g_vtable,
        NULL,
        NULL,
        &err
    );
    g_dbus_node_info_unref(info);
    if (reg_id == 0) {
        if (err) {
            fprintf(stderr, "DBus object registration error: %s\n", err->message);
            g_error_free(err);
        }
        oc_dbus_server_stop();
        return;
    }
    g_mutex_lock(&g_server_conn_lock);
    if (g_server_conn == NULL) {
        g_server_conn = (GDBusConnection *)g_object_ref(connection);
    }
    g_mutex_unlock(&g_server_conn_lock);
    if (g_server_name_owner_sub_id == 0) {
        g_server_name_owner_sub_id = g_dbus_connection_signal_subscribe(
            connection,
            "org.freedesktop.DBus",
            "org.freedesktop.DBus",
            "NameOwnerChanged",
            "/org/freedesktop/DBus",
            NULL,
            G_DBUS_SIGNAL_FLAGS_NONE,
            on_client_name_owner_changed,
            NULL,
            NULL
        );
    }
}

static void on_name_lost(GDBusConnection *connection, const gchar *name, gpointer user_data) {
    (void)connection;
    (void)name;
    (void)user_data;
    fprintf(stderr, "Lost D-Bus name %s\n", OC_DBUS_SERVICE_NAME);
    oc_dbus_server_stop();
}

static int run_server_internal(GDBusConnection *custom_conn, const oc_dbus_server_handlers *handlers, int skip_polkit) {
    if (handlers == NULL) {
        return -1;
    }
    g_handlers = *handlers;
    g_skip_polkit_for_test = skip_polkit;
    g_server_loop = g_main_loop_new(NULL, FALSE);
    g_sigterm_id = g_unix_signal_add(SIGTERM, on_unix_shutdown_signal, GINT_TO_POINTER(SIGTERM));
    g_sigint_id = g_unix_signal_add(SIGINT, on_unix_shutdown_signal, GINT_TO_POINTER(SIGINT));

    guint owner_id = 0;
    if (custom_conn != NULL) {
        owner_id = g_bus_own_name_on_connection(
            custom_conn,
            OC_DBUS_SERVICE_NAME,
            G_BUS_NAME_OWNER_FLAGS_NONE,
            NULL,
            on_name_lost,
            NULL,
            NULL
        );
        on_bus_acquired(custom_conn, OC_DBUS_SERVICE_NAME, NULL);
    } else {
        owner_id = g_bus_own_name(
            G_BUS_TYPE_SYSTEM,
            OC_DBUS_SERVICE_NAME,
            G_BUS_NAME_OWNER_FLAGS_NONE,
            on_bus_acquired,
            NULL,
            on_name_lost,
            NULL,
            NULL
        );
    }
    g_main_loop_run(g_server_loop);
    if (g_sigterm_id != 0) {
        guint id = g_sigterm_id;
        g_sigterm_id = 0;
        g_source_remove(id);
    }
    if (g_sigint_id != 0) {
        guint id = g_sigint_id;
        g_sigint_id = 0;
        g_source_remove(id);
    }
    g_mutex_lock(&g_server_conn_lock);
    GDBusConnection *conn_to_release = g_server_conn;
    guint sub_to_release = g_server_name_owner_sub_id;
    g_server_conn = NULL;
    g_server_name_owner_sub_id = 0;
    g_mutex_unlock(&g_server_conn_lock);
    if (conn_to_release != NULL) {
        if (sub_to_release != 0) {
            g_dbus_connection_signal_unsubscribe(conn_to_release, sub_to_release);
        }
        g_object_unref(conn_to_release);
    }
    if (custom_conn != NULL) {
        g_bus_unown_name(owner_id);
    } else {
        g_bus_unown_name(owner_id);
    }
    g_main_loop_unref(g_server_loop);
    g_server_loop = NULL;
    g_skip_polkit_for_test = 0;
    return 0;
}

int oc_dbus_server_run(const oc_dbus_server_handlers *handlers) {
    return run_server_internal(NULL, handlers, 0);
}

int oc_dbus_server_verify_sender_uid(const char *sender_unique_name, uint32_t expected_uid) {
    if (sender_unique_name == NULL || sender_unique_name[0] != ':') {
        return 0;
    }
    g_mutex_lock(&g_server_conn_lock);
    GDBusConnection *conn = g_server_conn ? (GDBusConnection *)g_object_ref(g_server_conn) : NULL;
    g_mutex_unlock(&g_server_conn_lock);
    if (conn == NULL || g_dbus_connection_is_closed(conn)) {
        if (conn) g_object_unref(conn);
        return -1;
    }
    GError *err = NULL;
    GVariant *res = g_dbus_connection_call_sync(
        conn,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "GetConnectionUnixUser",
        g_variant_new("(s)", sender_unique_name),
        G_VARIANT_TYPE("(u)"),
        G_DBUS_CALL_FLAGS_NONE,
        2000,
        NULL,
        &err
    );
    g_object_unref(conn);
    if (res == NULL) {
        int result = -1;
        if (err != NULL) {
            gchar *remote = g_dbus_error_get_remote_error(err);
            if (remote != NULL && strcmp(remote, "org.freedesktop.DBus.Error.NameHasNoOwner") == 0) {
                result = 0;
            }
            g_free(remote);
            g_error_free(err);
        }
        return result;
    }
    guint32 actual_uid = 0;
    g_variant_get(res, "(u)", &actual_uid);
    g_variant_unref(res);
    return (actual_uid == expected_uid) ? 1 : 0;
}

int oc_dbus_server_run_on_address(
    const char *bus_address,
    const oc_dbus_server_handlers *handlers,
    int skip_polkit_for_test
) {
    if (!bus_address || bus_address[0] == '\0') {
        return -1;
    }
    GError *err = NULL;
    GDBusConnection *conn = g_dbus_connection_new_for_address_sync(
        bus_address,
        (GDBusConnectionFlags)(G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT | G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION),
        NULL,
        NULL,
        &err
    );
    if (!conn) {
        if (err) {
            fprintf(stderr, "DBus test connect error: %s\n", err->message);
            g_error_free(err);
        }
        return -1;
    }
    int rc = run_server_internal(conn, handlers, skip_polkit_for_test);
    g_object_unref(conn);
    return rc;
}

void oc_dbus_server_stop(void) {
    if (g_server_loop != NULL) {
        g_main_loop_quit(g_server_loop);
    }
}

void oc_dbus_client_set_bus_address_for_test(const char *bus_address) {
    g_mutex_lock(&g_addr_lock);
    if (g_test_client_conn) {
        g_object_unref(g_test_client_conn);
        g_test_client_conn = NULL;
    }
    if (g_test_client_bus_address) {
        g_free(g_test_client_bus_address);
        g_test_client_bus_address = NULL;
    }
    if (bus_address && bus_address[0] != '\0') {
        g_test_client_bus_address = g_strdup(bus_address);
    }
    g_mutex_unlock(&g_addr_lock);
}

static oc_dbus_client_result make_transport_error(GError *err) {
    oc_dbus_client_result r = { 0, 1, NULL, NULL };
    r.error_msg = g_strdup(err ? err->message : "D-Bus transport error");
    if (err) g_error_free(err);
    return r;
}

static GDBusConnection *get_client_bus(GError **err) {
    g_mutex_lock(&g_addr_lock);
    if (g_test_client_bus_address != NULL) {
        if (g_test_client_conn != NULL && !g_dbus_connection_is_closed(g_test_client_conn)) {
            GDBusConnection *cached = (GDBusConnection *)g_object_ref(g_test_client_conn);
            g_mutex_unlock(&g_addr_lock);
            return cached;
        }
        if (g_test_client_conn != NULL) {
            g_object_unref(g_test_client_conn);
            g_test_client_conn = NULL;
        }
        GDBusConnection *conn = g_dbus_connection_new_for_address_sync(
            g_test_client_bus_address,
            (GDBusConnectionFlags)(G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT | G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION),
            NULL,
            NULL,
            err
        );
        if (conn != NULL) {
            g_test_client_conn = (GDBusConnection *)g_object_ref(conn);
        }
        g_mutex_unlock(&g_addr_lock);
        return conn;
    }
    g_mutex_unlock(&g_addr_lock);
    return g_bus_get_sync(G_BUS_TYPE_SYSTEM, NULL, err);
}

oc_dbus_client_result oc_dbus_client_call_start(
    const char *request_json,
    const char *credentials_json,
    int timeout_ms
) {
    GError *err = NULL;
    GDBusConnection *conn = get_client_bus(&err);
    if (!conn) return make_transport_error(err);

    GVariant *res = g_dbus_connection_call_sync(
        conn, OC_DBUS_SERVICE_NAME, OC_DBUS_OBJECT_PATH, OC_DBUS_IFACE_NAME,
        "StartSession",
        g_variant_new("(ss)", request_json ? request_json : "", credentials_json ? credentials_json : ""),
        G_VARIANT_TYPE("(bss)"),
        G_DBUS_CALL_FLAGS_NONE,
        timeout_ms,
        NULL,
        &err
    );
    g_object_unref(conn);
    if (!res) return make_transport_error(err);

    gboolean ok = FALSE;
    const gchar *snap = NULL;
    const gchar *emsg = NULL;
    g_variant_get(res, "(b&s&s)", &ok, &snap, &emsg);
    oc_dbus_client_result out = { ok ? 1 : 0, 0, g_strdup(snap ? snap : ""), g_strdup(emsg ? emsg : "") };
    g_variant_unref(res);
    return out;
}

oc_dbus_client_result oc_dbus_client_call_stop(const char *session_id, int timeout_ms) {
    GError *err = NULL;
    GDBusConnection *conn = get_client_bus(&err);
    if (!conn) return make_transport_error(err);

    GVariant *res = g_dbus_connection_call_sync(
        conn, OC_DBUS_SERVICE_NAME, OC_DBUS_OBJECT_PATH, OC_DBUS_IFACE_NAME,
        "StopSession",
        g_variant_new("(s)", session_id ? session_id : ""),
        G_VARIANT_TYPE("(bs)"),
        G_DBUS_CALL_FLAGS_NONE,
        timeout_ms,
        NULL,
        &err
    );
    g_object_unref(conn);
    if (!res) return make_transport_error(err);

    gboolean ok = FALSE;
    const gchar *emsg = NULL;
    g_variant_get(res, "(b&s)", &ok, &emsg);
    oc_dbus_client_result out = { ok ? 1 : 0, 0, NULL, g_strdup(emsg ? emsg : "") };
    g_variant_unref(res);
    return out;
}

oc_dbus_client_result oc_dbus_client_call_query_status(const char *session_id, int timeout_ms) {
    GError *err = NULL;
    GDBusConnection *conn = get_client_bus(&err);
    if (!conn) return make_transport_error(err);

    GVariant *res = g_dbus_connection_call_sync(
        conn, OC_DBUS_SERVICE_NAME, OC_DBUS_OBJECT_PATH, OC_DBUS_IFACE_NAME,
        "QueryStatus",
        g_variant_new("(s)", session_id ? session_id : ""),
        G_VARIANT_TYPE("(bss)"),
        G_DBUS_CALL_FLAGS_NONE,
        timeout_ms,
        NULL,
        &err
    );
    g_object_unref(conn);
    if (!res) return make_transport_error(err);

    gboolean ok = FALSE;
    const gchar *snap = NULL;
    const gchar *emsg = NULL;
    g_variant_get(res, "(b&s&s)", &ok, &snap, &emsg);
    oc_dbus_client_result out = { ok ? 1 : 0, 0, g_strdup(snap ? snap : ""), g_strdup(emsg ? emsg : "") };
    g_variant_unref(res);
    return out;
}

oc_dbus_client_result oc_dbus_client_call_query_active(int timeout_ms) {
    GError *err = NULL;
    GDBusConnection *conn = get_client_bus(&err);
    if (!conn) return make_transport_error(err);

    GVariant *res = g_dbus_connection_call_sync(
        conn, OC_DBUS_SERVICE_NAME, OC_DBUS_OBJECT_PATH, OC_DBUS_IFACE_NAME,
        "QueryActiveSession",
        NULL,
        G_VARIANT_TYPE("(bss)"),
        G_DBUS_CALL_FLAGS_NONE,
        timeout_ms,
        NULL,
        &err
    );
    g_object_unref(conn);
    if (!res) return make_transport_error(err);

    gboolean ok = FALSE;
    const gchar *snap = NULL;
    const gchar *emsg = NULL;
    g_variant_get(res, "(b&s&s)", &ok, &snap, &emsg);
    oc_dbus_client_result out = { ok ? 1 : 0, 0, g_strdup(snap ? snap : ""), g_strdup(emsg ? emsg : "") };
    g_variant_unref(res);
    return out;
}

oc_dbus_client_result oc_dbus_client_call_claim_active(const char *session_id, int timeout_ms) {
    GError *err = NULL;
    GDBusConnection *conn = get_client_bus(&err);
    if (!conn) return make_transport_error(err);

    GVariant *res = g_dbus_connection_call_sync(
        conn, OC_DBUS_SERVICE_NAME, OC_DBUS_OBJECT_PATH, OC_DBUS_IFACE_NAME,
        "ClaimActiveSession",
        g_variant_new("(s)", session_id ? session_id : ""),
        G_VARIANT_TYPE("(bss)"),
        G_DBUS_CALL_FLAGS_NONE,
        timeout_ms,
        NULL,
        &err
    );
    g_object_unref(conn);
    if (!res) return make_transport_error(err);

    gboolean ok = FALSE;
    const gchar *snap = NULL;
    const gchar *emsg = NULL;
    g_variant_get(res, "(b&s&s)", &ok, &snap, &emsg);
    oc_dbus_client_result out = { ok ? 1 : 0, 0, g_strdup(snap ? snap : ""), g_strdup(emsg ? emsg : "") };
    g_variant_unref(res);
    return out;
}

oc_dbus_client_result oc_dbus_client_call_submit_auth_challenge(
    const char *session_id,
    const char *response_json,
    int timeout_ms
) {
    GError *err = NULL;
    GDBusConnection *conn = get_client_bus(&err);
    if (!conn) return make_transport_error(err);

    GVariant *res = g_dbus_connection_call_sync(
        conn, OC_DBUS_SERVICE_NAME, OC_DBUS_OBJECT_PATH, OC_DBUS_IFACE_NAME,
        "SubmitAuthChallenge",
        g_variant_new("(ss)", session_id ? session_id : "", response_json ? response_json : ""),
        G_VARIANT_TYPE("(bs)"),
        G_DBUS_CALL_FLAGS_NONE,
        timeout_ms,
        NULL,
        &err
    );
    g_object_unref(conn);
    if (!res) return make_transport_error(err);

    gboolean ok = FALSE;
    const gchar *emsg = NULL;
    g_variant_get(res, "(b&s)", &ok, &emsg);
    oc_dbus_client_result out = { ok ? 1 : 0, 0, g_strdup(""), g_strdup(emsg ? emsg : "") };
    g_variant_unref(res);
    return out;
}

oc_dbus_client_result oc_dbus_client_call_health(int timeout_ms) {
    GError *err = NULL;
    GDBusConnection *conn = get_client_bus(&err);
    if (!conn) return make_transport_error(err);

    GVariant *res = g_dbus_connection_call_sync(
        conn, OC_DBUS_SERVICE_NAME, OC_DBUS_OBJECT_PATH, OC_DBUS_IFACE_NAME,
        "HealthCheck",
        NULL,
        G_VARIANT_TYPE("(bs)"),
        G_DBUS_CALL_FLAGS_NONE,
        timeout_ms,
        NULL,
        &err
    );
    g_object_unref(conn);
    if (!res) return make_transport_error(err);

    gboolean ok = FALSE;
    const gchar *msg = NULL;
    g_variant_get(res, "(b&s)", &ok, &msg);
    oc_dbus_client_result out = { ok ? 1 : 0, 0, g_strdup(msg ? msg : ""), NULL };
    g_variant_unref(res);
    return out;
}

void oc_dbus_client_result_free(oc_dbus_client_result *res) {
    if (res == NULL) return;
    if (res->payload_json) { g_free(res->payload_json); res->payload_json = NULL; }
    if (res->error_msg) { g_free(res->error_msg); res->error_msg = NULL; }
}

/* LNX-10 / AUD-LNX-07: System-bus + kernel rtnetlink environment monitor. */
static GDBusConnection *g_monitor_conn = NULL;
static guint g_mon_sub_ids[4] = { 0, 0, 0, 0 };
static int g_netlink_fd = -1;
static guint g_netlink_source_id = 0;
static oc_dbus_env_event_cb g_mon_cb = NULL;
static void *g_mon_ctx = NULL;

#if defined(__linux__)
static gboolean on_netlink_readable(gint fd, GIOCondition condition, gpointer user_data) {
    (void)user_data;
    if (condition & (G_IO_ERR | G_IO_HUP | G_IO_NVAL)) {
        g_netlink_source_id = 0;
        return G_SOURCE_REMOVE;
    }
    unsigned char buf[8192];
    int saw_event = 0;
    while (1) {
        ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n > 0) {
            saw_event = 1;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && errno == ENOBUFS) {
            /* Buffer overrun still implies kernel routing/rule state changed. */
            saw_event = 1;
            break;
        }
        break;
    }
    if (saw_event && g_mon_cb) {
        g_mon_cb(g_mon_ctx, 5, 1);
    }
    return G_SOURCE_CONTINUE;
}
#endif

static void start_netlink_watcher(void) {
#if defined(__linux__)
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) {
        return;
    }
    struct sockaddr_nl addr;
    memset(&addr, 0, sizeof(addr));
    addr.nl_family = AF_NETLINK;
    addr.nl_groups = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return;
    }
    static const int groups[] = {
        RTNLGRP_LINK,
        RTNLGRP_IPV4_ROUTE,
        RTNLGRP_IPV6_ROUTE,
        RTNLGRP_IPV4_RULE,
        RTNLGRP_IPV6_RULE
    };
    for (size_t i = 0; i < sizeof(groups) / sizeof(groups[0]); i++) {
        int grp = groups[i];
        (void)setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &grp, sizeof(grp));
    }
    g_netlink_fd = fd;
    g_netlink_source_id = g_unix_fd_add(fd, (GIOCondition)(G_IO_IN | G_IO_ERR | G_IO_HUP), on_netlink_readable, NULL);
#endif
}

static void stop_netlink_watcher(void) {
    if (g_netlink_source_id != 0) {
        guint id = g_netlink_source_id;
        g_netlink_source_id = 0;
        g_source_remove(id);
    }
    if (g_netlink_fd >= 0) {
        close(g_netlink_fd);
        g_netlink_fd = -1;
    }
}

static void on_nm_state_changed(
    GDBusConnection *conn, const gchar *sender, const gchar *obj, const gchar *iface,
    const gchar *signal_name, GVariant *params, gpointer user_data
) {
    (void)conn; (void)sender; (void)obj; (void)iface; (void)signal_name; (void)user_data;
    if (!g_mon_cb) return;
    guint32 state = 0;
    g_variant_get(params, "(u)", &state);
    /* NM_STATE_CONNECTED_LOCAL=50, SITE=60, GLOBAL=70 */
    g_mon_cb(g_mon_ctx, 1, state >= 50 ? 1 : 0);
}

static void on_nm_props_changed(
    GDBusConnection *conn, const gchar *sender, const gchar *obj, const gchar *iface,
    const gchar *signal_name, GVariant *params, gpointer user_data
) {
    (void)conn; (void)sender; (void)obj; (void)iface; (void)signal_name; (void)params; (void)user_data;
    if (g_mon_cb) g_mon_cb(g_mon_ctx, 2, 1);
}

static void on_prepare_for_sleep(
    GDBusConnection *conn, const gchar *sender, const gchar *obj, const gchar *iface,
    const gchar *signal_name, GVariant *params, gpointer user_data
) {
    (void)conn; (void)sender; (void)obj; (void)iface; (void)signal_name; (void)user_data;
    if (!g_mon_cb) return;
    gboolean going = FALSE;
    g_variant_get(params, "(b)", &going);
    g_mon_cb(g_mon_ctx, 3, going ? 1 : 0);
}

static void on_resolved_owner_changed(
    GDBusConnection *conn, const gchar *sender, const gchar *obj, const gchar *iface,
    const gchar *signal_name, GVariant *params, gpointer user_data
) {
    (void)conn; (void)sender; (void)obj; (void)iface; (void)signal_name; (void)params; (void)user_data;
    if (g_mon_cb) g_mon_cb(g_mon_ctx, 4, 1);
}

int oc_dbus_monitor_start(oc_dbus_env_event_cb cb, void *ctx) {
    oc_dbus_monitor_stop();
    if (!cb) return -1;
    GError *err = NULL;
    GDBusConnection *conn = g_bus_get_sync(G_BUS_TYPE_SYSTEM, NULL, &err);
    if (!conn) {
        if (err) g_error_free(err);
        return -1;
    }
    g_monitor_conn = conn;
    g_mon_cb = cb;
    g_mon_ctx = ctx;

    g_mon_sub_ids[0] = g_dbus_connection_signal_subscribe(
        conn, "org.freedesktop.NetworkManager", "org.freedesktop.NetworkManager",
        "StateChanged", "/org/freedesktop/NetworkManager", NULL,
        G_DBUS_SIGNAL_FLAGS_NONE, on_nm_state_changed, NULL, NULL
    );
    g_mon_sub_ids[1] = g_dbus_connection_signal_subscribe(
        conn, "org.freedesktop.NetworkManager", "org.freedesktop.DBus.Properties",
        "PropertiesChanged", "/org/freedesktop/NetworkManager", "org.freedesktop.NetworkManager",
        G_DBUS_SIGNAL_FLAGS_NONE, on_nm_props_changed, NULL, NULL
    );
    g_mon_sub_ids[2] = g_dbus_connection_signal_subscribe(
        conn, "org.freedesktop.login1", "org.freedesktop.login1.Manager",
        "PrepareForSleep", "/org/freedesktop/login1", NULL,
        G_DBUS_SIGNAL_FLAGS_NONE, on_prepare_for_sleep, NULL, NULL
    );
    g_mon_sub_ids[3] = g_dbus_connection_signal_subscribe(
        conn, "org.freedesktop.DBus", "org.freedesktop.DBus",
        "NameOwnerChanged", "/org/freedesktop/DBus", "org.freedesktop.resolve1",
        G_DBUS_SIGNAL_FLAGS_NONE, on_resolved_owner_changed, NULL, NULL
    );
    start_netlink_watcher();
    return 0;
}

void oc_dbus_monitor_stop(void) {
    stop_netlink_watcher();
    if (g_monitor_conn) {
        for (int i = 0; i < 4; i++) {
            if (g_mon_sub_ids[i] != 0) {
                g_dbus_connection_signal_unsubscribe(g_monitor_conn, g_mon_sub_ids[i]);
                g_mon_sub_ids[i] = 0;
            }
        }
        g_object_unref(g_monitor_conn);
        g_monitor_conn = NULL;
    }
    g_mon_cb = NULL;
    g_mon_ctx = NULL;
}
