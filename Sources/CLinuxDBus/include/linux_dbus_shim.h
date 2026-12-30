#ifndef LINUX_DBUS_SHIM_H
#define LINUX_DBUS_SHIM_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * System D-Bus + async polkit shim for Ubuntu/Linux (Step 5, LNX-10, LNX-14).
 * Service: com.fedoseenkoff.TunvireoVPN.Helper
 * Path:    /com/fedoseenkoff/TunvireoVPN/Helper
 * Iface:   com.fedoseenkoff.TunvireoVPN.Helper1
 */

#define OC_DBUS_SERVICE_NAME  "com.fedoseenkoff.TunvireoVPN.Helper"
#define OC_DBUS_OBJECT_PATH   "/com/fedoseenkoff/TunvireoVPN/Helper"
#define OC_DBUS_IFACE_NAME    "com.fedoseenkoff.TunvireoVPN.Helper1"

#define OC_POLKIT_ACTION_CONNECT    "com.fedoseenkoff.tunvireovpn.connect"
#define OC_POLKIT_ACTION_DISCONNECT "com.fedoseenkoff.tunvireovpn.disconnect"
#define OC_POLKIT_ACTION_STATUS     "com.fedoseenkoff.tunvireovpn.status"
#define OC_POLKIT_ACTION_RECOVER    "com.fedoseenkoff.tunvireovpn.recover"

/* LNX-14: Strict pre-copy/pre-decode message size caps */
#define OC_DBUS_MAX_REQUEST_JSON_BYTES     (256u * 1024u)
#define OC_DBUS_MAX_CREDENTIALS_JSON_BYTES (1024u * 1024u)
#define OC_DBUS_MAX_SESSION_ID_BYTES       128u

#define OC_DBUS_POLKIT_INTERACTIVE_TIMEOUT_MS     30000
#define OC_DBUS_POLKIT_NON_INTERACTIVE_TIMEOUT_MS 5000

typedef void (*oc_dbus_reply_fn)(void *reply_ctx, int ok, const char *payload_json, const char *error_msg);

typedef void (*oc_dbus_start_cb)(
    void *ctx,
    uint32_t caller_uid,
    const char *sender_unique_name,
    const char *request_json,
    const char *credentials_json,
    oc_dbus_reply_fn reply,
    void *reply_ctx
);

typedef void (*oc_dbus_stop_cb)(
    void *ctx,
    uint32_t caller_uid,
    const char *sender_unique_name,
    const char *session_id,
    oc_dbus_reply_fn reply,
    void *reply_ctx
);

typedef void (*oc_dbus_query_cb)(
    void *ctx,
    uint32_t caller_uid,
    const char *sender_unique_name,
    const char *session_id,
    oc_dbus_reply_fn reply,
    void *reply_ctx
);

typedef void (*oc_dbus_query_active_cb)(
    void *ctx,
    uint32_t caller_uid,
    const char *sender_unique_name,
    oc_dbus_reply_fn reply,
    void *reply_ctx
);

typedef void (*oc_dbus_claim_active_cb)(
    void *ctx,
    uint32_t caller_uid,
    const char *sender_unique_name,
    const char *session_id,
    oc_dbus_reply_fn reply,
    void *reply_ctx
);

typedef void (*oc_dbus_health_cb)(
    void *ctx,
    uint32_t caller_uid,
    const char *sender_unique_name,
    oc_dbus_reply_fn reply,
    void *reply_ctx
);

typedef void (*oc_dbus_submit_auth_cb)(
    void *ctx,
    uint32_t caller_uid,
    const char *sender_unique_name,
    const char *session_id,
    const char *response_json,
    oc_dbus_reply_fn reply,
    void *reply_ctx
);

typedef void (*oc_dbus_signal_cb)(void *ctx);
typedef void (*oc_dbus_client_vanished_cb)(void *ctx, const char *sender_unique_name);

typedef struct oc_dbus_server_handlers {
    void *ctx;
    oc_dbus_start_cb on_start;
    oc_dbus_stop_cb on_stop;
    oc_dbus_query_cb on_query_status;
    oc_dbus_query_active_cb on_query_active;
    oc_dbus_claim_active_cb on_claim_active;
    oc_dbus_submit_auth_cb on_submit_auth_challenge;
    oc_dbus_health_cb on_health;
    oc_dbus_signal_cb on_shutdown_signal;
    oc_dbus_client_vanished_cb on_client_vanished;
} oc_dbus_server_handlers;

/* Starts system bus service and runs GLib main loop until oc_dbus_server_stop() or signal. */
int oc_dbus_server_run(const oc_dbus_server_handlers *handlers);

/* Isolated test-bus runner (T78) — does not weaken system-bus default. */
int oc_dbus_server_run_on_address(
    const char *bus_address,
    const oc_dbus_server_handlers *handlers,
    int skip_polkit_for_test
);

void oc_dbus_server_stop(void);

/* AUD4-LNX-05: Verifies on the active server bus connection that `sender_unique_name`
 * still exists and matches `expected_uid`.
 * Returns: 1 = alive & UID matches, 0 = absent (NameHasNoOwner) or UID mismatch, -1 = uncertain/bus error. */
int oc_dbus_server_verify_sender_uid(const char *sender_unique_name, uint32_t expected_uid);

/* Client synchronous RPC helpers (called on Swift background threads with explicit timeouts). */
typedef struct oc_dbus_client_result {
    int ok;
    int transport_error;
    char *payload_json;
    char *error_msg;
} oc_dbus_client_result;

void oc_dbus_client_set_bus_address_for_test(const char *bus_address);

oc_dbus_client_result oc_dbus_client_call_start(
    const char *request_json,
    const char *credentials_json,
    int timeout_ms
);
oc_dbus_client_result oc_dbus_client_call_stop(const char *session_id, int timeout_ms);
oc_dbus_client_result oc_dbus_client_call_query_status(const char *session_id, int timeout_ms);
oc_dbus_client_result oc_dbus_client_call_query_active(int timeout_ms);
oc_dbus_client_result oc_dbus_client_call_claim_active(const char *session_id, int timeout_ms);
oc_dbus_client_result oc_dbus_client_call_submit_auth_challenge(
    const char *session_id,
    const char *response_json,
    int timeout_ms
);
oc_dbus_client_result oc_dbus_client_call_health(int timeout_ms);
void oc_dbus_client_result_free(oc_dbus_client_result *res);

/* LNX-10 / AUD-LNX-07: System-bus + kernel netlink monitor (NetworkManager, login1 PrepareForSleep, systemd-resolved, rtnetlink). */
typedef void (*oc_dbus_env_event_cb)(void *ctx, int event_kind, int bool_value);
/* event_kind: 1=NM state, 2=NM properties/device, 3=PrepareForSleep (bool_value=going_to_sleep), 4=resolved owner changed, 5=netlink route/rule/link changed */
int oc_dbus_monitor_start(oc_dbus_env_event_cb cb, void *ctx);
void oc_dbus_monitor_stop(void);

#ifdef __cplusplus
}
#endif

#endif /* LINUX_DBUS_SHIM_H */
