#ifndef OPENCONNECT_SHIM_H
#define OPENCONNECT_SHIM_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes returned by oc_shim_connect */
#define OC_SHIM_STATUS_OK            0
#define OC_SHIM_STATUS_AUTH_FAILED   1
#define OC_SHIM_STATUS_OTP_REQUIRED  2
#define OC_SHIM_STATUS_CERT_ERROR    3
#define OC_SHIM_STATUS_NETWORK_ERROR 4
#define OC_SHIM_STATUS_CANCELLED     5
#define OC_SHIM_STATUS_VALIDATION    6
#define OC_SHIM_STATUS_OTHER        -1

/* Maximum allowed client certificate payload size (512 KiB) */
#define OC_SHIM_MAX_CERT_BYTES       (512 * 1024)
/* Maximum allowed public certificate chain PEM size for Keychain mode (256 KiB) */
#define OC_SHIM_MAX_PUBLIC_CHAIN_BYTES (256 * 1024)

/* External private-key signing contract (macOS Keychain via GnuTLS custom URL) */
#define OC_SHIM_SIGN_INPUT_DATA      1
#define OC_SHIM_SIGN_INPUT_HASH      2

#define OC_SHIM_SIGN_ALG_RSA_PKCS1_SHA1   1
#define OC_SHIM_SIGN_ALG_RSA_PKCS1_SHA256 2
#define OC_SHIM_SIGN_ALG_RSA_PKCS1_SHA384 3
#define OC_SHIM_SIGN_ALG_RSA_PKCS1_SHA512 4
#define OC_SHIM_SIGN_ALG_RSA_PSS_SHA256   5
#define OC_SHIM_SIGN_ALG_RSA_PSS_SHA384   6
#define OC_SHIM_SIGN_ALG_RSA_PSS_SHA512   7
#define OC_SHIM_SIGN_ALG_ECDSA_SHA1       8
#define OC_SHIM_SIGN_ALG_ECDSA_SHA256     9
#define OC_SHIM_SIGN_ALG_ECDSA_SHA384     10
#define OC_SHIM_SIGN_ALG_ECDSA_SHA512     11

#define OC_SHIM_SIGN_OK               0
#define OC_SHIM_SIGN_ERR_CANCELLED   (-1)
#define OC_SHIM_SIGN_ERR_LOCKED      (-2)
#define OC_SHIM_SIGN_ERR_DENIED      (-3)
#define OC_SHIM_SIGN_ERR_UNSUPPORTED (-4)
#define OC_SHIM_SIGN_ERR_TIMEOUT     (-5)
#define OC_SHIM_SIGN_ERR_FAILED      (-6)

#define OC_SHIM_MAX_SIGN_PAYLOAD_BYTES (16 * 1024)
#define OC_SHIM_MAX_SIGNATURE_BYTES    1024

/* AUD-11: Exact UTF-8 payload byte limits (excluding trailing NUL) */
#define OC_SHIM_MAX_USERNAME_BYTES   255
#define OC_SHIM_MAX_GROUP_BYTES      255
#define OC_SHIM_MAX_PASSWORD_BYTES   511
#define OC_SHIM_MAX_OTP_BYTES        127

/* Interactive auth-form challenge/response constants (Stage 4) */
#define OC_SHIM_MAX_FORM_FIELDS      16
#define OC_SHIM_MAX_SELECT_CHOICES   16

#define OC_SHIM_FIELD_TEXT           1
#define OC_SHIM_FIELD_PASSWORD       2
#define OC_SHIM_FIELD_SELECT         3
#define OC_SHIM_FIELD_TOKEN          4
#define OC_SHIM_FIELD_SSO            5

#define OC_SHIM_ROLE_OTHER            0
#define OC_SHIM_ROLE_USERNAME         1
#define OC_SHIM_ROLE_PASSWORD         2
#define OC_SHIM_ROLE_CURRENT_PASSWORD 3
#define OC_SHIM_ROLE_NEW_PASSWORD     4
#define OC_SHIM_ROLE_CONFIRM_PASSWORD 5
#define OC_SHIM_ROLE_OTP              6
#define OC_SHIM_ROLE_AUTHGROUP        7

#define OC_SHIM_FORM_KIND_CREDENTIALS     1
#define OC_SHIM_FORM_KIND_OTP             2
#define OC_SHIM_FORM_KIND_PASSWORD_CHANGE 3
#define OC_SHIM_FORM_KIND_UNSUPPORTED     4

#define OC_SHIM_CHALLENGE_SUBMITTED   0
#define OC_SHIM_CHALLENGE_NEWGROUP    1
#define OC_SHIM_CHALLENGE_CANCELLED   2
#define OC_SHIM_CHALLENGE_TIMEOUT     3
#define OC_SHIM_CHALLENGE_UNSUPPORTED 4

typedef struct oc_shim_auth_field {
    char name[128];
    char label[256];
    int type;
    int role;
    int is_ignored;
    int choice_count;
    char choices[OC_SHIM_MAX_SELECT_CHOICES][128];
} oc_shim_auth_field;

typedef struct oc_shim_auth_form_info {
    int sequence;
    int kind;
    char auth_id[128];
    char banner[512];
    char message[512];
    char error[512];
    int field_count;
    oc_shim_auth_field fields[OC_SHIM_MAX_FORM_FIELDS];
} oc_shim_auth_form_info;

typedef struct oc_shim_auth_field_value {
    char name[128];
    char value[OC_SHIM_MAX_PASSWORD_BYTES + 1];
} oc_shim_auth_field_value;

typedef struct oc_shim_auth_challenge_response {
    int outcome;
    char selected_auth_group[OC_SHIM_MAX_GROUP_BYTES + 1];
    int value_count;
    oc_shim_auth_field_value values[OC_SHIM_MAX_FORM_FIELDS];
} oc_shim_auth_challenge_response;

struct oc_shim_connect_result;
typedef void (*oc_shim_log_fn)(void *ctx, int level, const char *message);
typedef void (*oc_shim_reconnect_fn)(void *ctx, const struct oc_shim_connect_result *updated_info);
typedef int (*oc_shim_auth_challenge_fn)(
    void *ctx,
    const oc_shim_auth_form_info *form,
    oc_shim_auth_challenge_response *out_response
);
typedef int (*oc_shim_ext_sign_fn)(
    void *ctx,
    int algorithm,
    int input_kind,
    const unsigned char *payload,
    size_t payload_len,
    unsigned char *out_sig,
    size_t *inout_sig_len,
    char *out_err,
    size_t out_err_size
);

typedef struct oc_shim_config {
    const char *server_url;
    const char *protocol_name;
    const char *username;
    const char *vpn_password;
    const char *auth_group;
    /* Deprecated raw path; rejected by oc_shim_connect to prevent root opening user paths. */
    const char *cert_path;
    /* Client certificate bytes opened and verified in user process. */
    const unsigned char *cert_data;
    size_t cert_data_len;
    const char *cert_password;
    const char *otp;
    const char *vpnc_script;
    int mtu;
    /* VPN-05: When non-zero, openconnect_setup_tun_device is called with NULL script
     * so vpnc-script never mutates default routes or global DNS in coexistence mode. */
    int skip_vpnc_script;
    /* Optional system certificate store URI (e.g. system:win:id=<40-hex>;type=cert). */
    const char *system_cert_uri;
    int cert_store_local_machine;
    /* Optional duplicated user impersonation token (Windows only, cleared before TUN setup). */
    void *impersonation_token;
} oc_shim_config;

typedef struct oc_shim_connect_result {
    int status;
    int cert_cleanup_failed;
    int lists_truncated;
    int negotiated_mtu;
    int password_changed_confirmed;
    char ifname[64];
    char ip_addr[64];
    char ip6_addr[64];
    char peer_addr[64];
    char error_msg[512];
    char routes[4096];
    char exclude_routes[4096];
    char dns_servers[512];
    char split_dns[512];
    char dns_domain[256];
} oc_shim_connect_result;

/* REV-09: Structured report for stale temporary certificate cleanup. */
typedef struct oc_shim_cleanup_report {
    int removed_count;
    int failed_count;
    int deferred_count;
    int last_errno;
} oc_shim_cleanup_report;

typedef struct oc_shim_session oc_shim_session;

const char *oc_shim_library_version(void);

oc_shim_session *oc_shim_create(oc_shim_log_fn log_fn, void *log_ctx);

int oc_shim_connect(
    oc_shim_session *session,
    const oc_shim_config *config,
    oc_shim_connect_result *out_result
);

int oc_shim_run_mainloop(oc_shim_session *session);

/* AUD2-03 / T34: Registers a callback invoked when libopenconnect completes an internal reconnect. */
void oc_shim_set_reconnect_handler(
    oc_shim_session *session,
    oc_shim_reconnect_fn fn,
    void *ctx
);

/* Stage 4: Registers an interactive auth-form challenge handler (called without holding session lock). */
void oc_shim_set_auth_challenge_handler(
    oc_shim_session *session,
    oc_shim_auth_challenge_fn fn,
    void *ctx
);

/* Registers an external private-key signing callback (used for macOS Keychain via GnuTLS custom URL). */
void oc_shim_set_ext_sign_handler(
    oc_shim_session *session,
    oc_shim_ext_sign_fn fn,
    void *ctx
);

#if defined(__APPLE__)
/* Verifies a real GnuTLS TLS 1.2/1.3 mutual-auth handshake over socketpair using
 * the registered custom URL + ext4 private key callbacks (used by P0/P2 integration tests). */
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
);
#endif

/* Stage 4: Pure structural classifier exposed for unit testing. */
int oc_shim_classify_auth_form(oc_shim_auth_form_info *form);

int oc_shim_cancel(oc_shim_session *session);

void oc_shim_destroy(oc_shim_session *session);

/* AUD-05 / REV-09: Removes abandoned cert temp files belonging to dead/reused PIDs of the same EUID. */
int oc_shim_cleanup_stale_certs_in_dir_ex(const char *dir_path, oc_shim_cleanup_report *out_report);
int oc_shim_cleanup_stale_certs_ex(oc_shim_cleanup_report *out_report);
int oc_shim_cleanup_stale_certs_in_dir(const char *dir_path);
int oc_shim_cleanup_stale_certs(void);

/* Exposed for unit testing error classification (NEW-09 / AUD-11). */
int oc_shim_classify_connect_error(
    int lib_ret,
    int cancelled,
    int otp_needed,
    int cert_failed,
    int auth_failed
);

#ifdef __cplusplus
}
#endif

#endif /* OPENCONNECT_SHIM_H */
