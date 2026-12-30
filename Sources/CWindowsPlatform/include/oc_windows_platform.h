#ifndef OC_WINDOWS_PLATFORM_H
#define OC_WINDOWS_PLATFORM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes */
#define OC_WIN_OK                0
#define OC_WIN_ERR_INVALID      -1
#define OC_WIN_ERR_NOT_FOUND    -2
#define OC_WIN_ERR_ACCESS       -3
#define OC_WIN_ERR_BUSY         -4
#define OC_WIN_ERR_TOO_LARGE    -5
#define OC_WIN_ERR_REPARSE      -6
#define OC_WIN_ERR_NOT_REGULAR  -7
#define OC_WIN_ERR_TIMEOUT      -8
#define OC_WIN_ERR_IO           -9
#define OC_WIN_ERR_TRUST        -10
#define OC_WIN_ERR_OS           -11

/* Path helpers */
int oc_win_get_local_appdata_dir(char *buf, size_t buf_len);
int oc_win_get_program_data_dir(char *buf, size_t buf_len);
int oc_win_get_installed_dir(char *buf, size_t buf_len);
int oc_win_ensure_restricted_dir(const char *path_utf8, int system_only);
int oc_win_is_safe_regular_file(const char *path_utf8);

/* Atomic file storage & locking */
typedef void *oc_win_lock_handle;
typedef struct oc_win_io_error_detail {
    uint32_t win32_error;
    char stage[32];
} oc_win_io_error_detail;
int oc_win_lock_open_and_acquire(const char *lock_path_utf8, int exclusive, int non_blocking, oc_win_lock_handle *out_handle);
void oc_win_lock_release_and_close(oc_win_lock_handle handle);
int oc_win_read_file_bounded(const char *path_utf8, size_t max_bytes, uint8_t **out_buf, size_t *out_len);
int oc_win_write_file_atomic(const char *path_utf8, const uint8_t *data, size_t len, int system_only);
int oc_win_write_file_atomic_ex(const char *path_utf8, const uint8_t *data, size_t len, int system_only, oc_win_io_error_detail *out_detail);
void oc_win_test_set_atomic_write_fault(const char *stage_utf8, uint32_t win32_error);
void oc_win_free(void *ptr);

/* Certificate safe loader (rejects reparse points, directories, > max_bytes) */
int oc_win_read_cert_file(const char *path_utf8, size_t max_bytes, uint8_t **out_buf, size_t *out_len, char *err_buf, size_t err_len);

/* System certificate store enumerator (CurrentUser\My and optional LocalMachine\My; never exports private keys) */
int oc_win_cert_store_enumerate_json(int include_local_machine, char **out_json_utf8);

/* Process identity (PID reuse protection) */
int oc_win_get_process_start_token(uint32_t pid, char *buf, size_t buf_len);
int oc_win_get_boot_session_token(char *buf, size_t buf_len);
uint32_t oc_win_get_current_pid(void);

/* Current user SID & Logon LUID */
int oc_win_get_current_user_sid(char *sid_buf, size_t sid_len, uint64_t *out_logon_luid);

/* Windows Credential Manager */
int oc_win_cred_write(const char *target_utf8, const char *username_utf8, const uint8_t *secret, size_t secret_len);
int oc_win_cred_read(const char *target_utf8, uint8_t **out_secret, size_t *out_len);
int oc_win_cred_delete(const char *target_utf8);
int oc_win_cred_exists(const char *target_utf8);
int oc_win_cred_list_prefix(const char *prefix_utf8, char **out_json_utf8);

/* Login item (HKCU\Software\Microsoft\Windows\CurrentVersion\Run) */
int oc_win_autostart_is_enabled(const char *value_name_utf8);
int oc_win_autostart_read_command(const char *value_name_utf8, char *out_buf, size_t out_len);
int oc_win_autostart_set(const char *value_name_utf8, const char *command_utf8, int enabled);

/* DLL hardening */
int oc_win_harden_dll_search_path(void);

/* Named Pipe IPC */
typedef void *oc_win_pipe_handle;

typedef struct oc_win_pipe_client_info {
    uint32_t pid;
    uint64_t logon_luid;
    char sid[128];
    void *impersonation_token;
} oc_win_pipe_client_info;

void oc_win_pipe_close_token(void *token);

int oc_win_pipe_server_create(const char *pipe_name_utf8, int first_instance, oc_win_pipe_handle *out_handle);
int oc_win_pipe_server_accept(oc_win_pipe_handle handle, oc_win_pipe_client_info *out_client);
void oc_win_pipe_server_disconnect(oc_win_pipe_handle handle);
int oc_win_pipe_client_connect(const char *pipe_name_utf8, uint32_t timeout_ms, oc_win_pipe_handle *out_handle);
int oc_win_pipe_client_connect_ex(const char *pipe_name_utf8, uint32_t timeout_ms, int allow_impersonation, oc_win_pipe_handle *out_handle);
int oc_win_pipe_client_verify_service_server(
    oc_win_pipe_handle handle,
    const char *service_name_utf8,
    const char *expected_dir_prefix_utf8,
    int require_valid_signature,
    char *err_buf,
    size_t err_len
);
int oc_win_pipe_read_exact(oc_win_pipe_handle handle, uint8_t *buf, size_t len, uint32_t timeout_ms);
int oc_win_pipe_write_exact(oc_win_pipe_handle handle, const uint8_t *buf, size_t len, uint32_t timeout_ms);
void oc_win_pipe_close(oc_win_pipe_handle handle);

/* Service Control Manager (SCM) */
typedef int (*oc_win_service_start_fn)(void *ctx);
typedef void (*oc_win_service_stop_fn)(void *ctx);
int oc_win_service_query_state(const char *service_name_utf8, uint32_t *out_state, uint32_t *out_pid);
int oc_win_service_run(
    const char *service_name_utf8,
    oc_win_service_start_fn on_start,
    oc_win_service_stop_fn on_stop,
    void *ctx
);
void oc_win_service_signal_running(void);

/* IP Helper networking (keyed by GUID/LUID) */
int oc_win_net_list_adapters_json(char **out_json_utf8);
int oc_win_net_list_routes_json(char **out_json_utf8);
int oc_win_net_list_dns_json(char **out_json_utf8);
int oc_win_net_best_route_json(const char *dest_ip_utf8, char **out_json_utf8);
int oc_win_net_add_address(uint64_t luid, const char *ip_utf8, uint8_t prefix_len);
int oc_win_net_set_mtu(uint64_t luid, int family, uint32_t mtu);
int oc_win_net_set_route_priority(uint64_t luid, int family);
typedef void *oc_win_route_guard_handle;
int oc_win_route_guard_open(uint64_t luid, const char *cidrs, oc_win_route_guard_handle *out_handle);
void oc_win_route_guard_close(oc_win_route_guard_handle handle);
int oc_win_net_add_route(uint64_t luid, const char *prefix_utf8, uint8_t prefix_len, const char *next_hop_utf8, uint32_t metric);
int oc_win_net_delete_route(uint64_t luid, const char *prefix_utf8, uint8_t prefix_len, const char *next_hop_utf8);
int oc_win_net_set_interface_dns(const char *adapter_guid_utf8, const char *nameservers_csv_utf8, const char *search_list_utf8, int ipv6);
int oc_win_net_get_interface_dns(const char *adapter_guid_utf8, int ipv6, char **out_nameservers_utf8, char **out_search_utf8);
int oc_win_net_get_interface_dns_suffix(const char *adapter_guid_utf8, char **out_suffix_utf8, char **out_search_utf8);
int oc_win_net_set_interface_dns_suffix(const char *adapter_guid_utf8, const char *suffix_utf8, const char *search_utf8);
int oc_win_net_clear_interface_dns(const char *adapter_guid_utf8, int ipv6);

/* Network & power change monitor */
typedef void (*oc_win_net_change_fn)(void *ctx, int kind);
typedef void *oc_win_monitor_handle;
int oc_win_monitor_start(oc_win_net_change_fn fn, void *ctx, oc_win_monitor_handle *out_handle);
void oc_win_monitor_stop(oc_win_monitor_handle handle);

/* Single instance mutex */
typedef void *oc_win_mutex_handle;
int oc_win_single_instance_acquire(const char *name_utf8, oc_win_mutex_handle *out_handle, int *out_already_exists);
void oc_win_single_instance_release(oc_win_mutex_handle handle);

/* Bounded process execution (no shell concatenation; fixed trusted executables only) */
int oc_win_exec_trusted(
    const char *exe_path_utf8,
    const char *args_utf8,
    uint32_t timeout_ms,
    uint32_t *out_exit_code,
    char **out_stdout_utf8,
    char **out_stderr_utf8
);

#ifdef __cplusplus
}
#endif

#endif /* OC_WINDOWS_PLATFORM_H */
